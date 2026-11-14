// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Hot-path cost of the `ws` door, driven through its own ABI table (`busbar_transport_ws::door`),
//! the way the host drives it: a dialled framing and an accepted framing on one instance, wired
//! back to back, so each op's wire bytes become the other side's next `ingest`. One iteration of a
//! message case is one request message (dial `emit`, accept `ingest`) and one reply (accept
//! `emit`, dial `ingest`); the session case is a whole connection (two `begin`s, the handshake, a
//! `finish` on each side).
//!
//! No socket, no runtime, no extra dependency. It prints allocations, bytes allocated and thread
//! CPU per iteration (the least of 7 runs), which repeat within a few percent on a loaded machine
//! where wall-clock confidence intervals do not. `BUSBAR_BENCH_SCALE=n` multiplies the iteration
//! count (for a profiler); a name argument runs only the cases whose name contains it.

#![allow(unsafe_code, missing_docs)]

use std::alloc::{GlobalAlloc, Layout, System};
use std::ffi::c_void;
use std::mem::{size_of, zeroed};
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};
use std::sync::Mutex;

use busbar_contract::abi::mechanism::call::{AbiStr, InHead, Op, OutHead, Outcome};
use busbar_contract::abi::mechanism::lifecycle::{slot as life, OpenIn, OpenOut};
use busbar_contract::abi::transport::{
    slot, BeginIn, EmitIn, FinishIn, FramePiece, FramerOut, FramerSink, IngestIn, Ops,
    CLOSE_NORMAL, EMIT_TEXT, PIECE_END_OF_FRAME, SIDE_ACCEPT, SIDE_DIAL, YIELD_MORE,
};

struct Counting;
static ALLOCS: AtomicU64 = AtomicU64::new(0);
static BYTES: AtomicU64 = AtomicU64::new(0);
/// Bytes allocated and not yet freed: what a connection holds.
static LIVE: AtomicI64 = AtomicI64::new(0);
/// `BUSBAR_BENCH_SITES=1`: one extra iteration records a backtrace per allocation.
static SITES_ON: AtomicBool = AtomicBool::new(false);
static SITES: Mutex<Vec<(usize, String)>> = Mutex::new(Vec::new());

fn site(size: usize) {
    if SITES_ON.swap(false, Ordering::Relaxed) {
        let bt = std::backtrace::Backtrace::force_capture().to_string();
        let frames: Vec<&str> = bt
            .lines()
            .map(str::trim)
            .filter(|l| l.contains(": ") && !l.starts_with("at "))
            .map(|l| l.split_once(": ").map_or(l, |(_, f)| f))
            .filter(|f| {
                !(f.starts_with("std::")
                    || f.starts_with("alloc::")
                    || f.starts_with("core::")
                    || f.starts_with("<alloc::")
                    || f.starts_with("<core::")
                    || f.starts_with("<std::")
                    || f.contains("Counting")
                    || f.starts_with("__rust")
                    || f.starts_with("hot_paths::site"))
            })
            .take(6)
            .collect();
        SITES.lock().unwrap().push((size, frames.join(" < ")));
        SITES_ON.store(true, Ordering::Relaxed);
    }
}

// SAFETY: forwards to the system allocator; the counters are relaxed atomics.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        ALLOCS.fetch_add(1, Ordering::Relaxed);
        BYTES.fetch_add(l.size() as u64, Ordering::Relaxed);
        LIVE.fetch_add(l.size() as i64, Ordering::Relaxed);
        site(l.size());
        // SAFETY: the caller's layout, forwarded.
        unsafe { System.alloc(l) }
    }
    unsafe fn alloc_zeroed(&self, l: Layout) -> *mut u8 {
        ALLOCS.fetch_add(1, Ordering::Relaxed);
        BYTES.fetch_add(l.size() as u64, Ordering::Relaxed);
        LIVE.fetch_add(l.size() as i64, Ordering::Relaxed);
        // SAFETY: the caller's layout, forwarded.
        unsafe { System.alloc_zeroed(l) }
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        LIVE.fetch_sub(l.size() as i64, Ordering::Relaxed);
        // SAFETY: the pointer came from `alloc` with this layout.
        unsafe { System.dealloc(p, l) }
    }
    unsafe fn realloc(&self, p: *mut u8, l: Layout, n: usize) -> *mut u8 {
        ALLOCS.fetch_add(1, Ordering::Relaxed);
        BYTES.fetch_add(n as u64, Ordering::Relaxed);
        LIVE.fetch_add(n as i64 - l.size() as i64, Ordering::Relaxed);
        site(n);
        // SAFETY: the pointer came from `alloc` with this layout.
        unsafe { System.realloc(p, l, n) }
    }
}

#[global_allocator]
static GLOBAL: Counting = Counting;

#[repr(C)]
struct Timespec {
    sec: i64,
    nsec: i64,
}
extern "C" {
    fn clock_gettime(clock: i32, ts: *mut Timespec) -> i32;
}
#[cfg(target_os = "macos")]
const THREAD_CPU: i32 = 16;
#[cfg(not(target_os = "macos"))]
const THREAD_CPU: i32 = 3;

fn thread_ns() -> u64 {
    let mut ts = Timespec { sec: 0, nsec: 0 };
    // SAFETY: a valid out pointer for the call.
    unsafe { clock_gettime(THREAD_CPU, &mut ts) };
    ts.sec as u64 * 1_000_000_000 + ts.nsec as u64
}

fn z<T>() -> T {
    // SAFETY: plain C data; all-zero is valid.
    unsafe { zeroed() }
}

fn call<I, O>(op: Option<Op>, inst: *mut c_void, i: &mut I, o: &mut O, index: u32) -> Outcome {
    // SAFETY: `I`/`O` lead with their heads.
    unsafe {
        let ih = std::ptr::from_mut(i).cast::<InHead>();
        (*ih).size = size_of::<I>() as u32;
        (*ih).op = index;
        (*std::ptr::from_mut(o).cast::<OutHead>()).size = size_of::<O>() as u32;
    }
    // SAFETY: matching typed frames for the slot; every lent buffer outlives the call.
    let r = unsafe {
        (op.expect("every slot is filled"))(
            inst,
            std::ptr::from_ref(i).cast(),
            std::ptr::from_mut(o).cast(),
        )
    };
    r.outcome()
}

const CAP: usize = 1 << 20;

struct Host {
    ops: &'static Ops,
    inst: *mut c_void,
    wire: Vec<u8>,
    frame: Vec<u8>,
    pieces: Vec<FramePiece>,
}

/// One end: its framing, what it owes the other end, and how many message bytes it heard.
struct End {
    framing: u64,
    out: Vec<u8>,
    heard: usize,
    messages: usize,
}

impl Host {
    fn open() -> Self {
        let d = busbar_transport_ws::door();
        // SAFETY: the door's `'static` table.
        let ops: &'static Ops = unsafe { &*(*d).ops().cast::<Ops>() };
        let mut i: OpenIn = z();
        let mut o: OpenOut = z();
        assert_eq!(
            call(
                ops.head.open,
                std::ptr::null_mut(),
                &mut i,
                &mut o,
                life::OPEN
            ),
            Outcome::Ready
        );
        Self {
            ops,
            inst: o.instance,
            wire: vec![0; CAP],
            frame: vec![0; CAP],
            pieces: vec![z(); 64],
        }
    }

    fn sink(&mut self) -> FramerSink {
        FramerSink {
            wire: self.wire.as_mut_ptr(),
            wire_cap: CAP,
            frame: self.frame.as_mut_ptr(),
            frame_cap: CAP,
            pieces: self.pieces.as_mut_ptr(),
            pieces_cap: 64,
            now_monotonic_ns: 3_000_000_000,
            now_unix_ns: 1_790_000_000_000_000_000,
            heads: std::ptr::null_mut(),
            heads_cap: 0,
        }
    }

    fn take(&mut self, r: Outcome, o: &FramerOut, end: &mut End) -> bool {
        assert_eq!(r, Outcome::Ready);
        end.out
            .extend_from_slice(&self.wire[..o.yielded.wire_len as usize]);
        for p in &self.pieces[..o.yielded.pieces_len as usize] {
            end.heard += p.len as usize;
            if p.flags & PIECE_END_OF_FRAME != 0 {
                end.messages += 1;
            }
        }
        o.yielded.flags & YIELD_MORE != 0
    }

    fn again(&mut self, mut more: bool, end: &mut End) {
        while more {
            let mut i: IngestIn = z();
            i.framing = end.framing;
            i.sink = self.sink();
            let mut o: FramerOut = z();
            let r = call(self.ops.ingest, self.inst, &mut i, &mut o, slot::INGEST);
            more = self.take(r, &o, end);
        }
    }

    fn begin(&mut self, side: u32, target: &'static str) -> End {
        let mut end = End {
            framing: 0,
            out: Vec::new(),
            heard: 0,
            messages: 0,
        };
        let mut i: BeginIn = z();
        i.side = side;
        i.scheme = busbar_contract::abi::host::service::SCHEME_PLAIN;
        i.target = AbiStr {
            ptr: target.as_ptr(),
            len: target.len(),
        };
        i.sink = self.sink();
        let mut o: FramerOut = z();
        let r = call(self.ops.begin, self.inst, &mut i, &mut o, slot::BEGIN);
        end.framing = o.framing;
        let more = self.take(r, &o, &mut end);
        self.again(more, &mut end);
        end
    }

    /// `to` ingests what `from` owes it, in pieces of at most `chunk` bytes.
    fn carry(&mut self, from: &mut End, to: &mut End, chunk: usize) {
        let bytes = std::mem::take(&mut from.out);
        for part in bytes.chunks(chunk.max(1)) {
            let mut i: IngestIn = z();
            i.framing = to.framing;
            i.bytes = part.as_ptr();
            i.len = part.len();
            i.sink = self.sink();
            let mut o: FramerOut = z();
            let r = call(self.ops.ingest, self.inst, &mut i, &mut o, slot::INGEST);
            let more = self.take(r, &o, to);
            self.again(more, to);
        }
        from.out = bytes;
        from.out.clear();
    }

    fn emit(&mut self, end: &mut End, message: &[u8], flags: u32) {
        let mut i: EmitIn = z();
        i.framing = end.framing;
        i.bytes = message.as_ptr();
        i.len = message.len();
        i.end_of_frame = 1;
        i.flags = flags;
        i.sink = self.sink();
        let mut o: FramerOut = z();
        let r = call(self.ops.emit, self.inst, &mut i, &mut o, slot::EMIT);
        let more = self.take(r, &o, end);
        self.again(more, end);
    }

    fn finish(&mut self, end: &mut End) {
        let mut i: FinishIn = z();
        i.framing = end.framing;
        i.reason = CLOSE_NORMAL;
        i.sink = self.sink();
        let mut o: FramerOut = z();
        let r = call(self.ops.finish, self.inst, &mut i, &mut o, slot::FINISH);
        let more = self.take(r, &o, end);
        self.again(more, end);
    }

    /// A dialled and an accepted framing with the handshake done.
    fn pair(&mut self) -> (End, End) {
        let mut dial = self.begin(SIDE_DIAL, "ws://svc.test/stream");
        let mut accept = self.begin(SIDE_ACCEPT, "");
        self.carry(&mut dial, &mut accept, usize::MAX);
        self.carry(&mut accept, &mut dial, usize::MAX);
        (dial, accept)
    }

    fn close(self) {
        let mut i: InHead = z();
        let mut o: OutHead = z();
        call(self.ops.head.close, self.inst, &mut i, &mut o, life::CLOSE);
    }
}

struct Case {
    name: &'static str,
    req: usize,
    resp: usize,
    text: bool,
    /// The most bytes one `ingest` carries.
    chunk: usize,
    iters: u64,
}

fn payload(n: usize, text: bool) -> Vec<u8> {
    if text {
        // JSON, mostly ASCII with the odd multi-byte character, as a chat message's text is.
        let unit = "{\"role\":\"assistant\",\"content\":\"The quick brown fox jumps over the lazy dog, café ✓\"},".as_bytes();
        unit.iter().copied().cycle().take(n).collect::<Vec<u8>>()
    } else {
        (0..n).map(|k| (k * 31 % 251) as u8).collect()
    }
}

fn fix_utf8(mut v: Vec<u8>) -> Vec<u8> {
    while std::str::from_utf8(&v).is_err() {
        v.pop();
    }
    v
}

fn run_messages(host: &mut Host, c: &Case, dial: &mut End, accept: &mut End, iters: u64) {
    let req = if c.text {
        fix_utf8(payload(c.req, true))
    } else {
        payload(c.req, false)
    };
    let resp = if c.text {
        fix_utf8(payload(c.resp, true))
    } else {
        payload(c.resp, false)
    };
    let flags = if c.text { EMIT_TEXT } else { 0 };
    for _ in 0..iters {
        host.emit(dial, &req, flags);
        host.carry(dial, accept, c.chunk);
        host.emit(accept, &resp, flags);
        host.carry(accept, dial, c.chunk);
    }
}

fn measure(name: &str, mut f: impl FnMut(u64), iters: u64) {
    f(iters / 10 + 1);
    let mut best = (u64::MAX, 0, 0);
    for _ in 0..7 {
        let (a0, b0) = (
            ALLOCS.load(Ordering::Relaxed),
            BYTES.load(Ordering::Relaxed),
        );
        let t0 = thread_ns();
        f(iters);
        let t = thread_ns() - t0;
        let (a, b) = (
            ALLOCS.load(Ordering::Relaxed) - a0,
            BYTES.load(Ordering::Relaxed) - b0,
        );
        if t < best.0 {
            best = (t, a, b);
        }
    }
    if std::env::var_os("BUSBAR_BENCH_SITES").is_some() {
        SITES_ON.store(true, Ordering::Relaxed);
        f(1);
        SITES_ON.store(false, Ordering::Relaxed);
        let sites = std::mem::take(&mut *SITES.lock().unwrap());
        let mut agg: std::collections::BTreeMap<String, (usize, usize)> = Default::default();
        for (size, key) in sites {
            let e = agg.entry(key).or_default();
            e.0 += 1;
            e.1 += size;
        }
        let mut agg: Vec<_> = agg.into_iter().collect();
        agg.sort_by_key(|e| std::cmp::Reverse(e.1 .0));
        for (key, (n, bytes)) in agg.iter().take(40) {
            println!("  {n:>5} x {bytes:>9} B  {key}");
        }
    }
    println!(
        "{name:<34} {:>10.2} allocs/it {:>12.0} B/it {:>10.3} us/it",
        best.1 as f64 / iters as f64,
        best.2 as f64 / iters as f64,
        best.0 as f64 / iters as f64 / 1000.0
    );
}

fn main() {
    let filter: Option<String> = std::env::args()
        .skip(1)
        .find(|a| !a.starts_with('-'))
        .filter(|a| a != "hot_paths");
    let scale: u64 = std::env::var("BUSBAR_BENCH_SCALE")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(1);
    let cases = [
        Case {
            name: "text 256B / 1KiB",
            req: 256,
            resp: 1024,
            text: true,
            chunk: usize::MAX,
            iters: 4000,
        },
        Case {
            name: "binary 256B / 1KiB",
            req: 256,
            resp: 1024,
            text: false,
            chunk: usize::MAX,
            iters: 4000,
        },
        Case {
            name: "text 16KiB / 16KiB",
            req: 16384,
            resp: 16384,
            text: true,
            chunk: usize::MAX,
            iters: 500,
        },
        Case {
            name: "binary 16KiB / 16KiB",
            req: 16384,
            resp: 16384,
            text: false,
            chunk: usize::MAX,
            iters: 500,
        },
        Case {
            name: "binary 256KiB / 256KiB in 16KiB",
            req: 262144,
            resp: 262144,
            text: false,
            chunk: 16384,
            iters: 40,
        },
        Case {
            name: "text 64KiB / 64KiB in 16KiB",
            req: 65536,
            resp: 65536,
            text: true,
            chunk: 16384,
            iters: 100,
        },
    ];
    for c in &cases {
        if filter.as_deref().is_some_and(|f| !c.name.contains(f)) {
            continue;
        }
        let mut host = Host::open();
        let before = LIVE.load(Ordering::Relaxed);
        let (mut dial, mut accept) = host.pair();
        let opened = LIVE.load(Ordering::Relaxed);
        measure(
            c.name,
            |n| run_messages(&mut host, c, &mut dial, &mut accept, n),
            c.iters * scale,
        );
        // The harness's own buffers for what each end owes are counted out.
        let harness = (dial.out.capacity() + accept.out.capacity()) as i64;
        println!(
            "{:<34} held by the connection pair: opened {} B, after the calls {} B",
            "",
            opened - before - harness.min(0),
            LIVE.load(Ordering::Relaxed) - before - harness
        );
        assert!(accept.messages > 0 && dial.messages > 0 && accept.heard > 0);
        host.finish(&mut dial);
        host.finish(&mut accept);
        host.close();
    }
    if filter.as_deref().is_none_or(|f| "session".contains(f)) {
        let mut host = Host::open();
        measure(
            "session (begin x2, handshake, finish x2)",
            |n| {
                for _ in 0..n {
                    let (mut dial, mut accept) = host.pair();
                    host.finish(&mut dial);
                    host.carry(&mut dial, &mut accept, usize::MAX);
                    host.finish(&mut accept);
                }
            },
            1000 * scale,
        );
        host.close();
    }
}
