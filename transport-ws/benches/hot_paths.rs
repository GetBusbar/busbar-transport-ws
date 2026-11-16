// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Hot-path cost of the `ws` door, driven the way the host drives it: through the plugin test
//! facade's host (SDK-SAFE-TEST-HOST 3.2), core's real admission and dispatcher, a dialled framing
//! and an accepted framing on one instance, wired back to back, so each op's wire bytes become the
//! other side's next `ingest`. One iteration of a message case is one request message (dial
//! `emit`, accept `ingest`) and one reply (accept `emit`, dial `ingest`); the session case is a
//! whole connection (two `begin`s, the handshake, a `finish` on each side).
//!
//! Every op is one dispatcher crossing, so the numbers are the door's cost plus core's per-crossing
//! work and the facade's loans (each crossing is lent its own sink, as the host lends one), not the
//! door's alone; they compare one build with the next. No socket, no runtime, no `unsafe`. It
//! prints allocations and bytes allocated on this thread per iteration (one counted run, through
//! the facade's one test allocator, `Watch`) and thread CPU per iteration (the least of 7 uncounted
//! runs: a watched allocator scans every freed block, so it is never timed), which repeat within a
//! few percent on a loaded machine where wall-clock confidence intervals do not.
//! `BUSBAR_BENCH_SCALE=n` multiplies the iteration count (for a profiler); a name argument runs
//! only the cases whose name contains it.

use busbar_contract::abi::host::service::SCHEME_PLAIN;
use busbar_contract::abi::mechanism::call::Outcome;
use busbar_contract::abi::transport::{
    slot, BeginIn, EmitIn, FinishIn, FramePiece, FramerOut, FramerSink, IngestIn, CLOSE_NORMAL,
    EMIT_TEXT, PIECE_END_OF_FRAME, SIDE_ACCEPT, SIDE_DIAL, YIELD_MORE,
};
use busbar_plugin_test::{cpu, Buf, Called, Host, Image, Loans, Opened, Transport, Watch};

/// The one test allocator: unarmed it is the system allocator; armed it counts this thread's
/// allocations ([`Watch::armed_here`]).
#[global_allocator]
static A: Watch = Watch::new();

const CAP: usize = 1 << 20;

/// The keys to one crossing's sink buffers that the bench reads.
struct Keys {
    wire: Buf<u8>,
    pieces: Buf<FramePiece>,
}

/// Lends a sink of `CAP` wire and frame bytes and 64 pieces; answers the keys it reads.
fn lend(s: &mut Loans<FramerSink>) -> Keys {
    s.frame(CAP);
    let keys = Keys {
        wire: s.wire(CAP),
        pieces: s.pieces(64),
    };
    s.now_monotonic_ns(3_000_000_000)
        .now_unix_ns(1_790_000_000_000_000_000);
    keys
}

/// The door, opened through the facade's host.
struct Bench {
    // Dropped first (CLOSE runs), then the host that bound it.
    t: Opened<Transport>,
    _host: Host,
}

/// One end: its framing, what it owes the other end, and how many message bytes it heard.
struct End {
    framing: u64,
    out: Vec<u8>,
    heard: usize,
    messages: usize,
}

/// Take a READY answer into `end`; `true` = it asked to be called again.
fn take<In>(called: Called<'_, In, FramerOut>, keys: &Keys, end: &mut End) -> bool {
    let a = match called {
        Called::Ready(a) => a,
        Called::Pending(p) => {
            p.leak_loans();
            panic!("a framer answered SHORT");
        }
    };
    assert_eq!(a.outcome(), Outcome::Ready);
    let y = a.get(|o| o.yielded);
    end.out
        .extend_from_slice(&a.read(&keys.wire)[..y.wire_len as usize]);
    for p in &a.read(&keys.pieces)[..y.pieces_len as usize] {
        end.heard += p.len as usize;
        if p.flags & PIECE_END_OF_FRAME != 0 {
            end.messages += 1;
        }
    }
    // The image's call capture, made on this thread's first crossing, opens `log` to every level
    // (the host filters); the old direct entry had no logger. Keep the protocol library's per-frame
    // `trace!` records out of the measurement, as they were.
    log::set_max_level(log::LevelFilter::Off);
    y.flags & YIELD_MORE != 0
}

impl Bench {
    fn open() -> Self {
        let host = Host::new(busbar_contract::services::test_caller_binding());
        let t = host
            .open(
                Image::<Transport>::linked(busbar_transport_ws::door),
                "ws-bench",
                b"{}",
            )
            .unwrap_or_else(|e| panic!("the door opens: {e:?}"));
        Self { t, _host: host }
    }

    /// `ingest` of `bytes` on `framing` into `end`; `true` = it asked to be called again.
    fn ingest(&mut self, framing: u64, bytes: &[u8], end: &mut End) -> bool {
        let mut i = Loans::<IngestIn>::new();
        let mut keys = None;
        i.framing(framing).sink(|s| keys = Some(lend(s)));
        i.bytes(bytes);
        let keys = keys.expect("the sink was built");
        take(self.t.call::<{ slot::INGEST }>(i), &keys, end)
    }

    fn again(&mut self, mut more: bool, end: &mut End) {
        while more {
            more = self.ingest(end.framing, &[], end);
        }
    }

    fn begin(&mut self, side: u32, target: &'static str) -> End {
        let mut end = End {
            framing: 0,
            out: Vec::new(),
            heard: 0,
            messages: 0,
        };
        let mut i = Loans::<BeginIn>::new();
        let mut keys = None;
        i.side(side)
            .scheme(SCHEME_PLAIN)
            .target(target)
            .sink(|s| keys = Some(lend(s)));
        let keys = keys.expect("the sink was built");
        let called = self.t.call::<{ slot::BEGIN }>(i);
        if let Called::Ready(a) = &called {
            end.framing = a.get(|o| o.framing);
        }
        let more = take(called, &keys, &mut end);
        self.again(more, &mut end);
        end
    }

    /// `to` ingests what `from` owes it, in pieces of at most `chunk` bytes.
    fn carry(&mut self, from: &mut End, to: &mut End, chunk: usize) {
        let bytes = std::mem::take(&mut from.out);
        for part in bytes.chunks(chunk.max(1)) {
            let more = self.ingest(to.framing, part, to);
            self.again(more, to);
        }
        from.out = bytes;
        from.out.clear();
    }

    fn emit(&mut self, end: &mut End, message: &[u8], flags: u32) {
        let mut i = Loans::<EmitIn>::new();
        let mut keys = None;
        i.framing(end.framing)
            .end_of_frame(1)
            .flags(flags)
            .sink(|s| keys = Some(lend(s)));
        i.bytes(message);
        let keys = keys.expect("the sink was built");
        let more = take(self.t.call::<{ slot::EMIT }>(i), &keys, end);
        self.again(more, end);
    }

    fn finish(&mut self, end: &mut End) {
        let mut i = Loans::<FinishIn>::new();
        let mut keys = None;
        i.framing(end.framing)
            .reason(CLOSE_NORMAL)
            .sink(|s| keys = Some(lend(s)));
        let keys = keys.expect("the sink was built");
        let more = take(self.t.call::<{ slot::FINISH }>(i), &keys, end);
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

    /// Closes the instance (the facade's host runs CLOSE as it drops it).
    fn close(self) {
        drop(self);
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

fn run_messages(host: &mut Bench, c: &Case, dial: &mut End, accept: &mut End, iters: u64) {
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

/// Prints `name`'s allocations, bytes and thread CPU per iteration of `f`; answers the bytes the
/// counted run left allocated (what the calls grew the connection by).
fn measure(name: &str, mut f: impl FnMut(u64), iters: u64) -> i64 {
    f(iters / 10 + 1);
    let mut best = u64::MAX;
    for _ in 0..7 {
        let t0 = cpu::thread_ns();
        f(iters);
        best = best.min(cpu::thread_ns() - t0);
    }
    let counted = A.armed_here(b"", || f(iters));
    println!(
        "{name:<34} {:>10.2} allocs/it {:>12.0} B/it {:>10.3} us/it",
        counted.allocs as f64 / iters as f64,
        counted.alloc_bytes as f64 / iters as f64,
        best as f64 / iters as f64 / 1000.0
    );
    counted.alloc_bytes as i64 - counted.bytes as i64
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
        let mut host = Bench::open();
        let mut pair = None;
        let opening = A.armed_here(b"", || pair = Some(host.pair()));
        let (mut dial, mut accept) = pair.expect("the pair is connected");
        let opened = opening.alloc_bytes as i64 - opening.bytes as i64;
        let grown = measure(
            c.name,
            |n| run_messages(&mut host, c, &mut dial, &mut accept, n),
            c.iters * scale,
        );
        // The harness's own buffers for what each end owes are counted out.
        let harness = (dial.out.capacity() + accept.out.capacity()) as i64;
        println!(
            "{:<34} held by the connection pair: opened {} B, after the calls {} B",
            "",
            opened - harness.min(0),
            opened + grown - harness
        );
        assert!(accept.messages > 0 && dial.messages > 0 && accept.heard > 0);
        host.finish(&mut dial);
        host.finish(&mut accept);
        host.close();
    }
    if filter.as_deref().is_none_or(|f| "session".contains(f)) {
        let mut host = Bench::open();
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
