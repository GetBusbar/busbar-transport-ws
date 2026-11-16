// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE `ws` DOOR'S CASES THE PLUGIN TEST FACADE CANNOT CROSS YET, on the raw table, unchanged:
//! moved here from `door.rs` and `rfc6455.rs` (which run on the facade's host) with only the raw
//! helpers they need. Each needs a facade row that does not exist: a lifecycle slot (VALIDATE,
//! REFRESH, RELEASE) or a raw OPEN's own answer (its outcome, text and `err_len`); an op on no
//! instance (a NULL instance, a LOCATE before OPEN); or a SHORT answer's outcome and `out` read
//! back (the facade hands a SHORT LOCATE back as `Pending`, with no view of its answer).

use std::ffi::c_void;
use std::mem::{size_of, zeroed};

use busbar_contract::abi::mechanism::call::{AbiStr, InHead, Op, OutHead, Outcome};
use busbar_contract::abi::mechanism::lifecycle::{slot as life, OpenIn, OpenOut};
use busbar_contract::abi::transport::check::{check_framer, check_framer_fields};
use busbar_contract::abi::transport::{
    slot, AdoptIn, BeginIn, EmitIn, FinishIn, FramePiece, FramerOut, FramerSink, IngestIn, Ops,
    RefuseIn, PIECE_CONTINUED, PIECE_END, PIECE_END_OF_FRAME, PIECE_FIELDS, PIECE_HAS_CODE,
    PIECE_STREAM_FAILED, PIECE_TEXT, SIDE_ACCEPT, SIDE_DIAL, YIELD_ENDED, YIELD_MORE,
};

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
    // SAFETY: this private harness selects the matching typed ABI frames for each static slot.
    // The instance is live (or null for lifecycle/static refusal cases), the heads are initialized
    // above, and every referenced input/output buffer remains borrowed for this crossing.
    let r = unsafe {
        (op.expect("every slot is filled"))(
            inst,
            std::ptr::from_ref(i).cast(),
            std::ptr::from_mut(o).cast(),
        )
    };
    r.outcome()
}

/// One end: its framing, and everything it has said so far.
#[allow(
    dead_code,
    reason = "the raw harness's take fills every field; the cases kept raw read only some"
)]
#[derive(Default)]
struct End {
    framing: u64,
    wire: Vec<u8>,
    frames: Vec<(Vec<u8>, bool)>,
    /// Per frame in `frames`: every piece of it carried `PIECE_TEXT`.
    text: Vec<bool>,
    /// The stream ended whole (`PIECE_END`).
    stream_end: bool,
    /// Each piece that ended the stream FAILED (`PIECE_STREAM_FAILED`): its bytes, the reason.
    failures: Vec<Vec<u8>>,
    ended: bool,
    /// Each field block it heard (`PIECE_FIELDS`), never a message: its bytes, reassembled across
    /// pieces, the code and class its pieces stated (`PIECE_HAS_CODE`), whether it is whole, and
    /// how many pieces carried it.
    heads: Vec<Head>,
    /// Every piece it heard, in order: `true` = a field block's.
    order: Vec<bool>,
}

/// One field block as the host heard it.
#[allow(
    dead_code,
    reason = "the raw harness's take fills every field; the cases kept raw read only some"
)]
#[derive(Debug, Default)]
struct Head {
    block: Vec<u8>,
    code: Option<u32>,
    class: u8,
    whole: bool,
    pieces: usize,
    /// The wait its piece stated (`PIECE_HAS_RETRY_AFTER`).
    retry_after: Option<u64>,
}

struct Host {
    ops: &'static Ops,
    inst: *mut c_void,
    caps: (usize, usize, usize),
    wire: Vec<u8>,
    frame: Vec<u8>,
    pieces: Vec<FramePiece>,
    /// Every frame byte either end answered, in order: the re-call comparison reads it.
    log: Vec<u8>,
}

impl Host {
    fn open(ops: &'static Ops, caps: (usize, usize, usize)) -> Self {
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
            caps,
            wire: vec![0; caps.0],
            frame: vec![0; caps.1],
            pieces: vec![z(); caps.2],
            log: Vec::new(),
        }
    }

    fn sink(&mut self) -> FramerSink {
        FramerSink {
            wire: self.wire.as_mut_ptr(),
            wire_cap: self.caps.0,
            frame: self.frame.as_mut_ptr(),
            frame_cap: self.caps.1,
            pieces: self.pieces.as_mut_ptr(),
            pieces_cap: self.caps.2,
            now_monotonic_ns: 3_000_000_000,
            now_unix_ns: 1_790_000_000_000_000_000,
            heads: std::ptr::null_mut(),
            heads_cap: 0,
        }
    }

    /// Take an answer into `end`; `true` = it asked to be called again.
    fn take(&mut self, r: Outcome, o: &FramerOut, end: &mut End) -> bool {
        assert_eq!(r, Outcome::Ready);
        let n = o.yielded.pieces_len as usize;
        check_framer(
            r,
            o,
            &self.pieces[..n],
            self.caps.0 as u64,
            self.caps.1 as u64,
            self.caps.2 as u64,
        )
        .expect("the answer passes the kind's check");
        check_framer_fields(
            &self.pieces[..n],
            &self.frame[..o.yielded.frame_len as usize],
        )
        .expect("no field block carries a pseudo-field");
        end.wire
            .extend_from_slice(&self.wire[..o.yielded.wire_len as usize]);
        for p in &self.pieces[..n] {
            let b = &self.frame[p.offset as usize..(p.offset + p.len) as usize];
            self.log.extend_from_slice(b);
            if p.flags & PIECE_STREAM_FAILED != 0 {
                end.failures.push(b.to_vec());
                continue;
            }

            if p.flags & PIECE_END != 0 {
                end.stream_end = true;
                continue;
            }
            end.order.push(p.flags & PIECE_FIELDS != 0);

            if p.flags & PIECE_FIELDS != 0 {
                let open = matches!(end.heads.last(), Some(h) if !h.whole);
                assert!(
                    open || p.flags & PIECE_CONTINUED == 0,
                    "only a piece of an open block continues a line"
                );
                if !open {
                    end.heads.push(Head::default());
                }
                let head = end.heads.last_mut().expect("a head");
                head.block.extend_from_slice(b);
                head.pieces += 1;
                if p.flags & PIECE_HAS_CODE != 0 {
                    head.code = Some(p.code);
                    head.class = p.status_class;
                }
                if p.flags & busbar_contract::abi::transport::PIECE_HAS_RETRY_AFTER != 0 {
                    head.retry_after = Some(p.retry_after_secs);
                }
                head.whole = p.flags & PIECE_END_OF_FRAME != 0;
                continue;
            }
            match end.frames.last_mut() {
                Some((open, false)) => open.extend_from_slice(b),
                _ => {
                    end.frames.push((b.to_vec(), false));
                    end.text.push(true);
                }
            }
            *end.text.last_mut().expect("a frame") &= p.flags & PIECE_TEXT != 0;
            if p.flags & PIECE_END_OF_FRAME != 0 {
                end.frames.last_mut().expect("a frame").1 = true;
            }
        }
        end.ended |= o.yielded.flags & YIELD_ENDED != 0;
        o.yielded.flags & YIELD_MORE != 0
    }

    fn begin(&mut self, side: u32, target: &'static str) -> End {
        let mut end = End::default();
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

    /// The `YIELD_MORE` re-call: an `ingest` with no new bytes, until the framing has said it all.
    fn again(&mut self, mut more: bool, end: &mut End) {
        let mut calls = 0;
        while more {
            calls += 1;
            assert!(calls < 100_000, "a re-call never ran dry");
            let mut i: IngestIn = z();
            i.framing = end.framing;
            i.sink = self.sink();
            let mut o: FramerOut = z();
            let r = call(self.ops.ingest, self.inst, &mut i, &mut o, slot::INGEST);
            more = self.take(r, &o, end);
        }
    }

    /// Carry what `from` has written to `to`.
    fn carry(&mut self, from: &mut End, to: &mut End) {
        let bytes = std::mem::take(&mut from.wire);
        self.hear(to, &bytes);
    }

    /// `to` ingests `bytes` off its wire.
    fn hear(&mut self, to: &mut End, bytes: &[u8]) {
        if bytes.is_empty() {
            return;
        }
        let mut i: IngestIn = z();
        i.framing = to.framing;
        i.bytes = bytes.as_ptr();
        i.len = bytes.len();
        i.sink = self.sink();
        let mut o: FramerOut = z();
        let r = call(self.ops.ingest, self.inst, &mut i, &mut o, slot::INGEST);
        let more = self.take(r, &o, to);
        self.again(more, to);
    }

    /// One whole message from `end`, its `EmitIn::flags` as given; the raw answer.
    fn emit(&mut self, end: &End, message: &[u8], flags: u32) -> (Outcome, FramerOut) {
        self.emit_piece(end, message, flags, true)
    }

    fn emit_piece(
        &mut self,
        end: &End,
        message: &[u8],
        flags: u32,
        whole: bool,
    ) -> (Outcome, FramerOut) {
        let mut i: EmitIn = z();
        i.framing = end.framing;
        i.bytes = message.as_ptr();
        i.len = message.len();
        i.end_of_frame = u32::from(whole);
        i.flags = flags;
        i.sink = self.sink();
        let mut o: FramerOut = z();
        let r = call(self.ops.emit, self.inst, &mut i, &mut o, slot::EMIT);
        (r, o)
    }

    fn close(self) {
        let mut i: InHead = z();
        let mut o: OutHead = z();
        call(self.ops.head.close, self.inst, &mut i, &mut o, life::CLOSE);
    }
}

fn linked() -> &'static Ops {
    let d = busbar_transport_ws::door();
    // SAFETY: the door's `'static` table.
    unsafe { &*(*d).ops().cast::<Ops>() }
}

/// Locate returns the accepting listener's protocol offer.
#[test]
fn locate_for_a_listener_answers_the_accepting_offer() {
    use busbar_contract::abi::transport::{LocateIn, LocateOut};
    let host = Host::open(linked(), (1024, 1024, 4));
    let mut alpn = [0_u8; 16];
    let mut i: LocateIn = z();
    i.accept = 1;
    i.alpn_buf = alpn.as_mut_ptr();
    i.alpn_cap = alpn.len();
    let mut o: LocateOut = z();
    let r = call(host.ops.locate, host.inst, &mut i, &mut o, slot::LOCATE);
    assert_eq!(r, Outcome::Ready, "a listener is located");
    assert_eq!((o.authority_written, o.name_written, o.has_name), (0, 0, 0));
    assert_eq!(o.secure, 0);
    assert_eq!(&alpn[..o.alpn_written as usize], b"\x08http/1.1");

    i.alpn_cap = 3;
    let mut o: LocateOut = z();
    let r = call(host.ops.locate, host.inst, &mut i, &mut o, slot::LOCATE);
    assert_eq!(r, Outcome::Failed);
    assert_eq!(o.alpn_needed, 9);
    host.close();
}

/// Secure dial location has the same authority, certificate name, ALPN and buffer requirements
/// before OPEN as it does with an opened instance (the SDK's pure pre-open LOCATE contract).
#[test]
fn locate_for_a_secure_dial_reports_every_output_and_short_buffer() {
    use busbar_contract::abi::transport::{LocateIn, LocateOut};
    let host = Host::open(linked(), (1024, 1024, 4));
    let target = b"wss://svc.test/stream";
    for instance in [std::ptr::null_mut(), host.inst] {
        for caps in [[0, 64, 16], [64, 0, 16], [64, 64, 0], [64, 64, 16]] {
            let mut authority = [0_u8; 64];
            let mut name = [0_u8; 64];
            let mut alpn = [0_u8; 16];
            let mut i: LocateIn = z();
            i.target = AbiStr {
                ptr: target.as_ptr(),
                len: target.len(),
            };
            i.authority_buf = authority.as_mut_ptr();
            i.authority_cap = caps[0];
            i.name_buf = name.as_mut_ptr();
            i.name_cap = caps[1];
            i.alpn_buf = alpn.as_mut_ptr();
            i.alpn_cap = caps[2];
            let mut o: LocateOut = z();
            let r = call(host.ops.locate, instance, &mut i, &mut o, slot::LOCATE);
            assert_eq!((o.secure, o.has_name), (1, 1));
            if caps.contains(&0) {
                assert_eq!(r, Outcome::Failed);
                assert_eq!(
                    (o.authority_needed, o.name_needed, o.alpn_needed),
                    (12, 8, 9)
                );
                assert_eq!(
                    (o.authority_written, o.name_written, o.alpn_written),
                    (0, 0, 0)
                );
            } else {
                assert_eq!(r, Outcome::Ready);
                assert_eq!(
                    (o.authority_needed, o.name_needed, o.alpn_needed),
                    (0, 0, 0)
                );
                assert_eq!(&authority[..o.authority_written as usize], b"svc.test:443");
                assert_eq!(&name[..o.name_written as usize], b"svc.test");
                assert_eq!(&alpn[..o.alpn_written as usize], b"\x08http/1.1");
            }
        }
    }
    host.close();
}

/// Validate and open refuse a zero message ceiling.
#[test]
fn a_zero_message_ceiling_is_refused_by_validate_and_open() {
    use busbar_contract::abi::mechanism::call::Blob;
    use busbar_contract::abi::mechanism::lifecycle::ValidateIn;
    let settings = br#"{"limits.request_body_max_bytes": 0}"#;
    let l = linked();
    let mut i: ValidateIn = z();
    i.settings = Blob {
        ptr: settings.as_ptr(),
        len: settings.len(),
        ..z()
    };
    let mut o: OutHead = z();
    let r = call(
        l.head.validate,
        std::ptr::null_mut(),
        &mut i,
        &mut o,
        life::VALIDATE,
    );
    assert_eq!(r, Outcome::Failed, "validate refuses a zero ceiling");
    // SAFETY: the door's error text, valid until the next call.
    let why = unsafe { std::slice::from_raw_parts(o.error.ptr, o.error.len) };
    assert_eq!(
        why,
        b"settings: limits.request_body_max_bytes must be a count of bytes above 0"
    );
    let mut oi: OpenIn = z();
    oi.settings = Blob {
        ptr: settings.as_ptr(),
        len: settings.len(),
        ..z()
    };
    let mut oo: OpenOut = z();
    let r = call(
        l.head.open,
        std::ptr::null_mut(),
        &mut oi,
        &mut oo,
        life::OPEN,
    );
    assert_eq!(r, Outcome::Failed, "open refuses a zero ceiling");
}

/// The text an answer's head names.
fn said(error: &AbiStr) -> String {
    if error.ptr.is_null() {
        return String::new();
    }
    // SAFETY: the door's error text, valid until the next call.
    String::from_utf8(unsafe { std::slice::from_raw_parts(error.ptr, error.len) }.to_vec())
        .expect("the reason is text")
}

/// `validate` over `settings`, a reason buffer lent: its outcome and its text.
fn validate(settings: &[u8]) -> (Outcome, String) {
    use busbar_contract::abi::mechanism::call::Blob;
    use busbar_contract::abi::mechanism::lifecycle::ValidateIn;
    let mut buf = [0_u8; 256];
    let mut i: ValidateIn = z();
    i.settings = Blob {
        ptr: settings.as_ptr(),
        len: settings.len(),
        ..z()
    };
    i.err_buf = buf.as_mut_ptr();
    i.err_cap = buf.len();
    let mut o: OutHead = z();
    let r = call(
        linked().head.validate,
        std::ptr::null_mut(),
        &mut i,
        &mut o,
        life::VALIDATE,
    );
    (r, said(&o.error))
}

/// `open` over `settings`, a reason buffer lent: its outcome and its text (the instance, if one
/// opened, is closed).
fn open_with(settings: &[u8]) -> (Outcome, String) {
    use busbar_contract::abi::mechanism::call::Blob;
    let mut buf = [0_u8; 256];
    let mut i: OpenIn = z();
    i.settings = Blob {
        ptr: settings.as_ptr(),
        len: settings.len(),
        ..z()
    };
    i.err_buf = buf.as_mut_ptr();
    i.err_cap = buf.len();
    let mut o: OpenOut = z();
    let r = call(
        linked().head.open,
        std::ptr::null_mut(),
        &mut i,
        &mut o,
        life::OPEN,
    );
    let text = said(&o.head.error);
    if r == Outcome::Ready {
        let mut ci: InHead = z();
        let mut co: OutHead = z();
        call(
            linked().head.close,
            o.instance,
            &mut ci,
            &mut co,
            life::CLOSE,
        );
    } else if !text.is_empty() && o.head.error.ptr == buf.as_ptr() {
        assert_eq!(o.err_len, text.len(), "an open states its reason's length");
    }
    (r, text)
}

/// SETTINGS ARE A JSON OBJECT: a number, an array or a string is refused, by `validate` and `open`.
#[test]
fn settings_that_are_not_a_json_object_are_refused() {
    for settings in [&b"5"[..], b"[]", b"\"x\"", b"not json"] {
        for (r, text) in [validate(settings), open_with(settings)] {
            assert_eq!(
                r,
                Outcome::Failed,
                "{:?}",
                String::from_utf8_lossy(settings)
            );
            assert_eq!(text, "settings: must be a JSON object");
        }
    }
    assert_eq!(validate(b"").0, Outcome::Ready, "empty settings are `{{}}`");
    assert_eq!(validate(b"{}").0, Outcome::Ready);
}

/// An undeclared setting is refused by name.
#[test]
fn an_undeclared_setting_is_refused() {
    let settings = br#"{"limits.request_body_max_bytes": 5, "nope": 1}"#;
    for (r, text) in [validate(settings), open_with(settings)] {
        assert_eq!(r, Outcome::Failed);
        assert_eq!(text, "settings: nope is not a setting this transport reads");
    }
}

/// An invalid message ceiling returns the canonical explanation.
#[test]
fn a_bad_message_ceiling_says_the_canonical_text() {
    for value in ["0", "-1", "\"8\"", "1.5", "null", "true"] {
        let settings = format!(r#"{{"limits.request_body_max_bytes": {value}}}"#);
        for (r, text) in [
            validate(settings.as_bytes()),
            open_with(settings.as_bytes()),
        ] {
            assert_eq!(r, Outcome::Failed, "{value}");
            assert_eq!(
                text,
                "settings: limits.request_body_max_bytes must be a count of bytes above 0"
            );
        }
    }
}

/// `refresh` on `inst` with `settings`: its outcome and its text.
fn refresh(inst: *mut c_void, settings: &[u8]) -> (Outcome, String) {
    use busbar_contract::abi::mechanism::call::Blob;
    use busbar_contract::abi::mechanism::lifecycle::RefreshIn;
    let mut i: RefreshIn = z();
    i.settings = Blob {
        ptr: settings.as_ptr(),
        len: settings.len(),
        ..z()
    };
    let mut o: OutHead = z();
    let r = call(linked().head.refresh, inst, &mut i, &mut o, life::REFRESH);
    (r, said(&o.error))
}

/// A connected pair on `host`: the dialled end and the accepted one, past the upgrade.
fn pair(host: &mut Host) -> (End, End) {
    let mut dial = host.begin(SIDE_DIAL, "ws://svc.test/stream");
    let mut accept = host.begin(SIDE_ACCEPT, "");
    host.carry(&mut dial, &mut accept);
    host.carry(&mut accept, &mut dial);
    (dial, accept)
}

/// REFRESH RE-READS THE SETTINGS: a bad blob is refused with the validate texts and the old ceiling
/// stays; a good one applies to framings begun after it, and one begun before keeps its own.
#[test]
fn refresh_rereads_the_settings_for_framings_begun_after_it() {
    let mut host = Host::open(linked(), (64 * 1024, 64 * 1024, 64));
    let (_, before) = pair(&mut host);
    for (settings, text) in [
        (&b"[]"[..], "settings: must be a JSON object"),
        (
            br#"{"x": 1}"#,
            "settings: x is not a setting this transport reads",
        ),
        (
            br#"{"limits.request_body_max_bytes": 0}"#,
            "settings: limits.request_body_max_bytes must be a count of bytes above 0",
        ),
    ] {
        assert_eq!(
            refresh(host.inst, settings),
            (Outcome::Failed, text.to_owned())
        );
    }

    let (_, kept) = pair(&mut host);
    assert_eq!(host.emit(&kept, b"hello", 0).0, Outcome::Ready);
    assert_eq!(
        refresh(host.inst, br#"{"limits.request_body_max_bytes": 4}"#),
        (Outcome::Ready, String::new())
    );
    let (_, after) = pair(&mut host);
    assert_eq!(
        host.emit(&after, b"hello", 0).0,
        Outcome::Failed,
        "a framing begun after the refresh holds the new ceiling"
    );
    assert_eq!(
        host.emit(&before, b"hello", 0).0,
        Outcome::Ready,
        "a framing begun before keeps its own"
    );
    host.close();
}

/// A stateful operation without an instance fails by name without reading a null pointer.
/// LOCATE is pure before OPEN and is covered by the location tests above.
#[test]
fn an_op_with_no_instance_fails_by_name() {
    use busbar_contract::abi::mechanism::lifecycle::RefreshIn;
    use busbar_contract::abi::transport::FramingIn;
    let ops = linked();
    let none = std::ptr::null_mut();
    macro_rules! failed {
        ($field:ident, $slot:expr, $in:ty, $out:ty, $text:literal) => {{
            let mut i: $in = z();
            let mut o: $out = z();
            let r = call($field, none, &mut i, &mut o, $slot);
            // SAFETY: every `out` leads with its head.
            let head = unsafe { &*std::ptr::from_ref(&o).cast::<OutHead>() };
            assert_eq!((r, said(&head.error)), (Outcome::Failed, $text.to_owned()));
        }};
    }
    let (begin, adopt, ingest) = (ops.begin, ops.adopt, ops.ingest);
    let (emit, refuse, finish, timer) = (ops.emit, ops.refuse, ops.finish, ops.timer);
    let refresh = ops.head.refresh;
    failed!(
        begin,
        slot::BEGIN,
        BeginIn,
        FramerOut,
        "begin: no open instance"
    );
    failed!(
        adopt,
        slot::ADOPT,
        AdoptIn,
        FramerOut,
        "adopt: no open instance"
    );
    failed!(
        ingest,
        slot::INGEST,
        IngestIn,
        FramerOut,
        "ingest: no open instance"
    );
    failed!(
        emit,
        slot::EMIT,
        EmitIn,
        FramerOut,
        "emit: no open instance"
    );
    failed!(
        refuse,
        slot::REFUSE,
        RefuseIn,
        FramerOut,
        "refuse: no open instance"
    );
    failed!(
        finish,
        slot::FINISH,
        FinishIn,
        FramerOut,
        "finish: no open instance"
    );
    failed!(
        timer,
        slot::TIMER,
        FramingIn,
        FramerOut,
        "timer: no open instance"
    );
    failed!(
        refresh,
        life::REFRESH,
        RefreshIn,
        OutHead,
        "refresh: no open instance"
    );
}

/// A target carrying userinfo is refused without repeating any of its bytes.
#[test]
fn locate_refuses_a_target_carrying_userinfo() {
    use busbar_contract::abi::transport::{LocateIn, LocateOut};
    let host = Host::open(linked(), (1024, 1024, 4));
    let target = "wss://user:hunter2@svc.test/";
    let (mut auth, mut name) = ([0_u8; 64], [0_u8; 64]);
    let mut i: LocateIn = z();
    i.target = AbiStr {
        ptr: target.as_ptr(),
        len: target.len(),
    };
    i.authority_buf = auth.as_mut_ptr();
    i.authority_cap = auth.len();
    i.name_buf = name.as_mut_ptr();
    i.name_cap = name.len();
    for instance in [std::ptr::null_mut(), host.inst] {
        let mut o: LocateOut = z();
        let r = call(host.ops.locate, instance, &mut i, &mut o, slot::LOCATE);
        assert_eq!(
            (r, said(&o.head.error)),
            (
                Outcome::Failed,
                "locate: the target carries userinfo; credentials never ride a URL".to_owned()
            )
        );
    }
    host.close();
}

/// AN UNDECLARED KEY WITH NOWHERE TO PUT ITS NAME SAYS SO IN THE SDK'S WORDS: `validate` and `open`
/// with no reason buffer lent answer the lifecycle SDK's text for a reason that was not kept, as
/// every door on `abi::sdk::life` does.
#[test]
fn an_undeclared_key_with_no_reason_buffer_says_the_reason_was_not_kept() {
    use busbar_contract::abi::mechanism::call::Blob;
    use busbar_contract::abi::mechanism::lifecycle::ValidateIn;
    use busbar_contract::abi::sdk::out::NO_REASON_BUFFER;
    let settings = br#"{"nope": 1}"#;
    let blob = Blob {
        ptr: settings.as_ptr(),
        len: settings.len(),
        ..z()
    };
    let mut vi: ValidateIn = z();
    vi.settings = blob;
    let mut vo: OutHead = z();
    let r = call(
        linked().head.validate,
        std::ptr::null_mut(),
        &mut vi,
        &mut vo,
        life::VALIDATE,
    );
    assert_eq!(
        (r, said(&vo.error)),
        (Outcome::Failed, NO_REASON_BUFFER.to_owned())
    );
    let mut oi: OpenIn = z();
    oi.settings = blob;
    let mut oo: OpenOut = z();
    let r = call(
        linked().head.open,
        std::ptr::null_mut(),
        &mut oi,
        &mut oo,
        life::OPEN,
    );
    assert_eq!(
        (r, said(&oo.head.error)),
        (Outcome::Failed, NO_REASON_BUFFER.to_owned())
    );
}

/// A RELEASE OF A LEASE THE INSTANCE NEVER HANDED OUT IS REFUSED, in the lifecycle SDK's words
/// (`release: no such lease`): the door leases nothing, so every release names a lease it does not
/// hold, a host bug.
#[test]
fn a_release_of_a_lease_never_handed_out_is_refused() {
    use busbar_contract::abi::mechanism::lifecycle::ReleaseIn;
    use busbar_contract::abi::sdk::life::NO_SUCH_LEASE;
    let host = Host::open(linked(), (1024, 1024, 4));
    let mut i: ReleaseIn = z();
    i.lease = 7;
    let mut o: OutHead = z();
    let r = call(
        host.ops.head.release,
        host.inst,
        &mut i,
        &mut o,
        life::RELEASE,
    );
    assert_eq!(
        (r, said(&o.error)),
        (Outcome::Refused, NO_SUCH_LEASE.to_owned())
    );
    host.close();
}

/// `validate` refuses a ceiling that is not a count.
#[test]
fn validate_refuses_a_non_numeric_ceiling() {
    use busbar_contract::abi::mechanism::call::Blob;
    use busbar_contract::abi::mechanism::lifecycle::ValidateIn;
    let d = busbar_transport_ws::door();
    // SAFETY: the door's `'static` table.
    let ops: &'static Ops = unsafe { &*(*d).ops().cast::<Ops>() };
    for (settings, want) in [
        (
            &br#"{"limits.request_body_max_bytes": "lots"}"#[..],
            Outcome::Failed,
        ),
        (
            &br#"{"limits.request_body_max_bytes": 64}"#[..],
            Outcome::Ready,
        ),
    ] {
        let mut i: ValidateIn = z();
        i.settings = Blob {
            ptr: settings.as_ptr(),
            len: settings.len(),
            fmt: busbar_contract::abi::mechanism::call::BLOB_JSON,
            flags: 0,
        };
        let mut o: OutHead = z();
        let r = call(
            ops.head.validate,
            std::ptr::null_mut(),
            &mut i,
            &mut o,
            life::VALIDATE,
        );
        assert_eq!(r, want, "{}", String::from_utf8_lossy(settings));
    }
}
