// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::*;
use busbar_contract::abi::transport::{
    FrameSpan, HeadSlots, PIECE_CONTINUED, PIECE_FIELDS, PIECE_HAS_CODE, PIECE_HAS_DECLARED_LEN,
    PIECE_INTERIM, PIECE_STREAM_FAILED, STATUS_OTHER, STATUS_SUCCESS,
};

#[derive(Debug, Default, PartialEq, Eq)]
struct Block {
    code: u32,
    interim: bool,
    bytes: Vec<u8>,
    whole: bool,
    parts: usize,
}

#[derive(Debug, Default, PartialEq, Eq)]
struct Heard {
    blocks: Vec<Block>,
    reasons: Vec<(u32, Vec<u8>)>,
    payload: Vec<u8>,
    ended: bool,
}

/// The keys to one ingest's sink buffers.
struct Keys {
    frame: Buf<u8>,
    pieces: Buf<FramePiece>,
    heads: Buf<HeadSlots>,
}

/// The dialled end's sink: a 4 KiB wire and these frame, piece and head capacities, lent afresh
/// to every crossing.
struct Sink {
    frame: usize,
    pieces: usize,
    heads: usize,
}

/// The bytes `at` names in `frame`.
fn span(frame: &[u8], at: FrameSpan) -> &[u8] {
    &frame[at.offset as usize..(at.offset + at.len) as usize]
}

impl Sink {
    fn new(frame: usize, pieces: usize, heads: usize) -> Self {
        Self {
            frame,
            pieces,
            heads,
        }
    }

    /// Take one READY answer into `heard`; true = it asked to be called again.
    fn take(called: Called<'_, IngestIn, FramerOut>, keys: &Keys, heard: &mut Heard) -> bool {
        let a = match called {
            Called::Ready(a) => a,
            Called::Pending(p) => {
                p.leak_loans();
                panic!("a framer answered SHORT");
            }
        };
        assert_eq!(a.outcome(), Outcome::Ready);
        let y = a.get(|o| o.yielded);
        let frame = a.read(&keys.frame);
        let pieces = &a.read(&keys.pieces)[..y.pieces_len as usize];
        for head in &a.read(&keys.heads)[..y.heads_len as usize] {
            assert_eq!(
                (head.method.len, head.target.len, head.authority.len),
                (0, 0, 0)
            );
            assert_ne!(head.reason.len, 0);
            let first = pieces
                .iter()
                .find(|piece| {
                    piece.stream == head.stream
                        && piece.offset == head.reason.offset + head.reason.len
                        && piece.flags & (PIECE_FIELDS | PIECE_HAS_CODE | PIECE_CONTINUED)
                            == PIECE_FIELDS | PIECE_HAS_CODE
                })
                .expect("a reason is adjacent to its own head's first field piece");
            heard
                .reasons
                .push((first.code, span(frame, head.reason).to_vec()));
        }
        for piece in pieces {
            assert_eq!(piece.stream, 0);
            assert_eq!(
                piece.flags & PIECE_STREAM_FAILED,
                0,
                "the upstream answer is valid"
            );
            let bytes = span(
                frame,
                FrameSpan {
                    offset: piece.offset,
                    len: piece.len,
                },
            );
            if piece.flags & PIECE_FIELDS != 0 {
                assert_ne!(piece.flags & PIECE_HAS_CODE, 0);
                let interim = matches!(piece.code, 100 | 103);
                assert_eq!(
                    piece.flags & PIECE_INTERIM != 0,
                    interim,
                    "code {}",
                    piece.code
                );
                assert_eq!(piece.flags & (PIECE_END | PIECE_HAS_DECLARED_LEN), 0);
                assert_eq!(
                    piece.status_class,
                    if piece.code == 101 {
                        STATUS_SUCCESS
                    } else {
                        STATUS_OTHER
                    }
                );
                if heard.blocks.last().is_none_or(|block| block.whole) {
                    heard.blocks.push(Block {
                        code: piece.code,
                        interim,
                        ..Block::default()
                    });
                }
                let block = heard.blocks.last_mut().unwrap();
                assert_eq!((block.code, block.interim), (piece.code, interim));
                block.bytes.extend_from_slice(bytes);
                block.parts += 1;
                block.whole = piece.flags & PIECE_END_OF_FRAME != 0;
            } else if piece.flags & PIECE_END == 0 {
                assert_eq!(piece.flags & (PIECE_INTERIM | PIECE_HAS_CODE), 0);
                heard.payload.extend_from_slice(bytes);
            }
        }
        heard.ended |= y.flags & YIELD_ENDED != 0;
        y.flags & YIELD_MORE != 0
    }

    fn ingest(
        &self,
        t: &mut Opened<Transport>,
        framing: u64,
        bytes: &[u8],
        heard: &mut Heard,
    ) -> bool {
        let mut i = Loans::<IngestIn>::new();
        let mut keys = None;
        i.framing(framing).sink(|s| {
            keys = Some(Keys {
                frame: s.frame(self.frame),
                pieces: s.pieces(self.pieces),
                heads: s.heads(self.heads),
            });
            s.wire(4096);
            s.now_monotonic_ns(3_000_000_000)
                .now_unix_ns(1_790_000_000_000_000_000);
        });
        i.bytes(bytes);
        let keys = keys.expect("the sink was built");
        Self::take(t.call::<{ slot::INGEST }>(i), &keys, heard)
    }
}

fn answer(
    t: &mut Opened<Transport>,
    final_code: u32,
    frame_cap: usize,
    pieces: usize,
    heads: usize,
) -> Heard {
    let host = Sinks::new((4096, 4096, 8));
    let mut dial = host.begin(t, SIDE_DIAL, "ws://svc.test/interim");
    let mut accept = host.begin(t, SIDE_ACCEPT, "");
    host.carry(t, &mut dial, &mut accept);
    let upgrade = std::mem::take(&mut accept.wire);
    assert!(upgrade.starts_with(b"HTTP/1.1 101") && upgrade.ends_with(b"\r\n\r\n"));
    let mut wire = b"HTTP/1.1 100 Continue\r\nX-First: one\r\n\r\nHTTP/1.1 103 Early Hints\r\nX-Hint: a-long-field-value-that-is-split-by-the-small-sink\r\n\r\n".to_vec();
    if final_code == 101 {
        wire.extend_from_slice(&upgrade[..upgrade.len() - 2]);
        wire.extend_from_slice(b"X-Final: accepted\r\n\r\n");
        wire.extend_from_slice(b"\x81\x02ok");
    } else {
        wire.extend_from_slice(
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nX-Final: refused\r\n\r\nok",
        );
    }
    let sink = Sink::new(frame_cap, pieces, heads);
    let mut heard = Heard::default();
    let mut more = sink.ingest(t, dial.framing, &wire, &mut heard);
    let mut recalls = 0;
    while more {
        recalls += 1;
        assert!(recalls < 1000, "the finite response drains");
        more = sink.ingest(t, dial.framing, &[], &mut heard);
    }
    assert_eq!(
        heard
            .blocks
            .iter()
            .map(|block| (block.code, block.interim))
            .collect::<Vec<_>>(),
        [(100, true), (103, true), (final_code, false)]
    );
    assert!(heard.blocks.iter().all(|block| block.whole));
    assert_eq!(heard.blocks[0].bytes, b"x-first: one\r\n");
    assert_eq!(
        heard.blocks[1].bytes,
        b"x-hint: a-long-field-value-that-is-split-by-the-small-sink\r\n"
    );
    assert!(heard.blocks[2]
        .bytes
        .windows(b"x-final: ".len())
        .any(|bytes| bytes == b"x-final: "));
    assert_eq!(heard.payload, b"ok");
    assert_eq!(heard.ended, final_code == 200);
    if heads != 0 {
        assert_eq!(
            heard.reasons,
            [
                (100, b"Continue".to_vec()),
                (103, b"Early Hints".to_vec()),
                (
                    final_code,
                    if final_code == 101 {
                        b"Switching Protocols".to_vec()
                    } else {
                        b"OK".to_vec()
                    }
                )
            ]
        );
    }
    if frame_cap < 64 {
        assert!(
            heard.blocks[1].parts > 1,
            "interim survives a field continuation"
        );
    }
    host.finish(t, &mut dial);
    host.finish(t, &mut accept);
    heard
}

#[test]
fn interim_heads_are_flagged_before_the_final_answer_linked_and_dropped() {
    let h = host();
    let mut linked_door = open(&h, Image::linked(linked::door));
    let mut dropped = open(&h, Image::cdylib(LIB, linked::door));
    for final_code in [101, 200] {
        for (bytes, pieces, heads) in [(4096, 8, 0), (4096, 8, 8), (32, 1, 1)] {
            assert_eq!(
                answer(&mut linked_door, final_code, bytes, pieces, heads),
                answer(&mut dropped, final_code, bytes, pieces, heads)
            );
        }
    }
}
