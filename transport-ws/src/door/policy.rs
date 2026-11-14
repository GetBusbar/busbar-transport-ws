// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Admission of a direct accepted upgrade, before tungstenite can answer or read messages.

use super::*;
use busbar_contract::abi::host::service::{
    UnitRef, FLOW_CONTINUE, LINE_NONE, REFUSE_CHECK_FAILED, REFUSE_METHOD_MISS, REFUSE_NO_ROUTE,
};
use busbar_contract::abi::mechanism::ticket::{CompletionHandle, Ticket};
use busbar_contract::abi::sdk::services::{HeadViewArgs, RefusalCopy, Services};
use busbar_contract::abi::transport::guest_policy::{GuestLine, Policy};
use busbar_contract::abi::transport::route::{field_holds, method_bit, path_matches, METHOD_ANY};
use std::io::Write as _;
use tungstenite::handshake::machine::TryParse;
use tungstenite::handshake::server::{Request, Response};
use zeroize::Zeroizing;

pub(super) struct Admission {
    loans: Loans,
    selected: Option<Arc<Policy>>,
    unit: UnitRef,
    opening: Zeroizing<Vec<u8>>,
    /// A kept buffer the repeated Connection fields are joined into.
    joined: Vec<u8>,
    head_end: Option<usize>,
    line_has_content: bool,
    has_request_line: bool,
    ticket: Option<Ticket>,
    scheme: u8,
    failed: bool,
    /// The complete opening, read and judged acceptable once; kept while the admission waits on
    /// its policy (the opening takes no more bytes once a ticket owns it), handed into the framer
    /// once admitted.
    checked: Option<Box<Checked>>,
}

/// An opening read once, before admission: how long its head is, the head, and the library's 101
/// answer to it ([`crate::transport::opening_response`]).
struct Checked {
    head_len: usize,
    request: Request,
    response: Response,
}

enum Progress {
    Waiting,
    Admitted(Box<Checked>),
    Refused(RefusalCopy),
}

/// The library's 64 KiB handshake limit on an opening.
const OPENING_MAX: usize = 65536;

/// The most field lines the library parses from one opening head (its `MAX_HEADERS`).
const MAX_FIELDS: usize = 124;

/// An unused slot of the head's field view.
const NO_FIELD: (&str, &[u8]) = ("", &[]);

/// Whether every field predicate of `line` holds over the head's field lines.
fn fields_hold(line: &GuestLine, heads: &[(&str, &[u8])]) -> bool {
    line.fields
        .iter()
        .all(|(op, name, value)| field_holds(*op, name, value, heads))
}

fn upgrade_required() -> Progress {
    #[expect(
        clippy::disallowed_methods,
        reason = "error: the host's refusal type owns its field copies; built only when an upgrade is refused"
    )]
    let refusal = RefusalCopy {
        status: 426,
        fields: vec![
            ("sec-websocket-version".into(), b"13".to_vec()),
            ("upgrade".into(), b"websocket".to_vec()),
            ("connection".into(), b"Upgrade, close".to_vec()),
        ],
        body: Vec::new(),
    };
    Progress::Refused(refusal)
}

fn invalid_opening() -> Progress {
    #[expect(
        clippy::disallowed_methods,
        reason = "error: the host's refusal type owns its field copies; built only when an upgrade is refused"
    )]
    let refusal = RefusalCopy {
        status: 400,
        fields: vec![("connection".into(), b"close".to_vec())],
        body: Vec::new(),
    };
    Progress::Refused(refusal)
}

impl Admission {
    pub(super) fn new(loans: Loans, scheme: u8) -> Self {
        Self {
            loans,
            selected: None,
            unit: UnitRef::NONE,
            opening: Zeroizing::new(Vec::new()),
            joined: Vec::new(),
            head_end: None,
            line_has_content: false,
            has_request_line: false,
            ticket: None,
            scheme,
            failed: false,
            checked: None,
        }
    }

    pub(super) fn admitted(&self) -> bool {
        !self.unit.is_none()
    }

    fn append(&mut self, bytes: &[u8]) {
        if self.opening.capacity() - self.opening.len() < bytes.len() {
            let required = self.opening.len().saturating_add(bytes.len());
            let capacity = required
                .max(self.opening.capacity().saturating_mul(2))
                .max(256);
            let mut grown = Zeroizing::new(Vec::with_capacity(capacity));
            grown.extend_from_slice(&self.opening);
            self.opening = grown;
        }
        let offset = self.opening.len();
        self.opening.extend_from_slice(bytes);
        if self.head_end.is_none() {
            for (index, byte) in bytes.iter().enumerate() {
                if *byte == b'\n' {
                    if !self.line_has_content && self.has_request_line {
                        self.head_end = Some(offset + index + 1);
                        break;
                    }
                    self.has_request_line |= self.line_has_content;
                    self.line_has_content = false;
                } else if *byte != b'\r' {
                    self.line_has_content = true;
                }
            }
        }
    }

    fn complete_opening(&self) -> Option<&[u8]> {
        self.head_end.map(|_| self.opening.as_slice())
    }

    fn hand_in(
        &mut self,
        request: &Request,
        services: &Services<busbar_contract::plugin::markers::TransportKind>,
        ticket: Ticket,
        conn: u64,
    ) -> Result<Option<RefusalCopy>, Refusal> {
        let selected = self
            .selected
            .as_ref()
            .expect("a selected loan precedes admission");
        // The library parses at most `MAX_FIELDS` fields: the head's view sits on the stack.
        let mut lines = [NO_FIELD; MAX_FIELDS];
        let mut count = 0_usize;
        for (name, value) in request.headers().iter() {
            let Some(slot) = lines.get_mut(count) else {
                return Err(Refusal::failed(
                    "ingest: the upgrade carries too many fields",
                ));
            };
            *slot = (name.as_str(), value.as_bytes());
            count += 1;
        }
        let fields = &lines[..count];
        let view = HeadViewArgs {
            method: request.method().as_str(),
            target: request.uri().path(),
            authority: request.uri().authority().map_or_else(
                || {
                    request
                        .headers()
                        .get("host")
                        .and_then(|value| value.to_str().ok())
                        .unwrap_or("")
                },
                tungstenite::http::uri::Authority::as_str,
            ),
            query: request.uri().query(),
            fields,
            scheme: self.scheme,
        };
        let mut method_miss = None;
        let mut matched = None;
        for line in &selected.lines {
            if !path_matches(line.path_form, &line.path, view.target)
                || !fields_hold(line, view.fields)
            {
                continue;
            }
            if line.methods == METHOD_ANY || line.methods & method_bit(view.method) != 0 {
                matched = Some(line);
                break;
            }
            method_miss.get_or_insert(line.line);
        }
        let handle = |seq| CompletionHandle {
            ticket,
            seq,
            _reserved: 0,
        };
        let (unit, cause, line) = if let Some(line) = matched {
            if line.points != 0 {
                return Err(Refusal::refused(
                    "ingest: ws offers no inbound authentication points",
                ));
            }
            let (flow, unit) = services
                .unit_hand_in(
                    handle(1),
                    line.auth,
                    UnitRef::NONE,
                    line.line,
                    conn,
                    0,
                    &view,
                )
                .map_err(|_| Refusal::failed("ingest: the host could not admit the upgrade"))?;
            if flow == FLOW_CONTINUE {
                if unit.is_none() {
                    return Err(Refusal::failed(
                        "ingest: the host returned no admitted session",
                    ));
                }
                self.unit = unit;
                return Ok(None);
            }
            (unit, REFUSE_CHECK_FAILED, line.line)
        } else if let Some(line) = method_miss {
            (UnitRef::NONE, REFUSE_METHOD_MISS, line)
        } else {
            (UnitRef::NONE, REFUSE_NO_ROUTE, LINE_NONE)
        };
        services
            .unit_refuse(handle(2), unit, cause, line, conn, 0, &view)
            .map(Some)
            .map_err(|_| Refusal::failed("ingest: the host could not refuse the upgrade"))
    }
}

/// `None` leaves an already admitted, adopted, dialled, or legacy framing to its usual path.
pub(super) fn ingest(
    p: &Instance<'_, Held<Ws>, busbar_contract::plugin::markers::TransportKind>,
    input: Lent<'_, IngestIn>,
    out: &mut Out<'_, FramerOut>,
) -> Option<Outcome> {
    let held = p.get()?;
    let inst = held.life();
    let slot = inst.queues().get(&input.framing).cloned()?;
    let Ok(mut owed) = slot.lock() else {
        return Some(out.fail(Refusal::failed(INGEST.framing_failed)));
    };
    if owed.ended {
        return None;
    }
    let admission = owed.policy.as_mut()?;
    if admission.admitted() {
        return None;
    }
    let answer = (|| {
        if admission.failed {
            return Err(Refusal::failed("ingest: the upgrade admission failed"));
        }
        let ticket = input.head.ticket;
        if admission.ticket.is_some_and(|owner| owner != ticket) {
            return Err(Refusal::failed(
                "ingest: another operation owns the upgrade opening",
            ));
        }
        if admission.ticket.is_none() {
            admission.append(input.bytes());
        }

        if admission.checked.is_none() {
            let Some(opening) = admission.complete_opening() else {
                if input.end != 0 || admission.opening.len() > OPENING_MAX {
                    return Ok(invalid_opening());
                }
                return Ok(Progress::Waiting);
            };
            if admission
                .head_end
                .is_some_and(|length| length > OPENING_MAX)
            {
                return Ok(invalid_opening());
            }
            #[cfg(test)]
            crate::counts::bump(&crate::counts::OPENING_PARSES);
            let parsed = match Request::try_parse(opening) {
                Ok(parsed) => parsed,
                Err(_) => return Ok(invalid_opening()),
            };
            let Some((head_len, request)) = parsed else {
                return Ok(invalid_opening());
            };
            if head_len > OPENING_MAX || !crate::transport::valid_opening_fields(&request) {
                return Ok(invalid_opening());
            }
            let response = match crate::transport::opening_response(&request) {
                Ok(response) => response,
                Err(false) => return Ok(invalid_opening()),
                Err(true) => return Ok(upgrade_required()),
            };
            admission.checked = Some(Box::new(Checked {
                head_len,
                request,
                response,
            }));
        }
        admission.ticket = Some(ticket);
        #[expect(
            clippy::disallowed_methods,
            reason = "error: the refusal names the loan error; built only when the loan is refused"
        )]
        let selected = admission
            .loans
            .open(
                ticket,
                0,
                input.field(|x| &x.head.extensions).bytes(),
                out,
                held.leases(),
            )
            .map_err(|error| Refusal::failed(format!("ingest: {error}")))?;
        let Some(selected) = selected else {
            return Ok(Progress::Waiting);
        };
        admission.selected = Some(selected);
        let services = held
            .host()
            .and_then(|host| host.services())
            .ok_or_else(|| Refusal::failed("ingest: the host unit services are absent"))?;
        let checked = admission
            .checked
            .take()
            .expect("an opening is checked before its admission");
        let refused = admission.hand_in(&checked.request, &services, ticket, input.framing)?;
        admission.ticket = None;
        Ok(match refused {
            Some(refusal) => Progress::Refused(refusal),
            None => Progress::Admitted(checked),
        })
    })();
    match answer {
        Ok(Progress::Waiting) => Some(Outcome::Ready),
        Ok(Progress::Refused(refusal)) => {
            admission.failed = true;
            admission.checked = None;
            admission.opening.zeroize();
            inst.framer.forget(input.framing);
            let mut wire = owed.buffer(&[]);
            if let Err(error) = refusal_wire(refusal, &mut wire) {
                owed.ended = true;
                return Some(out.fail(error));
            }
            owed.push(&wire, false);
            owed.recycle(wire);
            owed.ended = true;
            let text = owed.buffer(b"the upgrade was refused");
            owed.pieces.push_back(Piece {
                failed: true,
                ..Piece::plain(0, text, true)
            });
            fill(&mut owed, input.field(|x| &x.sink), out);
            Some(Outcome::Ready)
        }
        Ok(Progress::Admitted(checked)) => {
            let bytes = std::mem::take(&mut admission.opening);
            let mut collect = Collect {
                owed: &mut owed,
                now: time(&input.field(|x| &x.sink)),
                opening: false,
                direct: None,
            };
            let result = inst.framer.ingest_admitted(
                input.framing,
                &bytes,
                checked.head_len,
                &checked.response,
                input.end != 0,
                &mut collect,
            );
            match result {
                Ok(_) => {
                    end_failed(&inst.framer, input.framing, collect.owed, false);
                    fill(collect.owed, input.field(|x| &x.sink), out);
                    Some(Outcome::Ready)
                }
                Err(error) => {
                    collect.owed.ended = true;
                    Some(out.fail(Refusal::failed((INGEST.why)(&error))))
                }
            }
        }
        Err(error) => {
            admission.failed = true;
            admission.checked = None;
            if let Some(ticket) = admission.ticket.take() {
                admission.loans.cancel(ticket);
            }
            admission.opening.zeroize();
            owed.ended = true;
            inst.framer.forget(input.framing);
            Some(out.fail(error))
        }
    }
}

/// The refusal's HTTP response, written into `wire` (the caller's reused buffer).
fn refusal_wire(refusal: RefusalCopy, wire: &mut Vec<u8>) -> Result<(), Refusal> {
    use tungstenite::http::{HeaderName, HeaderValue, StatusCode};
    let status = u16::try_from(refusal.status)
        .ok()
        .filter(|status| (200..=599).contains(status))
        .and_then(|status| StatusCode::from_u16(status).ok())
        .ok_or_else(|| Refusal::failed("ingest: the host refusal has an invalid status"))?;
    // A status is 200..=599 here: three digits, written without formatting.
    let number = status.as_u16();
    wire.extend_from_slice(b"HTTP/1.1 ");
    wire.extend_from_slice(&[
        b'0' + (number / 100) as u8,
        b'0' + (number / 10 % 10) as u8,
        b'0' + (number % 10) as u8,
        b' ',
    ]);
    wire.extend_from_slice(status.canonical_reason().unwrap_or("").as_bytes());
    wire.extend_from_slice(b"\r\n");
    let mut length = false;
    for (name, value) in refusal.fields {
        let name = HeaderName::from_bytes(name.as_bytes())
            .map_err(|_| Refusal::failed("ingest: the host refusal has an invalid field name"))?;
        let value = HeaderValue::from_bytes(&value)
            .map_err(|_| Refusal::failed("ingest: the host refusal has an invalid field value"))?;
        length |= name == "content-length";
        wire.extend_from_slice(name.as_str().as_bytes());
        wire.extend_from_slice(b": ");
        wire.extend_from_slice(value.as_bytes());
        wire.extend_from_slice(b"\r\n");
    }
    let bodiless = matches!(status.as_u16(), 204 | 304);
    if !length && !bodiless {
        write!(wire, "content-length: {}\r\n", refusal.body.len())
            .map_err(|_| Refusal::failed("ingest: the host refusal could not be framed"))?;
    }
    wire.extend_from_slice(b"\r\n");
    if !bodiless {
        wire.extend_from_slice(&refusal.body);
    }
    Ok(())
}

pub(super) struct Cancel;

impl SafeSlot for Cancel {
    type Kind = busbar_contract::plugin::markers::TransportKind;
    type In = CancelIn;
    type Out = CancelOut;
    type State = Held<Ws>;

    fn call(
        p: Instance<'_, Self::State, busbar_contract::plugin::markers::TransportKind>,
        input: Lent<'_, CancelIn>,
        mut out: Out<'_, CancelOut>,
    ) -> Outcome {
        let mut cancelled = 0_usize;
        let mut busy = false;
        if let Some(inst) = p.get().map(Held::life) {
            // The framings are snapshotted into a kept buffer (the map's lock is not held while
            // a framing is cancelled); cancels serialise on it.
            let mut queues = inst
                .cancel_scratch
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            queues.clear();
            queues.extend(
                inst.queues()
                    .iter()
                    .map(|(token, queue)| (*token, Arc::clone(queue))),
            );
            while let Some((token, queue)) = queues.pop() {
                let hit = {
                    let mut owed = match queue.try_lock() {
                        Ok(owed) => owed,
                        Err(std::sync::TryLockError::Poisoned(error)) => error.into_inner(),
                        Err(std::sync::TryLockError::WouldBlock) => {
                            busy = true;
                            continue;
                        }
                    };
                    if let Some(admission) = &mut owed.policy {
                        if admission.ticket == Some(input.ticket) && !admission.admitted() {
                            admission.loans.cancel(input.ticket);
                            admission.failed = true;
                            admission.opening.zeroize();
                            true
                        } else {
                            false
                        }
                    } else {
                        false
                    }
                };
                if let Some(admission) = &mut owed.policy {
                    if admission.ticket == Some(input.ticket) && !admission.admitted() {
                        admission.loans.cancel(input.ticket);
                        admission.failed = true;
                        admission.checked = None;
                        admission.opening.zeroize();
                        cancelled.push(token);
                    }
                }
            }
        }
        if busy && cancelled == 0 {
            return out.fail(Refusal::failed("cancel: framing busy"));
        }
        out.set(
            |value| &value.disposition,
            if cancelled == 0 {
                CANCEL_NOTHING_MOVED
            } else {
                CANCEL_PARTIAL
            },
        );
        Outcome::Ready
    }
}

#[cfg(test)]
#[path = "../tests/policy_growth_tests.rs"]
mod tests;
