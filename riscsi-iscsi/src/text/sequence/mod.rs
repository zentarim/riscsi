//! The Negotiation sequence of one Connection in Full Feature Phase: the Text
//! Requests and Responses that share one ITT, up to the Response with the F
//! bit set (RFC 7143 6.2, 11.10, 11.11).
//!
//! The request text may arrive over several requests with the C bit, and the
//! answer may leave over several responses, each asked for by a request that
//! echoes its Target Transfer Tag. A Normal Session and a Discovery Session
//! follow the same sequence: the caller decodes the PDUs, answers the keys of
//! a complete request and sends the parts this machine cuts.

use std::fmt;

use super::{TextChunk, TextContinuation};
use crate::pdu::RESERVED_TTT;

/// The most request text one sequence collects over C-bit Text Requests. A
/// SendTargets request is one short key.
pub const MAX_REQUEST_TEXT: usize = 64 * 1024;

/// What the BHS of a Text Request says about its place in a sequence.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TextRequestHeader {
    pub itt: u32,
    pub ttt: u32,
    pub final_bit: bool,
    pub continue_bit: bool,
}

/// One Text Response to send, without its ITT and LUN, which are the
/// request's.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TextPart {
    pub final_bit: bool,
    /// The response goes on in the next part.
    pub continue_bit: bool,
    pub ttt: u32,
    pub data: Vec<u8>,
}

/// What a Text Request that the sequence takes asks for.
#[derive(Debug, Eq, PartialEq)]
pub enum Received {
    /// Send this part.
    Part(TextPart),
    /// The request text is complete: answer it with
    /// [`TextNegotiation::answer`], or refuse it with
    /// [`TextNegotiation::refuse`].
    Complete(CompleteRequest),
}

/// The complete text of a request, held until it is answered or refused.
#[derive(Debug, Eq, PartialEq)]
#[must_use]
pub struct CompleteRequest {
    text: Vec<u8>,
    /// The sequence as it stood before the last part, when that part
    /// continued an open one.
    restore: Option<Restore>,
}

impl CompleteRequest {
    #[must_use]
    pub fn text(&self) -> &[u8] {
        &self.text
    }
}

#[derive(Debug, Eq, PartialEq)]
struct Restore {
    itt: u32,
    ttt: u32,
    /// The length of the request text before the last part.
    len: usize,
}

/// Why a Text Request gets a Reject with reason Invalid PDU field (RFC 7143
/// 11.17.1) instead of a place in the sequence.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SequenceRefusal {
    pub itt: u32,
    pub cause: SequenceCause,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SequenceCause {
    /// A request with a Target Transfer Tag when no sequence is open.
    NoneOpen { ttt: u32 },
    /// The Target Transfer Tag is not the one of the open sequence.
    Ttt { got: u32, want: u32 },
    /// The ITT is not the one of the open sequence.
    Itt { ttt: u32, want: u32 },
    /// A request for the next part of an answer that carries text of its own.
    ContinuationText { length: usize },
    /// The request text has grown past [`MAX_REQUEST_TEXT`].
    TooLong,
    /// The Connection has no room to send a part.
    NoRoom,
}

impl fmt::Display for SequenceRefusal {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "ITT 0x{:x} ", self.itt)?;
        match self.cause {
            SequenceCause::NoneOpen { ttt } => write!(
                formatter,
                "with TTT 0x{ttt:x}, which names no open negotiation sequence"
            ),
            SequenceCause::Ttt { got, want } => write!(
                formatter,
                "with TTT 0x{got:x} where 0x{want:x} was expected"
            ),
            SequenceCause::Itt { ttt, want } => write!(
                formatter,
                "with TTT 0x{ttt:x} where ITT 0x{want:x} was expected"
            ),
            SequenceCause::ContinuationText { length } => write!(
                formatter,
                "continuing an answer with {length} bytes of text"
            ),
            SequenceCause::TooLong => {
                write!(formatter, "with request text over {MAX_REQUEST_TEXT} bytes")
            }
            SequenceCause::NoRoom => formatter.write_str("with no room to send an answer"),
        }
    }
}

/// The open Negotiation sequence of a Connection, if any, and the Target
/// Transfer Tags it hands out. There is at most one sequence, since an
/// initiator has at most one outstanding Text Request (RFC 7143 6.2).
#[derive(Debug, Default)]
pub struct TextNegotiation {
    open: Option<OpenSequence>,
    /// The Target Transfer Tag to hand out next. 0 and the reserved value are
    /// never handed out.
    next_ttt: u32,
}

#[derive(Debug)]
struct OpenSequence {
    itt: u32,
    /// The Target Transfer Tag of the last response, which the next request
    /// echoes.
    ttt: u32,
    stage: Stage,
}

#[derive(Debug)]
enum Stage {
    /// The request text arrives over several Text Requests (C bit).
    Request(Vec<u8>),
    /// The answer is being sent, one part per Text Request.
    Response(TextContinuation),
    /// All of the answer has gone in responses with F clear, and the
    /// sequence waits for the request with F set that ends it.
    Closing,
}

impl TextNegotiation {
    /// Take a Text Request into the sequence. A request with the reserved
    /// Target Transfer Tag starts a new sequence and ends the open one (RFC
    /// 7143 11.10.4). One that echoes a tag goes on with the open sequence.
    /// `limit` is the most data one response carries.
    ///
    /// A refused request leaves the sequence as it was, since a Reject must
    /// not end an active task (RFC 7143 7.3). A refused new request has no
    /// task to protect, and ends the sequence it reset.
    pub fn receive(
        &mut self,
        header: &TextRequestHeader,
        payload: &[u8],
        limit: usize,
    ) -> Result<Received, SequenceRefusal> {
        let refuse = |cause| SequenceRefusal {
            itt: header.itt,
            cause,
        };
        let continuing = header.ttt != RESERVED_TTT;
        let open = if continuing {
            let Some(open) = self.open.take() else {
                return Err(refuse(SequenceCause::NoneOpen { ttt: header.ttt }));
            };
            let cause = if open.ttt != header.ttt {
                Some(SequenceCause::Ttt {
                    got: header.ttt,
                    want: open.ttt,
                })
            } else if open.itt != header.itt {
                Some(SequenceCause::Itt {
                    ttt: header.ttt,
                    want: open.itt,
                })
            } else if !matches!(open.stage, Stage::Request(_)) && !payload.is_empty() {
                // A request for the next part, or the closing one, has no text.
                Some(SequenceCause::ContinuationText {
                    length: payload.len(),
                })
            } else {
                None
            };
            if let Some(cause) = cause {
                self.open = Some(open);
                return Err(refuse(cause));
            }
            open
        } else {
            self.open = None;
            OpenSequence {
                itt: header.itt,
                ttt: RESERVED_TTT,
                stage: Stage::Request(Vec::new()),
            }
        };
        match open.stage {
            Stage::Response(continuation) => {
                if limit == 0 {
                    self.reopen(header.itt, open.ttt, Stage::Response(continuation));
                    return Err(refuse(SequenceCause::NoRoom));
                }
                Ok(Received::Part(self.next_part(header, continuation, limit)))
            }
            Stage::Closing => Ok(Received::Part(self.close(header, open.ttt))),
            Stage::Request(mut text) => {
                let len = text.len();
                text.extend_from_slice(payload);
                if text.len() > MAX_REQUEST_TEXT {
                    if continuing {
                        text.truncate(len);
                        self.reopen(header.itt, open.ttt, Stage::Request(text));
                    }
                    return Err(refuse(SequenceCause::TooLong));
                }
                if header.continue_bit {
                    return Ok(Received::Part(self.acknowledge(header, text)));
                }
                let restore = continuing.then_some(Restore {
                    itt: header.itt,
                    ttt: open.ttt,
                    len,
                });
                Ok(Received::Complete(CompleteRequest { text, restore }))
            }
        }
    }

    /// Send `answer` to a complete request, and its first part now. `limit`
    /// is the most data one response carries: a limit of 0 refuses the
    /// request as [`TextNegotiation::refuse`] does.
    pub fn answer(
        &mut self,
        request: CompleteRequest,
        header: &TextRequestHeader,
        answer: Vec<u8>,
        limit: usize,
    ) -> Result<TextPart, SequenceRefusal> {
        if limit == 0 {
            self.refuse(request);
            return Err(SequenceRefusal {
                itt: header.itt,
                cause: SequenceCause::NoRoom,
            });
        }
        let ttt = self.alloc_ttt();
        let continuation = TextContinuation::begin(answer, header.itt, ttt);
        Ok(self.next_part(header, continuation, limit))
    }

    /// Refuse a complete request. The sequence goes back to where it stood
    /// before the request's last part, as [`TextNegotiation::receive`] leaves
    /// it after a refusal.
    pub fn refuse(&mut self, request: CompleteRequest) {
        let CompleteRequest { mut text, restore } = request;
        if let Some(Restore { itt, ttt, len }) = restore {
            text.truncate(len);
            self.reopen(itt, ttt, Stage::Request(text));
        }
    }

    /// End the open sequence if its ITT is `itt`, for ABORT TASK (RFC 7143
    /// 11.5.1). Returns whether it was open.
    pub fn abort(&mut self, itt: u32) -> bool {
        let open = self.open.as_ref().is_some_and(|open| open.itt == itt);
        if open {
            self.open = None;
        }
        open
    }

    /// Whether a sequence is open.
    #[must_use]
    pub const fn is_open(&self) -> bool {
        self.open.is_some()
    }

    /// RFC 7143 6.2: answer a C-bit request with no data, and with a Target
    /// Transfer Tag, since F is 0.
    fn acknowledge(&mut self, header: &TextRequestHeader, text: Vec<u8>) -> TextPart {
        let ttt = self.alloc_ttt();
        self.reopen(header.itt, ttt, Stage::Request(text));
        TextPart {
            final_bit: false,
            continue_bit: false,
            ttt,
            data: Vec::new(),
        }
    }

    /// Cut the next part of the answer. A response to a request with F clear
    /// has F clear too, and so a Target Transfer Tag, even on its last part
    /// (RFC 7143 11.11.1). The sequence then waits for a request with F set.
    fn next_part(
        &mut self,
        header: &TextRequestHeader,
        mut continuation: TextContinuation,
        limit: usize,
    ) -> TextPart {
        // `limit` is not 0 and the continuation is not finished, so a chunk
        // exists.
        let chunk = continuation.take_chunk(limit).unwrap_or(TextChunk {
            data: Vec::new(),
            final_bit: true,
            continue_bit: false,
            ttt: RESERVED_TTT,
        });
        let tag = continuation.ttt();
        let (final_bit, ttt) = if !chunk.final_bit {
            self.reopen(header.itt, chunk.ttt, Stage::Response(continuation));
            (false, chunk.ttt)
        } else if header.final_bit {
            (true, RESERVED_TTT)
        } else {
            self.reopen(header.itt, tag, Stage::Closing);
            (false, tag)
        };
        TextPart {
            final_bit,
            continue_bit: chunk.continue_bit,
            ttt,
            data: chunk.data,
        }
    }

    /// The whole answer went out in responses with F clear. A request with F
    /// set ends the sequence with an empty response. Another with F clear
    /// goes on waiting.
    fn close(&mut self, header: &TextRequestHeader, ttt: u32) -> TextPart {
        if !header.final_bit {
            self.reopen(header.itt, ttt, Stage::Closing);
        }
        TextPart {
            final_bit: header.final_bit,
            continue_bit: false,
            ttt: if header.final_bit { RESERVED_TTT } else { ttt },
            data: Vec::new(),
        }
    }

    fn reopen(&mut self, itt: u32, ttt: u32, stage: Stage) {
        self.open = Some(OpenSequence { itt, ttt, stage });
    }

    /// The next Target Transfer Tag, which is never 0 or the reserved value.
    fn alloc_ttt(&mut self) -> u32 {
        let ttt = match self.next_ttt {
            0 | RESERVED_TTT => 1,
            ttt => ttt,
        };
        self.next_ttt = ttt.wrapping_add(1);
        ttt
    }
}

#[cfg(test)]
mod tests;
