use super::*;

const LIMIT: usize = 8192;

fn new_request(itt: u32, final_bit: bool, continue_bit: bool) -> TextRequestHeader {
    TextRequestHeader {
        itt,
        ttt: RESERVED_TTT,
        final_bit,
        continue_bit,
    }
}

fn continuing(itt: u32, ttt: u32, final_bit: bool, continue_bit: bool) -> TextRequestHeader {
    TextRequestHeader {
        itt,
        ttt,
        final_bit,
        continue_bit,
    }
}

fn part(received: Result<Received, SequenceRefusal>) -> TextPart {
    match received {
        Ok(Received::Part(part)) => part,
        other => panic!("expected a part, got {other:?}"),
    }
}

fn complete(received: Result<Received, SequenceRefusal>) -> CompleteRequest {
    match received {
        Ok(Received::Complete(request)) => request,
        other => panic!("expected a complete request, got {other:?}"),
    }
}

fn refused(received: Result<Received, SequenceRefusal>) -> SequenceRefusal {
    match received {
        Err(refusal) => refusal,
        other => panic!("expected a refusal, got {other:?}"),
    }
}

/// A sequence whose answer is cut in two parts of `limit` bytes, the first
/// sent: its Target Transfer Tag is returned.
fn answering_in_parts(negotiation: &mut TextNegotiation, itt: u32) -> u32 {
    let header = new_request(itt, true, false);
    let request = complete(negotiation.receive(&header, b"SendTargets=All\0", LIMIT));
    let first = negotiation
        .answer(request, &header, vec![b'a'; 6], 4)
        .expect("answer");
    assert!(!first.final_bit && first.continue_bit);
    assert_eq!(first.data, b"aaaa");
    first.ttt
}

#[test]
fn a_whole_request_is_complete_and_its_answer_ends_the_sequence() {
    let mut negotiation = TextNegotiation::default();
    let header = new_request(0x10, true, false);
    let request = complete(negotiation.receive(&header, b"SendTargets=All\0", LIMIT));
    assert_eq!(request.text(), b"SendTargets=All\0");
    let answer = negotiation
        .answer(request, &header, b"TargetName=t\0".to_vec(), LIMIT)
        .expect("answer");
    assert_eq!(
        answer,
        TextPart {
            final_bit: true,
            continue_bit: false,
            ttt: RESERVED_TTT,
            data: b"TargetName=t\0".to_vec(),
        }
    );
    assert!(!negotiation.is_open());
}

/// RFC 7143 6.2: each C-bit part gets an empty response with a Target
/// Transfer Tag, and the request is complete with the part that clears C.
#[test]
fn c_bit_parts_are_acknowledged_and_collected() {
    let mut negotiation = TextNegotiation::default();
    let ack = part(negotiation.receive(&new_request(0x10, false, true), b"SendTar", LIMIT));
    assert_eq!(
        ack,
        TextPart {
            final_bit: false,
            continue_bit: false,
            ttt: 1,
            data: Vec::new(),
        }
    );
    let ack = part(negotiation.receive(&continuing(0x10, 1, false, true), b"gets=", LIMIT));
    assert_eq!(ack.ttt, 2, "each acknowledgement takes a new tag");
    let request = complete(negotiation.receive(&continuing(0x10, 2, true, false), b"All\0", LIMIT));
    assert_eq!(request.text(), b"SendTargets=All\0");
}

#[test]
fn a_long_answer_goes_out_one_part_per_request() {
    let mut negotiation = TextNegotiation::default();
    let ttt = answering_in_parts(&mut negotiation, 0x10);
    let last = part(negotiation.receive(&continuing(0x10, ttt, true, false), b"", 4));
    assert_eq!(
        last,
        TextPart {
            final_bit: true,
            continue_bit: false,
            ttt: RESERVED_TTT,
            data: b"aa".to_vec(),
        }
    );
    assert!(!negotiation.is_open());
}

/// RFC 7143 11.11.1: a request with F clear gets a response with F clear,
/// and the sequence ends only on a request with F set.
#[test]
fn a_request_with_f_clear_leaves_the_sequence_closing() {
    let mut negotiation = TextNegotiation::default();
    let header = new_request(0x10, false, false);
    let request = complete(negotiation.receive(&header, b"SendTargets=All\0", LIMIT));
    let answer = negotiation
        .answer(request, &header, b"TargetName=t\0".to_vec(), LIMIT)
        .expect("answer");
    assert!(!answer.final_bit && !answer.continue_bit);
    assert_ne!(answer.ttt, RESERVED_TTT);
    assert_eq!(answer.data, b"TargetName=t\0");

    let waiting =
        part(negotiation.receive(&continuing(0x10, answer.ttt, false, false), b"", LIMIT));
    assert_eq!(
        waiting,
        TextPart {
            final_bit: false,
            continue_bit: false,
            ttt: answer.ttt,
            data: Vec::new(),
        }
    );
    let end = part(negotiation.receive(&continuing(0x10, answer.ttt, true, false), b"", LIMIT));
    assert_eq!(
        end,
        TextPart {
            final_bit: true,
            continue_bit: false,
            ttt: RESERVED_TTT,
            data: Vec::new(),
        }
    );
    assert!(!negotiation.is_open());
}

/// RFC 7143 11.10.4: a new request resets the open sequence.
#[test]
fn a_new_request_ends_the_open_sequence() {
    let mut negotiation = TextNegotiation::default();
    let ttt = answering_in_parts(&mut negotiation, 0x10);
    let request = complete(negotiation.receive(&new_request(0x11, true, false), b"X=1\0", LIMIT));
    assert_eq!(request.text(), b"X=1\0");
    let stale = refused(negotiation.receive(&continuing(0x10, ttt, true, false), b"", LIMIT));
    assert_eq!(stale.cause, SequenceCause::NoneOpen { ttt });
}

#[test]
fn a_continuation_with_no_open_sequence_is_refused() {
    let mut negotiation = TextNegotiation::default();
    let refusal = refused(negotiation.receive(&continuing(0x1a, 5, true, false), b"", LIMIT));
    assert_eq!(
        refusal,
        SequenceRefusal {
            itt: 0x1a,
            cause: SequenceCause::NoneOpen { ttt: 5 },
        }
    );
    assert!(!negotiation.is_open());
}

/// RFC 7143 7.3: a refused continuation leaves the sequence as it was, so
/// the right request still gets the next part.
#[test]
fn a_mismatched_continuation_is_refused_and_leaves_the_sequence() {
    let mut negotiation = TextNegotiation::default();
    let ttt = answering_in_parts(&mut negotiation, 0x10);
    let cases = [
        (
            continuing(0x10, ttt + 7, true, false),
            &b""[..],
            SequenceCause::Ttt {
                got: ttt + 7,
                want: ttt,
            },
        ),
        (
            continuing(0x11, ttt, true, false),
            b"",
            SequenceCause::Itt { ttt, want: 0x10 },
        ),
        (
            continuing(0x10, ttt, true, false),
            b"X=1\0",
            SequenceCause::ContinuationText { length: 4 },
        ),
    ];
    for (header, payload, cause) in cases {
        let refusal = refused(negotiation.receive(&header, payload, 4));
        assert_eq!(refusal.cause, cause);
        assert_eq!(refusal.itt, header.itt);
    }
    let last = part(negotiation.receive(&continuing(0x10, ttt, true, false), b"", 4));
    assert_eq!(last.data, b"aa");
}

#[test]
fn request_text_over_the_cap_is_refused() {
    let mut negotiation = TextNegotiation::default();
    let whole = vec![b'a'; MAX_REQUEST_TEXT + 1];
    let refusal = refused(negotiation.receive(&new_request(0x10, true, false), &whole, LIMIT));
    assert_eq!(refusal.cause, SequenceCause::TooLong);
    assert!(
        !negotiation.is_open(),
        "a refused new request ends its sequence"
    );

    let ack = part(negotiation.receive(
        &new_request(0x11, false, true),
        &whole[..MAX_REQUEST_TEXT],
        LIMIT,
    ));
    let refusal =
        refused(negotiation.receive(&continuing(0x11, ack.ttt, true, false), b"a", LIMIT));
    assert_eq!(refusal.cause, SequenceCause::TooLong);
    let request =
        complete(negotiation.receive(&continuing(0x11, ack.ttt, true, false), b"", LIMIT));
    assert_eq!(
        request.text().len(),
        MAX_REQUEST_TEXT,
        "the earlier parts stay"
    );
}

/// A refused last part takes the sequence back to before that part, so the
/// initiator may send it again.
#[test]
fn a_refused_complete_request_restores_the_sequence() {
    let mut negotiation = TextNegotiation::default();
    let ack = part(negotiation.receive(&new_request(0x10, false, true), b"Bogus", LIMIT));
    let header = continuing(0x10, ack.ttt, true, false);
    let request = complete(negotiation.receive(&header, b"=1\0", LIMIT));
    negotiation.refuse(request);
    let again = complete(negotiation.receive(&header, b"=2\0", LIMIT));
    assert_eq!(again.text(), b"Bogus=2\0");
}

#[test]
fn a_refused_new_request_leaves_no_sequence() {
    let mut negotiation = TextNegotiation::default();
    let request =
        complete(negotiation.receive(&new_request(0x10, true, false), b"Bogus=1\0", LIMIT));
    negotiation.refuse(request);
    assert!(!negotiation.is_open());
}

#[test]
fn no_room_to_send_refuses_and_keeps_the_sequence() {
    let mut negotiation = TextNegotiation::default();
    let ttt = answering_in_parts(&mut negotiation, 0x10);
    let header = continuing(0x10, ttt, true, false);
    let refusal = refused(negotiation.receive(&header, b"", 0));
    assert_eq!(refusal.cause, SequenceCause::NoRoom);
    assert_eq!(part(negotiation.receive(&header, b"", 4)).data, b"aa");

    let header = new_request(0x11, true, false);
    let request = complete(negotiation.receive(&header, b"X=1\0", LIMIT));
    let refusal = negotiation
        .answer(request, &header, Vec::new(), 0)
        .expect_err("no room");
    assert_eq!(refusal.cause, SequenceCause::NoRoom);
}

#[test]
fn abort_ends_only_the_sequence_of_its_itt() {
    let mut negotiation = TextNegotiation::default();
    answering_in_parts(&mut negotiation, 0x10);
    assert!(!negotiation.abort(0x11));
    assert!(negotiation.is_open());
    assert!(negotiation.abort(0x10));
    assert!(!negotiation.is_open());
}

#[test]
fn target_transfer_tags_skip_zero_and_the_reserved_value() {
    let mut negotiation = TextNegotiation {
        open: None,
        next_ttt: RESERVED_TTT - 1,
    };
    assert_eq!(negotiation.alloc_ttt(), RESERVED_TTT - 1);
    assert_eq!(negotiation.alloc_ttt(), 1);
    negotiation.next_ttt = 0;
    assert_eq!(negotiation.alloc_ttt(), 1);
    assert_eq!(negotiation.alloc_ttt(), 2);
}

#[test]
fn a_refusal_names_its_itt_and_the_values() {
    let cases = [
        (
            SequenceCause::NoneOpen { ttt: 5 },
            "ITT 0x1a with TTT 0x5, which names no open negotiation sequence",
        ),
        (
            SequenceCause::Ttt { got: 5, want: 3 },
            "ITT 0x1a with TTT 0x5 where 0x3 was expected",
        ),
        (
            SequenceCause::Itt { ttt: 3, want: 0x19 },
            "ITT 0x1a with TTT 0x3 where ITT 0x19 was expected",
        ),
        (
            SequenceCause::ContinuationText { length: 16 },
            "ITT 0x1a continuing an answer with 16 bytes of text",
        ),
        (
            SequenceCause::TooLong,
            "ITT 0x1a with request text over 65536 bytes",
        ),
        (
            SequenceCause::NoRoom,
            "ITT 0x1a with no room to send an answer",
        ),
    ];
    for (cause, text) in cases {
        let refusal = SequenceRefusal { itt: 0x1a, cause };
        assert_eq!(refusal.to_string(), text);
    }
}
