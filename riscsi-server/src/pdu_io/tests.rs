use std::time::Duration;

use riscsi_iscsi::{RESERVED_TTT, TextRequest};
use tokio::net::TcpListener;
use tokio::time::timeout;

use super::*;

const BOTH: PduDigests = PduDigests {
    header: Digest::Crc32c,
    data: Digest::Crc32c,
};

async fn tcp_pair() -> (TcpStream, TcpStream) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let client = timeout(
        Duration::from_secs(2),
        TcpStream::connect(listener.local_addr().expect("addr")),
    )
    .await
    .expect("connect timed out")
    .expect("connect");
    let (server, _) = timeout(Duration::from_secs(2), listener.accept())
        .await
        .expect("accept timed out")
        .expect("accept");
    (server, client)
}

fn text(data_segment: Vec<u8>) -> Pdu {
    Pdu::TextRequest(TextRequest {
        immediate: true,
        final_bit: true,
        continue_bit: false,
        lun: [0; 8],
        itt: 1,
        ttt: RESERVED_TTT,
        cmd_sn: 1,
        exp_stat_sn: 1,
        data_segment,
    })
}

#[tokio::test(flavor = "current_thread")]
async fn digested_pdu_round_trips() {
    let (mut server, mut client) = tcp_pair().await;
    let pdu = text(b"SendTargets=All\0".to_vec());
    write_ffp_pdu(&mut client, &pdu, BOTH).await.expect("write");
    let read = read_ffp_pdu(&mut server, BOTH).await.expect("read");
    assert!(matches!(read, Some(FfpRead::Pdu(found)) if found == pdu));
}

#[test]
fn no_data_digest_without_a_data_segment() {
    let wire = encode_pdu(&text(Vec::new())).expect("encode");
    assert_eq!(seal_wire(&wire, BOTH).len(), BHS_LENGTH + DIGEST_LENGTH);
}

#[tokio::test(flavor = "current_thread")]
async fn bad_data_digest_returns_the_header() {
    let (mut server, mut client) = tcp_pair().await;
    let wire = encode_pdu(&text(b"SendTargets=All\0".to_vec())).expect("encode");
    let mut sealed = seal_wire(&wire, BOTH);
    let last = sealed.len() - 1;
    sealed[last] ^= 0xFF;
    client.write_all(&sealed).await.expect("write");
    let read = read_ffp_pdu(&mut server, BOTH).await.expect("read");
    let Some(FfpRead::BadDataDigest(bhs)) = read else {
        panic!("expected a data digest failure");
    };
    assert_eq!(&bhs[..], &wire[..BHS_LENGTH]);
}

#[tokio::test(flavor = "current_thread")]
async fn bad_header_digest_is_an_error() {
    let (mut server, mut client) = tcp_pair().await;
    let wire = encode_pdu(&text(Vec::new())).expect("encode");
    let mut sealed = seal_wire(&wire, BOTH);
    sealed[BHS_LENGTH] ^= 0xFF;
    client.write_all(&sealed).await.expect("write");
    assert!(read_ffp_pdu(&mut server, BOTH).await.is_err());
}

#[tokio::test(flavor = "current_thread")]
async fn a_frame_of_any_opcode_comes_back_undecoded() {
    let (mut server, mut client) = tcp_pair().await;
    let mut bhs = [0u8; BHS_LENGTH];
    // A SNACK, which `decode_pdu` does not know, with three data bytes.
    bhs[0] = 0x10;
    bhs[7] = 3;
    let mut wire = bhs.to_vec();
    wire.extend_from_slice(&[1, 2, 3]);
    let sealed = seal_wire(&[&wire[..], &[0]].concat(), BOTH);
    client.write_all(&sealed).await.expect("write");
    let read = timeout(
        Duration::from_secs(2),
        read_ffp_frame(&mut server, usize::MAX, BOTH),
    )
    .await
    .expect("read timed out")
    .expect("read");
    let Some(FfpRead::Pdu(frame)) = read else {
        panic!("expected a frame");
    };
    assert_eq!(frame, wire, "the BHS, then the data segment unpadded");
}

/// A login closed for an over-limit header names both sizes (ADR-0143).
#[tokio::test(flavor = "current_thread")]
async fn a_header_over_the_limit_names_both_sizes_and_reads_no_data() {
    let (mut server, mut client) = tcp_pair().await;
    let mut bhs = [0u8; BHS_LENGTH];
    bhs[0] = 0x43;
    bhs[5..8].copy_from_slice(&[0xFF, 0xFF, 0xFF]);
    client.write_all(&bhs).await.expect("write");
    let error = timeout(Duration::from_secs(2), read_pdu_max(&mut server, 8192))
        .await
        .expect("read timed out")
        .expect_err("over the limit");
    assert_eq!(
        error.to_string(),
        "data segment of 16777215 bytes exceeds MaxRecvDataSegmentLength 8192"
    );
}
