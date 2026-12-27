use super::super::attention::{Clearing, PendingAttentions, UnitAttention};
use super::super::close::{CloseCause, CloseLevel, HeaderFault, NopOutFault};
use super::super::command::TargetCommand;
use super::super::task::{Access, Attribute, Reach, ReachStage, ScsiTask};
use super::super::{ConnectionAddress, IncomingConnection, TargetError, connection_addresses};
use super::batch::{FULL_BATCH_BYTES, MAX_BATCH_PDUS};
use super::response::{good_response, seal_data, seal_header};
use super::{
    Admitted, DeviceSlot, IoTrace, ParkedClose, PduDirection, Segment, Step, TargetThreadConfig,
    TargetThreadState, TrackedClose, Wakeup, poll_closes,
};
use riscsi_blockdev::ZeroCopy;
use riscsi_iscsi::{
    TMF_FUNCTION_COMPLETE, TMF_FUNCTION_REJECTED, TMF_LUN_DOES_NOT_EXIST, TMF_NOT_SUPPORTED,
    TMF_REASSIGNMENT_NOT_SUPPORTED, TMF_TASK_DOES_NOT_EXIST, TMF_TASK_REASSIGN,
};
use std::cell::RefCell;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::num::NonZeroU32;
use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::rc::Rc;
use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, mpsc};
use std::time::{Duration, Instant};

use super::super::registrations::{InitiatorPort, Nexus, NexusName};
use riscsi_iscsi::{
    BHS_LENGTH, Digest, PduOpcode, bhs_buffer_len, bhs_data_segment_length, bhs_itt, bhs_opcode,
    data_segment_padded_len, digest_trailer,
};
use riscsi_scsi::{InquiryIdentityDefaults, RegisterList, ReservationType, STATUS_CHECK_CONDITION};
use uring::IORing;

type Snap = IoTrace;

async fn await_within<T>(
    ring: &IORing,
    limit: Duration,
    what: &str,
    operation: impl std::future::Future<Output = T>,
) -> T {
    let mut operation = std::pin::pin!(operation);
    let mut deadline = std::pin::pin!(ring.sleep(limit));
    let output = std::future::poll_fn(|context| {
        if deadline.as_mut().poll(context).is_ready() {
            panic!("{what} timed out after {limit:?}");
        }
        operation.as_mut().poll(context)
    })
    .await;
    if deadline.as_mut().get_mut().cancel() {
        let _ = std::future::poll_fn(|context| deadline.as_mut().poll(context)).await;
    }
    output
}

fn test_max_io_workers() -> NonZeroU32 {
    NonZeroU32::new(crate::target::DEFAULT_MAX_IO_WORKERS).expect("the default is not zero")
}

fn set_nonblocking(fd: &impl AsRawFd) {
    // Safety: `fd` is an open pipe and `F_SETFL` only changes its status flags.
    let flags = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETFL) };
    assert!(flags >= 0, "get flags");
    let result = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK) };
    assert_eq!(result, 0, "set nonblocking");
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Hook {
    Continue,
    Close,
}

struct HookCtx<'a, P> {
    state: &'a mut TargetThreadState,
    ring: &'a IORing,
    peer: &'a mut P,
    seen: &'a [Snap],
    inbox: bool,
}

fn socket_pair() -> (OwnedFd, UnixStream) {
    let (local, peer) = UnixStream::pair().expect("unix pair");
    local.set_nonblocking(true).expect("nonblocking");
    (OwnedFd::from(local), peer)
}

fn write_u32_be(dst: &mut [u8], value: u32) {
    dst.copy_from_slice(&value.to_be_bytes());
}

fn set_dsl(bhs: &mut [u8], length: usize) {
    let length = u32::try_from(length).expect("dsl fits");
    let bytes = length.to_be_bytes();
    bhs[5..8].copy_from_slice(&bytes[1..4]);
}

fn scsi_command_bhs() -> [u8; BHS_LENGTH] {
    let mut bhs = [0u8; BHS_LENGTH];
    bhs[0] = PduOpcode::ScsiCommand as u8;
    bhs[1] = 0x80;
    write_u32_be(&mut bhs[16..20], 0x1111_2222);
    write_u32_be(&mut bhs[20..24], 512);
    write_u32_be(&mut bhs[24..28], 1);
    bhs[32] = 0x28;
    bhs
}

fn data_out_bhs(dsl: usize) -> [u8; BHS_LENGTH] {
    let mut bhs = [0u8; BHS_LENGTH];
    bhs[0] = PduOpcode::ScsiDataOut as u8;
    bhs[1] = 0x80;
    set_dsl(&mut bhs, dsl);
    write_u32_be(&mut bhs[16..20], 9);
    write_u32_be(&mut bhs[20..24], 0xABCD);
    bhs
}

fn with_header_digest(bhs: [u8; BHS_LENGTH]) -> Vec<u8> {
    let mut wire = bhs.to_vec();
    wire.extend_from_slice(&digest_trailer(&bhs));
    wire
}

fn padded_data_out(dsl: usize, first: u8) -> Vec<u8> {
    let mut data = vec![first];
    data.resize(data_segment_padded_len(dsl), 0);
    data
}

fn receive_armed(state: &TargetThreadState) -> bool {
    state.connections[0]
        .as_ref()
        .is_some_and(|connection| connection.receive.is_some())
}

fn reads(seen: &[Snap]) -> Vec<&Snap> {
    seen.iter().filter(|snap| snap.kind == "read").collect()
}

fn writes(seen: &[Snap]) -> Vec<&Snap> {
    seen.iter().filter(|snap| snap.kind == "write").collect()
}

struct Bind {
    number: u64,
    removable: bool,
    device: Option<(
        riscsi_blockdev::BlockDeviceName,
        std::sync::Arc<dyn riscsi_blockdev::BlockDevice>,
    )>,
}

fn drive<P>(
    header: Digest,
    data: Digest,
    mrdsl: usize,
    local: OwnedFd,
    peer: P,
    hook: impl FnMut(&mut HookCtx<'_, P>) -> Hook,
) -> Vec<Snap> {
    drive_session(header, data, mrdsl, local, peer, 0, 0, None, hook)
}

thread_local! {
    /// A test sets this to make every operation report that the abort came too
    /// late, as one that finished before the abort reached it does.
    static UNABORTED: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    /// A test sets this when a socket is meant to fail under the Target.
    static SOCKET_MAY_FAIL: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    /// The task slots of the Target `drive_session` runs, 1 unless a test
    /// raises it (`drive_window`).
    static TASK_SLOTS: std::cell::Cell<usize> = const { std::cell::Cell::new(1) };
    /// The Connection slots of that Target, 1 unless a test raises it.
    static CONNECTION_SLOTS: std::cell::Cell<usize> = const { std::cell::Cell::new(1) };
    /// The MaxBurstLength of the Session `drive_session` opens.
    static MAX_BURST: std::cell::Cell<u32> =
        const { std::cell::Cell::new(riscsi_iscsi::MAX_BURST_LENGTH) };
    /// The MaxBurstLength that sizes the medium buffers of that Target
    /// (ADR-0048).
    static IOBUF_BURST: std::cell::Cell<u32> =
        const { std::cell::Cell::new(riscsi_iscsi::MAX_BURST_LENGTH) };
    /// A test sets this to keep the POWER ON OCCURRED that the Session
    /// `drive_session` opens starts with. Others begin past it, as an
    /// initiator does once its first TEST UNIT READY has heard of it
    /// (ADR-0128).
    static KEEP_POWER_ON: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    /// A test sets this to take a turn every millisecond, and to go on after
    /// the Connection has closed: the end of a zero-copy send wakes no turn.
    static TICKING: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Drop every condition pending on each Session, as an initiator does with
/// TEST UNIT READY and REPORT LUNS: what a Session starts with, and what the
/// LUNs a test adds after login raise.
fn hear_every_condition(state: &mut TargetThreadState) {
    for session in state.sessions.iter_mut().flatten() {
        session.attentions = PendingAttentions::default();
    }
}

#[allow(clippy::too_many_arguments)]
fn drive_session<P>(
    header: Digest,
    data: Digest,
    mrdsl: usize,
    local: OwnedFd,
    mut peer: P,
    stat_sn: u32,
    exp_cmd_sn: u32,
    bind: Option<Bind>,
    mut hook: impl FnMut(&mut HookCtx<'_, P>) -> Hook,
) -> Vec<Snap> {
    let (cmd_tx, cmd_rx) = mpsc::channel();
    let (add_tx, mut add_rx) = tokio::sync::oneshot::channel();
    let (lun_tx, mut lun_rx) = tokio::sync::oneshot::channel();
    let (close_tx, mut close_rx) = tokio::sync::oneshot::channel();
    let mut close_tx = Some(close_tx);
    let mut incoming = IncomingConnection::with_defaults(1, "iqn.target", local);
    incoming.header_digest = header;
    incoming.data_digest = data;
    incoming.max_recv_data_segment_length = mrdsl;
    incoming.initiator_max_recv_data_segment_length = mrdsl;
    incoming.stat_sn = stat_sn;
    incoming.exp_cmd_sn = exp_cmd_sn;
    incoming.max_burst_length = MAX_BURST.get();
    let mut state = TargetThreadState::new(
        TargetThreadConfig {
            task_queue_length: TASK_SLOTS.get(),
            max_tcp_connections: CONNECTION_SLOTS.get(),
            inquiry: InquiryIdentityDefaults::default(),
            lun0_peripheral_type: riscsi_scsi::DEFAULT_LUN0_PERIPHERAL_TYPE,
            portals: Arc::from([]),
            max_burst_length: IOBUF_BURST.get(),
            max_io_workers: test_max_io_workers(),
        },
        cmd_rx,
    );
    let expect_lun = bind.is_some();
    if let Some(bind) = bind {
        cmd_tx
            .send(TargetCommand::AddLun {
                number: riscsi_scsi::LunNumber::new(bind.number),
                device: bind.device,
                removable: bind.removable,
                reply: lun_tx,
            })
            .expect("enqueue lun");
    }
    cmd_tx
        .send(TargetCommand::AddConnection {
            incoming,
            reply: add_tx,
        })
        .expect("enqueue add");
    let traces = Rc::new(RefCell::new(Vec::with_capacity(32)));
    state.recorder = Some(Rc::new(RefCell::new({
        let traces = Rc::clone(&traces);
        move |trace| traces.borrow_mut().push(trace)
    })));
    // Three regions for each further Connection a test joins, and three of
    // spare IoBufs. The ring comes first, so it outlives the state that holds
    // its buffers.
    let regions = 8 + 3 * u32::try_from(CONNECTION_SLOTS.get() - 1).expect("slots");
    let ring = IORing::new(32, regions).expect("loop");
    let state = Rc::new(RefCell::new(state));
    ring.block_on(async {
        {
            let mut state = state.borrow_mut();
            state.on_inbox(&ring);
        }
        let ping_clock = super::spawn_ping_clock(&state, &ring);
        let ticker = TICKING.get().then(|| {
            let (state, ring) = (Rc::clone(&state), ring.clone());
            ring.clone().spawn_local(async move {
                while ring.sleep(Duration::from_millis(1)).await.is_ok() {
                    state.borrow_mut().kick(0);
                }
            })
        });
        if expect_lun {
            lun_rx.try_recv().expect("lun reply").expect("add lun");
        }
        add_rx
            .try_recv()
            .expect("add reply")
            .expect("add connection");
        if !KEEP_POWER_ON.get() {
            hear_every_condition(&mut state.borrow_mut());
        }
        let mut inbox = true;
        let mut close_started = false;
        let mut steps = 0usize;
        loop {
            steps += 1;
            if steps > if ticker.is_some() { 20_000 } else { 512 } {
                panic!("Target thread did not finish after {steps} turns");
            }
            let seen = traces.borrow().iter().cloned().collect::<Vec<_>>();
            if !close_started {
                let decision = {
                    let mut state = state.borrow_mut();
                    hook(&mut HookCtx {
                        state: &mut state,
                        ring: &ring,
                        peer: &mut peer,
                        seen: &seen,
                        inbox,
                    })
                };
                if decision == Hook::Close {
                    close_started = true;
                    state.borrow_mut().close_connection(
                        &ring,
                        address(1),
                        close_tx.take().expect("close once"),
                    );
                }
            }
            inbox = false;
            if close_rx.try_recv().is_ok() {
                break;
            }
            let _thread_step = crate::alloc_count::begin_thread_step();
            // What the ring does before it waits. A send that kicks the turn
            // is followed by that turn, as nothing else runs in between.
            let sent = state.borrow_mut().send_batches(&ring);
            let kicked = state
                .borrow()
                .connections
                .first()
                .and_then(Option::as_ref)
                .is_some_and(|connection| connection.kicked);
            if sent && !kicked {
                continue;
            }
            let mut wakeup = await_within(
                &ring,
                Duration::from_secs(10),
                "target turn",
                super::poll_turn::<true>(&state, &ring, 0, address(1)),
            )
            .await;
            if let Wakeup::Scsi(done) = &mut wakeup
                && UNABORTED.get()
            {
                done.aborted = false;
            }
            // A Logout closes the Connection by itself, which cancels its reads.
            let closing = state
                .borrow()
                .connections
                .first()
                .is_none_or(|slot| slot.as_ref().is_none_or(|connection| connection.closing));
            if !close_started
                && !closing
                && !SOCKET_MAY_FAIL.get()
                && let Wakeup::Socket { done, .. } = &wakeup
                && let Err(error) = &done.result.value
            {
                panic!("socket failed: {error}");
            }
            if matches!(wakeup, Wakeup::Idle) {
                if ticker.is_none() {
                    break;
                }
                ring.sleep(Duration::from_millis(1)).await.expect("tick");
                continue;
            }
            state.borrow_mut().dispatch(&ring, wakeup);
        }
        if let Some(ticker) = ticker {
            ticker.abort();
            ticker.await;
        }
        ping_clock.abort();
        ping_clock.await;
    });
    traces.borrow().iter().cloned().collect()
}

fn expect_bhs(snap: &Snap, opcode: u8) {
    assert!(snap.bytes.len() >= BHS_LENGTH);
    assert_eq!(bhs_opcode(&snap.bytes[..BHS_LENGTH]), opcode);
}

#[test]
fn peer_shutdown_drops_the_connection() {
    take_close_lines();
    let (local, peer) = socket_pair();
    let mut shut_down = false;
    drive(Digest::None, Digest::None, 64, local, peer, |ctx| {
        if !shut_down && receive_armed(ctx.state) {
            ctx.peer
                .shutdown(std::net::Shutdown::Both)
                .expect("shutdown");
            shut_down = true;
            return Hook::Continue;
        }
        if ctx.state.connections.iter().all(Option::is_none) {
            return Hook::Close;
        }
        Hook::Continue
    });
    assert!(shut_down);
    assert_eq!(
        the_close(),
        (
            CloseLevel::Silent,
            "the initiator closed the TCP connection".to_owned()
        )
    );
}

#[test]
fn read_scsi_command_zero_data() {
    let (local, mut peer) = socket_pair();
    let bhs = scsi_command_bhs();
    peer.write_all(&bhs).unwrap();
    let seen = drive(Digest::None, Digest::None, 64, local, peer, |ctx| {
        let header = reads(ctx.seen);
        if header.len() == 1 && header[0].transferred == BHS_LENGTH {
            assert!(receive_armed(ctx.state));
            expect_bhs(header[0], PduOpcode::ScsiCommand as u8);
            assert_eq!(bhs_itt(&header[0].bytes[..BHS_LENGTH]), 0x1111_2222);
            return Hook::Close;
        }
        Hook::Continue
    });
    assert_eq!(reads(&seen).len(), 1);
}

/// A Data-Out with pad bytes and the PDU behind it come in one READ. The pad
/// is taken with the data segment, and the next BHS is taken whole.
#[test]
fn read_data_out_consumes_pad_then_next_pdu() {
    let (local, mut peer) = socket_pair();
    let dsl = 1usize;
    let mut wire = data_out_bhs(dsl).to_vec();
    wire.extend_from_slice(&padded_data_out(dsl, 0xAB));
    wire.extend_from_slice(&scsi_command_bhs());
    peer.write_all(&wire).unwrap();
    let seen = drive(Digest::None, Digest::None, 64, local, peer, |ctx| {
        let all_taken = ctx.state.connections[0].as_ref().is_some_and(|connection| {
            !connection.closing
                && !connection.held
                && connection.incoming.start == connection.incoming.end
        });
        if !reads(ctx.seen).is_empty() && all_taken {
            return Hook::Close;
        }
        Hook::Continue
    });
    let read = reads(&seen)[0];
    assert_eq!(read.transferred, wire.len());
    expect_bhs(read, PduOpcode::ScsiDataOut as u8);
    assert_eq!(bhs_data_segment_length(&read.bytes[..BHS_LENGTH]), dsl);
    assert_eq!(read.bytes[BHS_LENGTH], 0xAB);
}

#[test]
fn read_rejects_non_zero_ahs() {
    let (local, mut peer) = socket_pair();
    let mut bhs = scsi_command_bhs();
    bhs[4] = 1;
    peer.write_all(&bhs).unwrap();
    drive(Digest::None, Digest::None, 64, local, peer, |ctx| {
        if reads(ctx.seen).len() == 1 {
            assert!(!receive_armed(ctx.state));
            return Hook::Close;
        }
        Hook::Continue
    });
}

#[test]
fn read_rejects_dsl_above_mrdsl() {
    let (local, mut peer) = socket_pair();
    peer.write_all(&data_out_bhs(16)).unwrap();
    drive(Digest::None, Digest::None, 8, local, peer, |ctx| {
        if reads(ctx.seen).len() == 1 {
            assert!(!receive_armed(ctx.state));
            return Hook::Close;
        }
        Hook::Continue
    });
}

#[test]
fn read_header_crc32c_scsi_command() {
    let (local, mut peer) = socket_pair();
    peer.write_all(&with_header_digest(scsi_command_bhs()))
        .unwrap();
    let header_len = bhs_buffer_len(Digest::Crc32c);
    drive(Digest::Crc32c, Digest::None, 64, local, peer, |ctx| {
        let header = reads(ctx.seen);
        if header.len() == 1 && header[0].transferred == header_len {
            assert!(receive_armed(ctx.state));
            expect_bhs(header[0], PduOpcode::ScsiCommand as u8);
            assert_eq!(bhs_itt(&header[0].bytes[..BHS_LENGTH]), 0x1111_2222);
            return Hook::Close;
        }
        Hook::Continue
    });
}

#[test]
fn read_header_crc32c_data_out_consumes_pad_then_next_pdu() {
    let (local, mut peer) = socket_pair();
    let dsl = 1usize;
    let mut wire = with_header_digest(data_out_bhs(dsl));
    wire.extend_from_slice(&padded_data_out(dsl, 0xAB));
    wire.extend_from_slice(&with_header_digest(scsi_command_bhs()));
    peer.write_all(&wire).unwrap();
    let header_len = bhs_buffer_len(Digest::Crc32c);
    drive(Digest::Crc32c, Digest::None, 64, local, peer, |ctx| {
        let header = reads(ctx.seen);
        if header.len() == 2 {
            assert_eq!(header[0].transferred, header_len);
            expect_bhs(header[0], PduOpcode::ScsiDataOut as u8);
            assert_eq!(header[1].transferred, data_segment_padded_len(dsl));
            assert_eq!(header[1].bytes[0], 0xAB);
            assert!(!receive_armed(ctx.state));
            return Hook::Close;
        }
        Hook::Continue
    });
}

#[test]
fn read_data_crc32c_data_out_with_pad() {
    let (local, mut peer) = socket_pair();
    let dsl = 1usize;
    let padded = padded_data_out(dsl, 0xAB);
    let mut wire = data_out_bhs(dsl).to_vec();
    wire.extend_from_slice(&padded);
    wire.extend_from_slice(&digest_trailer(&padded));
    peer.write_all(&wire).unwrap();
    let data_len = data_segment_padded_len(dsl) + 4;
    drive(Digest::None, Digest::Crc32c, 64, local, peer, |ctx| {
        let header = reads(ctx.seen);
        if header.len() == 2 {
            expect_bhs(header[0], PduOpcode::ScsiDataOut as u8);
            assert_eq!(header[1].transferred, data_len);
            assert_eq!(header[1].bytes[0], 0xAB);
            assert!(!receive_armed(ctx.state));
            return Hook::Close;
        }
        Hook::Continue
    });
}

#[test]
fn read_both_crc32c() {
    let (local, mut peer) = socket_pair();
    let dsl = 1usize;
    let padded = padded_data_out(dsl, 0xAB);
    let mut wire = with_header_digest(data_out_bhs(dsl));
    wire.extend_from_slice(&padded);
    wire.extend_from_slice(&digest_trailer(&padded));
    peer.write_all(&wire).unwrap();
    drive(Digest::Crc32c, Digest::Crc32c, 64, local, peer, |ctx| {
        let header = reads(ctx.seen);
        if header.len() == 2 {
            expect_bhs(header[0], PduOpcode::ScsiDataOut as u8);
            assert_eq!(header[1].bytes[0], 0xAB);
            assert!(!receive_armed(ctx.state));
            return Hook::Close;
        }
        Hook::Continue
    });
}

#[test]
fn bad_header_digest_closes_the_connection() {
    take_close_lines();
    let (local, mut peer) = socket_pair();
    let mut wire = scsi_command_bhs().to_vec();
    wire.extend_from_slice(&[0xff, 0xff, 0xff, 0xff]);
    peer.write_all(&wire).unwrap();
    drive(Digest::Crc32c, Digest::None, 64, local, peer, |ctx| {
        let closing = ctx.state.connections[0]
            .as_ref()
            .is_none_or(|connection| connection.closing);
        if reads(ctx.seen).len() == 1 && closing {
            assert!(!receive_armed(ctx.state));
            return Hook::Close;
        }
        Hook::Continue
    });
    assert_eq!(
        the_close(),
        (
            CloseLevel::Warn,
            "Header-Digest does not match the header".to_owned()
        )
    );
}

/// Send `wire` on a Connection with a MaxRecvDataSegmentLength of 64, and
/// return the close it caused.
fn header_close(wire: &[u8]) -> (CloseLevel, String) {
    take_close_lines();
    let (local, mut peer) = socket_pair();
    peer.write_all(wire).unwrap();
    drive(Digest::None, Digest::None, 64, local, peer, |ctx| {
        let closing = ctx.state.connections[0]
            .as_ref()
            .is_none_or(|connection| connection.closing);
        if closing { Hook::Close } else { Hook::Continue }
    });
    the_close()
}

#[test]
fn a_data_segment_over_the_limit_closes_with_both_sizes() {
    let mut bhs = scsi_command_bhs();
    set_dsl(&mut bhs, 65);
    assert_eq!(
        header_close(&bhs),
        (
            CloseLevel::Warn,
            "ending the session: data segment of 65 bytes exceeds MaxRecvDataSegmentLength 64"
                .to_owned()
        )
    );
}

/// A PDU whose opcode is not served is rejected, unless its data segment is
/// over the limit, which ends the Session as for any PDU (ADR-0151).
#[test]
fn an_unserved_opcode_over_the_limit_ends_the_session() {
    let mut bhs = scsi_command_bhs();
    bhs[0] = 0x10;
    set_dsl(&mut bhs, 65);
    assert_eq!(
        header_close(&bhs),
        (
            CloseLevel::Warn,
            "ending the session: data segment of 65 bytes exceeds MaxRecvDataSegmentLength 64"
                .to_owned()
        )
    );
}

/// A PDU of `flags_and_opcode` with `data` as its data segment, padded and
/// with no digest. Byte 40 carries a mark, so a Reject is seen to carry the
/// header as sent.
fn unserved_pdu(flags_and_opcode: u8, data: &[u8]) -> Vec<u8> {
    let mut bhs = [0u8; BHS_LENGTH];
    bhs[0] = flags_and_opcode;
    bhs[1] = 0x80;
    write_u32_be(&mut bhs[16..20], 0x5555_6666);
    bhs[40] = 0xAB;
    set_dsl(&mut bhs, data.len());
    let mut wire = bhs.to_vec();
    wire.extend_from_slice(data);
    wire.resize(BHS_LENGTH + data_segment_padded_len(data.len()), 0);
    wire
}

/// What the Target did with a PDU [`send_unserved`] sent.
struct UnservedOutcome {
    /// The PDUs the Target sent.
    pdus: Vec<Vec<u8>>,
    /// The closes it logged.
    closes: Vec<(CloseLevel, String)>,
    /// The causes of the Rejects it logged.
    causes: Vec<String>,
}

/// Send `pdu` on a Connection with Data-Digest on, its digest good or not,
/// then a NOP-Out ping.
fn send_unserved(pdu: Vec<u8>, good: bool) -> UnservedOutcome {
    take_close_lines();
    super::REJECT_LINES.with_borrow_mut(std::mem::take);
    let (local, mut peer) = nonblocking_pair();
    let wire = if bhs_data_segment_length(&pdu[..BHS_LENGTH]) == 0 {
        pdu
    } else {
        seal(pdu, good)
    };
    peer.write_all(&wire).unwrap();
    peer.write_all(&seal(nop_out_with_data(0x3333_4444, &[0xCD; 8]), true))
        .unwrap();
    let mut got = Vec::new();
    drive(Digest::None, Digest::Crc32c, 64, local, peer, |ctx| {
        drain(ctx.peer, &mut got);
        let closing = ctx.state.connections[0]
            .as_ref()
            .is_none_or(|connection| connection.closing);
        let answered = digested_pdus(&got)
            .iter()
            .any(|pdu| opcode_is(pdu, PduOpcode::NopIn));
        if closing || answered {
            Hook::Close
        } else {
            Hook::Continue
        }
    });
    UnservedOutcome {
        pdus: digested_pdus(&got),
        closes: take_close_lines(),
        causes: super::REJECT_LINES.with_borrow_mut(std::mem::take),
    }
}

/// A PDU whose opcode a Normal Session does not serve gets a Reject that
/// carries its header, with Command not supported when another target may
/// serve it and Protocol Error when no target may take it. Its data segment
/// is read and dropped, the Connection goes on, and the next PDU frames
/// (ADR-0151).
#[test]
fn an_unserved_opcode_is_rejected_and_the_connection_stays() {
    let cases = [
        (
            0x10,
            &[][..],
            0x05,
            "opcode 0x10 (SNACK Request) not supported",
        ),
        (
            0x1c,
            &[0x11; 5][..],
            0x05,
            "opcode 0x1c (vendor-specific) not supported",
        ),
        (0x07, &[][..], 0x05, "opcode 0x07 (reserved) not supported"),
        (
            0x21,
            &[][..],
            0x04,
            "opcode 0x21 (SCSI Response) is a target opcode",
        ),
        (
            0x43,
            &[0x22; 8][..],
            0x04,
            "opcode 0x03 (Login Request) in Full Feature Phase",
        ),
    ];
    for (flags_and_opcode, data, reason, cause) in cases {
        let pdu = unserved_pdu(flags_and_opcode, data);
        let header = pdu[..BHS_LENGTH].to_vec();
        let UnservedOutcome {
            pdus,
            closes,
            causes,
        } = send_unserved(pdu, true);
        assert!(closes.is_empty(), "{cause}: {closes:?}");
        assert_eq!(causes, [cause]);
        assert_eq!(pdus.len(), 2, "{cause}");
        let reject = &pdus[0];
        assert!(opcode_is(reject, PduOpcode::Reject), "{cause}");
        assert_eq!(reject[2], reason, "{cause}");
        assert_eq!(&reject[BHS_LENGTH..BHS_LENGTH * 2], &header[..], "{cause}");
        assert_eq!(read_be_u32(&reject[24..28]), 0, "{cause}: StatSN");
        assert_eq!(read_be_u32(&reject[28..32]), 0, "{cause}: no CmdSN taken");
        let answer = &pdus[1];
        assert!(opcode_is(answer, PduOpcode::NopIn), "{cause}");
        assert_eq!(read_be_u32(&answer[16..20]), 0x3333_4444, "{cause}");
        assert_eq!(
            read_be_u32(&answer[24..28]),
            1,
            "{cause}: Reject advances StatSN"
        );
    }
}

/// A Data-Digest failure answers any PDU with a Data-Digest Reject first, one
/// whose opcode is not served too (RFC 7143 7.8).
#[test]
fn an_unserved_opcode_with_a_bad_data_digest_gets_a_data_digest_reject() {
    let UnservedOutcome {
        pdus,
        closes,
        causes,
    } = send_unserved(unserved_pdu(0x1c, &[0x11; 5]), false);
    assert!(closes.is_empty(), "{closes:?}");
    assert!(causes.is_empty(), "{causes:?}");
    assert!(opcode_is(&pdus[0], PduOpcode::Reject));
    assert_eq!(pdus[0][2], 0x02);
    assert!(opcode_is(&pdus[1], PduOpcode::NopIn));
}

/// A rejected SNACK Request acknowledges the status its ExpStatSN names, as
/// every initiator PDU does. Another unserved opcode has no layout to read
/// it from (ADR-0151).
#[test]
fn only_a_rejected_snack_carries_exp_stat_sn() {
    for (opcode, taken) in [(0x10, 1), (0x1c, 0)] {
        let (local, mut peer) = nonblocking_pair();
        peer.write_all(&seal(nop_out_with_data(0x3333_4444, &[0xCD; 8]), true))
            .unwrap();
        let mut got = Vec::new();
        let mut sent = false;
        let mut exp_stat_sn = None;
        drive(Digest::None, Digest::Crc32c, 64, local, peer, |ctx| {
            drain(ctx.peer, &mut got);
            let pdus = digested_pdus(&got);
            if !sent && pdus.iter().any(|pdu| opcode_is(pdu, PduOpcode::NopIn)) {
                // The NOP-In took StatSN 0, which this acknowledges.
                let mut pdu = unserved_pdu(opcode, &[]);
                write_u32_be(&mut pdu[28..32], 1);
                ctx.peer.write_all(&pdu).unwrap();
                sent = true;
            }
            if pdus.iter().any(|pdu| opcode_is(pdu, PduOpcode::Reject)) {
                exp_stat_sn = ctx.state.connections[0]
                    .as_ref()
                    .map(|connection| connection.exp_stat_sn);
                return Hook::Close;
            }
            Hook::Continue
        });
        assert_eq!(exp_stat_sn, Some(taken), "{opcode:#x}");
    }
}

/// `header_fault` names a cause for each header `header_accepted` refuses,
/// the first in their order, and none for one it accepts.
#[test]
fn header_fault_names_what_header_accepted_refuses() {
    let good = scsi_command_bhs();
    let mut over = good;
    set_dsl(&mut over, 65);
    let mut spoiled = with_header_digest(over);
    spoiled[BHS_LENGTH] ^= 0xFF;
    let digested = bhs_buffer_len(Digest::Crc32c);
    let cases = [
        (good.to_vec(), Digest::None, None),
        (with_header_digest(good), Digest::Crc32c, None),
        (
            over.to_vec(),
            Digest::None,
            Some("data segment of 65 bytes exceeds MaxRecvDataSegmentLength 64"),
        ),
        (
            spoiled,
            Digest::Crc32c,
            Some("Header-Digest does not match the header"),
        ),
    ];
    for (bytes, digest, cause) in cases {
        let len = if digest == Digest::Crc32c {
            digested
        } else {
            BHS_LENGTH
        };
        let accepted = super::header_accepted(&bytes, digest, len, 64);
        let fault = super::header_fault(&bytes, digest, len, 64);
        assert_eq!(accepted, cause.is_none(), "{cause:?}");
        assert_eq!(
            super::unserved_header(&bytes, digest, len, 64),
            None,
            "{cause:?}"
        );
        match cause {
            Some(cause) => {
                assert_eq!(fault.level(), CloseLevel::Warn);
                assert_eq!(fault.to_string(), cause);
            }
            None => assert_eq!(fault.level(), CloseLevel::Error),
        }
    }
}

/// `unserved_header` takes the header `header_accepted` refuses only for its
/// opcode, and none that a digest or a length refuses too.
#[test]
fn unserved_header_takes_only_an_opcode_it_does_not_serve() {
    let mut snack = scsi_command_bhs();
    snack[0] = 0x10;
    let digested = bhs_buffer_len(Digest::Crc32c);
    assert!(!super::header_accepted(
        &snack,
        Digest::None,
        BHS_LENGTH,
        64
    ));
    assert_eq!(
        super::unserved_header(&snack, Digest::None, BHS_LENGTH, 64),
        Some(snack)
    );
    let sealed = with_header_digest(snack);
    assert_eq!(
        super::unserved_header(&sealed, Digest::Crc32c, digested, 64),
        Some(snack)
    );
    let mut spoiled = sealed;
    spoiled[BHS_LENGTH] ^= 0xFF;
    assert_eq!(
        super::unserved_header(&spoiled, Digest::Crc32c, digested, 64),
        None
    );
    let mut over = snack;
    set_dsl(&mut over, 65);
    assert_eq!(
        super::unserved_header(&over, Digest::None, BHS_LENGTH, 64),
        None
    );
    let mut with_ahs = snack;
    with_ahs[4] = 1;
    assert_eq!(
        super::unserved_header(&with_ahs, Digest::None, BHS_LENGTH, 64),
        None
    );
}

/// Append a Data-Digest to a PDU with a data segment, spoiled when not `good`.
fn seal(mut pdu: Vec<u8>, good: bool) -> Vec<u8> {
    let trailer = digest_trailer(&pdu[BHS_LENGTH..]);
    pdu.extend_from_slice(&if good { trailer } else { [0xFF; 4] });
    pdu
}

/// Split target output on a Connection with Data-Digest on.
fn digested_pdus(buf: &[u8]) -> Vec<Vec<u8>> {
    let mut pdus = Vec::new();
    let mut offset = 0;
    while offset + BHS_LENGTH <= buf.len() {
        let dsl = bhs_data_segment_length(&buf[offset..offset + BHS_LENGTH]);
        let body = if dsl == 0 {
            0
        } else {
            data_segment_padded_len(dsl) + 4
        };
        if offset + BHS_LENGTH + body > buf.len() {
            break;
        }
        pdus.push(buf[offset..offset + BHS_LENGTH + body].to_vec());
        offset += BHS_LENGTH + body;
    }
    pdus
}

fn opcode_is(pdu: &[u8], opcode: PduOpcode) -> bool {
    bhs_opcode(&pdu[..BHS_LENGTH]) == opcode as u8
}

fn nop_out_with_data(itt: u32, payload: &[u8]) -> Vec<u8> {
    let mut bhs = nop_out_ping();
    set_dsl(&mut bhs, payload.len());
    write_u32_be(&mut bhs[16..20], itt);
    let mut wire = bhs.to_vec();
    wire.extend_from_slice(payload);
    wire.resize(BHS_LENGTH + data_segment_padded_len(payload.len()), 0);
    wire
}

#[test]
fn bad_data_digest_on_a_nop_out_is_rejected_and_the_connection_stays() {
    let (local, mut peer) = nonblocking_pair();
    let bad = nop_out_with_data(0x1111_2222, &[0xAB; 8]);
    let bad_header = bad[..BHS_LENGTH].to_vec();
    peer.write_all(&seal(bad, false)).unwrap();
    let mut got = Vec::new();
    let mut retried = false;
    drive(Digest::None, Digest::Crc32c, 64, local, peer, |ctx| {
        drain(ctx.peer, &mut got);
        let pdus = digested_pdus(&got);
        if !retried && pdus.iter().any(|pdu| opcode_is(pdu, PduOpcode::Reject)) {
            let good = nop_out_with_data(0x3333_4444, &[0xCD; 8]);
            ctx.peer.write_all(&seal(good, true)).unwrap();
            retried = true;
        }
        if pdus.iter().any(|pdu| opcode_is(pdu, PduOpcode::NopIn)) {
            return Hook::Close;
        }
        Hook::Continue
    });

    let pdus = digested_pdus(&got);
    let reject = &pdus[0];
    assert!(opcode_is(reject, PduOpcode::Reject));
    assert_eq!(reject[2], 0x02);
    assert_eq!(read_be_u32(&reject[16..20]), 0xFFFF_FFFF);
    assert_eq!(&reject[BHS_LENGTH..BHS_LENGTH * 2], &bad_header[..]);
    assert_eq!(read_be_u32(&reject[24..28]), 0);
    let answer = &pdus[1];
    assert!(opcode_is(answer, PduOpcode::NopIn));
    assert_eq!(read_be_u32(&answer[16..20]), 0x3333_4444);
    assert_eq!(read_be_u32(&answer[24..28]), 1, "Reject advances StatSN");
}

/// Send WRITE (10) of two blocks in two Data-Outs and return the PDUs seen.
fn write_with_digests(first_good: bool, second_good: bool) -> (Vec<Vec<u8>>, Vec<u8>) {
    let (pdus, disk, _seen) = write_with_digests_seen(first_good, second_good);
    (pdus, disk)
}

/// [`write_with_digests`], with what the Target thread saw.
fn write_with_digests_seen(
    first_good: bool,
    second_good: bool,
) -> (Vec<Vec<u8>>, Vec<u8>, Vec<Snap>) {
    let (_dir, bind, path) = blank_disk();
    let (local, mut peer) = nonblocking_pair();
    peer.write_all(&write10(1, 2, 0, false)).unwrap();
    let mut got = Vec::new();
    let mut sent_first = false;
    let mut sent_second = false;
    let first = vec![0x5Au8; 512];
    let second = vec![0xA5u8; 512];
    let seen = drive_session(
        Digest::None,
        Digest::Crc32c,
        512,
        local,
        peer,
        0,
        0,
        Some(bind),
        |ctx| {
            drain(ctx.peer, &mut got);
            let pdus = digested_pdus(&got);
            let r2t = pdus
                .iter()
                .any(|pdu| opcode_is(pdu, PduOpcode::ReadyToTransfer));
            if r2t && !sent_first {
                let pdu = seal(data_out_pdu(0, 0, &first, false), first_good);
                ctx.peer.write_all(&pdu).unwrap();
                sent_first = true;
            }
            let rejected = pdus.iter().any(|pdu| opcode_is(pdu, PduOpcode::Reject));
            if sent_first && !sent_second && (first_good || rejected) {
                let pdu = seal(data_out_pdu(1, 512, &second, true), second_good);
                ctx.peer.write_all(&pdu).unwrap();
                sent_second = true;
            }
            if pdus
                .iter()
                .any(|pdu| opcode_is(pdu, PduOpcode::ScsiResponse))
            {
                Hook::Close
            } else {
                Hook::Continue
            }
        },
    );
    (digested_pdus(&got), std::fs::read(&path).unwrap(), seen)
}

/// A SCSI Command whose Immediate data fails its Data-Digest is rejected and
/// discarded, so its CmdSN is not used and the initiator sends it again
/// (RFC 7143 7.8, ADR-0012, ADR-0103).
#[test]
fn a_bad_data_digest_on_immediate_data_is_rejected_and_the_same_cmd_sn_works() {
    let data = vec![0x5Au8; 512];
    let (_dir, bind, path) = blank_disk();
    let (local, mut peer) = nonblocking_pair();
    let command = with_immediate(write10(1, 1, 0, false), &data);
    peer.write_all(&seal(command.clone(), false)).unwrap();
    let mut got = Vec::new();
    let mut retried = false;
    drive_session(
        Digest::None,
        Digest::Crc32c,
        512,
        local,
        peer,
        0,
        0,
        Some(bind),
        |ctx| {
            drain(ctx.peer, &mut got);
            let pdus = digested_pdus(&got);
            if !retried && pdus.iter().any(|pdu| opcode_is(pdu, PduOpcode::Reject)) {
                assert!(ctx.state.immediate.is_none(), "the data buffer went back");
                ctx.peer.write_all(&seal(command.clone(), true)).unwrap();
                retried = true;
            }
            if pdus
                .iter()
                .any(|pdu| opcode_is(pdu, PduOpcode::ScsiResponse))
            {
                Hook::Close
            } else {
                Hook::Continue
            }
        },
    );
    let pdus = digested_pdus(&got);
    let order: Vec<_> = pdus
        .iter()
        .map(|pdu| bhs_opcode(&pdu[..BHS_LENGTH]))
        .collect();
    assert_eq!(
        order,
        vec![PduOpcode::Reject as u8, PduOpcode::ScsiResponse as u8]
    );
    assert_eq!(pdus[0][2], 0x02, "Data-Digest error");
    assert_eq!(read_be_u32(&pdus[0][28..32]), 0, "CmdSN 0 was not received");
    assert_eq!(pdus[1][3], 0);
    assert_eq!(std::fs::read(&path).expect("image")[..512], data[..]);
}

fn assert_crc_check_condition(pdus: &[Vec<u8>]) {
    let status = pdus
        .iter()
        .find(|pdu| opcode_is(pdu, PduOpcode::ScsiResponse))
        .expect("SCSI Response");
    assert_eq!(status[3], STATUS_CHECK_CONDITION);
    let (key, asc) = sense_key_asc(&status[..status.len() - 4]);
    assert_eq!((key, asc), (0x0B, 0x47));
    let order: Vec<_> = pdus
        .iter()
        .filter(|pdu| !opcode_is(pdu, PduOpcode::ReadyToTransfer))
        .map(|pdu| bhs_opcode(&pdu[..BHS_LENGTH]))
        .collect();
    assert_eq!(
        order,
        vec![PduOpcode::Reject as u8, PduOpcode::ScsiResponse as u8]
    );
}

#[test]
fn bad_data_digest_on_the_first_data_out_fails_after_the_last() {
    let (pdus, disk) = write_with_digests(false, true);
    assert_crc_check_condition(&pdus);
    assert!(
        disk[..1024].iter().all(|byte| *byte == 0),
        "medium untouched"
    );
}

/// Two Data-Outs that fail their Data-Digest back to back each get a Reject,
/// the second behind the first, and the Connection stays (ADR-0012).
#[test]
fn a_second_bad_data_out_behind_a_reject_gets_its_own_reject() {
    take_close_lines();
    let (_dir, bind, path) = blank_disk();
    let (local, mut peer) = nonblocking_pair();
    peer.write_all(&write10(1, 2, 0, false)).unwrap();
    let mut got = Vec::new();
    let mut sent = false;
    drive_session(
        Digest::None,
        Digest::Crc32c,
        512,
        local,
        peer,
        0,
        0,
        Some(bind),
        |ctx| {
            drain(ctx.peer, &mut got);
            let pdus = digested_pdus(&got);
            let r2t = pdus
                .iter()
                .any(|pdu| opcode_is(pdu, PduOpcode::ReadyToTransfer));
            if r2t && !sent {
                let mut both = seal(data_out_pdu(0, 0, &[0x5A; 512], false), false);
                both.extend(seal(data_out_pdu(1, 512, &[0xA5; 512], true), false));
                ctx.peer.write_all(&both).unwrap();
                sent = true;
            }
            if pdus
                .iter()
                .any(|pdu| opcode_is(pdu, PduOpcode::ScsiResponse))
            {
                Hook::Close
            } else {
                Hook::Continue
            }
        },
    );
    let pdus = digested_pdus(&got);
    let order: Vec<_> = pdus
        .iter()
        .filter(|pdu| !opcode_is(pdu, PduOpcode::ReadyToTransfer))
        .map(|pdu| bhs_opcode(&pdu[..BHS_LENGTH]))
        .collect();
    assert_eq!(
        order,
        [
            PduOpcode::Reject as u8,
            PduOpcode::Reject as u8,
            PduOpcode::ScsiResponse as u8
        ]
    );
    assert!(take_close_lines().is_empty(), "the Connection stays");
    assert!(
        std::fs::read(&path).unwrap()[..1024]
            .iter()
            .all(|byte| *byte == 0),
        "medium untouched"
    );
}

#[test]
fn bad_data_digest_on_the_last_data_out_fails_the_task() {
    let (pdus, disk) = write_with_digests(true, false);
    assert_crc_check_condition(&pdus);
    assert!(
        disk[..1024].iter().all(|byte| *byte == 0),
        "medium untouched"
    );
}

/// A Data-Out with a Data-Digest is copied once, from the Receive buffer into
/// the medium buffer, where its CRC32C trailer follows the bytes until the
/// next Data-Out overwrites it (ADR-0136).
#[test]
fn a_data_out_with_a_data_digest_is_copied_into_the_medium_buffer() {
    let (_pdus, disk, seen) = write_with_digests_seen(true, true);
    assert_eq!(disk[..512], [0x5A; 512]);
    let (copies, _allocs) = command_counts(&seen);
    assert_eq!(copies, 2, "one copy per Data-Out");
}

#[test]
fn good_data_digests_complete_the_write() {
    let (pdus, disk) = write_with_digests(true, true);
    let status = pdus
        .iter()
        .find(|pdu| opcode_is(pdu, PduOpcode::ScsiResponse))
        .expect("SCSI Response");
    assert_eq!(status[3], 0);
    assert_eq!(disk[..512], [0x5A; 512]);
    assert_eq!(disk[512..1024], [0xA5; 512]);
}

#[test]
fn read_data_crc32c_zero_dsl_has_no_trailer() {
    let (local, mut peer) = socket_pair();
    peer.write_all(&scsi_command_bhs()).unwrap();
    drive(Digest::None, Digest::Crc32c, 64, local, peer, |ctx| {
        let header = reads(ctx.seen);
        if header.len() == 1 && header[0].transferred == BHS_LENGTH {
            assert!(receive_armed(ctx.state));
            expect_bhs(header[0], PduOpcode::ScsiCommand as u8);
            return Hook::Close;
        }
        Hook::Continue
    });
}

#[test]
fn read_both_crc32c_zero_dsl_has_no_trailer() {
    let (local, mut peer) = socket_pair();
    peer.write_all(&with_header_digest(scsi_command_bhs()))
        .unwrap();
    let header_len = bhs_buffer_len(Digest::Crc32c);
    drive(Digest::Crc32c, Digest::Crc32c, 64, local, peer, |ctx| {
        let header = reads(ctx.seen);
        if header.len() == 1 && header[0].transferred == header_len {
            assert!(receive_armed(ctx.state));
            expect_bhs(header[0], PduOpcode::ScsiCommand as u8);
            return Hook::Close;
        }
        Hook::Continue
    });
}

#[test]
fn short_header_read_resumes_in_the_same_buffer_under_a_new_token() {
    let (reader, mut writer) = std::io::pipe().expect("pipe");
    set_nonblocking(&reader);
    let bhs = scsi_command_bhs();
    writer.write_all(&bhs[..3]).unwrap();
    // Safety: `reader` is the open read end this test uniquely owns.
    let local = unsafe { OwnedFd::from_raw_fd(reader.into_raw_fd()) };
    let mut rest_written = false;
    let seen = drive(Digest::None, Digest::None, 64, local, writer, |ctx| {
        let header = reads(ctx.seen);
        if header.len() == 1 && !rest_written {
            assert!(header[0].transferred < BHS_LENGTH);
            assert!(header[0].transferred > 0);
            ctx.peer.write_all(&bhs[header[0].transferred..]).unwrap();
            rest_written = true;
            return Hook::Continue;
        }
        if header.len() >= 2 {
            assert_ne!(header[0].token, header[1].token);
            assert_ne!(header[1].token, 0);
            assert_eq!(header[0].buffer_index, header[1].buffer_index);
            assert_eq!(&header[1].bytes[..BHS_LENGTH], &bhs);
            assert!(receive_armed(ctx.state));
            return Hook::Close;
        }
        Hook::Continue
    });
    assert!(seen.len() >= 2);
}

/// A Data-In with data goes on the socket as one send of its header and its
/// data segment (ADR-0105).
#[test]
fn a_data_in_goes_with_its_header_in_one_send() {
    let image: Vec<u8> = (0..4096u32).map(|at| (at * 7 % 251) as u8).collect();
    let (_dir, bind) = raw_with_pattern(&image);
    let (local, mut peer) = nonblocking_pair();
    peer.write_all(&read10(1, 8, 0)).unwrap();
    let mut got = Vec::new();
    let seen = drive_session(
        Digest::None,
        Digest::None,
        8192,
        local,
        peer,
        0,
        0,
        Some(bind),
        |ctx| {
            drain(ctx.peer, &mut got);
            if status_pdus(&got).len() == 1 {
                Hook::Close
            } else {
                Hook::Continue
            }
        },
    );
    assert_eq!(data_in_payload(&got), image);
    let sent = writes(&seen);
    assert_eq!(sent.len(), 1);
    assert!(sent[0].joined);
    assert_eq!(sent[0].transferred, BHS_LENGTH + image.len());
}

/// A direct send that stops in the data goes on through the ring with the
/// rest of the data, from the IoBuf (ADR-0152, ADR-0087).
#[test]
fn a_send_short_in_the_data_goes_on_with_the_rest_of_the_data() {
    let image: Vec<u8> = (0..8192u32).map(|at| (at * 13 % 251) as u8).collect();
    let (_dir, bind) = raw_with_pattern(&image);
    let (local, mut peer) = nonblocking_pair();
    set_sndbuf(&local, 1024);
    peer.write_all(&read10(1, 16, 0)).unwrap();
    let mut got = Vec::new();
    let seen = drive_session(
        Digest::None,
        Digest::None,
        8192,
        local,
        peer,
        0,
        0,
        Some(bind),
        |ctx| {
            drain(ctx.peer, &mut got);
            if status_pdus(&got).len() == 1 {
                Hook::Close
            } else {
                Hook::Continue
            }
        },
    );
    assert_eq!(data_in_payload(&got), image);
    let sent = writes(&seen);
    assert!(sent.len() >= 2);
    assert!(sent[0].joined);
    assert!(sent[0].transferred > BHS_LENGTH);
    assert!(sent[1..].iter().all(|snap| !snap.joined));
    assert_ne!(sent[0].token, sent[1].token);
    let total: usize = sent.iter().map(|snap| snap.transferred).sum();
    assert_eq!(total, BHS_LENGTH + image.len());
    assert_eq!(command_counts_at(&seen, 0).0, 0, "sent from the IoBuf");
}

/// The free buffers of the header, data and medium regions.
fn free_send_buffers(ctx: &HookCtx<'_, UnixStream>) -> [usize; 3] {
    let connection = ctx.state.connections[0].as_ref().expect("connection");
    let medium = ctx.state.buffered_ios.iter().flatten().next();
    let medium = medium.expect("bound").io.region();
    [connection.header_region, connection.data_region, medium]
        .map(|region| ctx.ring.free_buffers(region).expect("region"))
}

/// Put a PDU on the socket whose BHS is all `fill`, with `data` as its data
/// segment: from a medium buffer, or copied into a data-segment buffer.
fn put_pdu(ctx: &mut HookCtx<'_, UnixStream>, fill: u8, data: &[u8], from_medium: bool) {
    let mut header = ctx.state.checkout_header(ctx.ring, 0).expect("header");
    let header_len = seal_header(&mut header, &[fill; BHS_LENGTH], Digest::None).expect("seal");
    let data = if data.is_empty() {
        None
    } else if from_medium {
        let medium = ctx.state.buffered_ios.iter().flatten().next();
        let region = medium.expect("bound").io.region();
        let mut buffer = ctx.ring.checkout(region).expect("medium buffer");
        let start = 512;
        buffer.as_mut_slice()[start..start + data.len()].copy_from_slice(data);
        Some(Segment {
            buffer,
            start,
            len: data.len(),
        })
    } else {
        let mut buffer = ctx
            .state
            .checkout_data(ctx.ring, 0, PduDirection::Transmit)
            .expect("data");
        let len = seal_data(&mut buffer, data, Digest::None).expect("seal");
        Some(Segment {
            buffer,
            start: 0,
            len,
        })
    };
    ctx.state
        .put_on_socket(ctx.ring, 0, (header, header_len), data);
}

/// Wherever a send stops in a batch, in a header, in a data segment or
/// between two PDUs, exactly the rest follows it, and every buffer goes back
/// to its region (ADR-0152).
#[test]
fn a_batch_cut_short_anywhere_goes_on_from_there() {
    let medium: Vec<u8> = (0..64u8).collect();
    let copied: Vec<u8> = (100..132u8).collect();
    let mut wire = vec![1u8; BHS_LENGTH];
    wire.extend_from_slice(&[2u8; BHS_LENGTH]);
    wire.extend_from_slice(&medium);
    wire.extend_from_slice(&[3u8; BHS_LENGTH]);
    wire.extend_from_slice(&copied);
    let (_dir, bind) = raw_with_pattern(&[0u8; 4096]);
    let (local, peer) = nonblocking_pair();
    let mut cut = 1;
    let mut waiting = false;
    let mut free_before = None;
    let mut got = Vec::new();
    // Three PDUs need as many header buffers, and one is left for a reply.
    drive_window(3, 8192, local, peer, Some(bind), |ctx| {
        drain(ctx.peer, &mut got);
        if waiting {
            let connection = ctx.state.connections[0].as_ref().expect("connection");
            if connection.rest_on_ring {
                assert!(!connection.socket_free());
                return Hook::Continue;
            }
            assert_eq!(got, wire[cut..], "cut after {cut} bytes");
            assert_eq!(Some(free_send_buffers(ctx)), free_before, "cut {cut}");
            assert!(connection.all_sent() && connection.socket_free());
            got.clear();
            cut += 1;
            if cut == wire.len() {
                return Hook::Close;
            }
        }
        free_before = Some(free_send_buffers(ctx));
        put_pdu(ctx, 1, &[], false);
        put_pdu(ctx, 2, &medium, true);
        put_pdu(ctx, 3, &copied, false);
        ctx.state.batched.clear();
        ctx.state.pretend_sent(ctx.ring, 0, cut);
        waiting = true;
        Hook::Continue
    });
    assert_eq!(cut, wire.len());
}

/// Statuses that are ready together share one send, in the order of their
/// StatSN (ADR-0091, ADR-0152).
#[test]
fn statuses_ready_together_go_in_one_send_in_stat_sn_order() {
    let (_dir, bind, _path) = blank_disk();
    let (local, mut peer) = nonblocking_pair();
    let commands: Vec<u8> = (0..4u32)
        .flat_map(|at| with_itt(test_unit_ready(1, at), 0x10 + at))
        .collect();
    peer.write_all(&commands).unwrap();
    let mut got = Vec::new();
    let seen = drive_window(4, 4096, local, peer, Some(bind), |ctx| {
        drain(ctx.peer, &mut got);
        if status_pdus(&got).len() == 4 {
            Hook::Close
        } else {
            Hook::Continue
        }
    });
    assert_eq!(
        statuses_by_tag(&got),
        [(0x10, 0, 0), (0x11, 1, 0), (0x12, 2, 0), (0x13, 3, 0)]
    );
    let sent = writes(&seen);
    assert_eq!(sent.len(), 4);
    assert!(sent.iter().all(|snap| snap.token == sent[0].token));
}

/// A batch takes 16 PDUs, or as many as there are header buffers, or 64 KiB,
/// and one that holds a data-segment buffer takes no more (ADR-0152).
#[test]
fn a_batch_is_full_at_its_bounds() {
    let (_dir, bind) = raw_with_pattern(&vec![0u8; 128 * 1024]);
    let (local, peer) = nonblocking_pair();
    let mut got = Vec::new();
    let mut step = 0;
    drive_window(32, 8192, local, peer, Some(bind), |ctx| {
        drain(ctx.peer, &mut got);
        let free = |ctx: &HookCtx<'_, UnixStream>| {
            ctx.state.connections[0].as_ref().unwrap().socket_free()
        };
        assert!(free(ctx), "sent between two steps");
        step += 1;
        match step {
            1 => {
                for _ in 1..MAX_BATCH_PDUS {
                    put_pdu(ctx, 1, &[], false);
                    assert!(free(ctx));
                }
                put_pdu(ctx, 1, &[], false);
            }
            2 => {
                assert_eq!(got.len(), MAX_BATCH_PDUS * BHS_LENGTH);
                let half = vec![7u8; FULL_BATCH_BYTES / 2];
                put_pdu(ctx, 2, &half, true);
                assert!(free(ctx));
                put_pdu(ctx, 2, &half, true);
            }
            3 => put_pdu(ctx, 3, &[9; 4], false),
            _ => return Hook::Close,
        }
        assert!(!free(ctx), "full at step {step}");
        Hook::Continue
    });
    let (local, peer) = nonblocking_pair();
    let mut first = true;
    drive(Digest::None, Digest::None, 8192, local, peer, |ctx| {
        if !std::mem::take(&mut first) {
            return Hook::Close;
        }
        // One task slot, so two header buffers.
        put_pdu(ctx, 1, &[], false);
        assert!(ctx.state.connections[0].as_ref().unwrap().socket_free());
        put_pdu(ctx, 1, &[], false);
        assert!(!ctx.state.connections[0].as_ref().unwrap().socket_free());
        Hook::Continue
    });
}

/// A READ of one PDU shares its batch with the first PDU of a longer one. Each
/// IoBuf goes back to where it came from, not to the run that goes on.
#[test]
fn a_read_ahead_of_a_longer_one_in_a_batch_keeps_its_own_iobuf() {
    let image: Vec<u8> = (0..8192u32).map(|at| (at * 17 % 251) as u8).collect();
    let (_dir, bind) = raw_with_pattern(&image);
    let (local, peer) = nonblocking_pair();
    let mut got = Vec::new();
    let mut started = false;
    let mut free_before = None;
    let mut free_after = None;
    drive_window(2, 1024, local, peer, Some(bind), |ctx| {
        drain(ctx.peer, &mut got);
        if !started {
            started = true;
            free_before = Some(free_send_buffers(ctx));
            let region = {
                let medium = ctx.state.buffered_ios.iter().flatten().next();
                medium.expect("bound").io.region()
            };
            for (itt, len) in [(0x10, 1024), (0x20, 4096)] {
                let mut buffer = ctx.ring.checkout(region).expect("medium buffer");
                buffer.as_mut_slice()[..len].copy_from_slice(&image[..len]);
                let admitted = Admitted {
                    task_index: 0,
                    itt,
                    lun: [0, 1, 0, 0, 0, 0, 0, 0],
                    edtl: len as u32,
                };
                ctx.state.begin_in_flight(0);
                ctx.state.emit_read(
                    ctx.ring,
                    0,
                    admitted,
                    good_response(riscsi_iscsi::Residual::Exact),
                    (riscsi_blockdev::IoBuf::from_buffer(buffer), len),
                );
            }
            return Hook::Continue;
        }
        if status_pdus(&got).len() < 2 {
            return Hook::Continue;
        }
        free_after = Some(free_send_buffers(ctx));
        Hook::Close
    });
    let mut expected = image[..1024].to_vec();
    expected.extend_from_slice(&image[..4096]);
    assert_eq!(data_in_payload(&got), expected);
    assert_eq!(free_after, free_before, "every buffer went back");
}

/// An initiator that reads slowly fills the socket buffer. What is numbered
/// waits on the ring, what is not waits in the Transmit queue, and nothing is
/// lost or out of order (ADR-0152).
#[test]
fn a_slow_reader_gets_every_read_whole_and_in_order() {
    const READS: u32 = 8;
    let image: Vec<u8> = (0..8 * 1024u32).map(|at| (at * 7 % 253) as u8).collect();
    let (_dir, bind) = raw_with_pattern(&image);
    let (local, mut peer) = nonblocking_pair();
    set_sndbuf(&local, 4096);
    let commands: Vec<u8> = (0..READS)
        .flat_map(|at| read10_tagged(16, at, 0x100 + at))
        .collect();
    peer.write_all(&commands).unwrap();
    let mut got = Vec::new();
    let mut on_ring = 0;
    let mut queued = false;
    drive_window(READS, 8 * 1024, local, peer, Some(bind), |ctx| {
        let connection = ctx.state.connections[0].as_ref().expect("connection");
        on_ring += usize::from(connection.rest_on_ring);
        queued |= connection.rest_on_ring && !connection.outgoing.is_empty();
        // Between two turns only, so each send finds what the socket holds.
        drain(ctx.peer, &mut got);
        if status_pdus(&got).len() == READS as usize {
            return Hook::Close;
        }
        Hook::Continue
    });
    assert!(on_ring > 0 && queued, "the socket was never full");
    let stat_sns: Vec<u32> = statuses_by_tag(&got).iter().map(|one| one.1).collect();
    assert_eq!(stat_sns, (0..READS).collect::<Vec<_>>());
    let payload = data_in_payload(&got);
    assert_eq!(payload.len(), image.len() * READS as usize);
    assert!(payload.chunks(image.len()).all(|chunk| chunk == image));
}

/// A PDU that is numbered when its Connection closes still goes out, as far
/// as the socket takes it, and its buffers go back (ADR-0152).
#[test]
fn a_connection_that_closes_sends_what_it_has_numbered() {
    let (_dir, bind) = raw_with_pattern(&[0u8; 4096]);
    let (local, mut peer) = nonblocking_pair();
    let reader = peer.try_clone().expect("clone");
    peer.write_all(&test_unit_ready(1, 0)).unwrap();
    let mut closed = false;
    drive_window(2, 4096, local, reader, Some(bind), |ctx| {
        let connection = ctx.state.connections[0].as_ref().expect("connection");
        if connection.batch.is_empty() {
            return Hook::Continue;
        }
        closed = true;
        Hook::Close
    });
    assert!(closed, "closed with a status in the batch");
    let mut got = Vec::new();
    drain(&mut peer, &mut got);
    assert_eq!(status_pdus(&got).len(), 1);
}

/// A direct send that fails closes the Connection with the cause a send of
/// the ring's had, and its buffers go back (ADR-0152).
#[test]
fn a_failed_direct_send_closes_the_connection() {
    take_close_lines();
    let (_dir, bind, _path) = blank_disk();
    let (local, mut peer) = nonblocking_pair();
    peer.write_all(&test_unit_ready(1, 0)).unwrap();
    SOCKET_MAY_FAIL.set(true);
    let mut gone = false;
    drive_session(
        Digest::None,
        Digest::None,
        4096,
        local,
        Some(peer),
        0,
        0,
        Some(bind),
        |ctx| {
            let connection = ctx.state.connections[0].as_ref();
            if !gone && connection.is_some_and(|connection| !connection.batch.is_empty()) {
                *ctx.peer = None;
                gone = true;
            }
            if gone && closing(ctx.state) {
                Hook::Close
            } else {
                Hook::Continue
            }
        },
    );
    SOCKET_MAY_FAIL.set(false);
    assert!(gone, "a status was in the batch");
    let (_level, line) = the_close();
    assert!(line.starts_with("send failed: "), "{line}");
}

/// The turn sends a full batch itself, and goes on with the run it was full
/// for and what follows a status (ADR-0152).
#[test]
fn a_turn_sends_its_full_batch_and_goes_on_with_the_run() {
    let image: Vec<u8> = (0..4096u32).map(|at| (at * 11 % 251) as u8).collect();
    let (_dir, bind) = raw_with_pattern(&image);
    let (local, mut peer) = nonblocking_pair();
    peer.write_all(&read10(1, 8, 0)).unwrap();
    let mut got = Vec::new();
    let mut in_turn = 0;
    drive_session(
        Digest::None,
        Digest::None,
        1024,
        local,
        peer,
        0,
        0,
        Some(bind),
        |ctx| {
            drain(ctx.peer, &mut got);
            if mid_pdu(ctx.state) {
                let before = got.len();
                ctx.state.send_full_batch(ctx.ring, 0);
                drain(ctx.peer, &mut got);
                assert_eq!(got.len(), before + BHS_LENGTH + 1024);
                in_turn += 1;
            }
            if status_pdus(&got).len() == 1 {
                Hook::Close
            } else {
                Hook::Continue
            }
        },
    );
    assert!(in_turn > 0);
    assert_eq!(data_in_payload(&got), image);
}

/// A READ of several Data-In PDUs sends each from the IoBuf, in one send
/// with its header, and copies none of its bytes (ADR-0087).
#[test]
fn a_read_of_several_data_in_pdus_goes_from_the_iobuf_without_a_copy() {
    let image: Vec<u8> = (0..4096u32).map(|at| (at * 11 % 251) as u8).collect();
    let (_dir, bind) = raw_with_pattern(&image);
    let (local, mut peer) = nonblocking_pair();
    peer.write_all(&read10(1, 8, 0)).unwrap();
    let mut got = Vec::new();
    let seen = drive_session(
        Digest::None,
        Digest::None,
        1024,
        local,
        peer,
        0,
        0,
        Some(bind),
        |ctx| {
            drain(ctx.peer, &mut got);
            if status_pdus(&got).len() == 1 {
                Hook::Close
            } else {
                Hook::Continue
            }
        },
    );
    assert_eq!(data_in_payload(&got), image);
    let sent = writes(&seen);
    assert_eq!(sent.len(), 4);
    assert!(
        sent.iter()
            .all(|snap| snap.joined && snap.transferred == BHS_LENGTH + 1024)
    );
    assert_eq!(command_counts_at(&seen, 0).0, 0, "no payload copy");
}

/// An initiator that declares a larger MaxRecvDataSegmentLength than the
/// Target's gets a READ in Data-In PDUs that large: each side's limit bounds
/// only what it receives (RFC 7143 13.12, ADR-0042).
#[test]
fn a_read_goes_in_data_in_pdus_as_large_as_the_initiator_declared() {
    let image: Vec<u8> = (0..8192u32).map(|at| (at * 17 % 251) as u8).collect();
    let (_dir, bind) = raw_with_pattern(&image);
    let (local, mut peer) = nonblocking_pair();
    peer.write_all(&text_request(
        0x80,
        TEXT_ITT,
        NO_TTT,
        0,
        b"MaxRecvDataSegmentLength=8192\0",
    ))
    .unwrap();
    let mut got = Vec::new();
    let mut asked = false;
    drive_session(
        Digest::None,
        Digest::None,
        1024,
        local,
        peer,
        0,
        0,
        Some(bind),
        |ctx| {
            drain(ctx.peer, &mut got);
            if !asked && text_replies(&got).len() == 1 {
                ctx.peer.write_all(&read10(1, 16, 1)).unwrap();
                asked = true;
            }
            if status_pdus(&got).len() == 1 {
                Hook::Close
            } else {
                Hook::Continue
            }
        },
    );
    assert_eq!(data_in_payload(&got), image);
    let mut lengths = Vec::new();
    each_pdu(&got, |pdu| {
        if pdu[0] == PduOpcode::ScsiDataIn as u8 {
            lengths.push(bhs_data_segment_length(&pdu[..BHS_LENGTH]));
        }
    });
    assert_eq!(lengths, [8192]);
}

/// The data segments of the Data-In PDUs in `buf`, a stream whose data
/// segments each carry a CRC32C data digest, which is checked.
fn digested_data_ins(buf: &[u8]) -> Vec<Vec<u8>> {
    let mut segments = Vec::new();
    let mut offset = 0;
    while offset + BHS_LENGTH <= buf.len() {
        let bhs = &buf[offset..offset + BHS_LENGTH];
        let dsl = bhs_data_segment_length(bhs);
        let padded = data_segment_padded_len(dsl);
        let extra = if dsl == 0 { 0 } else { padded + 4 };
        if offset + BHS_LENGTH + extra > buf.len() {
            break;
        }
        if dsl > 0 && bhs[0] == PduOpcode::ScsiDataIn as u8 {
            let start = offset + BHS_LENGTH;
            let segment = &buf[start..start + padded];
            assert_eq!(
                &buf[start + padded..start + padded + 4],
                &digest_trailer(segment)[..],
                "data digest"
            );
            segments.push(segment[..dsl].to_vec());
        }
        offset += BHS_LENGTH + extra;
    }
    segments
}

/// A READ on a Connection with a data digest copies each Data-In into a
/// PDU buffer, where its digest follows it (ADR-0087).
#[test]
fn a_read_with_a_data_digest_copies_each_data_in_pdu() {
    let image: Vec<u8> = (0..4096u32).map(|at| (at * 19 % 251) as u8).collect();
    let (_dir, bind) = raw_with_pattern(&image);
    let (local, mut peer) = nonblocking_pair();
    peer.write_all(&read10(1, 8, 0)).unwrap();
    let mut got = Vec::new();
    let seen = drive_session(
        Digest::None,
        Digest::Crc32c,
        1024,
        local,
        peer,
        0,
        0,
        Some(bind),
        |ctx| {
            drain(ctx.peer, &mut got);
            let received: usize = digested_data_ins(&got).iter().map(Vec::len).sum();
            if received == image.len() {
                Hook::Close
            } else {
                Hook::Continue
            }
        },
    );
    let segments = digested_data_ins(&got);
    assert_eq!(segments.len(), 4);
    assert_eq!(segments.concat(), image);
    assert_eq!(command_counts_at(&seen, 0).0, 4, "one copy per PDU");
}

/// A READ whose length is not a whole number of words sends all but its
/// last bytes from the IoBuf, and copies those, which need pad bytes, into
/// a PDU buffer (ADR-0087).
#[test]
fn a_read_of_an_odd_length_copies_only_its_last_bytes() {
    let image: Vec<u8> = (0..4096u32).map(|at| (at * 23 % 251) as u8).collect();
    let (_dir, bind) = raw_with_pattern(&image);
    let (local, mut peer) = nonblocking_pair();
    let mut command = read10(1, 8, 0);
    write_u32_be(&mut command[20..24], 4094);
    peer.write_all(&command).unwrap();
    let mut got = Vec::new();
    let seen = drive_session(
        Digest::None,
        Digest::None,
        8192,
        local,
        peer,
        0,
        0,
        Some(bind),
        |ctx| {
            drain(ctx.peer, &mut got);
            if status_pdus(&got).len() == 1 {
                Hook::Close
            } else {
                Hook::Continue
            }
        },
    );
    assert_eq!(data_in_payload(&got), image[..4094]);
    let mut lengths = Vec::new();
    each_pdu(&got, |pdu| {
        if pdu[0] == PduOpcode::ScsiDataIn as u8 {
            lengths.push(bhs_data_segment_length(&pdu[..BHS_LENGTH]));
        }
    });
    assert_eq!(lengths, [4092, 2]);
    assert_eq!(command_counts_at(&seen, 0).0, 1, "only the last bytes");
}

fn set_sndbuf(fd: &impl AsRawFd, bytes: i32) {
    set_socket_buffer(fd, libc::SO_SNDBUF, bytes);
}

fn set_rcvbuf(fd: &impl AsRawFd, bytes: i32) {
    set_socket_buffer(fd, libc::SO_RCVBUF, bytes);
}

fn set_socket_buffer(fd: &impl AsRawFd, option: i32, bytes: i32) {
    // SAFETY: `fd` is an open socket and `bytes` is a valid `int` for either
    // option.
    let result = unsafe {
        libc::setsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            option,
            (&raw const bytes).cast(),
            std::mem::size_of::<i32>() as libc::socklen_t,
        )
    };
    assert_eq!(result, 0, "setsockopt: {}", std::io::Error::last_os_error());
}

fn drain(peer: &mut UnixStream, into: &mut Vec<u8>) {
    let mut buf = [0u8; 8192];
    loop {
        match peer.read(&mut buf) {
            Ok(0) => break,
            Ok(count) => into.extend_from_slice(&buf[..count]),
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => break,
            Err(error) => panic!("peer read: {error}"),
        }
    }
}

fn command_bhs(opcode: u8, flags: u8, edtl: u32, cmd_sn: u32, lun: u8) -> [u8; BHS_LENGTH] {
    let mut bhs = [0u8; BHS_LENGTH];
    bhs[0] = PduOpcode::ScsiCommand as u8;
    bhs[1] = flags;
    bhs[9] = lun;
    write_u32_be(&mut bhs[16..20], 0x1111_2222);
    write_u32_be(&mut bhs[20..24], edtl);
    write_u32_be(&mut bhs[24..28], cmd_sn);
    bhs[32] = opcode;
    bhs
}

fn read6(lun: u8, lba: u32, length: u8, cmd_sn: u32) -> [u8; BHS_LENGTH] {
    let blocks = if length == 0 { 256 } else { u32::from(length) };
    let mut bhs = command_bhs(0x08, 0xC0, blocks * 512, cmd_sn, lun);
    bhs[33] = u8::try_from(lba >> 16).expect("read6 lba fits in 21 bits");
    let low = u16::try_from(lba & 0xFFFF).expect("read6 lba low half");
    bhs[34..36].copy_from_slice(&low.to_be_bytes());
    bhs[36] = length;
    bhs
}

fn read10(lun: u8, blocks: u16, cmd_sn: u32) -> [u8; BHS_LENGTH] {
    let bytes = u32::from(blocks) * 512;
    let mut bhs = command_bhs(0x28, 0xC0, bytes, cmd_sn, lun);
    bhs[39..41].copy_from_slice(&blocks.to_be_bytes());
    bhs
}

fn write10(lun: u8, blocks: u16, cmd_sn: u32, fua: bool) -> [u8; BHS_LENGTH] {
    let bytes = u32::from(blocks) * 512;
    let mut bhs = command_bhs(0x2A, 0xA0, bytes, cmd_sn, lun);
    if fua {
        bhs[33] = 0x08;
    }
    bhs[39..41].copy_from_slice(&blocks.to_be_bytes());
    bhs
}

fn inquiry_cmd(
    lun: u8,
    evpd: bool,
    page: u8,
    alloc: u16,
    edtl: u32,
    cmd_sn: u32,
) -> [u8; BHS_LENGTH] {
    let mut bhs = command_bhs(0x12, 0xC0, edtl, cmd_sn, lun);
    if evpd {
        bhs[33] = 0x01;
    }
    bhs[34] = page;
    bhs[35..37].copy_from_slice(&alloc.to_be_bytes());
    bhs
}

fn data_out_pdu(data_sn: u32, offset: u32, payload: &[u8], final_pdu: bool) -> Vec<u8> {
    let mut bhs = [0u8; BHS_LENGTH];
    bhs[0] = PduOpcode::ScsiDataOut as u8;
    bhs[1] = if final_pdu { 0x80 } else { 0 };
    set_dsl(&mut bhs, payload.len());
    write_u32_be(&mut bhs[16..20], 0x1111_2222);
    write_u32_be(&mut bhs[20..24], 1);
    write_u32_be(&mut bhs[36..40], data_sn);
    write_u32_be(&mut bhs[40..44], offset);
    let mut wire = bhs.to_vec();
    wire.extend_from_slice(payload);
    wire.resize(BHS_LENGTH + data_segment_padded_len(payload.len()), 0);
    wire
}

fn each_pdu(buf: &[u8], mut body: impl FnMut(&[u8])) {
    let mut offset = 0;
    while offset + BHS_LENGTH <= buf.len() {
        let dsl = bhs_data_segment_length(&buf[offset..offset + BHS_LENGTH]);
        let extra = if dsl == 0 {
            0
        } else {
            data_segment_padded_len(dsl)
        };
        let total = BHS_LENGTH + extra;
        if offset + total > buf.len() {
            break;
        }
        body(&buf[offset..offset + total]);
        offset += total;
    }
}

fn status_pdus(buf: &[u8]) -> Vec<Vec<u8>> {
    let mut pdus = Vec::new();
    each_pdu(buf, |pdu| {
        let opcode = pdu[0];
        let carries_status = opcode == PduOpcode::ScsiResponse as u8
            || (opcode == PduOpcode::ScsiDataIn as u8 && pdu[1] & 0x01 != 0);
        if carries_status {
            pdus.push(pdu.to_vec());
        }
    });
    pdus
}

fn data_in_payload(buf: &[u8]) -> Vec<u8> {
    let mut payload = Vec::new();
    each_pdu(buf, |pdu| {
        if pdu[0] == PduOpcode::ScsiDataIn as u8 {
            let dsl = bhs_data_segment_length(&pdu[..BHS_LENGTH]);
            payload.extend_from_slice(&pdu[BHS_LENGTH..BHS_LENGTH + dsl]);
        }
    });
    payload
}

fn saw_r2t(buf: &[u8]) -> bool {
    let mut found = false;
    each_pdu(buf, |pdu| {
        if pdu[0] == PduOpcode::ReadyToTransfer as u8 {
            found = true;
        }
    });
    found
}

fn read_be_u32(bytes: &[u8]) -> u32 {
    u32::from_be_bytes(bytes.try_into().expect("four bytes"))
}

fn assert_window(pdu: &[u8], stat_sn: u32, exp_cmd_sn: u32) {
    assert_eq!(read_be_u32(&pdu[24..28]), stat_sn);
    assert_eq!(read_be_u32(&pdu[28..32]), exp_cmd_sn);
    assert_eq!(read_be_u32(&pdu[32..36]), exp_cmd_sn);
    assert_eq!(read_be_u32(&pdu[16..20]), 0x1111_2222);
}

/// ExpCmdSN and MaxCmdSN of a PDU the Target sent.
fn window_of(pdu: &[u8]) -> (u32, u32) {
    (read_be_u32(&pdu[28..32]), read_be_u32(&pdu[32..36]))
}

/// The last PDU with this opcode.
fn last_pdu(buf: &[u8], opcode: u8) -> Vec<u8> {
    let mut found = None;
    each_pdu(buf, |pdu| {
        if pdu[0] & 0x3F == opcode {
            found = Some(pdu.to_vec());
        }
    });
    found.expect("the PDU went out")
}

/// Nothing follows the Task Management Function Response of an abort, so it
/// must leave the window open or the initiator stalls for good.
fn assert_tmf_response_opens_the_window(buf: &[u8]) {
    let (exp_cmd_sn, max_cmd_sn) =
        window_of(&last_pdu(buf, PduOpcode::ScsiTaskManagementResponse as u8));
    assert_eq!(max_cmd_sn, exp_cmd_sn, "an open window");
}

fn sense_key_asc(pdu: &[u8]) -> (u8, u8) {
    let segment = &pdu[BHS_LENGTH..];
    assert!(segment.len() >= 16, "sense segment {}", segment.len());
    assert_eq!(u16::from_be_bytes(segment[..2].try_into().unwrap()), 18);
    assert_eq!(segment[2] & 0x7F, 0x70);
    (segment[4], segment[14])
}

fn push_ready(
    peer: &mut UnixStream,
    got: &[u8],
    commands: &[[u8; BHS_LENGTH]],
    queued: &mut usize,
) -> bool {
    let ready = status_pdus(got).len();
    if ready >= *queued && *queued < commands.len() {
        peer.write_all(&commands[*queued]).unwrap();
        *queued += 1;
    }
    ready == commands.len()
}

/// The closes this thread logged since the last call, as level and line.
fn take_close_lines() -> Vec<(CloseLevel, String)> {
    super::CLOSE_LINES.with_borrow_mut(std::mem::take)
}

/// The one close this thread logged since the last call.
fn the_close() -> (CloseLevel, String) {
    let lines = take_close_lines();
    assert_eq!(lines.len(), 1, "one close: {lines:?}");
    lines.into_iter().next().expect("one close")
}

/// Whether the one close since the last call is a warning ending in `end`.
fn warned_ending(end: &str) -> bool {
    let (level, line) = the_close();
    level == CloseLevel::Warn && line.ends_with(end) || panic!("{level:?}: {line}")
}

/// Whether the one close since the last call is a warning that ends the
/// Session, with a cause ending in `end`.
fn ended_the_session(end: &str) -> bool {
    let (level, line) = the_close();
    level == CloseLevel::Warn && line.starts_with("ending the session: ") && line.ends_with(end)
        || panic!("{level:?}: {line}")
}

fn nonblocking_pair() -> (OwnedFd, UnixStream) {
    let (local, peer) = socket_pair();
    peer.set_nonblocking(true).expect("peer nonblocking");
    (local, peer)
}

fn blank_disk() -> (tempfile::TempDir, Bind, std::path::PathBuf) {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("disk");
    std::fs::write(&path, vec![0u8; 4096]).expect("image");
    let name = riscsi_blockdev::BlockDeviceName::new("disk").expect("name");
    let device: std::sync::Arc<dyn riscsi_blockdev::BlockDevice> = std::sync::Arc::new(
        riscsi_blockdev::RawFileBlockDevice::open(
            name.clone(),
            riscsi_blockdev::RawFileBlockDeviceConfig::new(&path),
        )
        .expect("open disk"),
    );
    (
        dir,
        Bind {
            number: 1,
            removable: false,
            device: Some((name, device)),
        },
        path,
    )
}

#[test]
fn lun0_tur_inquiry_and_read_use_the_login_sequence_numbers() {
    let (local, mut peer) = nonblocking_pair();
    let commands = [
        command_bhs(0x00, 0x80, 0, 3, 0),
        inquiry_cmd(0, false, 0, 36, 36, 4),
        read10(0, 1, 5),
    ];
    peer.write_all(&commands[0]).unwrap();
    let mut got = Vec::new();
    let mut queued = 1usize;
    drive_session(
        Digest::None,
        Digest::None,
        4096,
        local,
        peer,
        5,
        3,
        None,
        |ctx| {
            drain(ctx.peer, &mut got);
            if push_ready(ctx.peer, &got, &commands, &mut queued) {
                Hook::Close
            } else {
                Hook::Continue
            }
        },
    );
    let statuses = status_pdus(&got);
    assert_eq!(statuses.len(), 3);
    assert_eq!(statuses[0][0], PduOpcode::ScsiResponse as u8);
    assert_eq!(statuses[0][3], 0);
    assert_window(&statuses[0], 5, 4);
    assert_eq!(statuses[1][0], PduOpcode::ScsiDataIn as u8);
    assert_eq!(statuses[1][1] & 0x40, 0);
    assert_window(&statuses[1], 6, 5);
    let page = data_in_payload(&got);
    assert_eq!(page[0], 0x0C);
    assert_eq!(&page[8..14], b"RISCSI");
    assert_eq!(&page[16..21], b"ADMIN");
    assert_eq!(statuses[2][0], PduOpcode::ScsiResponse as u8);
    assert_eq!(statuses[2][3], 0x02);
    assert_window(&statuses[2], 7, 6);
    assert_eq!(sense_key_asc(&statuses[2]), (0x05, 0x20));
}

#[test]
fn unbound_lun_inquiry_vpd_and_not_ready() {
    let (local, mut peer) = nonblocking_pair();
    let commands = [
        inquiry_cmd(1, false, 0, 36, 36, 0),
        inquiry_cmd(1, false, 0, 8, 36, 1),
        inquiry_cmd(1, true, 0x80, 255, 255, 2),
        inquiry_cmd(1, true, 0x83, 255, 255, 3),
        command_bhs(0x00, 0x80, 0, 4, 1),
        read10(1, 1, 5),
        command_bhs(0x00, 0x80, 0, 6, 9),
        inquiry_cmd(9, false, 0, 36, 36, 7),
    ];
    peer.write_all(&commands[0]).unwrap();
    let mut got = Vec::new();
    let mut queued = 1usize;
    drive_session(
        Digest::None,
        Digest::None,
        4096,
        local,
        peer,
        0,
        0,
        Some(Bind {
            number: 1,
            removable: false,
            device: None,
        }),
        |ctx| {
            drain(ctx.peer, &mut got);
            if push_ready(ctx.peer, &got, &commands, &mut queued) {
                Hook::Close
            } else {
                Hook::Continue
            }
        },
    );
    let statuses = status_pdus(&got);
    assert_eq!(statuses.len(), 8);
    let pages = data_in_pages(&got);
    assert_eq!(pages[0][0], 0x00);
    assert_eq!(&pages[0][16..21], b"BLOCK");
    assert_eq!(pages[1].len(), 8);
    assert_eq!(statuses[1][1] & 0x02, 0x02);
    assert_eq!(read_be_u32(&statuses[1][44..48]), 28);
    let serial = b"iqn.target,L,0x0000000000000001";
    assert!(
        pages[2]
            .windows(serial.len())
            .any(|window| window == serial)
    );
    assert_eq!(pages[3][1], 0x83);
    assert_eq!(pages[3][4], 0x53);
    assert_eq!(pages[3][5], 0x88);
    assert!(
        pages[3]
            .windows(serial.len())
            .any(|window| window == serial)
    );
    let designator = riscsi_scsi::inquiry::logical_unit_designator("iqn.target", 1);
    assert!(
        pages[3]
            .windows(designator.len())
            .any(|window| window == designator),
        "an unbound LUN keeps its designator"
    );
    let port_name = riscsi_scsi::inquiry::target_port_scsi_name("iqn.target", 1);
    assert!(
        pages[3]
            .windows(port_name.len())
            .any(|window| window == port_name.as_bytes()),
        "the target port of its Session"
    );
    assert_eq!(sense_key_asc(&statuses[4]), (0x02, 0x3A));
    assert_eq!(sense_key_asc(&statuses[5]), (0x02, 0x3A));
    assert_eq!(sense_key_asc(&statuses[6]), (0x05, 0x25));
    assert_eq!(pages[4][0], 0x7F);
}

#[test]
fn read_write_round_trip_splits_across_mrdsl() {
    let (_dir, bind, path) = blank_disk();
    let (local, mut peer) = nonblocking_pair();
    let pattern = vec![0xA5u8; 512];
    let commands = [write10(1, 1, 0, false), read10(1, 1, 1)];
    peer.write_all(&commands[0]).unwrap();
    let mut got = Vec::new();
    let mut queued = 1usize;
    let mut sent_data = false;
    let seen = drive_session(
        Digest::None,
        Digest::None,
        256,
        local,
        peer,
        0,
        0,
        Some(bind),
        |ctx| {
            drain(ctx.peer, &mut got);
            if !sent_data && saw_r2t(&got) {
                let first = data_out_pdu(0, 0, &pattern[..256], false);
                let second = data_out_pdu(1, 256, &pattern[256..], true);
                ctx.peer.write_all(&first).unwrap();
                ctx.peer.write_all(&second).unwrap();
                sent_data = true;
            }
            if push_ready(ctx.peer, &got, &commands, &mut queued) {
                Hook::Close
            } else {
                Hook::Continue
            }
        },
    );
    assert!(seen.iter().all(|snap| snap.kind != "fsync"));
    assert_eq!(std::fs::read(&path).unwrap()[..512], pattern);
    assert_eq!(data_in_payload(&got), pattern);
    let statuses = status_pdus(&got);
    assert_eq!(statuses.len(), 2);
    assert_eq!(statuses[0][0], PduOpcode::ScsiResponse as u8);
    assert_eq!(statuses[0][3], 0);
    assert_window(&statuses[0], 0, 1);
    assert_eq!(statuses[1][0], PduOpcode::ScsiDataIn as u8);
    assert_eq!(statuses[1][1] & 0x80, 0x80);
    assert_eq!(statuses[1][1] & 0x40, 0);
    assert_window(&statuses[1], 1, 2);
    let mut offsets = Vec::new();
    each_pdu(&got, |pdu| {
        if pdu[0] == PduOpcode::ScsiDataIn as u8 {
            offsets.push(read_be_u32(&pdu[40..44]));
        }
    });
    assert_eq!(offsets, vec![0, 256]);
}

/// A 4 KiB READ(10) at MaxRecvDataSegmentLength 1024 is four Data-In PDUs
/// cut from one IoBuf, in order, each with its own DataSN and a Data-Digest
/// over its own bytes.
#[test]
fn a_read_in_several_digested_pdus_comes_from_one_iobuf() {
    let image: Vec<u8> = (0..4096u32).map(|at| (at * 7 % 251) as u8).collect();
    let (_dir, bind) = raw_with_pattern(&image);
    let (local, mut peer) = nonblocking_pair();
    peer.write_all(&read10(1, 8, 0)).unwrap();
    let mut got = Vec::new();
    drive_session(
        Digest::None,
        Digest::Crc32c,
        1024,
        local,
        peer,
        0,
        0,
        Some(bind),
        |ctx| {
            drain(ctx.peer, &mut got);
            let done = digested_pdus(&got)
                .iter()
                .any(|pdu| opcode_is(pdu, PduOpcode::ScsiDataIn) && pdu[1] & 0x01 != 0);
            if done { Hook::Close } else { Hook::Continue }
        },
    );
    let pdus = digested_pdus(&got);
    assert_eq!(pdus.len(), 4);
    let mut payload = Vec::new();
    for (data_sn, pdu) in (0u32..).zip(&pdus) {
        assert!(opcode_is(pdu, PduOpcode::ScsiDataIn));
        assert_eq!(read_be_u32(&pdu[36..40]), data_sn);
        assert_eq!(read_be_u32(&pdu[40..44]), data_sn * 1024);
        let dsl = bhs_data_segment_length(&pdu[..BHS_LENGTH]);
        assert_eq!(dsl, 1024);
        let segment = &pdu[BHS_LENGTH..BHS_LENGTH + dsl];
        assert_eq!(pdu[BHS_LENGTH + dsl..], digest_trailer(segment));
        payload.extend_from_slice(segment);
    }
    assert_eq!(pdus[3][1] & 0x81, 0x81);
    assert_eq!(pdus[3][3], 0);
    assert_eq!(payload, image);
}

/// A READ(10) of one block with an Expected Data Transfer Length of 200
/// reads the whole block and sends its first 200 bytes, with an overflow of
/// the 312 left (ADR-0056).
#[test]
fn a_read_cut_mid_block_sends_the_expected_length() {
    let image: Vec<u8> = (0..4096u32).map(|at| (at * 7 % 251) as u8).collect();
    let (_dir, bind) = raw_with_pattern(&image);
    let (local, mut peer) = nonblocking_pair();
    let mut command = read10(1, 1, 0);
    command[20..24].copy_from_slice(&200u32.to_be_bytes());
    peer.write_all(&command).unwrap();
    let mut got = Vec::new();
    drive_session(
        Digest::None,
        Digest::None,
        4096,
        local,
        peer,
        0,
        0,
        Some(bind),
        |ctx| {
            drain(ctx.peer, &mut got);
            let mut done = false;
            each_pdu(&got, |pdu| {
                done |= pdu[0] == PduOpcode::ScsiDataIn as u8 && pdu[1] & 0x01 != 0;
            });
            if done { Hook::Close } else { Hook::Continue }
        },
    );
    let mut data_in = Vec::new();
    each_pdu(&got, |pdu| {
        if pdu[0] == PduOpcode::ScsiDataIn as u8 {
            data_in.push(pdu.to_vec());
        }
    });
    assert_eq!(data_in.len(), 1);
    let pdu = &data_in[0];
    assert_eq!(bhs_data_segment_length(&pdu[..BHS_LENGTH]), 200);
    assert_eq!(pdu[BHS_LENGTH..BHS_LENGTH + 200], image[..200]);
    assert_eq!(pdu[1] & 0x87, 0x85, "F, S and O");
    assert_eq!(read_be_u32(&pdu[44..48]), 312);
}

#[test]
fn write_fua_flushes_before_status() {
    let (_dir, bind, path) = blank_disk();
    let (local, mut peer) = nonblocking_pair();
    let pattern = vec![0x5Au8; 512];
    peer.write_all(&write10(1, 1, 0, true)).unwrap();
    let mut got = Vec::new();
    let mut sent_data = false;
    let seen = drive_session(
        Digest::None,
        Digest::None,
        4096,
        local,
        peer,
        0,
        0,
        Some(bind),
        |ctx| {
            drain(ctx.peer, &mut got);
            if !sent_data && saw_r2t(&got) {
                ctx.peer
                    .write_all(&data_out_pdu(0, 0, &pattern, true))
                    .unwrap();
                sent_data = true;
            }
            if status_pdus(&got).len() == 1 {
                Hook::Close
            } else {
                Hook::Continue
            }
        },
    );
    assert_eq!(seen.iter().filter(|snap| snap.kind == "fsync").count(), 1);
    assert_eq!(std::fs::read(&path).unwrap()[..512], pattern);
    let statuses = status_pdus(&got);
    assert_eq!(statuses[0][3], 0);
    assert_window(&statuses[0], 0, 1);
}

#[test]
fn synchronize_cache_flushes_before_status() {
    let (_dir, bind, _path) = blank_disk();
    let (local, mut peer) = nonblocking_pair();
    peer.write_all(&command_bhs(0x35, 0x80, 0, 0, 1)).unwrap();
    let mut got = Vec::new();
    let seen = drive_session(
        Digest::None,
        Digest::None,
        4096,
        local,
        peer,
        0,
        0,
        Some(bind),
        |ctx| {
            drain(ctx.peer, &mut got);
            if status_pdus(&got).len() == 1 {
                Hook::Close
            } else {
                Hook::Continue
            }
        },
    );
    assert_eq!(seen.iter().filter(|snap| snap.kind == "fsync").count(), 1);
    assert_eq!(status_pdus(&got)[0][3], 0);
}

/// Whether a crash now would keep guest LBA 0, going by a copy of the image:
/// the copy holds only what has reached the file.
fn lba0_survives_a_crash(image: &std::path::Path, copy: &std::path::Path) -> bool {
    std::fs::copy(image, copy).expect("copy image");
    let reopened = riscsi_qcow2::Qcow2Image::open(copy)
        .expect("reopen image")
        .0;
    let view = match reopened.resolve(0, 0).expect("resolve") {
        riscsi_qcow2::ClusterView::NeedL2 { host_offset } => {
            let bytes = std::fs::read(copy).expect("read image");
            let start = usize::try_from(host_offset).unwrap();
            let end = start + usize::try_from(reopened.cluster_size()).unwrap();
            reopened
                .store_l2(0, host_offset, &bytes[start..end])
                .expect("store L2");
            reopened.resolve(0, 0).expect("resolve")
        }
        view => view,
    };
    matches!(view, riscsi_qcow2::ClusterView::Data { .. })
}

#[test]
fn synchronize_cache_puts_qcow2_metadata_on_disk() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("disk.qcow2");
    let copy = dir.path().join("crashed.qcow2");
    riscsi_qcow2::write_image(&path, &riscsi_qcow2::ImageSpec::empty(4096)).expect("image");
    let name = riscsi_blockdev::BlockDeviceName::new("qcow0").expect("name");
    let device: std::sync::Arc<dyn riscsi_blockdev::BlockDevice> = std::sync::Arc::new(
        riscsi_blockdev::Qcow2BlockDevice::open(
            name.clone(),
            riscsi_blockdev::Qcow2BlockDeviceConfig::new(&path),
        )
        .expect("open disk"),
    );
    let bind = Bind {
        number: 1,
        removable: false,
        device: Some((name, device)),
    };
    let (local, mut peer) = nonblocking_pair();
    peer.write_all(&write10(1, 1, 0, false)).unwrap();
    let pattern = vec![0x5Au8; 512];
    let mut got = Vec::new();
    let mut sent_data = false;
    let mut before_flush = None;
    let mut after_flush = None;
    drive_session(
        Digest::None,
        Digest::None,
        4096,
        local,
        peer,
        0,
        0,
        Some(bind),
        |ctx| {
            drain(ctx.peer, &mut got);
            if !sent_data && saw_r2t(&got) {
                ctx.peer
                    .write_all(&data_out_pdu(0, 0, &pattern, true))
                    .unwrap();
                sent_data = true;
            }
            let statuses = status_pdus(&got).len();
            if statuses == 1 && before_flush.is_none() {
                before_flush = Some(lba0_survives_a_crash(&path, &copy));
                ctx.peer
                    .write_all(&command_bhs(0x35, 0x80, 0, 1, 1))
                    .unwrap();
            }
            if statuses == 2 {
                after_flush = Some(lba0_survives_a_crash(&path, &copy));
                Hook::Close
            } else {
                Hook::Continue
            }
        },
    );
    assert_eq!(before_flush, Some(false), "a write alone stays off the map");
    assert_eq!(after_flush, Some(true), "the flush puts it on the map");
    assert!(status_pdus(&got).iter().all(|status| status[3] == 0));
}

fn start_stop_bhs(cdb1: u8, cdb4: u8, cmd_sn: u32) -> [u8; BHS_LENGTH] {
    let mut bhs = command_bhs(0x1B, 0x80, 0, cmd_sn, 1);
    bhs[33] = cdb1;
    bhs[36] = cdb4;
    bhs
}

/// The flush after an `IMMED=1` stop or SYNCHRONIZE CACHE still runs.
fn silent_flush_runs(state: &TargetThreadState) -> bool {
    state
        .commands
        .iter()
        .flatten()
        .any(|command| super::is_silent_flush(&command.stage))
}

/// Run `commands` in order on LUN 1 of a Raw File, returning each status PDU.
fn run_in_order(commands: &[[u8; BHS_LENGTH]]) -> Vec<Vec<u8>> {
    run_in_order_on(false, commands)
}

fn run_in_order_on(removable: bool, commands: &[[u8; BHS_LENGTH]]) -> Vec<Vec<u8>> {
    let (_dir, mut bind, _path) = blank_disk();
    bind.removable = removable;
    let (local, peer) = nonblocking_pair();
    let mut got = Vec::new();
    let mut queued = 0;
    drive_session(
        Digest::None,
        Digest::None,
        4096,
        local,
        peer,
        0,
        0,
        Some(bind),
        |ctx| {
            drain(ctx.peer, &mut got);
            if push_ready(ctx.peer, &got, commands, &mut queued) {
                Hook::Close
            } else {
                Hook::Continue
            }
        },
    );
    status_pdus(&got)
}

#[test]
fn stop_turns_the_lu_away_until_start() {
    let statuses = run_in_order(&[
        start_stop_bhs(0, 0, 0),
        command_bhs(0x00, 0x80, 0, 1, 1),
        read10(1, 1, 2),
        inquiry_cmd(1, false, 0, 36, 36, 3),
        start_stop_bhs(0, 1, 4),
        command_bhs(0x00, 0x80, 0, 5, 1),
    ]);
    assert_eq!(statuses.len(), 6);
    assert_eq!(statuses[0][3], 0, "stop");
    assert_eq!(sense_key_asc(&statuses[1]), (0x02, 0x04), "TEST UNIT READY");
    assert_eq!(sense_key_asc(&statuses[2]), (0x02, 0x04), "READ");
    assert_eq!(statuses[3][3], 0, "INQUIRY");
    assert_eq!(statuses[4][3], 0, "start");
    assert_eq!(statuses[5][3], 0, "TEST UNIT READY after start");
}

#[test]
fn a_stop_that_skips_the_flush_still_stops() {
    let statuses = run_in_order(&[
        start_stop_bhs(0x01, 0x04, 0),
        command_bhs(0x00, 0x80, 0, 1, 1),
    ]);
    assert_eq!(statuses[0][3], 0);
    assert_eq!(sense_key_asc(&statuses[1]), (0x02, 0x04));
}

#[test]
fn stop_with_immed_answers_first_and_flushes_before_the_next_command() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("disk.qcow2");
    let copy = dir.path().join("crashed.qcow2");
    riscsi_qcow2::write_image(&path, &riscsi_qcow2::ImageSpec::empty(4096)).expect("image");
    let name = riscsi_blockdev::BlockDeviceName::new("qcow0").expect("name");
    let device: std::sync::Arc<dyn riscsi_blockdev::BlockDevice> = std::sync::Arc::new(
        riscsi_blockdev::Qcow2BlockDevice::open(
            name.clone(),
            riscsi_blockdev::Qcow2BlockDeviceConfig::new(&path),
        )
        .expect("open disk"),
    );
    let bind = Bind {
        number: 1,
        removable: false,
        device: Some((name, device)),
    };
    let (local, mut peer) = nonblocking_pair();
    peer.write_all(&write10(1, 1, 0, false)).unwrap();
    let pattern = vec![0x5Au8; 512];
    let mut got = Vec::new();
    let mut sent_data = false;
    let mut sent_stop = false;
    let mut sent_tur = false;
    let mut survives = None;
    drive_session(
        Digest::None,
        Digest::None,
        4096,
        local,
        peer,
        0,
        0,
        Some(bind),
        |ctx| {
            drain(ctx.peer, &mut got);
            if !sent_data && saw_r2t(&got) {
                ctx.peer
                    .write_all(&data_out_pdu(0, 0, &pattern, true))
                    .unwrap();
                sent_data = true;
            }
            let statuses = status_pdus(&got).len();
            if statuses == 1 && !sent_stop {
                ctx.peer.write_all(&start_stop_bhs(0x01, 0, 1)).unwrap();
                sent_stop = true;
            }
            // Headers are read during the flush, so the next command waits
            // for it here.
            if statuses == 2 && !sent_tur && !silent_flush_runs(ctx.state) {
                ctx.peer
                    .write_all(&command_bhs(0x00, 0x80, 0, 2, 1))
                    .unwrap();
                sent_tur = true;
            }
            if statuses == 3 {
                survives = Some(lba0_survives_a_crash(&path, &copy));
                Hook::Close
            } else {
                Hook::Continue
            }
        },
    );
    assert_eq!(
        survives,
        Some(true),
        "the flush ran before the next command"
    );
    let statuses = status_pdus(&got);
    assert_eq!(statuses[1][3], 0, "stop");
    assert_eq!(sense_key_asc(&statuses[2]), (0x02, 0x04));
}

#[test]
fn stopping_lasts_only_as_long_as_the_flush() {
    let (_dir, bind, _path) = blank_disk();
    let (local, mut peer) = nonblocking_pair();
    peer.write_all(&command_bhs(0x00, 0x80, 0, 0, 1)).unwrap();
    let mut got = Vec::new();
    let lun = riscsi_scsi::lun_to_iscsi(riscsi_scsi::LunNumber::new(1)).expect("lun");
    let power_of = |state: &TargetThreadState| match state.presence_of(&lun).0 {
        super::LunPresence::Bound { state, .. } => state.power,
        other => panic!("unexpected presence {other:?}"),
    };
    let mut seen = Vec::new();
    drive_session(
        Digest::None,
        Digest::None,
        4096,
        local,
        peer,
        0,
        0,
        Some(bind),
        |ctx| {
            drain(ctx.peer, &mut got);
            if status_pdus(&got).is_empty() {
                return Hook::Continue;
            }
            ctx.state.lu_state_mut(&lun).expect("data LU").power = super::Power::Stopped;
            seen.push(power_of(ctx.state));
            let device = ctx.state.bound_device(&lun).expect("bound");
            ctx.state.install_existing(
                0,
                0,
                1,
                lun,
                0,
                super::LiveStage::Medium(super::MediumKind::Flush {
                    device,
                    residual: riscsi_iscsi::Residual::Exact,
                    after: super::AfterFlush::RespondToStop,
                }),
            );
            seen.push(power_of(ctx.state));
            ctx.state.take_command(0).expect("the flush");
            seen.push(power_of(ctx.state));
            Hook::Close
        },
    );
    assert_eq!(
        seen,
        [
            super::Power::Stopped,
            super::Power::Stopping,
            super::Power::Stopped
        ]
    );
}

fn prevent_allow_bhs(value: u8, cmd_sn: u32) -> [u8; BHS_LENGTH] {
    let mut bhs = command_bhs(0x1E, 0x80, 0, cmd_sn, 1);
    bhs[36] = value;
    bhs
}

/// The refusal of `close_lun`, if it refused. A close it accepts answers later.
fn close_lun_refusal(ctx: &mut HookCtx<'_, UnixStream>) -> Option<TargetError> {
    let (reply, mut answer) = tokio::sync::oneshot::channel();
    let number = riscsi_scsi::LunNumber::new(1);
    let _ = ctx.state.close_lun(ctx.ring, number, reply);
    answer.try_recv().ok().and_then(Result::err)
}

#[test]
fn prevention_refuses_lun_destroy_until_it_is_released() {
    let (_dir, bind, _path) = blank_disk();
    let (local, mut peer) = nonblocking_pair();
    peer.write_all(&prevent_allow_bhs(1, 0)).unwrap();
    let mut got = Vec::new();
    let mut refused = None;
    let mut released = None;
    drive_session(
        Digest::None,
        Digest::None,
        4096,
        local,
        peer,
        0,
        0,
        Some(bind),
        |ctx| {
            drain(ctx.peer, &mut got);
            let statuses = status_pdus(&got).len();
            if statuses == 1 && refused.is_none() {
                refused = Some(close_lun_refusal(ctx));
                ctx.peer.write_all(&prevent_allow_bhs(0, 1)).unwrap();
            }
            if statuses == 2 {
                released = Some(close_lun_refusal(ctx));
                return Hook::Close;
            }
            Hook::Continue
        },
    );
    assert!(status_pdus(&got).iter().all(|status| status[3] == 0));
    let refused = refused.expect("ran").expect("prevented");
    assert_eq!(
        refused,
        TargetError::LunInUse {
            lun: 1,
            holder: "an initiator prevents its removal"
        }
    );
    assert_eq!(released, Some(None));
}

#[test]
fn a_prevention_ends_with_its_session() {
    let (_dir, bind, _path) = blank_disk();
    let (local, mut peer) = nonblocking_pair();
    peer.write_all(&prevent_allow_bhs(1, 0)).unwrap();
    let mut got = Vec::new();
    let number = riscsi_scsi::LunNumber::new(1);
    let mut seen = Vec::new();
    drive_session(
        Digest::None,
        Digest::None,
        4096,
        local,
        peer,
        0,
        0,
        Some(bind),
        |ctx| {
            drain(ctx.peer, &mut got);
            if status_pdus(&got).is_empty() {
                return Hook::Continue;
            }
            seen.push(ctx.state.removal_prevented(number));
            ctx.state.sessions.iter_mut().for_each(|slot| *slot = None);
            seen.push(ctx.state.removal_prevented(number));
            Hook::Close
        },
    );
    assert_eq!(seen, [true, false]);
}

#[test]
fn only_the_last_release_counts_when_sessions_share_a_prevention() {
    let (_dir, bind, _path) = blank_disk();
    let (local, mut peer) = nonblocking_pair();
    peer.write_all(&prevent_allow_bhs(1, 0)).unwrap();
    let mut got = Vec::new();
    let number = riscsi_scsi::LunNumber::new(1);
    let mut releases = Vec::new();
    drive_session(
        Digest::None,
        Digest::None,
        4096,
        local,
        peer,
        0,
        0,
        Some(bind),
        |ctx| {
            drain(ctx.peer, &mut got);
            if status_pdus(&got).is_empty() {
                return Hook::Continue;
            }
            ctx.state.sessions.push(Some(super::TargetSession {
                tsih: 0x7777,
                initiator_name: "iqn.other".into(),
                isid: [0; 6],
                tpgt: riscsi_iscsi::DEFAULT_TARGET_PORTAL_GROUP_TAG,
                connections: Vec::new(),
                max_connections: 1,
                max_burst_length: riscsi_iscsi::MAX_BURST_LENGTH as usize,
                immediate_limit: 0,
                iscsi_protocol_level: riscsi_iscsi::ISCSI_PROTOCOL_LEVEL,
                chap_name: None,
                reinstating: 0,
                ending: false,
                exp_cmd_sn: 0,
                itl: vec![number],
                prevented: vec![number],
                attentions: Default::default(),
                window: 1,
                in_flight: 0,
                ahead: Vec::new(),
                function_waits: Vec::new(),
            }));
            releases.push(ctx.state.set_prevented(0, number, false));
            ctx.state.sessions[1]
                .as_mut()
                .expect("other session")
                .prevented
                .clear();
            ctx.state.set_prevented(0, number, true);
            releases.push(ctx.state.set_prevented(0, number, false));
            releases.push(ctx.state.set_prevented(0, number, false));
            ctx.state.sessions.truncate(1);
            Hook::Close
        },
    );
    assert_eq!(releases, [false, true, false]);
}

/// Write LBA 0 of a QCOW2 LUN, run `then`, and report whether the write
/// reached the on-disk map once `then` has its status.
fn write_then_survives_a_crash(then: [u8; BHS_LENGTH], setup: Option<[u8; BHS_LENGTH]>) -> bool {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("disk.qcow2");
    let copy = dir.path().join("crashed.qcow2");
    riscsi_qcow2::write_image(&path, &riscsi_qcow2::ImageSpec::empty(4096)).expect("image");
    let name = riscsi_blockdev::BlockDeviceName::new("qcow0").expect("name");
    let device: std::sync::Arc<dyn riscsi_blockdev::BlockDevice> = std::sync::Arc::new(
        riscsi_blockdev::Qcow2BlockDevice::open(
            name.clone(),
            riscsi_blockdev::Qcow2BlockDeviceConfig::new(&path),
        )
        .expect("open disk"),
    );
    let bind = Bind {
        number: 1,
        removable: false,
        device: Some((name, device)),
    };
    let (local, mut peer) = nonblocking_pair();
    peer.write_all(&write10(1, 1, 0, false)).unwrap();
    let pattern = vec![0x5Au8; 512];
    let mut got = Vec::new();
    let mut sent_data = false;
    let commands: Vec<[u8; BHS_LENGTH]> = setup.into_iter().chain([then]).collect();
    let mut queued = 0;
    let mut survives = None;
    drive_session(
        Digest::None,
        Digest::None,
        4096,
        local,
        peer,
        0,
        0,
        Some(bind),
        |ctx| {
            drain(ctx.peer, &mut got);
            if !sent_data && saw_r2t(&got) {
                ctx.peer
                    .write_all(&data_out_pdu(0, 0, &pattern, true))
                    .unwrap();
                sent_data = true;
            }
            let statuses = status_pdus(&got).len();
            if statuses > queued && queued < commands.len() {
                ctx.peer.write_all(&commands[queued]).unwrap();
                queued += 1;
            }
            if statuses == commands.len() + 1 {
                survives = Some(lba0_survives_a_crash(&path, &copy));
                return Hook::Close;
            }
            Hook::Continue
        },
    );
    assert!(status_pdus(&got).iter().all(|status| status[3] == 0));
    survives.expect("ran")
}

#[test]
fn the_release_that_ends_a_prevention_flushes() {
    assert!(write_then_survives_a_crash(
        prevent_allow_bhs(0, 2),
        Some(prevent_allow_bhs(1, 1)),
    ));
}

#[test]
fn an_allow_that_ends_nothing_does_not_flush() {
    assert!(!write_then_survives_a_crash(prevent_allow_bhs(0, 1), None));
}

fn write_verify10(flags: u8, cmd_sn: u32) -> [u8; BHS_LENGTH] {
    let mut bhs = write10(1, 1, cmd_sn, false);
    bhs[32] = 0x2E;
    bhs[33] = flags;
    bhs
}

/// WRITE AND VERIFY of `pattern`, calling `meddle` on the guest bytes while
/// the flush holds them. Returns the status PDU and the image.
fn write_verify_outcome(flags: u8, meddle: impl Fn(&mut [u8])) -> (Vec<u8>, Vec<u8>) {
    let (_dir, bind, path) = blank_disk();
    let (local, mut peer) = nonblocking_pair();
    peer.write_all(&write_verify10(flags, 0)).unwrap();
    let pattern = vec![0xC3u8; 512];
    let mut got = Vec::new();
    let mut sent_data = false;
    let mut meddled = false;
    let mut free_after = None;
    drive_session(
        Digest::None,
        Digest::None,
        4096,
        local,
        peer,
        0,
        0,
        Some(bind),
        |ctx| {
            drain(ctx.peer, &mut got);
            if !sent_data && saw_r2t(&got) {
                ctx.peer
                    .write_all(&data_out_pdu(0, 0, &pattern, true))
                    .unwrap();
                sent_data = true;
            }
            if !meddled
                && let Some(command) = ctx.state.command_mut(0)
                && let super::LiveStage::Medium(super::MediumKind::WriteVerify {
                    written: Some(written),
                    ..
                }) = &mut command.stage
            {
                meddle(written.as_mut_slice());
                meddled = true;
            }
            if status_pdus(&got).is_empty() {
                return Hook::Continue;
            }
            let name = riscsi_blockdev::BlockDeviceName::new("disk").expect("name");
            let entry = device_named(ctx.state, &name).expect("device");
            free_after = ctx.ring.free_buffers(entry.io.region()).ok();
            Hook::Close
        },
    );
    assert_eq!(free_after, Some(2), "both medium buffers came back");
    (
        status_pdus(&got).remove(0),
        std::fs::read(&path).expect("image"),
    )
}

#[test]
fn write_and_verify_with_bytchk_passes_when_the_bytes_match() {
    let (status, image) = write_verify_outcome(0x02, |_| {});
    assert_eq!(status[3], 0);
    assert_eq!(image[..512], [0xC3u8; 512]);
}

#[test]
fn write_and_verify_reports_a_miscompare_and_keeps_the_write() {
    let (status, image) = write_verify_outcome(0x02, |bytes| bytes[511] ^= 0xFF);
    assert_eq!(status[3], 0x02, "CHECK CONDITION");
    assert_eq!(sense_key_asc(&status), (0x0E, 0x1D));
    assert_eq!(image[..512], [0xC3u8; 512], "the write itself happened");
}

#[test]
fn write_and_verify_without_bytchk_compares_nothing() {
    let (status, image) = write_verify_outcome(0, |bytes| bytes[0] ^= 0xFF);
    assert_eq!(status[3], 0);
    assert_eq!(image[..512], [0xC3u8; 512]);
}

fn verify10_bhs(flags: u8, blocks: u16, cmd_sn: u32) -> [u8; BHS_LENGTH] {
    let mut bhs = command_bhs(0x2F, 0x80, 0, cmd_sn, 1);
    bhs[33] = flags;
    bhs[39..41].copy_from_slice(&blocks.to_be_bytes());
    bhs
}

#[test]
fn verify_without_bytchk_reads_and_sends_no_data() {
    let (_dir, bind) = raw_with_pattern(&[0xA5u8; 4096]);
    let (local, mut peer) = nonblocking_pair();
    peer.write_all(&verify10_bhs(0, 8, 0)).unwrap();
    let mut got = Vec::new();
    let mut read_started = false;
    let mut free_before = None;
    let mut free_after = None;
    drive_session(
        Digest::None,
        Digest::None,
        4096,
        local,
        peer,
        0,
        0,
        Some(bind),
        |ctx| {
            drain(ctx.peer, &mut got);
            let name = riscsi_blockdev::BlockDeviceName::new("raw0").expect("name");
            let region = device_named(ctx.state, &name).expect("device").io.region();
            let free = ctx.ring.free_buffers(region).ok();
            if free_before.is_none() {
                free_before = free;
            }
            if let Some(command) = ctx.state.command_ref(0)
                && matches!(
                    command.stage,
                    super::LiveStage::Medium(super::MediumKind::Read { .. })
                )
            {
                read_started = true;
            }
            if status_pdus(&got).is_empty() {
                return Hook::Continue;
            }
            free_after = free;
            Hook::Close
        },
    );
    assert!(read_started, "the range was read");
    assert_eq!(
        opcodes(&got),
        vec![PduOpcode::ScsiResponse as u8],
        "a status and no Data-In"
    );
    assert_eq!(status_pdus(&got)[0][3], 0);
    assert_eq!(free_after, free_before, "the medium buffer came back");
}

#[test]
fn verify_without_bytchk_reports_a_read_that_fails() {
    let (_, statuses) = run_after_failed_flush(FlushFailure::BeforeRing, &[verify10_bhs(0, 1, 0)]);
    assert_eq!(statuses.len(), 1);
    assert_eq!(sense_key_asc(&statuses[0]), (0x03, 0x11));
}

fn write_same10_bhs(flags: u8, lba: u32, blocks: u16) -> [u8; BHS_LENGTH] {
    let mut bhs = command_bhs(0x41, 0xA0, 512, 0, 1);
    bhs[33] = flags;
    bhs[34..38].copy_from_slice(&lba.to_be_bytes());
    bhs[39..41].copy_from_slice(&blocks.to_be_bytes());
    bhs
}

fn write_same16_ndob_bhs(flags: u8, lba: u64, blocks: u32) -> [u8; BHS_LENGTH] {
    let mut bhs = command_bhs(0x93, 0x80, 0, 0, 1);
    bhs[33] = flags | 0x01;
    bhs[34..42].copy_from_slice(&lba.to_be_bytes());
    bhs[42..46].copy_from_slice(&blocks.to_be_bytes());
    bhs
}

/// Run one WRITE SAME over a full image, sending `block` when asked for it.
/// Returns the status PDU and the image.
fn write_same_outcome(bhs: [u8; BHS_LENGTH], block: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let (_dir, bind, path) = blank_disk();
    std::fs::write(&path, vec![0x77u8; 4096]).expect("fill");
    let (local, mut peer) = nonblocking_pair();
    peer.write_all(&bhs).unwrap();
    let mut got = Vec::new();
    let mut sent_data = false;
    let mut free_after = None;
    drive_session(
        Digest::None,
        Digest::None,
        4096,
        local,
        peer,
        0,
        0,
        Some(bind),
        |ctx| {
            drain(ctx.peer, &mut got);
            if !sent_data && saw_r2t(&got) {
                ctx.peer
                    .write_all(&data_out_pdu(0, 0, block, true))
                    .unwrap();
                sent_data = true;
            }
            if status_pdus(&got).is_empty() {
                return Hook::Continue;
            }
            let name = riscsi_blockdev::BlockDeviceName::new("disk").expect("name");
            let entry = device_named(ctx.state, &name).expect("device");
            free_after = ctx.ring.free_buffers(entry.io.region()).ok();
            Hook::Close
        },
    );
    assert_eq!(free_after, Some(2), "the repeated block came back");
    (
        status_pdus(&got).remove(0),
        std::fs::read(&path).expect("image"),
    )
}

#[test]
fn write_same_repeats_the_block_over_the_range_only() {
    let (status, image) = write_same_outcome(write_same10_bhs(0, 2, 3), &[0x5Au8; 512]);
    assert_eq!(status[3], 0);
    assert_eq!(image[..1024], [0x77u8; 1024]);
    assert_eq!(image[1024..2560], [0x5Au8; 1536]);
    assert_eq!(image[2560..], [0x77u8; 1536]);
}

#[test]
fn write_same_unmap_of_zeros_reads_as_zeros() {
    let (status, image) = write_same_outcome(write_same10_bhs(0x08, 2, 3), &[0u8; 512]);
    assert_eq!(status[3], 0);
    assert_eq!(image[..1024], [0x77u8; 1024]);
    assert_eq!(image[1024..2560], [0u8; 1536]);
    assert_eq!(image[2560..], [0x77u8; 1536]);
}

#[test]
fn write_same_unmap_of_a_pattern_writes_the_pattern() {
    let (status, image) = write_same_outcome(write_same10_bhs(0x08, 2, 3), &[0x5Au8; 512]);
    assert_eq!(status[3], 0);
    assert_eq!(image[1024..2560], [0x5Au8; 1536]);
}

#[test]
fn write_same_ndob_writes_zeros_with_no_data_out() {
    let (status, image) = write_same_outcome(write_same16_ndob_bhs(0, 2, 3), &[]);
    assert_eq!(status[3], 0);
    assert_eq!(image[1024..2560], [0u8; 1536]);
    assert_eq!(image[2560..], [0x77u8; 1536]);
}

/// A QCOW2 image of 512-byte blocks and 4096-byte clusters.
fn qcow_of_4k_clusters() -> (tempfile::TempDir, Bind) {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("disk.qcow2");
    let mut spec = riscsi_qcow2::ImageSpec::empty(16384);
    spec.cluster_bits = 12;
    riscsi_qcow2::write_image(&path, &spec).expect("image");
    let name = riscsi_blockdev::BlockDeviceName::new("qcow0").expect("name");
    let device: std::sync::Arc<dyn riscsi_blockdev::BlockDevice> = std::sync::Arc::new(
        riscsi_blockdev::Qcow2BlockDevice::open(
            name.clone(),
            riscsi_blockdev::Qcow2BlockDeviceConfig::new(&path),
        )
        .expect("open disk"),
    );
    (
        dir,
        Bind {
            number: 1,
            removable: false,
            device: Some((name, device)),
        },
    )
}

/// An UNMAP leaves a partly covered cluster alone, and WRITE SAME cannot.
#[test]
fn write_same_unmap_zeroes_the_edges_of_a_qcow2_range() {
    let (_dir, bind) = qcow_of_4k_clusters();
    let (local, mut peer) = nonblocking_pair();
    let fill = write_same10_bhs(0, 0, 32);
    let mut unmap = write_same16_ndob_bhs(0x08, 4, 16);
    unmap[24..28].copy_from_slice(&1u32.to_be_bytes());
    let read = read16(1, 0, 32, 2);
    let commands = [fill, unmap, read];
    peer.write_all(&fill).unwrap();
    let mut got = Vec::new();
    let mut queued = 1;
    let mut sent_data = false;
    drive_session(
        Digest::None,
        Digest::None,
        4096,
        local,
        peer,
        0,
        0,
        Some(bind),
        |ctx| {
            drain(ctx.peer, &mut got);
            if !sent_data && saw_r2t(&got) {
                ctx.peer
                    .write_all(&data_out_pdu(0, 0, &[0x77u8; 512], true))
                    .unwrap();
                sent_data = true;
            }
            if push_ready(ctx.peer, &got, &commands, &mut queued) {
                Hook::Close
            } else {
                Hook::Continue
            }
        },
    );
    let statuses = status_pdus(&got);
    assert_eq!(statuses[0][3], 0, "the pattern");
    assert_eq!(statuses[1][3], 0, "the deallocation");
    let payload = data_in_payload(&got);
    assert_eq!(payload[..2048], [0x77u8; 2048]);
    assert_eq!(payload[2048..10240], [0u8; 8192]);
    assert_eq!(payload[10240..], [0x77u8; 6144]);
}

fn compare_and_write_bhs(flags: u8, blocks: u8) -> [u8; BHS_LENGTH] {
    let edtl = u32::from(blocks) * 1024;
    let mut bhs = command_bhs(0x89, 0xA0, edtl, 0, 1);
    bhs[33] = flags;
    bhs[34..42].copy_from_slice(&1u64.to_be_bytes());
    bhs[45] = blocks;
    bhs
}

fn orwrite_bhs(blocks: u32) -> [u8; BHS_LENGTH] {
    let mut bhs = command_bhs(0x8B, 0xA0, blocks * 512, 0, 1);
    bhs[34..42].copy_from_slice(&1u64.to_be_bytes());
    bhs[42..46].copy_from_slice(&blocks.to_be_bytes());
    bhs
}

/// Run one command that takes `data` as Data-Out, on an image of 0x77.
fn sequence_outcome(bhs: [u8; BHS_LENGTH], data: &[u8]) -> (Vec<u8>, Vec<u8>) {
    sequence_outcome_on(&[0x77u8; 4096], bhs, data)
}

/// As [`sequence_outcome`], on an image of `image`.
fn sequence_outcome_on(image: &[u8], bhs: [u8; BHS_LENGTH], data: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let (_dir, bind, path) = blank_disk();
    std::fs::write(&path, image).expect("fill");
    let (local, mut peer) = nonblocking_pair();
    peer.write_all(&bhs).unwrap();
    let mut got = Vec::new();
    let mut sent_data = false;
    let mut free_after = None;
    drive_session(
        Digest::None,
        Digest::None,
        4096,
        local,
        peer,
        0,
        0,
        Some(bind),
        |ctx| {
            drain(ctx.peer, &mut got);
            if !sent_data && saw_r2t(&got) {
                ctx.peer.write_all(&data_out_pdu(0, 0, data, true)).unwrap();
                sent_data = true;
            }
            if status_pdus(&got).is_empty() {
                return Hook::Continue;
            }
            let name = riscsi_blockdev::BlockDeviceName::new("disk").expect("name");
            let entry = device_named(ctx.state, &name).expect("device");
            free_after = ctx.ring.free_buffers(entry.io.region()).ok();
            Hook::Close
        },
    );
    assert_eq!(free_after, Some(2), "both medium buffers came back");
    (
        status_pdus(&got).remove(0),
        std::fs::read(&path).expect("image"),
    )
}

#[test]
fn compare_and_write_writes_when_the_compare_matches() {
    let mut data = vec![0x77u8; 512];
    data.extend_from_slice(&[0x5Au8; 512]);
    let (status, image) = sequence_outcome(compare_and_write_bhs(0, 1), &data);
    assert_eq!(status[3], 0);
    assert_eq!(image[..512], [0x77u8; 512]);
    assert_eq!(image[512..1024], [0x5Au8; 512]);
    assert_eq!(image[1024..], [0x77u8; 3072]);
}

#[test]
fn compare_and_write_reports_where_a_miscompare_is_and_writes_nothing() {
    let mut data = vec![0x77u8; 512];
    data[300] = 0;
    data.extend_from_slice(&[0x5Au8; 512]);
    let (status, image) = sequence_outcome(compare_and_write_bhs(0, 1), &data);
    assert_eq!(status[3], 0x02, "CHECK CONDITION");
    assert_eq!(sense_key_asc(&status), (0x0E, 0x1D));
    let sense = &status[BHS_LENGTH + 2..];
    assert_eq!(sense[0], 0xF0, "the INFORMATION field is valid");
    assert_eq!(read_be_u32(&sense[3..7]), 300);
    assert_eq!(image, [0x77u8; 4096]);
}

#[test]
fn compare_and_write_with_fua_flushes_before_status() {
    let mut data = vec![0x77u8; 512];
    data.extend_from_slice(&[0x5Au8; 512]);
    let (status, image) = sequence_outcome(compare_and_write_bhs(0x08, 1), &data);
    assert_eq!(status[3], 0);
    assert_eq!(image[512..1024], [0x5Au8; 512]);
}

#[test]
fn orwrite_merges_with_what_the_medium_holds() {
    let data = vec![0x88u8; 1024];
    let (status, image) = sequence_outcome(orwrite_bhs(2), &data);
    assert_eq!(status[3], 0);
    assert_eq!(image[..512], [0x77u8; 512]);
    assert_eq!(image[512..1536], [0xFFu8; 1024]);
    assert_eq!(image[1536..], [0x77u8; 2560]);
}

/// VERIFY (10) from LBA 1 with Data-Out of `edtl` bytes.
fn verify10_out_bhs(flags: u8, blocks: u16, edtl: u32) -> [u8; BHS_LENGTH] {
    let mut bhs = command_bhs(0x2F, 0xA0, edtl, 0, 1);
    bhs[33] = flags;
    bhs[34..38].copy_from_slice(&1u32.to_be_bytes());
    bhs[39..41].copy_from_slice(&blocks.to_be_bytes());
    bhs
}

#[test]
fn verify_with_bytchk_passes_when_the_bytes_match() {
    let (status, image) = sequence_outcome(verify10_out_bhs(0x02, 2, 1024), &[0x77u8; 1024]);
    assert_eq!(status[3], 0);
    assert_eq!(status[1] & 0x06, 0, "no residual");
    assert_eq!(image, [0x77u8; 4096]);
}

#[test]
fn verify_with_bytchk_reports_a_miscompare_and_writes_nothing() {
    let mut data = vec![0x77u8; 1024];
    data[700] = 0;
    let (status, image) = sequence_outcome(verify10_out_bhs(0x02, 2, 1024), &data);
    assert_eq!(status[3], 0x02, "CHECK CONDITION");
    assert_eq!(sense_key_asc(&status), (0x0E, 0x1D));
    let sense = &status[BHS_LENGTH + 2..];
    assert_eq!(sense[0], 0x70, "no INFORMATION");
    assert_eq!(image, [0x77u8; 4096]);
}

#[test]
fn verify_with_bytchk_compares_a_short_data_out_and_reports_the_rest() {
    let mut data = vec![0x77u8; 512];
    let (status, _) = sequence_outcome(verify10_out_bhs(0x02, 2, 512), &data);
    assert_eq!(status[3], 0);
    assert_eq!(status[1] & 0x04, 0x04, "residual overflow");
    assert_eq!(read_be_u32(&status[44..48]), 512);
    data[0] = 0;
    let (status, _) = sequence_outcome(verify10_out_bhs(0x02, 2, 512), &data);
    assert_eq!(sense_key_asc(&status), (0x0E, 0x1D));
}

#[test]
fn verify_with_a_one_block_check_compares_it_with_every_block() {
    let mut image = vec![0x77u8; 4096];
    image[3 * 512 + 9] = 0;
    let block = [0x77u8; 512];
    let (status, _) = sequence_outcome_on(&image, verify10_out_bhs(0x06, 2, 512), &block);
    assert_eq!(status[3], 0, "LBAs 1 and 2 match");
    assert_eq!(status[1] & 0x06, 0, "no residual");
    let (status, after) = sequence_outcome_on(&image, verify10_out_bhs(0x06, 3, 512), &block);
    assert_eq!(status[3], 0x02, "LBA 3 differs");
    assert_eq!(sense_key_asc(&status), (0x0E, 0x1D));
    assert_eq!(status[BHS_LENGTH + 2], 0x70, "no INFORMATION");
    assert_eq!(after, image, "nothing is written");
}

/// A sequence that reached LBA 0 first, in a slot of its own on this LUN.
/// Add a task slot to the Target, as `TargetThreadState::new` builds them:
/// one in the task table and one in the command table.
fn push_task(state: &mut TargetThreadState, task: Option<super::super::task::ScsiTask>) {
    state.tasks.push(task);
    state.commands.push(None);
}

/// Take back the last task slot `push_task` added.
fn pop_task(state: &mut TargetThreadState) -> Option<Option<super::super::task::ScsiTask>> {
    state.commands.pop();
    state.tasks.pop()
}

fn older_sequence(number: riscsi_scsi::LunNumber, blocks: u64) -> super::super::task::ScsiTask {
    let mut task = super::super::task::ScsiTask::new(number, None, 0x99);
    task.reach = Some(super::super::task::Reach {
        lba: 0,
        end: blocks,
        access: super::super::task::Access::Sequence,
        stage: super::super::task::ReachStage::Running,
    });
    task
}

/// Send a READ of LBA 0 while an older sequence covers `covered` blocks, and
/// report whether the read waited, and the status it finally got.
fn read_behind_sequence(covered: u64) -> (bool, Vec<u8>) {
    let (_dir, bind, _path) = blank_disk();
    let (local, mut peer) = nonblocking_pair();
    peer.write_all(&command_bhs(0x00, 0x80, 0, 0, 1)).unwrap();
    let mut got = Vec::new();
    let number = riscsi_scsi::LunNumber::new(1);
    let mut sent = false;
    let mut waited = false;
    let mut released = false;
    drive_session(
        Digest::None,
        Digest::None,
        4096,
        local,
        peer,
        0,
        0,
        Some(bind),
        |ctx| {
            drain(ctx.peer, &mut got);
            let statuses = status_pdus(&got).len();
            if statuses == 1 && !sent {
                push_task(ctx.state, Some(older_sequence(number, covered)));
                ctx.peer.write_all(&read10(1, 1, 1)).unwrap();
                sent = true;
            }
            if sent && !released && ctx.state.commands_waiting == 1 {
                waited = true;
                pop_task(ctx.state);
                released = true;
                ctx.state.kick_ready();
            }
            if statuses == 2 {
                Hook::Close
            } else {
                Hook::Continue
            }
        },
    );
    (waited, status_pdus(&got).remove(1))
}

#[test]
fn a_command_that_overlaps_a_sequence_waits_for_it() {
    let (waited, status) = read_behind_sequence(1);
    assert!(waited, "the read waited for the sequence");
    assert_eq!(status[3], 0);
}

#[test]
fn a_command_past_a_sequence_does_not_wait() {
    let (_dir, bind, _path) = blank_disk();
    let (local, mut peer) = nonblocking_pair();
    peer.write_all(&command_bhs(0x00, 0x80, 0, 0, 1)).unwrap();
    let mut got = Vec::new();
    let number = riscsi_scsi::LunNumber::new(1);
    let mut sent = false;
    let mut waited = false;
    let mut read = read10(1, 1, 1);
    read[34..38].copy_from_slice(&4u32.to_be_bytes());
    drive_session(
        Digest::None,
        Digest::None,
        4096,
        local,
        peer,
        0,
        0,
        Some(bind),
        |ctx| {
            drain(ctx.peer, &mut got);
            let statuses = status_pdus(&got).len();
            if statuses == 1 && !sent {
                push_task(ctx.state, Some(older_sequence(number, 4)));
                ctx.peer.write_all(&read).unwrap();
                sent = true;
            }
            waited |= ctx.state.commands_waiting > 0;
            if statuses == 2 {
                pop_task(ctx.state);
                Hook::Close
            } else {
                Hook::Continue
            }
        },
    );
    assert!(!waited);
}

#[test]
fn lun_destroy_ends_a_command_waiting_on_that_lu() {
    let (_dir, bind, _path) = blank_disk();
    let (local, mut peer) = nonblocking_pair();
    peer.write_all(&command_bhs(0x00, 0x80, 0, 0, 1)).unwrap();
    let mut got = Vec::new();
    let number = riscsi_scsi::LunNumber::new(1);
    let mut sent = false;
    let mut ended = false;
    drive_session(
        Digest::None,
        Digest::None,
        4096,
        local,
        peer,
        0,
        0,
        Some(bind),
        |ctx| {
            drain(ctx.peer, &mut got);
            let statuses = status_pdus(&got).len();
            if statuses == 1 && !sent {
                push_task(ctx.state, Some(older_sequence(number, 1)));
                ctx.peer.write_all(&read10(1, 1, 1)).unwrap();
                sent = true;
            }
            if sent && !ended && ctx.state.commands_waiting == 1 {
                ctx.state
                    .end_waiting_on(ctx.ring, number, super::Cutoff::Destroyed);
                ended = true;
            }
            if statuses == 2 {
                pop_task(ctx.state);
                Hook::Close
            } else {
                Hook::Continue
            }
        },
    );
    assert_eq!(sense_key_asc(&status_pdus(&got)[1]), (0x05, 0x25));
}

/// Whether a send run's Data-In is in the IoBuf of its read, between sends
/// or on the socket in one (ADR-0087).
fn sends_from_iobuf(data_in: &super::DataIn) -> bool {
    matches!(
        data_in,
        super::DataIn::Medium { .. } | super::DataIn::Lent { .. }
    )
}

/// `lun destroy` while a READ still sends its Data-In from the IoBuf unbinds
/// the Block Device at once. The read goes on from the IoBuf, whose region
/// stays as an Orphaned medium region until the read is done with it, and
/// the initiator gets all of its data and GOOD (ADR-0087).
#[test]
fn lun_destroy_during_data_in_unbinds_and_the_read_completes() {
    let image: Vec<u8> = (0..4096u32).map(|at| (at * 13 % 251) as u8).collect();
    let (_dir, bind) = raw_with_pattern(&image);
    let (local, mut peer) = nonblocking_pair();
    peer.write_all(&read10(1, 8, 0)).unwrap();
    let mut got = Vec::new();
    let mut answer = None;
    let mut unbound = false;
    let mut orphaned_while_sending = 0;
    let mut orphaned_after = None;
    drive_session(
        Digest::None,
        Digest::None,
        1024,
        local,
        peer,
        0,
        0,
        Some(bind),
        |ctx| {
            drain(ctx.peer, &mut got);
            let from_iobuf = ctx
                .state
                .send_run_ref(0)
                .is_some_and(|run| sends_from_iobuf(&run.data_in));
            if answer.is_none() && from_iobuf {
                let (reply, mut receiver) = tokio::sync::oneshot::channel();
                let _ = ctx
                    .state
                    .close_lun(ctx.ring, riscsi_scsi::LunNumber::new(1), reply);
                answer = Some(receiver.try_recv().expect("lun destroy answers at once"));
                unbound = ctx.state.buffered_ios.iter().all(Option::is_none);
                let still_from_iobuf = ctx
                    .state
                    .send_run_ref(0)
                    .is_some_and(|run| sends_from_iobuf(&run.data_in));
                assert!(still_from_iobuf, "the Data-In is not copied out");
                orphaned_while_sending = ctx.ring.retired_regions();
            }
            if status_pdus(&got).len() == 1 {
                orphaned_after = Some(ctx.ring.retired_regions());
                Hook::Close
            } else {
                Hook::Continue
            }
        },
    );
    assert!(matches!(answer, Some(Ok(()))), "{answer:?}");
    assert!(unbound);
    assert_eq!(orphaned_while_sending, 1);
    assert_eq!(orphaned_after, Some(0), "the region goes with the IoBuf");
    let statuses = status_pdus(&got);
    assert_eq!(statuses[0][0], PduOpcode::ScsiDataIn as u8);
    assert_eq!(statuses[0][3], 0);
    assert_eq!(data_in_payload(&got), image);
}

/// What `lun destroy` answered, whether the Target held no binding right
/// after it, and every byte the initiator got.
struct DestroyedWhileCollecting {
    answer: Option<Result<(), TargetError>>,
    unbound: bool,
    got: Vec<u8>,
}

/// Send `command` to LUN 1 and destroy the LUN once `destroy_at` holds for
/// the Target. `data_out` then goes out, and a TEST UNIT READY to LUN 0 after
/// it, so two statuses end the run (ADR-0089).
fn destroy_while_collecting(
    bind: Bind,
    command: [u8; BHS_LENGTH],
    destroy_at: impl Fn(&TargetThreadState) -> bool,
    data_out: &[Vec<u8>],
) -> DestroyedWhileCollecting {
    let (local, mut peer) = nonblocking_pair();
    peer.write_all(&command).unwrap();
    let mut got = Vec::new();
    let mut receiver = None;
    let mut answer = None;
    let mut unbound = false;
    let mut next_sent = false;
    drive_session(
        Digest::None,
        Digest::None,
        4096,
        local,
        peer,
        0,
        0,
        Some(bind),
        |ctx| {
            drain(ctx.peer, &mut got);
            let due = receiver.is_none() && destroy_at(ctx.state);
            if due {
                let (reply, waiting) = tokio::sync::oneshot::channel();
                let _ = ctx
                    .state
                    .close_lun(ctx.ring, riscsi_scsi::LunNumber::new(1), reply);
                unbound = ctx.state.buffered_ios.iter().all(Option::is_none);
                receiver = Some(waiting);
                for pdu in data_out {
                    ctx.peer.write_all(pdu).unwrap();
                }
            }
            // CmdSN 1 is in the Command window once the write's status is out.
            if !next_sent && status_pdus(&got).len() == 1 {
                ctx.peer
                    .write_all(&command_bhs(0x00, 0x80, 0, 1, 0))
                    .unwrap();
                next_sent = true;
            }
            if answer.is_none()
                && let Some(waiting) = receiver.as_mut()
            {
                answer = waiting.try_recv().ok();
            }
            if status_pdus(&got).len() == 2 && answer.is_some() {
                Hook::Close
            } else {
                Hook::Continue
            }
        },
    );
    DestroyedWhileCollecting {
        answer,
        unbound,
        got,
    }
}

/// The command of task 0 collects Data-Out.
fn collecting(state: &TargetThreadState) -> bool {
    state
        .command_ref(0)
        .is_some_and(|command| matches!(command.stage, super::LiveStage::Collecting(_)))
}

/// The R2T of task 0 is on the socket, and its command already collects.
fn r2t_on_the_socket(state: &TargetThreadState) -> bool {
    collecting(state)
        && state.connections[0]
            .as_ref()
            .is_some_and(|connection| !connection.batch.is_empty())
}

/// The first status went to the command on the gone LUN and said so, the
/// second shows the Connection went on, and nothing more was solicited.
fn assert_ended_as_gone(outcome: &DestroyedWhileCollecting) {
    assert!(
        matches!(outcome.answer, Some(Ok(()))),
        "{:?}",
        outcome.answer
    );
    assert!(outcome.unbound, "the Block Device unbound at once");
    let statuses = status_pdus(&outcome.got);
    assert_eq!(statuses.len(), 2);
    assert_eq!(statuses[0][3], STATUS_CHECK_CONDITION);
    assert_eq!(sense_key_asc(&statuses[0]), (0x05, 0x25));
    assert_eq!(r2t_count(&outcome.got), 1, "no further R2T went out");
}

/// The whole 4 KiB of a WRITE(10), in two Data-Out PDUs.
fn write_data_out() -> Vec<Vec<u8>> {
    vec![
        data_out_pdu(0, 0, &[0x5Au8; 2048], false),
        data_out_pdu(1, 2048, &[0x5Au8; 2048], true),
    ]
}

/// `lun destroy` while a WRITE collects Data-Out gives its buffer back, so the
/// Block Device unbinds at once. The rest of the sequence is read, and the
/// write ends with LOGICAL UNIT NOT SUPPORTED (ADR-0089).
#[test]
fn lun_destroy_during_data_out_unbinds_and_the_write_ends_on_raw_and_qcow2() {
    let pattern = vec![0xC3u8; 512];
    let (raw_dir, raw_bind) = raw_with_pattern(&pattern);
    let (_qcow_dir, qcow_bind) = qcow_with_pattern(&pattern);
    for bind in [raw_bind, qcow_bind] {
        let outcome =
            destroy_while_collecting(bind, write10(1, 8, 0, false), collecting, &write_data_out());
        assert_ended_as_gone(&outcome);
    }
    let mut image = pattern;
    image.resize(4096, 0);
    assert_eq!(
        std::fs::read(raw_dir.path().join("disk")).expect("image"),
        image,
        "nothing was written"
    );
}

/// The F bit ends a discarded sequence before all of its data.
#[test]
fn an_early_final_bit_ends_a_write_on_a_destroyed_lun() {
    let (_dir, bind, _path) = blank_disk();
    let early = vec![data_out_pdu(0, 0, &[0x5Au8; 2048], true)];
    let outcome = destroy_while_collecting(bind, write10(1, 8, 0, false), collecting, &early);
    assert_ended_as_gone(&outcome);
}

/// The R2T is still on the socket when the LUN goes: its sequence is the one
/// discarded.
#[test]
fn lun_destroy_while_the_r2t_is_sent_discards_its_sequence() {
    let (_dir, bind, _path) = blank_disk();
    let outcome = destroy_while_collecting(
        bind,
        write10(1, 8, 0, false),
        r2t_on_the_socket,
        &write_data_out(),
    );
    assert_ended_as_gone(&outcome);
}

/// A receive of Data-Out bytes into the IoBuf is in flight on Connection 0.
fn receiving_into_the_iobuf(state: &TargetThreadState) -> bool {
    state.connections[0].as_ref().is_some_and(|connection| {
        connection
            .receive
            .as_ref()
            .is_some_and(|receive| receive.role == super::BufferRole::Collect)
    })
}

/// The first Data-Out of a 4 KiB WRITE(10), split so that its header and the
/// first 1024 bytes of its data go first.
fn split_first_data_out() -> (Vec<u8>, Vec<u8>) {
    let first = data_out_pdu(0, 0, &[0x5Au8; 2048], false);
    let (head, tail) = first.split_at(BHS_LENGTH + 1024);
    (head.to_vec(), tail.to_vec())
}

/// A Data-Out whose bytes come in two parts goes into the IoBuf: the part
/// that came with its header is copied from the Receive buffer, and the
/// rest is received straight there (ADR-0136). The second Data-Out arrives
/// whole, and is copied once.
#[test]
fn a_data_out_received_in_parts_lands_in_the_iobuf() {
    let (_dir, bind, path) = blank_disk();
    let (head, tail) = split_first_data_out();
    let (local, mut peer) = nonblocking_pair();
    peer.write_all(&write10(1, 8, 0, false)).unwrap();
    let mut got = Vec::new();
    let (mut sent_head, mut sent_rest) = (false, false);
    let seen = drive_session(
        Digest::None,
        Digest::None,
        4096,
        local,
        peer,
        0,
        0,
        Some(bind),
        |ctx| {
            drain(ctx.peer, &mut got);
            if !sent_head && saw_r2t(&got) {
                ctx.peer.write_all(&head).unwrap();
                sent_head = true;
            } else if sent_head && !sent_rest && receiving_into_the_iobuf(ctx.state) {
                ctx.peer.write_all(&tail).unwrap();
                ctx.peer
                    .write_all(&data_out_pdu(1, 2048, &[0xA5u8; 2048], true))
                    .unwrap();
                sent_rest = true;
            }
            if status_pdus(&got).len() == 1 {
                Hook::Close
            } else {
                Hook::Continue
            }
        },
    );
    assert!(sent_rest, "the first receive into the IoBuf ended short");
    let statuses = status_pdus(&got);
    assert_eq!(statuses[0][3], 0);
    let disk = std::fs::read(&path).expect("read back");
    assert_eq!(disk[..2048], [0x5Au8; 2048]);
    assert_eq!(disk[2048..4096], [0xA5u8; 2048]);
    let (copies, _allocs) = command_counts(&seen);
    assert_eq!(copies, 2);
}

/// `lun destroy` while a receive into a WRITE's IoBuf is in flight unbinds
/// the Block Device at once. Its medium region is an Orphaned medium region
/// until the receive ends and gives the IoBuf back, and the write ends as
/// for any destroy during Data-Out (ADR-0089, ADR-0136).
#[test]
fn lun_destroy_during_a_receive_into_the_iobuf_orphans_its_region_until_it_ends() {
    let (_dir, bind, path) = blank_disk();
    let (head, tail) = split_first_data_out();
    let (local, mut peer) = nonblocking_pair();
    peer.write_all(&write10(1, 8, 0, false)).unwrap();
    let mut got = Vec::new();
    let mut sent_head = false;
    let mut receiver = None;
    let mut answer = None;
    let mut unbound = false;
    let mut orphaned_while_receiving = None;
    let mut orphaned_after = None;
    drive_session(
        Digest::None,
        Digest::None,
        4096,
        local,
        peer,
        0,
        0,
        Some(bind),
        |ctx| {
            drain(ctx.peer, &mut got);
            if !sent_head && saw_r2t(&got) {
                ctx.peer.write_all(&head).unwrap();
                sent_head = true;
            } else if sent_head && receiver.is_none() && receiving_into_the_iobuf(ctx.state) {
                let (reply, waiting) = tokio::sync::oneshot::channel();
                let _ = ctx
                    .state
                    .close_lun(ctx.ring, riscsi_scsi::LunNumber::new(1), reply);
                unbound = ctx.state.buffered_ios.iter().all(Option::is_none);
                orphaned_while_receiving = Some(ctx.ring.retired_regions());
                receiver = Some(waiting);
                ctx.peer.write_all(&tail).unwrap();
                ctx.peer
                    .write_all(&data_out_pdu(1, 2048, &[0xA5u8; 2048], true))
                    .unwrap();
                ctx.peer
                    .write_all(&command_bhs(0x00, 0x80, 0, 1, 0))
                    .unwrap();
            }
            if answer.is_none()
                && let Some(waiting) = receiver.as_mut()
            {
                answer = waiting.try_recv().ok();
            }
            if status_pdus(&got).len() == 2 && answer.is_some() {
                orphaned_after = Some(ctx.ring.retired_regions());
                Hook::Close
            } else {
                Hook::Continue
            }
        },
    );
    let outcome = DestroyedWhileCollecting {
        answer,
        unbound,
        got,
    };
    assert_ended_as_gone(&outcome);
    assert_eq!(orphaned_while_receiving, Some(1));
    assert_eq!(orphaned_after, Some(0), "the region goes with the IoBuf");
    assert_eq!(
        std::fs::read(&path).expect("image"),
        [0u8; 4096],
        "nothing was written"
    );
}

/// A parameter list is collected into a medium buffer too.
#[test]
fn lun_destroy_during_a_mode_select_list_ends_it() {
    let (_dir, bind, _path) = blank_disk();
    let list = [0u8; 24];
    let mut command = command_bhs(0x15, 0xA0, 24, 0, 1);
    command[33] = 0x10;
    command[36] = 24;
    let data_out = vec![data_out_pdu(0, 0, &list, true)];
    let outcome = destroy_while_collecting(bind, command, collecting, &data_out);
    assert_ended_as_gone(&outcome);
}

/// COMPARE AND WRITE holds the buffer for its read as well, and both go back.
#[test]
fn lun_destroy_during_compare_and_write_gives_both_buffers_back() {
    let (_dir, bind, path) = blank_disk();
    let data_out = vec![data_out_pdu(0, 0, &[0u8; 1024], true)];
    let outcome =
        destroy_while_collecting(bind, compare_and_write_bhs(0, 1), collecting, &data_out);
    assert_ended_as_gone(&outcome);
    assert_eq!(std::fs::read(&path).expect("image"), [0u8; 4096]);
}

/// A Data-Out of a discarded sequence that fails its digest gets a Reject.
/// The status still names the gone LUN, not the digest, and waits for the
/// Reject when that Data-Out carried the F bit.
fn discarded_with_digests(first_good: bool, last_good: bool) -> Vec<Vec<u8>> {
    let (_dir, bind, _path) = blank_disk();
    let (local, mut peer) = nonblocking_pair();
    peer.write_all(&write10(1, 2, 0, false)).unwrap();
    let mut got = Vec::new();
    let mut destroyed = false;
    let mut sent_last = false;
    drive_session(
        Digest::None,
        Digest::Crc32c,
        512,
        local,
        peer,
        0,
        0,
        Some(bind),
        |ctx| {
            drain(ctx.peer, &mut got);
            let pdus = digested_pdus(&got);
            let r2t = pdus
                .iter()
                .any(|pdu| opcode_is(pdu, PduOpcode::ReadyToTransfer));
            if r2t && !destroyed {
                let (reply, _answer) = tokio::sync::oneshot::channel();
                let _ = ctx
                    .state
                    .close_lun(ctx.ring, riscsi_scsi::LunNumber::new(1), reply);
                let pdu = seal(data_out_pdu(0, 0, &[0x5Au8; 512], false), first_good);
                ctx.peer.write_all(&pdu).unwrap();
                destroyed = true;
            }
            let rejected = pdus.iter().any(|pdu| opcode_is(pdu, PduOpcode::Reject));
            if destroyed && !sent_last && (first_good || rejected) {
                let pdu = seal(data_out_pdu(1, 512, &[0x5Au8; 512], true), last_good);
                ctx.peer.write_all(&pdu).unwrap();
                sent_last = true;
            }
            if pdus
                .iter()
                .any(|pdu| opcode_is(pdu, PduOpcode::ScsiResponse))
            {
                Hook::Close
            } else {
                Hook::Continue
            }
        },
    );
    digested_pdus(&got)
}

fn assert_gone_after_reject(pdus: &[Vec<u8>]) {
    let status = pdus
        .iter()
        .find(|pdu| opcode_is(pdu, PduOpcode::ScsiResponse))
        .expect("SCSI Response");
    assert_eq!(status[3], STATUS_CHECK_CONDITION);
    assert_eq!(sense_key_asc(&status[..status.len() - 4]), (0x05, 0x25));
    let order: Vec<_> = pdus
        .iter()
        .filter(|pdu| !opcode_is(pdu, PduOpcode::ReadyToTransfer))
        .map(|pdu| bhs_opcode(&pdu[..BHS_LENGTH]))
        .collect();
    assert_eq!(
        order,
        vec![PduOpcode::Reject as u8, PduOpcode::ScsiResponse as u8]
    );
}

#[test]
fn a_bad_digest_while_discarding_is_rejected_and_the_write_ends_as_gone() {
    assert_gone_after_reject(&discarded_with_digests(false, true));
}

#[test]
fn a_bad_digest_on_the_final_discarded_data_out_ends_the_write_after_the_reject() {
    assert_gone_after_reject(&discarded_with_digests(true, false));
}

/// Target close while a WRITE collects Data-Out: its buffer goes back, so the
/// medium region is unregistered rather than left behind (ADR-0089).
#[test]
fn target_close_during_data_out_unregisters_the_medium_region() {
    let (_dir, bind, _path) = blank_disk();
    let (local, mut peer) = nonblocking_pair();
    peer.write_all(&write10(1, 2, 0, false)).unwrap();
    let mut region = None;
    let mut receiver = None;
    let mut answer = None;
    let mut unregistered = None;
    drive_session(
        Digest::None,
        Digest::None,
        4096,
        local,
        peer,
        0,
        0,
        Some(bind),
        |ctx| {
            let due = receiver.is_none() && collecting(ctx.state);
            if due {
                let name = riscsi_blockdev::BlockDeviceName::new("disk").expect("name");
                region = device_named(ctx.state, &name).map(|entry| entry.io.region());
                let (reply, waiting) = tokio::sync::oneshot::channel();
                let _ = ctx.state.begin_shutdown(ctx.ring, reply, false);
                receiver = Some(waiting);
            }
            if answer.is_none()
                && let Some(waiting) = receiver.as_mut()
            {
                answer = waiting.try_recv().ok();
            }
            if answer.is_some() {
                unregistered = region.map(|region| ctx.ring.free_buffers(region).is_err());
                Hook::Close
            } else {
                Hook::Continue
            }
        },
    );
    assert!(matches!(answer, Some(Ok(()))), "{answer:?}");
    assert_eq!(
        unregistered,
        Some(true),
        "the medium region was unregistered"
    );
}

/// Target close while a READ sends its Data-In from the IoBuf: the medium
/// region is unregistered, and no Orphaned medium region is left once the
/// close has answered, since closing the Connection gives the IoBuf back.
#[test]
fn target_close_during_data_in_leaves_no_orphaned_region() {
    let (_dir, bind) = raw_with_pattern(&[0xA5u8; 4096]);
    let (local, mut peer) = nonblocking_pair();
    peer.write_all(&read10(1, 8, 0)).unwrap();
    let mut region = None;
    let mut receiver = None;
    let mut answer = None;
    let mut left = None;
    drive_session(
        Digest::None,
        Digest::None,
        1024,
        local,
        peer,
        0,
        0,
        Some(bind),
        |ctx| {
            let from_iobuf = ctx
                .state
                .send_run_ref(0)
                .is_some_and(|run| sends_from_iobuf(&run.data_in));
            if receiver.is_none() && from_iobuf {
                let name = riscsi_blockdev::BlockDeviceName::new("raw0").expect("name");
                region = device_named(ctx.state, &name).map(|entry| entry.io.region());
                let (reply, waiting) = tokio::sync::oneshot::channel();
                let _ = ctx.state.begin_shutdown(ctx.ring, reply, false);
                receiver = Some(waiting);
            }
            if answer.is_none()
                && let Some(waiting) = receiver.as_mut()
            {
                answer = waiting.try_recv().ok();
            }
            if answer.is_some() {
                let unregistered =
                    region.is_some_and(|region| ctx.ring.free_buffers(region).is_err());
                left = Some((unregistered, ctx.ring.retired_regions()));
                Hook::Close
            } else {
                Hook::Continue
            }
        },
    );
    assert!(matches!(answer, Some(Ok(()))), "{answer:?}");
    assert_eq!(left, Some((true, 0)));
}

/// A READ whose Data-In is copied, for its data digest, and finds no PDU
/// buffer free closes the Connection, and its IoBuf goes back to the medium
/// region rather than being dropped.
#[test]
fn a_copied_read_without_a_data_buffer_returns_its_iobuf() {
    let (_dir, bind) = raw_with_pattern(&[0xA5u8; 4096]);
    let (local, mut peer) = nonblocking_pair();
    peer.write_all(&read10(1, 8, 0)).unwrap();
    let mut held: Option<Vec<uring::Buffer>> = None;
    let mut free_before = None;
    let mut free_after = None;
    drive_session(
        Digest::None,
        Digest::Crc32c,
        4096,
        local,
        peer,
        0,
        0,
        Some(bind),
        |ctx| {
            let region = ctx
                .state
                .buffered_ios
                .iter()
                .flatten()
                .next()
                .map(|entry| entry.io.region())
                .expect("bound");
            let free = ctx.ring.free_buffers(region).expect("medium region");
            if free_before.is_none() {
                free_before = Some(free);
            }
            if held.is_none() && ctx.state.command_ref(0).is_some() {
                let data_region = ctx.state.connections[0]
                    .as_ref()
                    .expect("connection")
                    .data_region;
                let mut buffers = Vec::new();
                while let Ok(buffer) = ctx.ring.checkout(data_region) {
                    buffers.push(buffer);
                }
                held = Some(buffers);
            }
            let closing = ctx.state.connections[0]
                .as_ref()
                .is_none_or(|connection| connection.closing);
            if free_after.is_none() && held.is_some() && closing {
                free_after = Some(free);
                ctx.ring.give_back_all(held.take().unwrap_or_default());
            }
            if ctx.state.connections[0].is_none() {
                Hook::Close
            } else {
                Hook::Continue
            }
        },
    );
    assert!(free_after.is_some(), "the connection never closed");
    assert_eq!(free_after, free_before);
}

#[test]
fn closing_a_connection_releases_a_waiting_write() {
    let (_dir, bind, _path) = blank_disk();
    let (local, mut peer) = nonblocking_pair();
    peer.write_all(&command_bhs(0x00, 0x80, 0, 0, 1)).unwrap();
    let mut got = Vec::new();
    let number = riscsi_scsi::LunNumber::new(1);
    let name = riscsi_blockdev::BlockDeviceName::new("disk").expect("name");
    let mut sent = false;
    let mut sent_data = false;
    let mut free_while_waiting = None;
    let mut closing = false;
    let mut free_after = None;
    drive_session(
        Digest::None,
        Digest::None,
        4096,
        local,
        peer,
        0,
        0,
        Some(bind),
        |ctx| {
            drain(ctx.peer, &mut got);
            if status_pdus(&got).len() == 1 && !sent {
                push_task(ctx.state, Some(older_sequence(number, 1)));
                ctx.peer.write_all(&write10(1, 1, 1, false)).unwrap();
                sent = true;
            }
            if sent && !sent_data && saw_r2t(&got) {
                ctx.peer
                    .write_all(&data_out_pdu(0, 0, &[0x5Au8; 512], true))
                    .unwrap();
                sent_data = true;
            }
            let entry = device_named(ctx.state, &name).expect("device");
            let region = entry.io.region();
            if ctx.state.commands_waiting == 1 && !closing {
                free_while_waiting = ctx.ring.free_buffers(region).ok();
                ctx.state.release_held_command(ctx.ring, 0);
                free_after = ctx.ring.free_buffers(region).ok();
                closing = true;
                return Hook::Close;
            }
            Hook::Continue
        },
    );
    assert_eq!(free_while_waiting, Some(1), "the write holds its data");
    assert_eq!(free_after, Some(2), "the data came back");
}

const TMF_ITT: u32 = 0x77;

/// A Task Management Function Request for LUN 1, marked for immediate delivery.
fn tmf_bhs(function: u8, referenced: u32, cmd_sn: u32) -> [u8; BHS_LENGTH] {
    let mut bhs = [0u8; BHS_LENGTH];
    bhs[0] = PduOpcode::ScsiTaskManagement as u8 | 0x40;
    bhs[1] = 0x80 | function;
    bhs[9] = 1;
    write_u32_be(&mut bhs[16..20], TMF_ITT);
    write_u32_be(&mut bhs[20..24], referenced);
    write_u32_be(&mut bhs[24..28], cmd_sn);
    bhs
}

fn tmf_response(buf: &[u8]) -> Option<u8> {
    let mut found = None;
    each_pdu(buf, |pdu| {
        if pdu[0] & 0x3F == 0x22 {
            assert_eq!(read_be_u32(&pdu[16..20]), TMF_ITT);
            found = Some(pdu[2]);
        }
    });
    found
}

/// The task tag every command in these tests carries.
fn command_itt() -> u32 {
    read_be_u32(&command_bhs(0x00, 0x80, 0, 0, 1)[16..20])
}

/// ABORT TASK of a WRITE that is waiting for its Data-Out. The Data-Out goes
/// out anyway, as it may on a real wire, and a READ must still work afterwards.
#[test]
fn abort_task_ends_a_collecting_write_and_drops_its_late_data_out() {
    let (_dir, bind, path) = blank_disk();
    let (local, mut peer) = nonblocking_pair();
    peer.write_all(&write10(1, 1, 0, false)).unwrap();
    let mut got = Vec::new();
    let mut aborted = false;
    let mut read_sent = false;
    drive_session(
        Digest::None,
        Digest::None,
        4096,
        local,
        peer,
        0,
        0,
        Some(bind),
        |ctx| {
            drain(ctx.peer, &mut got);
            if !aborted && saw_r2t(&got) {
                ctx.peer.write_all(&tmf_bhs(1, command_itt(), 1)).unwrap();
                aborted = true;
            }
            if !read_sent && tmf_response(&got).is_some() {
                ctx.peer
                    .write_all(&data_out_pdu(0, 0, &[0x5Au8; 512], true))
                    .unwrap();
                ctx.peer.write_all(&read10(1, 1, 1)).unwrap();
                read_sent = true;
            }
            if status_pdus(&got).is_empty() {
                Hook::Continue
            } else {
                Hook::Close
            }
        },
    );
    assert_eq!(tmf_response(&got), Some(TMF_FUNCTION_COMPLETE));
    let statuses = status_pdus(&got);
    assert_eq!(statuses.len(), 1, "only the READ has a status");
    assert_eq!(statuses[0][3], 0);
    assert_eq!(
        std::fs::read(&path).expect("image"),
        [0u8; 4096],
        "nothing was written"
    );
    assert_tmf_response_opens_the_window(&got);
}

/// Abort the READ while its Ring operation runs: the response must wait for
/// that operation, and no status may follow.
#[test]
fn abort_task_of_running_medium_work_answers_after_the_operation_ends() {
    let (_dir, bind, _path) = blank_disk();
    let (local, mut peer) = nonblocking_pair();
    peer.write_all(&read10(1, 8, 0)).unwrap();
    let mut got = Vec::new();
    let mut aborted = false;
    let mut pending_seen = false;
    let name = riscsi_blockdev::BlockDeviceName::new("disk").expect("name");
    let mut free_after = None;
    drive_session(
        Digest::None,
        Digest::None,
        4096,
        local,
        peer,
        0,
        0,
        Some(bind),
        |ctx| {
            drain(ctx.peer, &mut got);
            let running = ctx.state.tasks.tasks().any(|task| task.inflight.is_some());
            if !aborted && running {
                ctx.state
                    .on_task_management(ctx.ring, 0, &tmf_bhs(1, command_itt(), 1));
                aborted = true;
                pending_seen = tmf_response(&got).is_none();
            }
            if tmf_response(&got).is_none() {
                return Hook::Continue;
            }
            let entry = device_named(ctx.state, &name).expect("device");
            free_after = ctx.ring.free_buffers(entry.io.region()).ok();
            Hook::Close
        },
    );
    assert!(aborted, "the READ was running");
    assert!(pending_seen, "the response waited for the Ring operation");
    assert_eq!(tmf_response(&got), Some(TMF_FUNCTION_COMPLETE));
    assert!(status_pdus(&got).is_empty(), "no status follows the abort");
    assert_eq!(free_after, Some(2), "the medium buffer came back");
    assert_tmf_response_opens_the_window(&got);
}

const LOGOUT_ITT: u32 = 0x88;

/// A Logout Request that is not marked for immediate delivery.
fn logout_bhs(reason: u8, cid: u16, cmd_sn: u32) -> [u8; BHS_LENGTH] {
    let mut bhs = [0u8; BHS_LENGTH];
    bhs[0] = PduOpcode::LogoutRequest as u8;
    bhs[1] = 0x80 | reason;
    write_u32_be(&mut bhs[16..20], LOGOUT_ITT);
    bhs[20..22].copy_from_slice(&cid.to_be_bytes());
    write_u32_be(&mut bhs[24..28], cmd_sn);
    bhs
}

/// The Logout Response in `buf`: its response code and StatSN.
fn logout_response(buf: &[u8]) -> Option<(u8, u32)> {
    let mut found = None;
    each_pdu(buf, |pdu| {
        if pdu[0] & 0x3F == PduOpcode::LogoutResponse as u8 {
            assert_eq!(read_be_u32(&pdu[16..20]), LOGOUT_ITT);
            found = Some((pdu[2], read_be_u32(&pdu[24..28])));
        }
    });
    found
}

/// Opcodes of every PDU in `buf`, in order.
fn opcodes(buf: &[u8]) -> Vec<u8> {
    let mut found = Vec::new();
    each_pdu(buf, |pdu| found.push(pdu[0] & 0x3F));
    found
}

#[test]
fn logout_verdict_follows_the_reason_code() {
    use super::logout::{LogoutVerdict, logout_verdict};
    let cids = [7, 8];
    assert_eq!(logout_verdict(0, 0, 7, &cids), LogoutVerdict::CloseSession);
    assert_eq!(
        logout_verdict(0, 9, 7, &cids),
        LogoutVerdict::CloseSession,
        "CID unused"
    );
    assert_eq!(logout_verdict(1, 7, 7, &cids), LogoutVerdict::Close);
    assert_eq!(logout_verdict(1, 8, 7, &cids), LogoutVerdict::CloseOther(8));
    assert_eq!(logout_verdict(1, 9, 7, &cids), LogoutVerdict::Respond(1));
    assert_eq!(logout_verdict(2, 7, 7, &cids), LogoutVerdict::Respond(2));
    assert_eq!(logout_verdict(3, 7, 7, &cids), LogoutVerdict::Fault);
}

#[test]
fn logout_asked_names_the_reason_code() {
    use super::logout::logout_asked;
    assert_eq!(logout_asked(0, 9), "close the session");
    assert_eq!(logout_asked(1, 8), "close connection 8");
    assert_eq!(logout_asked(2, 8), "remove connection 8 for recovery");
    assert_eq!(logout_asked(3, 8), "reserved reason 3");
}

/// Send one Logout Request on an idle Connection and, when it stays open, a
/// READ after it. Returns the Logout Response, the PDUs received and whether the
/// Connection was gone at the end.
fn idle_logout(reason: u8, cid: u16, cmd_sn: u32, then_read: bool) -> (Vec<u8>, bool) {
    let (_dir, bind, _path) = blank_disk();
    let (local, mut peer) = nonblocking_pair();
    peer.write_all(&logout_bhs(reason, cid, cmd_sn)).unwrap();
    let mut got = Vec::new();
    let mut read_sent = false;
    let mut gone = false;
    drive_session(
        Digest::None,
        Digest::None,
        4096,
        local,
        peer,
        0,
        0,
        Some(bind),
        |ctx| {
            drain(ctx.peer, &mut got);
            gone = ctx.state.connections[0].is_none();
            if then_read && !read_sent && logout_response(&got).is_some() {
                ctx.peer.write_all(&read10(1, 1, 1)).unwrap();
                read_sent = true;
            }
            if then_read && !status_pdus(&got).is_empty() {
                Hook::Close
            } else {
                Hook::Continue
            }
        },
    );
    (got, gone)
}

#[test]
fn logout_of_the_session_answers_and_closes() {
    for (reason, cid) in [(0, 0), (0, 9), (1, 1)] {
        let (got, gone) = idle_logout(reason, cid, 0, false);
        assert_eq!(logout_response(&got), Some((0, 0)), "reason {reason}");
        assert_eq!(opcodes(&got), [PduOpcode::LogoutResponse as u8]);
        assert!(gone, "the Connection closed after reason {reason}");
    }
}

#[test]
fn logout_of_another_connection_leaves_this_one_open() {
    let (got, gone) = idle_logout(1, 5, 0, true);
    assert_eq!(logout_response(&got).map(|(code, _)| code), Some(1));
    let statuses = status_pdus(&got);
    assert_eq!(statuses.len(), 1, "the READ after it ran");
    assert_eq!(statuses[0][3], 0);
    assert!(!gone);
}

#[test]
fn logout_for_recovery_is_refused_and_leaves_this_one_open() {
    let (got, gone) = idle_logout(2, 0, 0, true);
    assert_eq!(logout_response(&got).map(|(code, _)| code), Some(2));
    let statuses = status_pdus(&got);
    assert_eq!(statuses.len(), 1, "the READ after it ran");
    assert_eq!(statuses[0][3], 0);
    assert!(!gone);
}

/// Send one PDU that is not immediate, with a CmdSN outside the Command
/// window, and a READ with CmdSN 0 behind it. Returns the PDUs received and
/// whether the Connection was gone at the end.
fn outside_the_window_then_read(request: &[u8]) -> (Vec<u8>, bool) {
    let (_dir, bind, _path) = blank_disk();
    let (local, mut peer) = nonblocking_pair();
    peer.write_all(request).unwrap();
    peer.write_all(&read10(1, 1, 0)).unwrap();
    let mut got = Vec::new();
    let mut gone = false;
    drive_session(
        Digest::None,
        Digest::None,
        4096,
        local,
        peer,
        0,
        0,
        Some(bind),
        |ctx| {
            drain(ctx.peer, &mut got);
            gone = closing(ctx.state);
            if gone || !status_pdus(&got).is_empty() {
                Hook::Close
            } else {
                Hook::Continue
            }
        },
    );
    (got, gone)
}

/// RFC 7143 4.2.2.1: a PDU that is not immediate and lies outside the Command
/// window is silently ignored, whatever kind it is.
#[test]
fn a_pdu_outside_the_command_window_is_ignored() {
    let mut nop_out = nop_out_ping();
    nop_out[0] &= !0x40;
    write_u32_be(&mut nop_out[24..28], 5);
    let mut abort_task_set = tmf_bhs(ABORT_TASK_SET, RESERVED_TAG, 5);
    abort_task_set[0] &= !0x40;
    for (request, reply) in [
        (logout_bhs(0, 0, 5).to_vec(), PduOpcode::LogoutResponse),
        (nop_out.to_vec(), PduOpcode::NopIn),
        (
            text_request(0x80, TEXT_ITT, NO_TTT, 5, b"SendTargets=\0"),
            PduOpcode::TextResponse,
        ),
        (
            abort_task_set.to_vec(),
            PduOpcode::ScsiTaskManagementResponse,
        ),
    ] {
        let (got, gone) = outside_the_window_then_read(&request);
        assert!(!gone, "{reply:?}: the Connection stayed");
        assert!(
            !opcodes(&got).contains(&(reply as u8)),
            "{reply:?}: nothing answered it"
        );
        let statuses = status_pdus(&got);
        assert_eq!(statuses.len(), 1, "{reply:?}: the READ ran");
        assert_eq!(window_of(&statuses[0]).0, 1, "{reply:?}: it took no CmdSN");
    }
}

/// Send one PDU on an idle Connection. Once a PDU with `reply` as its opcode
/// has come back, send a READ with CmdSN 0. Returns the PDUs received and
/// whether the Connection was gone at the end.
fn pdu_then_read(request: &[u8], reply: PduOpcode) -> (Vec<u8>, bool) {
    let (_dir, bind, _path) = blank_disk();
    let (local, mut peer) = nonblocking_pair();
    peer.write_all(request).unwrap();
    let mut got = Vec::new();
    let mut read_sent = false;
    let mut gone = false;
    drive_session(
        Digest::None,
        Digest::None,
        4096,
        local,
        peer,
        0,
        0,
        Some(bind),
        |ctx| {
            drain(ctx.peer, &mut got);
            gone = ctx.state.connections[0].is_none();
            if !read_sent && opcodes(&got).contains(&(reply as u8)) {
                ctx.peer.write_all(&read10(1, 1, 0)).unwrap();
                read_sent = true;
            }
            if gone || !status_pdus(&got).is_empty() {
                Hook::Close
            } else {
                Hook::Continue
            }
        },
    );
    (got, gone)
}

#[test]
fn an_immediate_pdu_is_taken_with_a_cmd_sn_ahead_of_exp_cmd_sn() {
    let mut nop_out = nop_out_ping();
    write_u32_be(&mut nop_out[24..28], 5);
    let text = text_request_bhs(0x80, true, TEXT_ITT, NO_TTT, 5, 0);
    // Its RefCmdSN is not below its CmdSN, so it names no command that was
    // lost on the way (RFC 7143 11.6.1 b).
    let mut abort_task = tmf_bhs(1, 0x1234, 5);
    write_u32_be(&mut abort_task[32..36], 5);
    for (request, reply) in [
        (nop_out, PduOpcode::NopIn),
        (text, PduOpcode::TextResponse),
        (abort_task, PduOpcode::ScsiTaskManagementResponse),
    ] {
        let (got, gone) = pdu_then_read(&request, reply);
        assert!(!gone, "{reply:?}: the Connection stayed");
        let reply_pdu = last_pdu(&got, reply as u8);
        assert_eq!(window_of(&reply_pdu).0, 0, "{reply:?}: ExpCmdSN stayed");
        let statuses = status_pdus(&got);
        assert_eq!(statuses.len(), 1, "{reply:?}: CmdSN 0 was still free");
        assert_eq!(statuses[0][3], 0);
    }
}

#[test]
fn an_immediate_logout_is_taken_with_a_cmd_sn_ahead_of_exp_cmd_sn() {
    let mut logout = logout_bhs(0, 0, 5);
    logout[0] |= 0x40;
    let (got, gone) = pdu_then_read(&logout, PduOpcode::ScsiResponse);
    assert_eq!(logout_response(&got), Some((0, 0)));
    assert!(gone);
}

#[test]
fn logout_with_a_reserved_reason_closes_without_a_response() {
    take_close_lines();
    let (got, gone) = idle_logout(3, 0, 0, false);
    assert!(got.is_empty());
    assert!(gone);
    assert!(ended_the_session(
        "Logout Request with reserved reason code 3"
    ));
}

/// What a Logout sent while a READ runs left behind.
struct RunningLogout {
    got: Vec<u8>,
    pending_seen: bool,
    gone: bool,
    free_after: Option<usize>,
    tasks_left: usize,
}

/// Start a READ, and once its Ring operation runs, send a Logout Request.
/// `finish` is called each turn after that and may change the state.
fn logout_while_reading(
    finish: impl FnMut(&mut TargetThreadState, &IORing, &mut bool),
) -> RunningLogout {
    logout_while_reading_after(false, finish)
}

/// As [`logout_while_reading`], with the operation reporting no abort.
fn logout_after_the_operation_finished(
    finish: impl FnMut(&mut TargetThreadState, &IORing, &mut bool),
) -> RunningLogout {
    UNABORTED.set(true);
    let outcome = logout_while_reading_after(false, finish);
    UNABORTED.set(false);
    outcome
}

fn logout_while_reading_after(
    abort_first: bool,
    mut finish: impl FnMut(&mut TargetThreadState, &IORing, &mut bool),
) -> RunningLogout {
    let (_dir, bind, _path) = blank_disk();
    let (local, mut peer) = nonblocking_pair();
    peer.write_all(&read10(1, 8, 0)).unwrap();
    let name = riscsi_blockdev::BlockDeviceName::new("disk").expect("name");
    let mut result = RunningLogout {
        got: Vec::new(),
        pending_seen: false,
        gone: false,
        free_after: None,
        tasks_left: 0,
    };
    let mut sent = false;
    drive_session(
        Digest::None,
        Digest::None,
        4096,
        local,
        peer,
        0,
        0,
        Some(bind),
        |ctx| {
            drain(ctx.peer, &mut result.got);
            let running = ctx.state.tasks.tasks().any(|task| task.inflight.is_some());
            if !sent && running {
                if abort_first {
                    ctx.state
                        .on_task_management(ctx.ring, 0, &tmf_bhs(1, command_itt(), 1));
                }
                ctx.state.on_logout(ctx.ring, 0, &logout_bhs(0, 0, 1));
                sent = true;
                result.pending_seen = logout_response(&result.got).is_none();
            }
            if sent {
                finish(ctx.state, ctx.ring, &mut result.pending_seen);
            }
            result.gone = ctx.state.connections[0].is_none();
            if result.free_after.is_none() && logout_response(&result.got).is_some() {
                let entry = device_named(ctx.state, &name).expect("device");
                result.free_after = ctx.ring.free_buffers(entry.io.region()).ok();
            }
            result.tasks_left = ctx.state.tasks.tasks().count();
            Hook::Continue
        },
    );
    assert!(sent, "the READ was running");
    result
}

/// The response waits for the Ring operation, and no status follows it.
#[test]
fn logout_of_running_medium_work_answers_after_the_operation_ends() {
    let outcome = logout_while_reading(|_, _, _| {});
    assert!(
        outcome.pending_seen,
        "the response waited for the operation"
    );
    assert_eq!(logout_response(&outcome.got), Some((0, 0)));
    assert!(status_pdus(&outcome.got).is_empty(), "no status follows");
    assert_eq!(opcodes(&outcome.got), [PduOpcode::LogoutResponse as u8]);
    assert_eq!(outcome.free_after, Some(2), "the medium buffer came back");
    assert!(outcome.gone, "the Connection closed");
    assert_eq!(outcome.tasks_left, 0);
}

/// The operation had already finished when the Logout came, so it reports no
/// abort and no failure. Its next step or its status must not start: no status
/// goes out and no task is left.
#[test]
fn logout_ends_an_operation_that_completes_unaborted() {
    let outcome = logout_after_the_operation_finished(|_, _, _| {});
    assert_eq!(logout_response(&outcome.got), Some((0, 0)));
    assert!(status_pdus(&outcome.got).is_empty(), "no status goes out");
    assert!(outcome.gone);
    assert_eq!(outcome.tasks_left, 0);
}

/// ABORT TASK and Logout both wait for one operation. The Task Management
/// Function Response is queued because a side PDU has the socket when the drain
/// ends, and it still goes out ahead of the Logout Response.
#[test]
fn logout_response_follows_a_held_task_management_response() {
    let mut busy = false;
    let mut released = false;
    let outcome = logout_while_reading_after(true, |state, ring, _| {
        if !busy {
            // A side PDU has the socket.
            state.connections[0]
                .as_mut()
                .expect("connection")
                .rest_on_ring = true;
            busy = true;
        }
        let connection = state.connections[0].as_ref();
        let queued = connection.is_some_and(|connection| {
            connection
                .outgoing
                .iter()
                .any(|outgoing| matches!(outgoing, super::Outgoing::TaskManagement { .. }))
        });
        if !released && queued {
            let stage = connection
                .and_then(|c| c.logout.as_ref())
                .map(|pending| pending.stage);
            assert_eq!(stage, Some(super::logout::LogoutStage::Ready));
            state.connections[0]
                .as_mut()
                .expect("connection")
                .rest_on_ring = false;
            state.release_held(ring, 0);
            released = true;
        }
    });
    assert!(released, "the response was held when the drain ended");
    assert_eq!(
        opcodes(&outcome.got),
        [
            PduOpcode::ScsiTaskManagementResponse as u8,
            PduOpcode::LogoutResponse as u8
        ]
    );
    assert!(outcome.gone);
}

/// A write that waits for its Data-Out has no Ring operation, so the response
/// goes at once and nothing of the command is left.
#[test]
fn logout_of_a_collecting_write_answers_at_once() {
    let (_dir, bind, path) = blank_disk();
    let (local, mut peer) = nonblocking_pair();
    peer.write_all(&write10(1, 1, 0, false)).unwrap();
    let mut got = Vec::new();
    let mut sent = false;
    let mut gone = false;
    drive_session(
        Digest::None,
        Digest::None,
        4096,
        local,
        peer,
        0,
        0,
        Some(bind),
        |ctx| {
            drain(ctx.peer, &mut got);
            if !sent && saw_r2t(&got) {
                ctx.peer.write_all(&logout_bhs(0, 0, 1)).unwrap();
                sent = true;
            }
            gone = ctx.state.connections[0].is_none();
            Hook::Continue
        },
    );
    assert_eq!(logout_response(&got), Some((0, 0)));
    assert!(status_pdus(&got).is_empty());
    assert!(gone);
    assert_eq!(std::fs::read(&path).expect("image"), [0u8; 4096]);
}

/// The answer to one Task Management Function Request on an idle Connection.
fn idle_tmf_response(bhs: [u8; BHS_LENGTH]) -> u8 {
    let (_dir, bind, _path) = blank_disk();
    let (local, mut peer) = nonblocking_pair();
    peer.write_all(&bhs).unwrap();
    let mut got = Vec::new();
    drive_session(
        Digest::None,
        Digest::None,
        4096,
        local,
        peer,
        0,
        0,
        Some(bind),
        |ctx| {
            drain(ctx.peer, &mut got);
            if tmf_response(&got).is_some() {
                Hook::Close
            } else {
                Hook::Continue
            }
        },
    );
    tmf_response(&got).expect("a response")
}

#[test]
fn abort_task_of_a_finished_task_says_it_does_not_exist() {
    assert_eq!(
        idle_tmf_response(tmf_bhs(1, 0x1234, 0)),
        TMF_TASK_DOES_NOT_EXIST
    );
}

#[test]
fn abort_task_on_an_unknown_lun_says_so() {
    let mut bhs = tmf_bhs(1, 0x1234, 0);
    bhs[9] = 9;
    assert_eq!(idle_tmf_response(bhs), TMF_LUN_DOES_NOT_EXIST);
}

#[test]
fn task_reassign_says_reassignment_is_not_supported() {
    let immediate = tmf_bhs(TMF_TASK_REASSIGN, 0x1234, 0);
    let mut in_turn = immediate;
    in_turn[0] &= !0x40;
    for bhs in [immediate, in_turn] {
        assert_eq!(idle_tmf_response(bhs), TMF_REASSIGNMENT_NOT_SUPPORTED);
    }
}

#[test]
fn other_task_management_functions_are_not_supported() {
    // CLEAR ACA, and QUERY TASK from RFC 7144.
    for function in [3, 9] {
        assert_eq!(
            idle_tmf_response(tmf_bhs(function, 0xFFFF_FFFF, 0)),
            TMF_NOT_SUPPORTED,
            "function {function}"
        );
    }
}

#[test]
fn abort_task_takes_a_waiting_command_off_its_range() {
    let (_dir, bind, _path) = blank_disk();
    let (local, mut peer) = nonblocking_pair();
    peer.write_all(&command_bhs(0x00, 0x80, 0, 0, 1)).unwrap();
    let mut got = Vec::new();
    let number = riscsi_scsi::LunNumber::new(1);
    let mut sent = false;
    let mut aborted = false;
    drive_session(
        Digest::None,
        Digest::None,
        4096,
        local,
        peer,
        0,
        0,
        Some(bind),
        |ctx| {
            drain(ctx.peer, &mut got);
            if status_pdus(&got).len() == 1 && !sent {
                push_task(ctx.state, Some(older_sequence(number, 1)));
                ctx.peer.write_all(&read10(1, 1, 1)).unwrap();
                sent = true;
            }
            if sent && !aborted && ctx.state.commands_waiting == 1 {
                ctx.peer.write_all(&tmf_bhs(1, command_itt(), 2)).unwrap();
                aborted = true;
            }
            if tmf_response(&got).is_some() {
                pop_task(ctx.state);
                Hook::Close
            } else {
                Hook::Continue
            }
        },
    );
    assert_eq!(tmf_response(&got), Some(TMF_FUNCTION_COMPLETE));
    assert_eq!(status_pdus(&got).len(), 1, "the waiting READ has no status");
}

/// A NOP-Out while a command runs is answered, and the command still finishes.
#[test]
fn a_nop_out_is_answered_while_a_command_waits() {
    let (_dir, bind, _path) = blank_disk();
    let (local, mut peer) = nonblocking_pair();
    peer.write_all(&command_bhs(0x00, 0x80, 0, 0, 1)).unwrap();
    let mut got = Vec::new();
    let number = riscsi_scsi::LunNumber::new(1);
    let mut sent = false;
    let mut pinged = false;
    let mut released = false;
    let mut nop = nop_out_ping();
    write_u32_be(&mut nop[24..28], 2);
    drive_session(
        Digest::None,
        Digest::None,
        4096,
        local,
        peer,
        0,
        0,
        Some(bind),
        |ctx| {
            drain(ctx.peer, &mut got);
            if status_pdus(&got).len() == 1 && !sent {
                push_task(ctx.state, Some(older_sequence(number, 1)));
                ctx.peer.write_all(&read10(1, 1, 1)).unwrap();
                sent = true;
            }
            if sent && !pinged && ctx.state.commands_waiting == 1 {
                ctx.peer.write_all(&nop).unwrap();
                pinged = true;
            }
            let mut answered = false;
            each_pdu(&got, |pdu| {
                answered |= pdu[0] & 0x3F == PduOpcode::NopIn as u8
            });
            if answered && !released {
                pop_task(ctx.state);
                ctx.state.kick_ready();
                released = true;
            }
            if status_pdus(&got).len() == 2 {
                Hook::Close
            } else {
                Hook::Continue
            }
        },
    );
    assert_eq!(status_pdus(&got)[1][3], 0);
}

fn format_bhs(cmd_sn: u32) -> [u8; BHS_LENGTH] {
    command_bhs(0x04, 0x80, 0, cmd_sn, 1)
}

/// FORMAT UNIT with `list` as its parameter list, on an image of `fill`.
fn format_with_list(list: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let (_dir, bind, path) = blank_disk();
    std::fs::write(&path, vec![0x77u8; 4096]).expect("fill");
    let (local, mut peer) = nonblocking_pair();
    let edtl = u32::try_from(list.len()).unwrap();
    let mut command = command_bhs(0x04, 0xA0, edtl, 0, 1);
    command[33] = if list.len() == 8 { 0x30 } else { 0x10 };
    peer.write_all(&command).unwrap();
    let mut got = Vec::new();
    let mut sent_data = false;
    drive_session(
        Digest::None,
        Digest::None,
        4096,
        local,
        peer,
        0,
        0,
        Some(bind),
        |ctx| {
            drain(ctx.peer, &mut got);
            if !sent_data && saw_r2t(&got) {
                ctx.peer.write_all(&data_out_pdu(0, 0, list, true)).unwrap();
                sent_data = true;
            }
            if status_pdus(&got).is_empty() {
                Hook::Continue
            } else {
                Hook::Close
            }
        },
    );
    (
        status_pdus(&got).remove(0),
        std::fs::read(&path).expect("image"),
    )
}

#[test]
fn a_default_format_erases_the_lu() {
    let (_dir, bind, path) = blank_disk();
    std::fs::write(&path, vec![0x77u8; 4096]).expect("fill");
    let (local, mut peer) = nonblocking_pair();
    peer.write_all(&format_bhs(0)).unwrap();
    let mut got = Vec::new();
    let mut after = None;
    let name = riscsi_scsi::lun_to_iscsi(riscsi_scsi::LunNumber::new(1)).expect("lun");
    drive_session(
        Digest::None,
        Digest::None,
        4096,
        local,
        peer,
        0,
        0,
        Some(bind),
        |ctx| {
            drain(ctx.peer, &mut got);
            if status_pdus(&got).is_empty() {
                return Hook::Continue;
            }
            after = ctx.state.lu_state_mut(&name).map(|state| *state);
            Hook::Close
        },
    );
    assert_eq!(status_pdus(&got)[0][3], 0);
    assert_eq!(std::fs::read(&path).expect("image"), vec![0u8; 4096]);
    assert_eq!(
        after,
        Some(super::LuState::default()),
        "the LU is left idle"
    );
}

fn full_disk() -> (tempfile::TempDir, Bind, std::path::PathBuf) {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("disk");
    std::fs::write(&path, vec![0x77u8; 4096]).expect("image");
    let name = riscsi_blockdev::BlockDeviceName::new("disk").expect("name");
    let device: std::sync::Arc<dyn riscsi_blockdev::BlockDevice> = std::sync::Arc::new(
        riscsi_blockdev::RawFileBlockDevice::open(
            name.clone(),
            riscsi_blockdev::RawFileBlockDeviceConfig::new(&path)
                .with_provisioning(riscsi_blockdev::Provisioning::Full),
        )
        .expect("open disk"),
    );
    (
        dir,
        Bind {
            number: 1,
            removable: false,
            device: Some((name, device)),
        },
        path,
    )
}

/// A fully provisioned LU must keep every LBA mapped (SBC-4 4.7.2), so a
/// format writes zeros and leaves the blocks allocated.
#[test]
fn a_format_of_a_fully_provisioned_lu_writes_zeros() {
    use std::os::unix::fs::MetadataExt;
    let (_dir, bind, path) = full_disk();
    let allocated = std::fs::metadata(&path).expect("metadata").blocks();
    let (local, mut peer) = nonblocking_pair();
    peer.write_all(&format_bhs(0)).unwrap();
    let mut got = Vec::new();
    let mut progress = Vec::new();
    let mut free_after = None;
    let lun = riscsi_scsi::lun_to_iscsi(riscsi_scsi::LunNumber::new(1)).expect("lun");
    drive_session(
        Digest::None,
        Digest::None,
        4096,
        local,
        peer,
        0,
        0,
        Some(bind),
        |ctx| {
            drain(ctx.peer, &mut got);
            if let super::LunPresence::Bound { state, .. } = ctx.state.presence_of(&lun).0 {
                progress.push(state.format);
            }
            if status_pdus(&got).is_empty() {
                return Hook::Continue;
            }
            let name = riscsi_blockdev::BlockDeviceName::new("disk").expect("name");
            let entry = device_named(ctx.state, &name).expect("device");
            free_after = ctx.ring.free_buffers(entry.io.region()).ok();
            Hook::Close
        },
    );
    assert_eq!(status_pdus(&got).remove(0)[3], 0);
    assert_eq!(std::fs::read(&path).expect("image"), [0u8; 4096]);
    let after = std::fs::metadata(&path).expect("metadata").blocks();
    assert_eq!(after, allocated, "nothing was punched");
    assert_eq!(free_after, Some(2), "the zeros came back");
    assert_eq!(progress.last(), Some(&super::FormatState::Idle));
}

#[test]
fn a_format_with_a_plain_header_erases_the_lu() {
    for list in [&[0u8; 4][..], &[0u8; 8][..]] {
        let (status, image) = format_with_list(list);
        assert_eq!(status[3], 0, "{} byte header", list.len());
        assert_eq!(image, vec![0u8; 4096]);
    }
}

#[test]
fn a_refused_format_header_leaves_the_lu_alone() {
    let (status, image) = format_with_list(&[0, 0, 0, 8]);
    assert_eq!(sense_key_asc(&status), (0x05, 0x26), "defect list");
    assert_eq!(image, vec![0x77u8; 4096]);
}

#[test]
fn a_format_hides_what_a_backing_file_holds() {
    let dir = tempfile::tempdir().expect("tempdir");
    std::fs::write(dir.path().join("base.raw"), vec![0x22u8; 4096]).expect("backing file");
    let overlay = dir.path().join("overlay.qcow2");
    let mut spec = riscsi_qcow2::ImageSpec::empty(4096);
    spec.backing_name = Some("base.raw".into());
    spec.backing_kind = Some(riscsi_qcow2::BackingKind::Raw);
    riscsi_qcow2::write_image(&overlay, &spec).expect("overlay");
    let name = riscsi_blockdev::BlockDeviceName::new("qcow0").expect("name");
    let device: std::sync::Arc<dyn riscsi_blockdev::BlockDevice> = std::sync::Arc::new(
        riscsi_blockdev::Qcow2BlockDevice::open(
            name.clone(),
            riscsi_blockdev::Qcow2BlockDeviceConfig::new(&overlay),
        )
        .expect("open disk"),
    );
    let bind = Bind {
        number: 1,
        removable: false,
        device: Some((name, device)),
    };
    let (local, peer) = nonblocking_pair();
    let commands = [read10(1, 8, 0), format_bhs(1), read10(1, 8, 2)];
    let mut got = Vec::new();
    let mut queued = 0;
    drive_session(
        Digest::None,
        Digest::None,
        4096,
        local,
        peer,
        0,
        0,
        Some(bind),
        |ctx| {
            drain(ctx.peer, &mut got);
            if push_ready(ctx.peer, &got, &commands, &mut queued) {
                Hook::Close
            } else {
                Hook::Continue
            }
        },
    );
    let payload = data_in_payload(&got);
    assert_eq!(payload.len(), 8192);
    assert_eq!(
        payload[..4096],
        [0x22u8; 4096],
        "the Backing file shows through"
    );
    assert_eq!(payload[4096..], [0u8; 4096], "the format hides it");
    assert_eq!(
        std::fs::read(dir.path().join("base.raw")).expect("backing file"),
        vec![0x22u8; 4096],
        "the Backing file is not written"
    );
}

#[test]
fn a_format_waits_for_older_commands_on_its_lu() {
    let (_dir, bind, path) = blank_disk();
    std::fs::write(&path, vec![0x77u8; 4096]).expect("fill");
    let (local, mut peer) = nonblocking_pair();
    peer.write_all(&command_bhs(0x00, 0x80, 0, 0, 1)).unwrap();
    let mut got = Vec::new();
    let number = riscsi_scsi::LunNumber::new(1);
    let lun = riscsi_scsi::lun_to_iscsi(number).expect("lun");
    let mut sent = false;
    let mut untouched = None;
    let mut released = false;
    drive_session(
        Digest::None,
        Digest::None,
        4096,
        local,
        peer,
        0,
        0,
        Some(bind),
        |ctx| {
            drain(ctx.peer, &mut got);
            let statuses = status_pdus(&got).len();
            if statuses == 1 && !sent {
                // An older command on this LUN, in a slot of its own.
                push_task(
                    ctx.state,
                    Some(super::super::task::ScsiTask::new(number, None, 0x99)),
                );
                ctx.peer.write_all(&format_bhs(1)).unwrap();
                sent = true;
            }
            if sent && !released && ctx.state.formats_draining == 1 {
                let state = ctx.state.presence_of(&lun).0;
                let super::LunPresence::Bound { state, .. } = state else {
                    panic!("bound");
                };
                assert_eq!(state.format, super::FormatState::Draining);
                untouched = Some(std::fs::read(&path).expect("image"));
                pop_task(ctx.state);
                released = true;
                ctx.state.kick_ready();
            }
            if statuses == 2 {
                Hook::Close
            } else {
                Hook::Continue
            }
        },
    );
    assert_eq!(
        untouched,
        Some(vec![0x77u8; 4096]),
        "nothing was erased yet"
    );
    assert_eq!(status_pdus(&got)[1][3], 0);
    assert_eq!(std::fs::read(&path).expect("image"), vec![0u8; 4096]);
}

#[test]
fn an_aborted_format_reads_as_corrupt_and_a_drained_one_as_untouched() {
    let (_dir, bind, _path) = blank_disk();
    let (local, mut peer) = nonblocking_pair();
    peer.write_all(&command_bhs(0x00, 0x80, 0, 0, 1)).unwrap();
    let mut got = Vec::new();
    let lun = riscsi_scsi::lun_to_iscsi(riscsi_scsi::LunNumber::new(1)).expect("lun");
    let format_of = |state: &TargetThreadState| match state.presence_of(&lun).0 {
        super::LunPresence::Bound { state, .. } => state.format,
        other => panic!("unexpected presence {other:?}"),
    };
    let mut seen = Vec::new();
    drive_session(
        Digest::None,
        Digest::None,
        4096,
        local,
        peer,
        0,
        0,
        Some(bind),
        |ctx| {
            drain(ctx.peer, &mut got);
            if status_pdus(&got).is_empty() {
                return Hook::Continue;
            }
            let device = ctx.state.bound_device(&lun).expect("bound");
            let stage = |device| {
                super::LiveStage::Medium(super::MediumKind::FormatDraining {
                    device,
                    capacity_blocks: 8,
                    residual: riscsi_iscsi::Residual::Exact,
                    zeros: None,
                })
            };
            for stored in [
                super::FormatState::Draining,
                super::FormatState::InProgress { progress: 5 },
            ] {
                ctx.state.lu_state_mut(&lun).expect("data LU").format = stored;
                ctx.state.install_existing(0, 0, 1, lun, 0, stage(device));
                seen.push(format_of(ctx.state));
                ctx.state.take_command(0).expect("the format");
                seen.push(format_of(ctx.state));
            }
            ctx.state.lu_state_mut(&lun).expect("data LU").format = super::FormatState::Idle;
            Hook::Close
        },
    );
    assert_eq!(
        seen,
        [
            super::FormatState::Draining,
            super::FormatState::Idle,
            super::FormatState::InProgress { progress: 5 },
            super::FormatState::Corrupt,
        ]
    );
}

#[test]
fn a_new_format_clears_a_corrupt_lu() {
    let (_dir, bind, path) = blank_disk();
    std::fs::write(&path, vec![0x77u8; 4096]).expect("fill");
    let (local, mut peer) = nonblocking_pair();
    peer.write_all(&command_bhs(0x00, 0x80, 0, 0, 1)).unwrap();
    let commands = [
        command_bhs(0x00, 0x80, 0, 0, 1),
        read10(1, 1, 1),
        format_bhs(2),
        read10(1, 1, 3),
    ];
    let lun = riscsi_scsi::lun_to_iscsi(riscsi_scsi::LunNumber::new(1)).expect("lun");
    let mut got = Vec::new();
    let mut queued = 1;
    let mut failed = false;
    drive_session(
        Digest::None,
        Digest::None,
        4096,
        local,
        peer,
        0,
        0,
        Some(bind),
        |ctx| {
            drain(ctx.peer, &mut got);
            if !status_pdus(&got).is_empty() && !failed {
                ctx.state.lu_state_mut(&lun).expect("data LU").format =
                    super::FormatState::InProgress { progress: 1 };
                failed = true;
            }
            if push_ready(ctx.peer, &got, &commands, &mut queued) {
                Hook::Close
            } else {
                Hook::Continue
            }
        },
    );
    let statuses = status_pdus(&got);
    assert_eq!(sense_key_asc(&statuses[1]), (0x03, 0x31), "corrupt");
    assert_eq!(statuses[2][3], 0, "format");
    assert_eq!(statuses[3][3], 0, "read after the format");
}

#[test]
fn lun_destroy_is_refused_while_a_format_runs() {
    let (_dir, bind, _path) = blank_disk();
    let (local, mut peer) = nonblocking_pair();
    peer.write_all(&command_bhs(0x00, 0x80, 0, 0, 1)).unwrap();
    let mut got = Vec::new();
    let lun = riscsi_scsi::lun_to_iscsi(riscsi_scsi::LunNumber::new(1)).expect("lun");
    let mut refused = None;
    drive_session(
        Digest::None,
        Digest::None,
        4096,
        local,
        peer,
        0,
        0,
        Some(bind),
        |ctx| {
            drain(ctx.peer, &mut got);
            if status_pdus(&got).is_empty() {
                return Hook::Continue;
            }
            let device = ctx.state.bound_device(&lun).expect("bound");
            ctx.state.lu_state_mut(&lun).expect("data LU").format = super::FormatState::Draining;
            ctx.state.install_existing(
                0,
                0,
                1,
                lun,
                0,
                super::LiveStage::Medium(super::MediumKind::FormatDraining {
                    device,
                    capacity_blocks: 8,
                    residual: riscsi_iscsi::Residual::Exact,
                    zeros: None,
                }),
            );
            refused = close_lun_refusal(ctx);
            ctx.state.take_command(0).expect("the format");
            Hook::Close
        },
    );
    let refused = refused.expect("a format holds the LU");
    assert_eq!(
        refused,
        TargetError::LunInUse {
            lun: 1,
            holder: "a format is running"
        }
    );
}

/// MODE SELECT (6) of `list`, returning the status PDU.
fn mode_select_status(list: &[u8]) -> Vec<u8> {
    let (_dir, bind, _path) = blank_disk();
    let (local, mut peer) = nonblocking_pair();
    let edtl = u32::try_from(list.len()).unwrap();
    let mut command = command_bhs(0x15, 0xA0, edtl, 0, 1);
    command[33] = 0x10;
    command[36] = u8::try_from(list.len()).unwrap();
    peer.write_all(&command).unwrap();
    let mut got = Vec::new();
    let mut sent_data = false;
    drive_session(
        Digest::None,
        Digest::None,
        4096,
        local,
        peer,
        0,
        0,
        Some(bind),
        |ctx| {
            drain(ctx.peer, &mut got);
            if !sent_data && saw_r2t(&got) {
                ctx.peer.write_all(&data_out_pdu(0, 0, list, true)).unwrap();
                sent_data = true;
            }
            if status_pdus(&got).len() == 1 {
                Hook::Close
            } else {
                Hook::Continue
            }
        },
    );
    status_pdus(&got)[0].to_vec()
}

#[test]
fn mode_select_of_the_current_values_is_good() {
    let mut list = vec![0u8; 24];
    list[4] = 0x08;
    list[5] = 0x12;
    list[6] = 0x04;
    assert_eq!(mode_select_status(&list)[3], riscsi_scsi::STATUS_GOOD);
}

#[test]
fn mode_select_of_a_changed_value_is_refused() {
    let mut list = vec![0u8; 24];
    list[4] = 0x08;
    list[5] = 0x12;
    assert_eq!(
        mode_select_status(&list)[3],
        riscsi_scsi::STATUS_CHECK_CONDITION
    );
}

fn read16(lun: u8, lba: u64, blocks: u32, cmd_sn: u32) -> [u8; BHS_LENGTH] {
    let bytes = blocks * 512;
    let mut bhs = command_bhs(0x88, 0xC0, bytes, cmd_sn, lun);
    bhs[34..42].copy_from_slice(&lba.to_be_bytes());
    bhs[42..46].copy_from_slice(&blocks.to_be_bytes());
    bhs
}

fn read6_payload(bind: Bind) -> Vec<u8> {
    medium_read_payload(bind, &read6(1, 0, 1, 0))
}

fn medium_read_payload(bind: Bind, command: &[u8]) -> Vec<u8> {
    let (local, mut peer) = nonblocking_pair();
    peer.write_all(command).unwrap();
    let mut got = Vec::new();
    drive_session(
        Digest::None,
        Digest::None,
        4096,
        local,
        peer,
        0,
        0,
        Some(bind),
        |ctx| {
            drain(ctx.peer, &mut got);
            if status_pdus(&got).len() == 1 {
                Hook::Close
            } else {
                Hook::Continue
            }
        },
    );
    let statuses = status_pdus(&got);
    assert_eq!(statuses.len(), 1);
    assert_eq!(statuses[0][0], PduOpcode::ScsiDataIn as u8);
    assert_eq!(statuses[0][3], 0);
    data_in_payload(&got)
}

fn raw_with_pattern(pattern: &[u8]) -> (tempfile::TempDir, Bind) {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("disk");
    let mut image = pattern.to_vec();
    image.resize(pattern.len().max(4096), 0);
    std::fs::write(&path, image).expect("image");
    let name = riscsi_blockdev::BlockDeviceName::new("raw0").expect("name");
    let device: std::sync::Arc<dyn riscsi_blockdev::BlockDevice> = std::sync::Arc::new(
        riscsi_blockdev::RawFileBlockDevice::open(
            name.clone(),
            riscsi_blockdev::RawFileBlockDeviceConfig::new(&path),
        )
        .expect("open disk"),
    );
    (
        dir,
        Bind {
            number: 1,
            removable: false,
            device: Some((name, device)),
        },
    )
}

fn qcow_with_pattern(pattern: &[u8]) -> (tempfile::TempDir, Bind) {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("disk.qcow2");
    let mut spec = riscsi_qcow2::ImageSpec::empty(4096);
    spec.data_guest = Some(0);
    spec.data = pattern.to_vec();
    riscsi_qcow2::write_image(&path, &spec).expect("image");
    let name = riscsi_blockdev::BlockDeviceName::new("qcow0").expect("name");
    let device: std::sync::Arc<dyn riscsi_blockdev::BlockDevice> = std::sync::Arc::new(
        riscsi_blockdev::Qcow2BlockDevice::open(
            name.clone(),
            riscsi_blockdev::Qcow2BlockDeviceConfig::new(&path),
        )
        .expect("open disk"),
    );
    (
        dir,
        Bind {
            number: 1,
            removable: false,
            device: Some((name, device)),
        },
    )
}

#[test]
fn read6_returns_the_preloaded_block_on_raw_and_qcow2() {
    let pattern = vec![0xA5u8; 512];
    let (_raw_dir, raw_bind) = raw_with_pattern(&pattern);
    let (_qcow_dir, qcow_bind) = qcow_with_pattern(&pattern);
    assert_eq!(read6_payload(raw_bind), pattern);
    assert_eq!(read6_payload(qcow_bind), pattern);
}

#[test]
fn read16_returns_the_preloaded_block_on_raw_and_qcow2() {
    let pattern = vec![0xA5u8; 512];
    let (_raw_dir, raw_bind) = raw_with_pattern(&pattern);
    let (_qcow_dir, qcow_bind) = qcow_with_pattern(&pattern);
    let command = read16(1, 0, 1, 0);
    assert_eq!(medium_read_payload(raw_bind, &command), pattern);
    assert_eq!(medium_read_payload(qcow_bind, &command), pattern);
}

#[test]
fn oversize_read_is_invalid_field() {
    let (_dir, bind, _path) = blank_disk();
    let (local, mut peer) = nonblocking_pair();
    peer.write_all(&read10(1, 513, 0)).unwrap();
    let mut got = Vec::new();
    drive_session(
        Digest::None,
        Digest::None,
        4096,
        local,
        peer,
        0,
        0,
        Some(bind),
        |ctx| {
            drain(ctx.peer, &mut got);
            if status_pdus(&got).len() == 1 {
                Hook::Close
            } else {
                Hook::Continue
            }
        },
    );
    let statuses = status_pdus(&got);
    assert_eq!(statuses[0][3], 0x02);
    assert_eq!(sense_key_asc(&statuses[0]), (0x05, 0x24));
}

#[test]
fn bad_data_out_closes_the_connection() {
    take_close_lines();
    let (_dir, bind, _path) = blank_disk();
    let (local, mut peer) = nonblocking_pair();
    peer.write_all(&write10(1, 1, 0, false)).unwrap();
    let mut got = Vec::new();
    let mut sent_data = false;
    drive_session(
        Digest::None,
        Digest::None,
        4096,
        local,
        peer,
        0,
        0,
        Some(bind),
        |ctx| {
            drain(ctx.peer, &mut got);
            if !sent_data && saw_r2t(&got) {
                ctx.peer
                    .write_all(&data_out_pdu(1, 0, &vec![0u8; 512], true))
                    .unwrap();
                sent_data = true;
            }
            let closing = ctx.state.connections[0]
                .as_ref()
                .is_some_and(|connection| connection.closing);
            if sent_data && closing {
                assert!(!receive_armed(ctx.state));
                return Hook::Close;
            }
            Hook::Continue
        },
    );
    assert!(status_pdus(&got).is_empty());
    assert!(ended_the_session(
        "Data-Out for ITT 0x11112222 with DataSN 1 where 0 was expected"
    ));
}

fn address(cid: u16) -> ConnectionAddress {
    ConnectionAddress { tsih: 1, cid }
}

fn itl_numbers(state: &TargetThreadState, address: ConnectionAddress) -> Option<Vec<u64>> {
    state.connection_index(address)?;
    state
        .session(address.tsih)
        .map(|session| session.itl.iter().map(|lun| lun.get()).collect())
}

#[test]
fn session_itl_follows_luns_and_drops_with_the_connection() {
    let (local, _peer) = nonblocking_pair();
    let (_cmd_tx, cmd_rx) = mpsc::channel();
    let state = TargetThreadState::new(
        TargetThreadConfig {
            task_queue_length: 2,
            max_tcp_connections: 2,
            inquiry: InquiryIdentityDefaults::default(),
            lun0_peripheral_type: riscsi_scsi::DEFAULT_LUN0_PERIPHERAL_TYPE,
            portals: Arc::from([]),
            max_burst_length: riscsi_iscsi::MAX_BURST_LENGTH,
            max_io_workers: test_max_io_workers(),
        },
        cmd_rx,
    );
    let mut incoming = IncomingConnection::with_defaults(7, "iqn.target", local);
    incoming.max_recv_data_segment_length = 4096;
    let ring = IORing::new(32, 6).expect("loop");
    let (reply_tx, mut reply_rx) = tokio::sync::oneshot::channel();
    let state = Rc::new(RefCell::new(state));
    ring.block_on(async {
        {
            let mut state = state.borrow_mut();
            state
                .add_lun(&ring, riscsi_scsi::LunNumber::new(1), None, false)
                .expect("add lun 1");
            state
                .add_connection(&ring, incoming)
                .expect("add connection");
            assert_eq!(itl_numbers(&state, address(7)), Some(vec![0, 1]));
            state
                .add_lun(&ring, riscsi_scsi::LunNumber::new(2), None, false)
                .expect("add lun 2");
            assert_eq!(itl_numbers(&state, address(7)), Some(vec![0, 1, 2]));
            let (lun_tx, mut lun_rx) = tokio::sync::oneshot::channel();
            state.close_lun(&ring, riscsi_scsi::LunNumber::new(2), lun_tx);
            lun_rx
                .try_recv()
                .expect("close lun reply")
                .expect("close lun");
            assert_eq!(itl_numbers(&state, address(7)), Some(vec![0, 1]));
            state.close_connection(&ring, address(7), reply_tx);
        }
        let mut steps = 0usize;
        loop {
            steps += 1;
            if steps > 32 {
                panic!("Target thread did not finish after {steps} turns");
            }
            state.borrow_mut().send_batches(&ring);
            let wakeup = await_within(
                &ring,
                Duration::from_secs(10),
                "target turn",
                super::poll_turn::<true>(&state, &ring, 0, address(7)),
            )
            .await;
            let idle = matches!(wakeup, Wakeup::Idle);
            if !idle {
                state.borrow_mut().dispatch(&ring, wakeup);
            }
            let gone = state.borrow().connections.iter().all(|slot| slot.is_none())
                && state.borrow().sessions.iter().all(|slot| slot.is_none());
            if gone {
                reply_rx
                    .try_recv()
                    .expect("close connection reply")
                    .expect("close connection");
                break;
            }
            if idle {
                panic!("connection still open with nothing in flight");
            }
        }
    });
    assert!(state.borrow().sessions.iter().all(|slot| slot.is_none()));
}

#[test]
fn a_session_closes_with_its_last_connection() {
    let (_cmd_tx, cmd_rx) = mpsc::channel();
    let mut state = TargetThreadState::new(
        TargetThreadConfig {
            task_queue_length: 2,
            max_tcp_connections: 2,
            inquiry: InquiryIdentityDefaults::default(),
            lun0_peripheral_type: riscsi_scsi::DEFAULT_LUN0_PERIPHERAL_TYPE,
            portals: Arc::from([]),
            max_burst_length: riscsi_iscsi::MAX_BURST_LENGTH,
            max_io_workers: test_max_io_workers(),
        },
        cmd_rx,
    );
    let (local, _peer) = nonblocking_pair();
    let mut incoming = IncomingConnection::with_defaults(0, "iqn.target", local);
    incoming.tsih = 5;
    state.insert_session(&incoming, 0).expect("insert session");
    state.sessions[0].as_mut().unwrap().connections.push(1);

    state.leave_session(5, 0);
    assert_eq!(state.session(5).unwrap().connections, vec![1]);

    state.leave_session(5, 1);
    assert!(state.session(5).is_none());
}

fn nop_out_ping() -> [u8; BHS_LENGTH] {
    let mut bhs = [0u8; BHS_LENGTH];
    bhs[0] = 0x40;
    bhs[1] = 0x80;
    write_u32_be(&mut bhs[16..20], 0x1111_2222);
    write_u32_be(&mut bhs[20..24], 0xFFFF_FFFF);
    bhs
}

#[test]
fn initiator_nop_out_is_answered_and_advances_stat_sn() {
    let (local, mut peer) = socket_pair();
    peer.write_all(&nop_out_ping()).expect("write nop-out");
    let seen = drive(Digest::None, Digest::None, 64, local, peer, |ctx| {
        let sent = writes(ctx.seen);
        if let Some(pdu) = sent.first()
            && pdu.bytes.len() >= BHS_LENGTH
        {
            expect_bhs(pdu, PduOpcode::NopIn as u8);
            assert_eq!(read_be_u32(&pdu.bytes[16..20]), 0x1111_2222);
            assert_eq!(read_be_u32(&pdu.bytes[20..24]), 0xFFFF_FFFF);
            assert_eq!(read_be_u32(&pdu.bytes[24..28]), 0);
            assert_eq!(ctx.state.connections[0].as_ref().unwrap().stat_sn, 1);
            return Hook::Close;
        }
        Hook::Continue
    });
    assert!(!writes(&seen).is_empty());
}

#[test]
fn connection_takes_the_nop_settings_it_was_accepted_with() {
    let (local, _peer) = nonblocking_pair();
    let (_cmd_tx, cmd_rx) = mpsc::channel();
    let state = TargetThreadState::new(
        TargetThreadConfig {
            task_queue_length: 2,
            max_tcp_connections: 2,
            inquiry: InquiryIdentityDefaults::default(),
            lun0_peripheral_type: riscsi_scsi::DEFAULT_LUN0_PERIPHERAL_TYPE,
            portals: Arc::from([]),
            max_burst_length: riscsi_iscsi::MAX_BURST_LENGTH,
            max_io_workers: test_max_io_workers(),
        },
        cmd_rx,
    );
    let mut incoming = IncomingConnection::with_defaults(7, "iqn.target", local);
    incoming.nop = super::super::nop::NopConfig::from_secs(5, 9).expect("nop");
    let ring = IORing::new(32, 6).expect("loop");
    let (reply_tx, mut reply_rx) = tokio::sync::oneshot::channel();
    let state = Rc::new(RefCell::new(state));
    ring.block_on(async {
        {
            let mut state = state.borrow_mut();
            state
                .add_connection(&ring, incoming)
                .expect("add connection");
            let snapshot = state.connections[0].as_ref().unwrap().nop.config();
            assert_eq!(snapshot.interval_secs(), 5);
            assert_eq!(snapshot.response_timeout_secs(), 9);
            state.close_connection(&ring, address(7), reply_tx);
        }
        let mut steps = 0usize;
        loop {
            steps += 1;
            if steps > 32 {
                panic!("Target thread did not finish after {steps} turns");
            }
            state.borrow_mut().send_batches(&ring);
            let wakeup = await_within(
                &ring,
                Duration::from_secs(10),
                "target turn",
                super::poll_turn::<true>(&state, &ring, 0, address(7)),
            )
            .await;
            let idle = matches!(wakeup, Wakeup::Idle);
            if !idle {
                state.borrow_mut().dispatch(&ring, wakeup);
            }
            let gone = state.borrow().connections.iter().all(|slot| slot.is_none());
            if gone {
                reply_rx
                    .try_recv()
                    .expect("close connection reply")
                    .expect("close connection");
                break;
            }
            if idle {
                panic!("connection still open with nothing in flight");
            }
        }
    });
}

#[test]
fn same_tsih_is_rejected_and_cid_zero_stays_per_session() {
    let ring = IORing::new(32, 6).expect("loop");
    let (first_fd, _first_peer) = nonblocking_pair();
    let (duplicate_fd, _duplicate_peer) = nonblocking_pair();
    let (second_fd, _second_peer) = nonblocking_pair();
    let (_cmd_tx, cmd_rx) = mpsc::channel();
    let mut state = TargetThreadState::new(
        TargetThreadConfig {
            task_queue_length: 2,
            max_tcp_connections: 2,
            inquiry: InquiryIdentityDefaults::default(),
            lun0_peripheral_type: riscsi_scsi::DEFAULT_LUN0_PERIPHERAL_TYPE,
            portals: Arc::from([]),
            max_burst_length: riscsi_iscsi::MAX_BURST_LENGTH,
            max_io_workers: test_max_io_workers(),
        },
        cmd_rx,
    );
    let mut first = IncomingConnection::with_defaults(0, "iqn.target", first_fd);
    first.max_recv_data_segment_length = 4096;
    let mut duplicate = IncomingConnection::with_defaults(1, "iqn.target", duplicate_fd);
    duplicate.max_recv_data_segment_length = 4096;
    let mut second = IncomingConnection::with_defaults(0, "iqn.target", second_fd);
    second.tsih = 2;
    second.max_recv_data_segment_length = 4096;
    state.add_connection(&ring, first).expect("first session");
    let err = state.add_connection(&ring, duplicate).unwrap_err();
    assert!(err.contains("TSIH 1 already present"), "{err}");
    state.add_connection(&ring, second).expect("second session");
    assert_eq!(
        connection_addresses(&state.sessions_status()),
        vec![
            ConnectionAddress { tsih: 1, cid: 0 },
            ConnectionAddress { tsih: 2, cid: 0 },
        ]
    );
}

/// Moves the Connection at `index` into the Session of the Connection at 0,
/// as a later login will join it, and frees the Session it had.
fn join_first_session(state: &mut TargetThreadState, index: usize) {
    let joined = state.connections[index].as_ref().unwrap().session;
    let leading = state.connections[0].as_ref().unwrap().session;
    state.sessions[joined] = None;
    state.connections[index].as_mut().unwrap().session = leading;
    state.sessions[leading]
        .as_mut()
        .unwrap()
        .connections
        .push(index);
}

#[test]
fn the_command_window_belongs_to_the_session() {
    let ring = IORing::new(32, 6).expect("loop");
    let (first_fd, _first_peer) = nonblocking_pair();
    let (second_fd, _second_peer) = nonblocking_pair();
    let (_cmd_tx, cmd_rx) = mpsc::channel();
    let mut state = TargetThreadState::new(
        TargetThreadConfig {
            task_queue_length: 2,
            max_tcp_connections: 2,
            inquiry: InquiryIdentityDefaults::default(),
            lun0_peripheral_type: riscsi_scsi::DEFAULT_LUN0_PERIPHERAL_TYPE,
            portals: Arc::from([]),
            max_burst_length: riscsi_iscsi::MAX_BURST_LENGTH,
            max_io_workers: test_max_io_workers(),
        },
        cmd_rx,
    );
    let mut first = IncomingConnection::with_defaults(0, "iqn.target", first_fd);
    first.max_recv_data_segment_length = 4096;
    first.exp_cmd_sn = 7;
    let mut second = IncomingConnection::with_defaults(1, "iqn.target", second_fd);
    second.tsih = 2;
    second.max_recv_data_segment_length = 4096;
    state
        .add_connection(&ring, first)
        .expect("first connection");
    state
        .add_connection(&ring, second)
        .expect("second connection");
    join_first_session(&mut state, 1);

    assert_eq!(state.exp_cmd_sn(1), 7, "ExpCmdSN is the Session's");
    state.bump_exp_cmd_sn(1);
    assert_eq!(
        state.sn_pair(0),
        (0, 8),
        "a CmdSN taken on one is taken on both"
    );
    assert!(!state.window_closed(0));
    assert_eq!(state.max_cmd_sn(0), 9, "two task slots, two commands");

    state.begin_in_flight(1);
    assert!(!state.window_closed(0), "one place is left");
    assert_eq!(
        state.max_cmd_sn(0),
        8,
        "a command on one Connection takes a place on the other"
    );
    state.begin_in_flight(0);
    assert!(state.window_closed(0) && state.window_closed(1));
    assert_eq!(state.max_cmd_sn(1), 7, "MaxCmdSN is ExpCmdSN - 1");
    state.end_in_flight(1, ITT_A);
    assert_eq!(state.max_cmd_sn(0), 8);
    state.end_in_flight(0, ITT_B);
    assert_eq!(state.max_cmd_sn(0), 9);
}

fn join_state(max_tcp_connections: usize) -> TargetThreadState {
    let (_cmd_tx, cmd_rx) = mpsc::channel();
    TargetThreadState::new(
        TargetThreadConfig {
            task_queue_length: 2,
            max_tcp_connections,
            inquiry: InquiryIdentityDefaults::default(),
            lun0_peripheral_type: riscsi_scsi::DEFAULT_LUN0_PERIPHERAL_TYPE,
            portals: Arc::from([]),
            max_burst_length: riscsi_iscsi::MAX_BURST_LENGTH,
            max_io_workers: test_max_io_workers(),
        },
        cmd_rx,
    )
}

/// The final Login Response of a non-leading login on TSIH 1, unstamped.
fn final_login_response() -> riscsi_iscsi::LoginResponse {
    riscsi_iscsi::LoginResponse {
        transit: true,
        continue_login: false,
        current_stage: riscsi_iscsi::LoginStage::LoginOperationalNegotiation,
        next_stage: riscsi_iscsi::LoginStage::FullFeaturePhase,
        version_max: 0,
        version_active: 0,
        isid: [0; 6],
        tsih: 1,
        itt: 9,
        stat_sn: 0,
        exp_cmd_sn: 0,
        max_cmd_sn: 0,
        status_class: riscsi_iscsi::STATUS_CLASS_SUCCESS,
        status_detail: 0,
        data_segment: b"HeaderDigest=None\0".to_vec(),
    }
}

/// A leading Connection with CID 0 on TSIH 1, whose Session expects CmdSN 7
/// and takes `max_connections`.
fn leading_session(
    state: &mut TargetThreadState,
    ring: &IORing,
    max_connections: u16,
) -> UnixStream {
    let (fd, peer) = nonblocking_pair();
    let mut leading = IncomingConnection::with_defaults(0, "iqn.target", fd);
    leading.max_recv_data_segment_length = 4096;
    leading.exp_cmd_sn = 7;
    leading.max_connections = max_connections;
    state
        .add_connection(ring, leading)
        .expect("leading connection");
    peer
}

fn joining(cid: u16) -> (IncomingConnection, UnixStream) {
    let (fd, peer) = nonblocking_pair();
    let mut incoming = IncomingConnection::with_defaults(cid, "iqn.target", fd);
    incoming.max_recv_data_segment_length = 4096;
    incoming.stat_sn = 30;
    (incoming, peer)
}

fn login_reply(peer: &mut UnixStream) -> riscsi_iscsi::LoginResponse {
    let mut bytes = vec![0u8; 512];
    let read = peer.read(&mut bytes).expect("a Login Response");
    match riscsi_iscsi::decode_pdu(&bytes[..read]).expect("decode") {
        riscsi_iscsi::Pdu::LoginResponse(response) => response,
        other => panic!("expected a Login Response, got {other:?}"),
    }
}

#[test]
fn a_non_leading_login_joins_its_session_with_its_window() {
    let ring = IORing::new(32, 6).expect("loop");
    let mut state = join_state(4);
    let _leading = leading_session(&mut state, &ring, 2);
    let (incoming, mut peer) = joining(1);
    state
        .join_session(&ring, incoming, &[final_login_response()])
        .expect("joined");

    let reply = login_reply(&mut peer);
    assert_eq!(reply.status_class, riscsi_iscsi::STATUS_CLASS_SUCCESS);
    assert!(reply.transit);
    assert_eq!((reply.tsih, reply.stat_sn), (1, 30));
    assert_eq!(
        (reply.exp_cmd_sn, reply.max_cmd_sn),
        (7, 8),
        "the Session's window of two"
    );
    assert_eq!(state.connections[1].as_ref().unwrap().stat_sn, 31);
    assert_eq!(state.connections[1].as_ref().unwrap().session, 0);
    assert_eq!(state.sessions[0].as_ref().unwrap().connections, vec![0, 1]);
    assert_eq!(
        connection_addresses(&state.sessions_status()),
        vec![
            ConnectionAddress { tsih: 1, cid: 0 },
            ConnectionAddress { tsih: 1, cid: 1 },
        ]
    );
}

/// A joining Connection cuts Bursts by the MaxBurstLength its Session's
/// leading login agreed, whatever its own login carried: the key is Leading
/// Only (RFC 7143 13.13).
#[test]
fn a_joined_connection_takes_its_sessions_max_burst_length() {
    let ring = IORing::new(32, 6).expect("loop");
    let mut state = join_state(4);
    let (fd, _leading_peer) = nonblocking_pair();
    let mut leading = IncomingConnection::with_defaults(0, "iqn.target", fd);
    leading.max_recv_data_segment_length = 4096;
    leading.max_connections = 2;
    leading.max_burst_length = 1024;
    state
        .add_connection(&ring, leading)
        .expect("leading connection");
    let (incoming, mut peer) = joining(1);
    assert_eq!(incoming.max_burst_length, riscsi_iscsi::MAX_BURST_LENGTH);
    state
        .join_session(&ring, incoming, &[final_login_response()])
        .expect("joined");
    let _ = login_reply(&mut peer);
    assert_eq!(state.max_burst_length(0), 1024);
    assert_eq!(state.max_burst_length(1), 1024);
}

fn refused(
    state: &mut TargetThreadState,
    ring: &IORing,
    incoming: IncomingConnection,
    mut peer: UnixStream,
) -> (u8, u8) {
    let connections = connection_addresses(&state.sessions_status());
    assert!(
        state
            .join_session(ring, incoming, &[final_login_response()])
            .is_err()
    );
    assert_eq!(
        connection_addresses(&state.sessions_status()),
        connections,
        "nothing joined"
    );
    let reply = login_reply(&mut peer);
    assert!(!reply.transit);
    assert_eq!(reply.tsih, 1);
    (reply.status_class, reply.status_detail)
}

#[test]
fn a_full_session_refuses_a_join_with_too_many_connections() {
    let ring = IORing::new(32, 6).expect("loop");
    let mut state = join_state(4);
    let _leading = leading_session(&mut state, &ring, 1);
    let (incoming, peer) = joining(1);
    assert_eq!(
        refused(&mut state, &ring, incoming, peer),
        (riscsi_iscsi::STATUS_CLASS_INITIATOR_ERROR, 0x06)
    );
}

/// Begin the join of `incoming`, then run the Target thread until it is
/// answered, and return its answer.
fn run_join(
    state: &Rc<RefCell<TargetThreadState>>,
    ring: &IORing,
    incoming: IncomingConnection,
) -> Result<(), TargetError> {
    let (reply_tx, mut reply_rx) = tokio::sync::oneshot::channel();
    state
        .borrow_mut()
        .begin_join(ring, incoming, vec![final_login_response()], reply_tx);
    ring.block_on(async {
        for _ in 0..32 {
            if let Ok(answer) = reply_rx.try_recv() {
                return answer;
            }
            state.borrow_mut().send_batches(ring);
            let wakeup = await_within(
                ring,
                Duration::from_secs(10),
                "target turn",
                super::poll_turn::<true>(state, ring, 0, address(0)),
            )
            .await;
            assert!(
                !matches!(wakeup, Wakeup::Idle),
                "the join waits with nothing in flight"
            );
            state.borrow_mut().dispatch(ring, wakeup);
            // The inbox's part: no Connection task runs in this test.
            state.borrow_mut().resume_joins(ring);
        }
        panic!("the join was not answered");
    })
}

#[test]
fn a_live_cid_reinstates_its_connection() {
    let mut state = join_state(4);
    let ring = IORing::new(32, 6).expect("loop");
    let mut old_peer = leading_session(&mut state, &ring, 1);
    let state = Rc::new(RefCell::new(state));
    let (incoming, mut peer) = joining(0);
    run_join(&state, &ring, incoming).expect("reinstated");

    let reply = login_reply(&mut peer);
    assert_eq!(reply.status_class, riscsi_iscsi::STATUS_CLASS_SUCCESS);
    assert_eq!((reply.exp_cmd_sn, reply.max_cmd_sn), (7, 8));
    let mut rest = [0u8; 1];
    old_peer.set_nonblocking(false).expect("blocking");
    assert_eq!(
        old_peer.read(&mut rest).expect("EOF"),
        0,
        "the old Connection closed"
    );
    let state = state.borrow();
    assert_eq!(
        connection_addresses(&state.sessions_status()),
        vec![address(0)]
    );
    let session = state
        .sessions
        .iter()
        .flatten()
        .next()
        .expect("the Session stayed");
    assert_eq!((session.tsih, session.exp_cmd_sn), (1, 7));
    assert_eq!(session.reinstating, 0);
    assert_eq!(session.connections.len(), 1);
}

#[test]
fn a_reinstatement_by_another_isid_leaves_the_connection() {
    let mut state = join_state(4);
    let ring = IORing::new(32, 6).expect("loop");
    let _old_peer = leading_session(&mut state, &ring, 1);
    let state = Rc::new(RefCell::new(state));
    let (mut incoming, mut peer) = joining(0);
    incoming.isid = [1, 0, 0, 0, 0, 0];
    let (reply_tx, mut reply_rx) = tokio::sync::oneshot::channel();
    state
        .borrow_mut()
        .begin_join(&ring, incoming, vec![final_login_response()], reply_tx);
    assert!(reply_rx.try_recv().expect("answered at once").is_err());
    let reply = login_reply(&mut peer);
    assert_eq!(
        (reply.status_class, reply.status_detail),
        (riscsi_iscsi::STATUS_CLASS_INITIATOR_ERROR, 0x0a)
    );
    let state = state.borrow();
    assert_eq!(
        connection_addresses(&state.sessions_status()),
        vec![address(0)]
    );
    assert!(state.pending_joins.is_empty());
}

#[test]
fn closing_the_target_refuses_a_waiting_reinstatement() {
    let mut state = join_state(4);
    let ring = IORing::new(32, 6).expect("loop");
    let _old_peer = leading_session(&mut state, &ring, 1);
    let (incoming, _peer) = joining(0);
    let (reply_tx, mut reply_rx) = tokio::sync::oneshot::channel();
    state.begin_join(&ring, incoming, vec![final_login_response()], reply_tx);
    assert_eq!(state.pending_joins.len(), 1, "waits for the old Connection");
    state.refuse_pending_joins();
    assert!(matches!(
        reply_rx.try_recv().expect("answered"),
        Err(TargetError::Closing)
    ));
    assert_eq!(
        state.sessions.iter().flatten().next().unwrap().reinstating,
        0
    );
}

#[test]
fn a_join_to_another_initiator_finds_no_session() {
    let ring = IORing::new(32, 6).expect("loop");
    let mut state = join_state(4);
    let _leading = leading_session(&mut state, &ring, 2);
    let (mut incoming, peer) = joining(1);
    incoming.isid = [1, 0, 0, 0, 0, 0];
    assert_eq!(
        refused(&mut state, &ring, incoming, peer),
        (riscsi_iscsi::STATUS_CLASS_INITIATOR_ERROR, 0x0a)
    );
}

#[test]
fn a_join_with_no_free_slot_is_out_of_resources() {
    let ring = IORing::new(32, 6).expect("loop");
    let mut state = join_state(1);
    let _leading = leading_session(&mut state, &ring, 2);
    let (incoming, peer) = joining(1);
    assert_eq!(
        refused(&mut state, &ring, incoming, peer),
        (
            riscsi_iscsi::STATUS_CLASS_TARGET_ERROR,
            riscsi_iscsi::STATUS_DETAIL_OUT_OF_RESOURCES
        )
    );
}

#[test]
fn a_leading_login_opens_its_session_and_is_answered() {
    let ring = IORing::new(32, 6).expect("loop");
    let mut state = join_state(4);
    let (mut incoming, mut peer) = joining(0);
    incoming.exp_cmd_sn = 5;
    state
        .open_session(&ring, incoming, &[final_login_response()])
        .expect("opened");

    let reply = login_reply(&mut peer);
    assert_eq!(reply.status_class, riscsi_iscsi::STATUS_CLASS_SUCCESS);
    assert!(reply.transit);
    assert_eq!((reply.tsih, reply.stat_sn), (1, 30));
    assert_eq!(
        (reply.exp_cmd_sn, reply.max_cmd_sn),
        (5, 6),
        "the login's CmdSN starts the Session's window of two"
    );
    assert_eq!(state.connections[0].as_ref().unwrap().stat_sn, 31);
    assert_eq!(
        connection_addresses(&state.sessions_status()),
        vec![address(0)]
    );
    let session = state.session(1).expect("the Session");
    assert_eq!((session.exp_cmd_sn, session.connections.len()), (5, 1));
}

#[test]
fn a_leading_login_with_no_free_slot_is_out_of_resources() {
    let ring = IORing::new(32, 6).expect("loop");
    let mut state = join_state(1);
    let _leading = leading_session(&mut state, &ring, 1);
    let (mut incoming, mut peer) = joining(0);
    incoming.tsih = 2;
    incoming.isid = [1, 0, 0, 0, 0, 0];
    assert!(
        state
            .open_session(&ring, incoming, &[final_login_response()])
            .is_err()
    );

    let reply = login_reply(&mut peer);
    assert!(!reply.transit);
    assert_eq!(
        (reply.status_class, reply.status_detail),
        (
            riscsi_iscsi::STATUS_CLASS_TARGET_ERROR,
            riscsi_iscsi::STATUS_DETAIL_OUT_OF_RESOURCES
        )
    );
    assert_eq!(reply.tsih, 0, "no Session came of the login");
    assert_eq!(
        connection_addresses(&state.sessions_status()),
        vec![address(0)]
    );
    assert_eq!(state.sessions.iter().flatten().count(), 1);
}

/// A leading login that gets `tsih`, with the InitiatorName and ISID of
/// `leading_session`, and the reply its settling answers.
fn opening(
    tsih: u16,
) -> (
    IncomingConnection,
    UnixStream,
    Vec<riscsi_iscsi::LoginResponse>,
) {
    let (mut incoming, peer) = joining(0);
    incoming.tsih = tsih;
    incoming.exp_cmd_sn = 40;
    let response = riscsi_iscsi::LoginResponse {
        tsih,
        ..final_login_response()
    };
    (incoming, peer, vec![response])
}

type OpenReply = tokio::sync::oneshot::Receiver<Result<(), TargetError>>;

fn begin_open(
    state: &Rc<RefCell<TargetThreadState>>,
    ring: &IORing,
    tsih: u16,
) -> (UnixStream, OpenReply) {
    let (incoming, peer, responses) = opening(tsih);
    let (reply_tx, reply_rx) = tokio::sync::oneshot::channel();
    state
        .borrow_mut()
        .begin_open(ring, incoming, responses, reply_tx);
    (peer, reply_rx)
}

/// Run the Target thread until `reply` is answered, and return its answer.
/// No Connection task runs here, so this drives whichever Connection is
/// present, and does the inbox's part after each turn.
fn run_until_answered(
    state: &Rc<RefCell<TargetThreadState>>,
    ring: &IORing,
    reply: &mut OpenReply,
) -> Result<(), TargetError> {
    ring.block_on(async {
        for _ in 0..64 {
            if let Ok(answer) = reply.try_recv() {
                return answer;
            }
            let present = state
                .borrow()
                .connections
                .iter()
                .enumerate()
                .find_map(|(index, slot)| slot.as_ref().map(|slot| (index, slot.address)));
            let (index, address) = present.expect("a Connection the login waits for");
            state.borrow_mut().send_batches(ring);
            let wakeup = await_within(
                ring,
                Duration::from_secs(10),
                "target turn",
                super::poll_turn::<true>(state, ring, index, address),
            )
            .await;
            assert!(
                !matches!(wakeup, Wakeup::Idle),
                "the login waits with nothing in flight"
            );
            state.borrow_mut().dispatch(ring, wakeup);
            state.borrow_mut().resume_joins(ring);
            state.borrow_mut().resume_opens(ring);
        }
        panic!("the login was not answered");
    })
}

fn at_end(peer: &mut UnixStream) -> bool {
    let mut rest = [0u8; 1];
    peer.set_nonblocking(false).expect("blocking");
    peer.set_read_timeout(Some(Duration::from_secs(10)))
        .expect("read timeout");
    peer.read(&mut rest).expect("EOF on the closed Connection") == 0
}

#[test]
fn a_leading_login_with_a_live_isid_reinstates_its_session() {
    let mut state = join_state(1);
    let ring = IORing::new(32, 6).expect("loop");
    let mut old_peer = leading_session(&mut state, &ring, 1);
    let state = Rc::new(RefCell::new(state));
    let (mut peer, mut reply) = begin_open(&state, &ring, 2);
    {
        let state = state.borrow();
        assert_eq!(state.pending_opens.len(), 1, "waits for the old Session");
        assert!(state.session(1).expect("still closing").ending);
        assert!(
            state
                .live_session(1, "iqn.example:init", [0; 6], 1)
                .is_none(),
            "no login finds a Session that is ending"
        );
    }
    run_until_answered(&state, &ring, &mut reply).expect("reinstated");

    let answer = login_reply(&mut peer);
    assert_eq!(answer.status_class, riscsi_iscsi::STATUS_CLASS_SUCCESS);
    assert_eq!((answer.tsih, answer.stat_sn), (2, 30));
    assert_eq!((answer.exp_cmd_sn, answer.max_cmd_sn), (40, 41));
    assert!(at_end(&mut old_peer), "the old Connection closed");
    let state = state.borrow();
    assert_eq!(
        connection_addresses(&state.sessions_status()),
        vec![ConnectionAddress { tsih: 2, cid: 0 }],
        "the one slot went from the old Session to the new"
    );
    assert!(state.session(1).is_none());
    let session = state.session(2).expect("the new Session");
    assert!(!session.ending);
    assert_eq!(session.exp_cmd_sn, 40);
}

#[test]
fn another_initiator_with_the_same_isid_opens_its_own_session() {
    let ring = IORing::new(32, 6).expect("loop");
    let mut state = join_state(2);
    let _old_peer = leading_session(&mut state, &ring, 1);
    let (mut incoming, mut peer, responses) = opening(2);
    incoming.initiator_name = "iqn.example:other".into();
    let (reply_tx, mut reply_rx) = tokio::sync::oneshot::channel();
    state.begin_open(&ring, incoming, responses, reply_tx);

    reply_rx
        .try_recv()
        .expect("answered at once")
        .expect("opened");
    assert_eq!(
        login_reply(&mut peer).status_class,
        riscsi_iscsi::STATUS_CLASS_SUCCESS
    );
    assert!(!state.session(1).expect("the first Session").ending);
    assert_eq!(connection_addresses(&state.sessions_status()).len(), 2);
}

#[test]
fn a_session_that_is_ending_refuses_a_join() {
    let mut state = join_state(4);
    let ring = IORing::new(32, 6).expect("loop");
    let _old_peer = leading_session(&mut state, &ring, 2);
    let state = Rc::new(RefCell::new(state));
    let (_peer, _reply) = begin_open(&state, &ring, 2);
    let (incoming, mut peer) = joining(1);
    assert!(
        state
            .borrow_mut()
            .join_session(&ring, incoming, &[final_login_response()])
            .is_err()
    );
    let answer = login_reply(&mut peer);
    assert_eq!(
        (answer.status_class, answer.status_detail),
        (riscsi_iscsi::STATUS_CLASS_INITIATOR_ERROR, 0x0a)
    );
}

#[test]
fn a_session_reinstatement_refuses_a_waiting_connection_reinstatement() {
    let mut state = join_state(4);
    let ring = IORing::new(32, 6).expect("loop");
    let _old_peer = leading_session(&mut state, &ring, 1);
    let (incoming, mut join_peer) = joining(0);
    let (join_tx, mut join_rx) = tokio::sync::oneshot::channel();
    state.begin_join(&ring, incoming, vec![final_login_response()], join_tx);
    assert_eq!(state.pending_joins.len(), 1, "waits for the old Connection");
    let state = Rc::new(RefCell::new(state));
    let (mut peer, mut reply) = begin_open(&state, &ring, 2);

    assert!(join_rx.try_recv().expect("answered").is_err());
    let answer = login_reply(&mut join_peer);
    assert_eq!(
        (answer.status_class, answer.status_detail),
        (riscsi_iscsi::STATUS_CLASS_INITIATOR_ERROR, 0x0a)
    );
    assert!(state.borrow().pending_joins.is_empty());

    run_until_answered(&state, &ring, &mut reply).expect("reinstated");
    assert_eq!(login_reply(&mut peer).tsih, 2);
    let state = state.borrow();
    assert!(state.session(1).is_none());
    assert_eq!(
        connection_addresses(&state.sessions_status()),
        vec![ConnectionAddress { tsih: 2, cid: 0 }]
    );
}

/// `leading_session` with CIDs 0 and 1 on TSIH 1, and the peers of both.
fn two_connection_session(
    state: &mut TargetThreadState,
    ring: &IORing,
) -> (UnixStream, UnixStream) {
    let leading = leading_session(state, ring, 4);
    let (incoming, mut peer) = joining(1);
    state
        .join_session(ring, incoming, &[final_login_response()])
        .expect("joined");
    let _ = login_reply(&mut peer);
    (leading, peer)
}

/// A Session of another ISID on TSIH 2, with CID 0.
fn other_isid_session(state: &mut TargetThreadState, ring: &IORing) -> UnixStream {
    let (fd, peer) = nonblocking_pair();
    let mut leading = IncomingConnection::with_defaults(0, "iqn.target", fd);
    leading.tsih = 2;
    leading.isid = OTHER_ISID;
    leading.max_recv_data_segment_length = 4096;
    leading.exp_cmd_sn = 3;
    state
        .add_connection(ring, leading)
        .expect("the other Session");
    peer
}

const OTHER_ISID: [u8; 6] = [1, 0, 0, 0, 0, 0];

/// A Logout of CID 0 that closes its Session on TSIH 1, whose ExpCmdSN is 7.
fn close_session_logout() -> [u8; BHS_LENGTH] {
    logout_bhs(0, 0, 7)
}

/// Begin the Connection reinstatement of `incoming`, which waits for the old
/// Connection to close.
fn waiting_reinstatement(
    state: &mut TargetThreadState,
    ring: &IORing,
    incoming: IncomingConnection,
) -> OpenReply {
    let (reply_tx, reply_rx) = tokio::sync::oneshot::channel();
    state.begin_join(ring, incoming, vec![final_login_response()], reply_tx);
    assert_eq!(state.pending_joins.len(), 1, "waits for the old Connection");
    reply_rx
}

/// What `peer` received up to its close.
fn read_to_close(peer: &mut UnixStream) -> Vec<u8> {
    peer.set_nonblocking(false).expect("blocking");
    peer.set_read_timeout(Some(Duration::from_secs(10)))
        .expect("read timeout");
    let mut got = Vec::new();
    peer.read_to_end(&mut got)
        .expect("the Connection closed within 10 s");
    got
}

/// RFC 7143 6.3.1: a Session that a Logout is closing does not exist for a
/// login that would join it.
#[test]
fn a_join_during_a_logout_that_closes_the_session_finds_no_session() {
    let ring = IORing::new(32, 6).expect("loop");
    let mut state = join_state(4);
    let _peers = two_connection_session(&mut state, &ring);
    state.on_logout(&ring, 0, &close_session_logout());
    assert!(state.is_logging_out(0), "the Logout is not answered yet");
    assert!(state.session(1).expect("still closing").ending);

    let (incoming, peer) = joining(2);
    assert_eq!(
        refused(&mut state, &ring, incoming, peer),
        (riscsi_iscsi::STATUS_CLASS_INITIATOR_ERROR, 0x0a)
    );
}

/// The CIDs of the Connections that are neither closing nor gone.
fn open_cids(state: &TargetThreadState) -> Vec<u16> {
    state
        .connections
        .iter()
        .flatten()
        .filter(|connection| !connection.closing)
        .map(|connection| connection.address.cid)
        .collect()
}

/// RFC 7143 7.7: a format error on one Connection closes every Connection of
/// its Session, each with a line, and no login joins the Session after it.
#[test]
fn a_format_error_closes_every_connection_of_the_session() {
    take_close_lines();
    let ring = IORing::new(32, 6).expect("loop");
    let mut state = join_state(4);
    let _peers = two_connection_session(&mut state, &ring);
    let faulted = state.connection_index(address(1)).expect("CID 1");
    let cause = CloseCause::NopOut(NopOutFault::ReservedIttNotImmediate);
    state.fault_close(&ring, faulted, cause);

    assert_eq!(open_cids(&state), Vec::<u16>::new());
    assert_eq!(
        take_close_lines(),
        [
            (
                CloseLevel::Warn,
                "ending the session: NOP-Out with the reserved ITT and the I bit clear".to_owned()
            ),
            (
                CloseLevel::Warn,
                "a fault on cid 1 ended the session".to_owned()
            ),
        ]
    );
    let (incoming, peer) = joining(2);
    assert_eq!(
        refused(&mut state, &ring, incoming, peer),
        (riscsi_iscsi::STATUS_CLASS_INITIATOR_ERROR, 0x0a)
    );
}

/// RFC 7143 7.8 lets a Header-Digest failure close its Connection alone, and
/// the Session goes on with the rest.
#[test]
fn a_fault_that_is_no_format_error_closes_only_its_connection() {
    take_close_lines();
    let ring = IORing::new(32, 6).expect("loop");
    let mut state = join_state(4);
    let _peers = two_connection_session(&mut state, &ring);
    let faulted = state.connection_index(address(1)).expect("CID 1");
    state.fault_close(&ring, faulted, CloseCause::Header(HeaderFault::Digest));

    assert_eq!(open_cids(&state), [0]);
    assert_eq!(
        take_close_lines(),
        [(
            CloseLevel::Warn,
            "Header-Digest does not match the header".to_owned()
        )]
    );
    assert!(!state.session(1).expect("the Session stays").ending);
}

/// TARGET COLD RESET ends every Session of the Target, so no login joins one
/// once it has started.
#[test]
fn a_join_during_a_target_cold_reset_finds_no_session() {
    let ring = IORing::new(32, 12).expect("loop");
    let mut state = join_state(4);
    let _peers = two_connection_session(&mut state, &ring);
    let _other_peer = other_isid_session(&mut state, &ring);
    state.on_task_management(&ring, 0, &cold_reset(7));
    assert!(state.is_logging_out(0), "the reset is not answered yet");
    assert!(state.session(1).expect("still closing").ending);
    assert!(
        state.session(2).is_none_or(|session| session.ending),
        "the other Session ends too"
    );

    let (incoming, peer) = joining(2);
    assert_eq!(
        refused(&mut state, &ring, incoming, peer),
        (riscsi_iscsi::STATUS_CLASS_INITIATOR_ERROR, 0x0a)
    );
}

#[test]
fn a_logout_that_closes_the_session_refuses_a_waiting_connection_reinstatement() {
    let ring = IORing::new(32, 6).expect("loop");
    let mut state = join_state(4);
    let _peers = two_connection_session(&mut state, &ring);
    let (incoming, mut join_peer) = joining(1);
    let mut join_rx = waiting_reinstatement(&mut state, &ring, incoming);
    state.on_logout(&ring, 0, &close_session_logout());

    assert!(join_rx.try_recv().expect("answered").is_err());
    let answer = login_reply(&mut join_peer);
    assert_eq!(
        (answer.status_class, answer.status_detail),
        (riscsi_iscsi::STATUS_CLASS_INITIATOR_ERROR, 0x0a)
    );
    assert!(state.pending_joins.is_empty());
    assert_eq!(state.session(1).expect("still closing").reinstating, 0);
}

/// A Session whose only Connection is being reinstated has no Connection
/// left once that one has gone. TARGET COLD RESET refuses the reinstatement,
/// and the Session goes.
#[test]
fn a_target_cold_reset_refuses_a_waiting_connection_reinstatement() {
    let ring = IORing::new(32, 6).expect("loop");
    let mut state = join_state(4);
    let _leading = leading_session(&mut state, &ring, 4);
    let _other_peer = other_isid_session(&mut state, &ring);
    let (mut incoming, mut join_peer) = joining(0);
    incoming.tsih = 2;
    incoming.isid = OTHER_ISID;
    let mut join_rx = waiting_reinstatement(&mut state, &ring, incoming);
    let state = Rc::new(RefCell::new(state));
    let old = ConnectionAddress { tsih: 2, cid: 0 };
    ring.block_on(async {
        for _ in 0..32 {
            if state.borrow().connection_index(old).is_none() {
                return;
            }
            state.borrow_mut().send_batches(&ring);
            let wakeup = await_within(
                &ring,
                Duration::from_secs(10),
                "target turn",
                super::poll_turn::<true>(&state, &ring, 1, old),
            )
            .await;
            state.borrow_mut().dispatch(&ring, wakeup);
        }
        panic!("the old Connection did not go");
    });
    let mut state = state.borrow_mut();
    {
        let session = state.session(2).expect("kept for the reinstatement");
        assert!(session.connections.is_empty());
        assert_eq!(session.reinstating, 1);
    }
    state.on_task_management(&ring, 0, &cold_reset(7));
    state.send_batches(&ring);

    assert!(join_rx.try_recv().expect("answered").is_err());
    let answer = login_reply(&mut join_peer);
    assert_eq!(
        (answer.status_class, answer.status_detail),
        (riscsi_iscsi::STATUS_CLASS_INITIATOR_ERROR, 0x0a)
    );
    assert!(state.pending_joins.is_empty());
    assert!(state.session(2).is_none(), "the Session went");
}

/// A Session reinstatement during a Logout that closes the Session lets the
/// Logout be answered, and opens its Session once the old one has gone.
#[test]
fn a_session_reinstatement_waits_for_a_logout_that_closes_the_session() {
    let mut state = join_state(4);
    let ring = IORing::new(32, 6).expect("loop");
    let mut old_peer = leading_session(&mut state, &ring, 1);
    state.on_logout(&ring, 0, &close_session_logout());
    let state = Rc::new(RefCell::new(state));
    let (mut peer, mut reply) = begin_open(&state, &ring, 2);
    assert_eq!(
        state.borrow().pending_opens.len(),
        1,
        "waits for the Logout"
    );
    run_until_answered(&state, &ring, &mut reply).expect("reinstated");

    let got = read_to_close(&mut old_peer);
    assert_eq!(logout_response(&got).map(|(code, _)| code), Some(0));
    assert_eq!(opcodes(&got), [PduOpcode::LogoutResponse as u8]);
    assert_eq!(login_reply(&mut peer).tsih, 2);
    let state = state.borrow();
    assert!(state.session(1).is_none());
    assert_eq!(
        connection_addresses(&state.sessions_status()),
        vec![ConnectionAddress { tsih: 2, cid: 0 }]
    );
}

#[test]
fn the_latest_of_two_reinstating_logins_wins() {
    let mut state = join_state(4);
    let ring = IORing::new(32, 6).expect("loop");
    let _old_peer = leading_session(&mut state, &ring, 1);
    let state = Rc::new(RefCell::new(state));
    let (mut first_peer, mut first) = begin_open(&state, &ring, 2);
    let (mut second_peer, mut second) = begin_open(&state, &ring, 3);
    assert_eq!(state.borrow().pending_opens.len(), 2);

    run_until_answered(&state, &ring, &mut first).expect("the first reinstates");
    assert_eq!(login_reply(&mut first_peer).tsih, 2);
    run_until_answered(&state, &ring, &mut second).expect("the second reinstates it");
    assert_eq!(login_reply(&mut second_peer).tsih, 3);
    assert!(at_end(&mut first_peer), "the first login's Session ended");
    let state = state.borrow();
    assert_eq!(
        connection_addresses(&state.sessions_status()),
        vec![ConnectionAddress { tsih: 3, cid: 0 }]
    );
    assert_eq!(state.sessions.iter().flatten().count(), 1);
}

#[test]
fn closing_the_target_refuses_a_waiting_session_reinstatement() {
    let mut state = join_state(4);
    let ring = IORing::new(32, 6).expect("loop");
    let _old_peer = leading_session(&mut state, &ring, 1);
    let state = Rc::new(RefCell::new(state));
    let (_peer, mut reply) = begin_open(&state, &ring, 2);
    state.borrow_mut().refuse_pending_opens();
    assert!(matches!(
        reply.try_recv().expect("answered"),
        Err(TargetError::Closing)
    ));
    assert!(state.borrow().pending_opens.is_empty());
}

/// A live Session matches its initiator, ISID and Target port: the same
/// Initiator port through another Target port is another I_T nexus, which a
/// Connection cannot join (ADR-0138).
#[test]
fn a_live_session_matches_its_initiator_isid_and_target_port() {
    let ring = IORing::new(32, 6).expect("loop");
    let mut state = join_state(4);
    let _leading = leading_session(&mut state, &ring, 2);
    let window = state.session_window(0);
    assert_eq!((window.exp_cmd_sn, window.max_cmd_sn), (7, 8));
    assert_eq!(
        state.live_session(1, "iqn.example:init", [0; 6], 1),
        Some(0)
    );
    assert_eq!(state.live_session(1, "iqn.other", [0; 6], 1), None);
    assert_eq!(state.live_session(1, "iqn.example:init", [0; 6], 2), None);
}

/// One baseline measurement at a time. Each registers a medium region, and the
/// suite already sits near an 8 MiB locked-memory limit.
fn baseline_lock() -> std::sync::MutexGuard<'static, ()> {
    static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    LOCK.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Pins the payload copies and Target-thread allocations of one 4 KiB
/// READ(10) on a Raw File, over the span [`command_counts_at`] describes.
///
/// No payload is copied: the Data-In goes on the socket from the IoBuf
/// (ADR-0087).
#[test]
fn raw_4kib_read10_baseline_copy_and_allocation_counts() {
    let _lock = baseline_lock();
    let (copies, allocs) = raw_4kib_read_counts();
    assert_eq!(copies, 0);
    assert_eq!(allocs, RAW_4KIB_READ_ALLOCATIONS);
}

/// Pins the payload copies and Target-thread allocations of one 4 KiB
/// WRITE(10) on a Raw File, over the span [`command_counts_at`] describes.
///
/// The payload is copied once: the Data-Out arrives whole in the Receive
/// buffer, and its bytes are copied from there into the medium buffer
/// (ADR-0041, ADR-0136).
#[test]
fn raw_4kib_write10_baseline_copy_and_allocation_counts() {
    let _lock = baseline_lock();
    let (copies, allocs) = raw_4kib_write_counts();
    assert_eq!(copies, 1);
    assert_eq!(allocs, RAW_4KIB_WRITE_ALLOCATIONS);
}

/// One 4 KiB WRITE(10) whose data comes as Immediate data, whole in the
/// Receive buffer with its header, is copied once from there into the
/// medium buffer, and allocates no more than one that waits for an R2T
/// (ADR-0103, ADR-0136).
#[test]
fn raw_4kib_write10_with_immediate_data_copies_once() {
    let _lock = baseline_lock();
    let pattern = vec![0x5Au8; 4096];
    let (_dir, bind, path) = blank_disk();
    let _window = crate::alloc_count::TargetThreadWindow::enter();
    let (local, mut peer) = nonblocking_pair();
    peer.write_all(&with_immediate(write10(1, 8, 0, false), &pattern))
        .unwrap();
    let mut got = Vec::new();
    let seen = drive_session(
        Digest::None,
        Digest::None,
        8192,
        local,
        peer,
        0,
        0,
        Some(bind),
        |ctx| {
            drain(ctx.peer, &mut got);
            if status_pdus(&got).len() == 1 {
                Hook::Close
            } else {
                Hook::Continue
            }
        },
    );
    assert!(!saw_r2t(&got));
    assert_eq!(std::fs::read(&path).expect("read back")[..4096], pattern);
    assert_eq!(status_pdus(&got)[0][3], 0);
    let (copies, allocs) = command_counts(&seen);
    assert_eq!(copies, 1);
    assert!(allocs <= RAW_4KIB_WRITE_ALLOCATIONS, "{allocs}");
}

/// A receive of Immediate data into an IoBuf is in flight on Connection 0.
fn receiving_immediate_data(state: &TargetThreadState) -> bool {
    state.connections[0].as_ref().is_some_and(|connection| {
        connection
            .receive
            .as_ref()
            .is_some_and(|receive| receive.role == super::BufferRole::Immediate)
    })
}

/// Immediate data that comes in two parts goes into the IoBuf: the part that
/// came with its header is copied from the Receive buffer, the rest is
/// received straight there, and the write takes that IoBuf as its own
/// (ADR-0136).
#[test]
fn immediate_data_received_in_parts_lands_in_the_iobuf() {
    let _lock = baseline_lock();
    let pattern: Vec<u8> = (0..4096u32).map(|byte| (byte % 251) as u8).collect();
    let (_dir, bind, path) = blank_disk();
    let wire = with_immediate(write10(1, 8, 0, false), &pattern);
    let (head, tail) = wire.split_at(BHS_LENGTH + 1024);
    let (local, mut peer) = nonblocking_pair();
    peer.write_all(head).unwrap();
    let mut got = Vec::new();
    let mut sent_tail = false;
    let mut free_after = None;
    let seen = drive_session(
        Digest::None,
        Digest::None,
        8192,
        local,
        peer,
        0,
        0,
        Some(bind),
        |ctx| {
            drain(ctx.peer, &mut got);
            if !sent_tail && receiving_immediate_data(ctx.state) {
                ctx.peer.write_all(tail).unwrap();
                sent_tail = true;
            }
            if status_pdus(&got).len() == 1 {
                free_after = free_disk_buffers(ctx);
                Hook::Close
            } else {
                Hook::Continue
            }
        },
    );
    assert!(sent_tail, "the first receive of Immediate data ended short");
    assert!(!saw_r2t(&got));
    assert_eq!(status_pdus(&got)[0][3], 0);
    assert_eq!(std::fs::read(&path).expect("read back")[..4096], pattern);
    assert_eq!(command_counts(&seen).0, 1);
    assert_eq!(free_after, Some(TASK_SLOTS.get() + 1));
}

/// A write that a check refuses after its Immediate data was received into
/// an IoBuf gives that IoBuf back unused (ADR-0136).
#[test]
fn a_refused_write_gives_back_the_iobuf_of_its_immediate_data() {
    let (_dir, bind, path) = blank_disk();
    let mut command = write10(1, 8, 0, false);
    // Past the 8 blocks of the medium.
    command[34..38].copy_from_slice(&8u32.to_be_bytes());
    let (local, mut peer) = nonblocking_pair();
    peer.write_all(&with_immediate(command, &[0x5Au8; 4096]))
        .unwrap();
    let mut got = Vec::new();
    let mut free_after = None;
    drive_session(
        Digest::None,
        Digest::None,
        8192,
        local,
        peer,
        0,
        0,
        Some(bind),
        |ctx| {
            drain(ctx.peer, &mut got);
            if status_pdus(&got).len() == 1 {
                free_after = free_disk_buffers(ctx);
                Hook::Close
            } else {
                Hook::Continue
            }
        },
    );
    let statuses = status_pdus(&got);
    assert_eq!(statuses[0][3], STATUS_CHECK_CONDITION);
    assert_eq!(sense_key_asc(&statuses[0]), (0x05, 0x21));
    assert_eq!(free_after, Some(TASK_SLOTS.get() + 1));
    assert_eq!(std::fs::read(&path).expect("image"), [0u8; 4096]);
}

/// The free buffers of the data-segment region of the Connection at 0.
fn free_data_buffers(ctx: &HookCtx<'_, UnixStream>) -> Option<usize> {
    let region = ctx.state.connections[0].as_ref()?.data_region;
    ctx.ring.free_buffers(region).ok()
}

/// A Connection's data-segment region holds two buffers, and that covers the
/// most it uses at once: one for Immediate data still held while its command
/// is refused, and one for the sense data of that refusal (ADR-0041).
#[test]
fn one_receive_and_one_transmit_fit_the_data_segment_region() {
    // LUN 1 is not there, so the Immediate data stays in a data-segment
    // buffer and the refusal carries sense data.
    let (local, mut peer) = nonblocking_pair();
    peer.write_all(&with_immediate(write10(1, 1, 0, false), &[0x5Au8; 512]))
        .unwrap();
    let mut got = Vec::new();
    let mut free_at_start = None;
    let mut free_after = None;
    drive_session(
        Digest::None,
        Digest::None,
        8192,
        local,
        peer,
        0,
        0,
        None,
        |ctx| {
            if ctx.inbox {
                free_at_start = free_data_buffers(ctx);
            }
            drain(ctx.peer, &mut got);
            if status_pdus(&got).len() == 1 {
                free_after = free_data_buffers(ctx);
                Hook::Close
            } else {
                Hook::Continue
            }
        },
    );
    let statuses = status_pdus(&got);
    assert_eq!(statuses[0][3], STATUS_CHECK_CONDITION);
    assert_eq!(sense_key_asc(&statuses[0]), (0x05, 0x25));
    assert_eq!(free_at_start, Some(2));
    assert_eq!(free_after, Some(2));
}

/// A data segment that finds no data-segment buffer closes its Connection,
/// since the next PDU would otherwise be read from inside it (ADR-0041).
#[test]
fn a_receive_without_a_data_segment_buffer_closes_the_connection() {
    take_close_lines();
    let (local, peer) = nonblocking_pair();
    let mut held = None;
    let mut closed = false;
    drive(Digest::None, Digest::None, 8192, local, peer, |ctx| {
        if ctx.inbox {
            let region = ctx.state.connections[0]
                .as_ref()
                .expect("connection")
                .data_region;
            let mut buffers = Vec::new();
            while let Ok(buffer) = ctx.ring.checkout(region) {
                buffers.push(buffer);
            }
            held = Some(buffers);
            ctx.peer
                .write_all(&with_immediate(write10(1, 1, 0, false), &[0x5Au8; 512]))
                .unwrap();
        }
        let closing = ctx.state.connections[0]
            .as_ref()
            .is_none_or(|connection| connection.closing);
        if closing && let Some(buffers) = held.take() {
            closed = true;
            ctx.ring.give_back_all(buffers);
        }
        if ctx.state.connections[0].is_none() {
            Hook::Close
        } else {
            Hook::Continue
        }
    });
    assert!(closed, "the connection stayed open");
    assert_eq!(
        the_close(),
        (
            CloseLevel::Error,
            "internal error: no buffer for a data segment".to_owned()
        )
    );
}

/// `lun destroy` while Immediate data is received into an IoBuf unbinds the
/// Block Device at once, and its region is orphaned until the receive ends.
/// The write is then refused as for any command to a missing LUN
/// (ADR-0136).
#[test]
fn lun_destroy_during_a_receive_of_immediate_data_orphans_its_region() {
    let (_dir, bind, path) = blank_disk();
    let wire = with_immediate(write10(1, 8, 0, false), &[0x5Au8; 4096]);
    let (head, tail) = wire.split_at(BHS_LENGTH + 1024);
    let (local, mut peer) = nonblocking_pair();
    peer.write_all(head).unwrap();
    let mut got = Vec::new();
    let mut receiver = None;
    let mut answer = None;
    let mut unbound = false;
    let mut orphaned_while_receiving = None;
    let mut orphaned_after = None;
    drive_session(
        Digest::None,
        Digest::None,
        8192,
        local,
        peer,
        0,
        0,
        Some(bind),
        |ctx| {
            drain(ctx.peer, &mut got);
            if receiver.is_none() && receiving_immediate_data(ctx.state) {
                let (reply, waiting) = tokio::sync::oneshot::channel();
                let _ = ctx
                    .state
                    .close_lun(ctx.ring, riscsi_scsi::LunNumber::new(1), reply);
                unbound = ctx.state.buffered_ios.iter().all(Option::is_none);
                orphaned_while_receiving = Some(ctx.ring.retired_regions());
                receiver = Some(waiting);
                ctx.peer.write_all(tail).unwrap();
            }
            if answer.is_none()
                && let Some(waiting) = receiver.as_mut()
            {
                answer = waiting.try_recv().ok();
            }
            if status_pdus(&got).len() == 1 && answer.is_some() {
                orphaned_after = Some(ctx.ring.retired_regions());
                Hook::Close
            } else {
                Hook::Continue
            }
        },
    );
    assert!(matches!(answer, Some(Ok(()))), "{answer:?}");
    assert!(unbound, "the Block Device unbound at once");
    assert_eq!(orphaned_while_receiving, Some(1));
    assert_eq!(orphaned_after, Some(0), "the region goes with the IoBuf");
    let statuses = status_pdus(&got);
    assert_eq!(statuses[0][3], STATUS_CHECK_CONDITION);
    assert_eq!(std::fs::read(&path).expect("image"), [0u8; 4096]);
}

/// Immediate data on a Connection with a Data-Digest is copied once, from the
/// Receive buffer into the medium buffer (ADR-0136).
#[test]
fn immediate_data_with_a_data_digest_is_copied_into_the_medium_buffer() {
    let _lock = baseline_lock();
    let pattern = vec![0x5Au8; 512];
    let (_dir, bind, path) = blank_disk();
    let (local, mut peer) = nonblocking_pair();
    let wire = seal(with_immediate(write10(1, 1, 0, false), &pattern), true);
    peer.write_all(&wire).unwrap();
    let mut got = Vec::new();
    let seen = drive_session(
        Digest::None,
        Digest::Crc32c,
        8192,
        local,
        peer,
        0,
        0,
        Some(bind),
        |ctx| {
            drain(ctx.peer, &mut got);
            let done = digested_pdus(&got)
                .iter()
                .any(|pdu| opcode_is(pdu, PduOpcode::ScsiResponse));
            if done { Hook::Close } else { Hook::Continue }
        },
    );
    assert_eq!(std::fs::read(&path).expect("read back")[..512], pattern);
    assert_eq!(command_counts(&seen).0, 1);
}

/// Whether the Target has answered a digested Session's command.
fn answered(got: &[u8]) -> bool {
    digested_pdus(got)
        .iter()
        .any(|pdu| opcode_is(pdu, PduOpcode::ScsiResponse))
}

/// Everything the Target sent on a digested Session but R2Ts, by opcode.
fn answer_opcodes(got: &[u8]) -> Vec<u8> {
    digested_pdus(got)
        .iter()
        .filter(|pdu| !opcode_is(pdu, PduOpcode::ReadyToTransfer))
        .map(|pdu| bhs_opcode(&pdu[..BHS_LENGTH]))
        .collect()
}

/// Bytes of a digested Data-Out that did not come with its header are received
/// straight into the IoBuf, trailer included, and the digest is checked there.
/// A bad one fails the write after its Burst, and the IoBuf goes back
/// (ADR-0097, ADR-0136).
#[test]
fn a_digested_data_out_received_in_parts_is_checked_in_the_iobuf() {
    for good in [true, false] {
        let (_dir, bind, path) = blank_disk();
        let first = seal(data_out_pdu(0, 0, &[0x5Au8; 2048], false), good);
        let (head, tail) = first.split_at(BHS_LENGTH + 1024);
        let last = seal(data_out_pdu(1, 2048, &[0xA5u8; 2048], true), true);
        let (local, mut peer) = nonblocking_pair();
        peer.write_all(&write10(1, 8, 0, false)).unwrap();
        let mut got = Vec::new();
        let (mut sent_head, mut sent_rest) = (false, false);
        let mut free_after = None;
        let seen = drive_session(
            Digest::None,
            Digest::Crc32c,
            4096,
            local,
            peer,
            0,
            0,
            Some(bind),
            |ctx| {
                drain(ctx.peer, &mut got);
                if !sent_head && saw_r2t(&got) {
                    ctx.peer.write_all(head).unwrap();
                    sent_head = true;
                } else if sent_head && !sent_rest && receiving_into_the_iobuf(ctx.state) {
                    ctx.peer.write_all(tail).unwrap();
                    ctx.peer.write_all(&last).unwrap();
                    sent_rest = true;
                }
                if answered(&got) {
                    free_after = free_disk_buffers(ctx);
                    Hook::Close
                } else {
                    Hook::Continue
                }
            },
        );
        assert!(sent_rest, "the first receive into the IoBuf ended short");
        let disk = std::fs::read(&path).expect("read back");
        if good {
            assert_eq!(answer_opcodes(&got), [PduOpcode::ScsiResponse as u8]);
            assert_eq!(disk[..2048], [0x5Au8; 2048]);
            assert_eq!(disk[2048..], [0xA5u8; 2048]);
            assert_eq!(command_counts(&seen).0, 2);
        } else {
            assert_crc_check_condition(&digested_pdus(&got));
            assert_eq!(disk, [0u8; 4096], "medium untouched");
        }
        assert_eq!(free_after, Some(TASK_SLOTS.get() + 1), "good {good}");
    }
}

/// Digested Immediate data that did not all come with its header is received
/// straight into the IoBuf. When its digest is bad the IoBuf goes back unused,
/// and the same CmdSN is taken again (RFC 7143 7.8, ADR-0136).
#[test]
fn digested_immediate_data_received_in_parts_is_checked_in_the_iobuf() {
    for good in [true, false] {
        let pattern: Vec<u8> = (0..4096u32).map(|byte| (byte % 251) as u8).collect();
        let (_dir, bind, path) = blank_disk();
        let command = with_immediate(write10(1, 8, 0, false), &pattern);
        let wire = seal(command.clone(), good);
        let (head, tail) = wire.split_at(BHS_LENGTH + 1024);
        let (local, mut peer) = nonblocking_pair();
        peer.write_all(head).unwrap();
        let mut got = Vec::new();
        let (mut sent_tail, mut retried) = (false, false);
        let seen = drive_session(
            Digest::None,
            Digest::Crc32c,
            8192,
            local,
            peer,
            0,
            0,
            Some(bind),
            |ctx| {
                drain(ctx.peer, &mut got);
                if !sent_tail && receiving_immediate_data(ctx.state) {
                    ctx.peer.write_all(tail).unwrap();
                    sent_tail = true;
                }
                if !retried && answer_opcodes(&got) == [PduOpcode::Reject as u8] {
                    assert_eq!(free_disk_buffers(ctx), Some(TASK_SLOTS.get() + 1));
                    let disk = std::fs::read(&path).expect("image");
                    assert_eq!(disk, [0u8; 4096], "medium untouched");
                    ctx.peer.write_all(&seal(command.clone(), true)).unwrap();
                    retried = true;
                }
                if answered(&got) {
                    Hook::Close
                } else {
                    Hook::Continue
                }
            },
        );
        assert!(sent_tail, "the first receive of Immediate data ended short");
        assert_eq!(retried, !good);
        let status = digested_pdus(&got).pop().expect("SCSI Response");
        assert_eq!(status[3], 0);
        assert_eq!(std::fs::read(&path).expect("read back"), pattern);
        if good {
            assert_eq!(command_counts(&seen).0, 1);
        }
    }
}

/// Pad bytes go into the IoBuf behind the data, with or without a digest. The
/// next Data-Out overwrites them, and those behind the last byte of the write
/// never reach the medium (ADR-0136).
#[test]
fn pad_bytes_go_into_the_iobuf_and_never_to_the_medium() {
    let padded = |mut pdu: Vec<u8>, len: usize, digest: Digest| {
        pdu[BHS_LENGTH + len..].fill(0xFF);
        if digest == Digest::Crc32c {
            pdu = seal(pdu, true);
        }
        pdu
    };
    let pattern: Vec<u8> = (0..1024u32).map(|byte| (byte % 251) as u8).collect();
    for (digest, immediate) in [
        (Digest::None, false),
        (Digest::None, true),
        (Digest::Crc32c, false),
        (Digest::Crc32c, true),
    ] {
        let (_dir, bind, path) = blank_disk();
        let command = write10(1, 2, 0, false);
        let (local, mut peer) = nonblocking_pair();
        let mut data_out = Vec::new();
        if immediate {
            let pdu = padded(with_immediate(command, &pattern[..510]), 510, digest);
            peer.write_all(&pdu).unwrap();
        } else {
            peer.write_all(&command).unwrap();
            data_out = padded(data_out_pdu(0, 0, &pattern[..510], false), 510, digest);
        }
        let last = data_out_pdu(u32::from(!immediate), 510, &pattern[510..], true);
        data_out.extend(padded(last, 514, digest));
        let mut got = Vec::new();
        let mut sent = false;
        let seen = drive_session(
            Digest::None,
            digest,
            4096,
            local,
            peer,
            0,
            0,
            Some(bind),
            |ctx| {
                drain(ctx.peer, &mut got);
                if !sent && saw_r2t(&got) {
                    ctx.peer.write_all(&data_out).unwrap();
                    sent = true;
                }
                if answered(&got) {
                    Hook::Close
                } else {
                    Hook::Continue
                }
            },
        );
        let case = format!("{digest:?}, Immediate data {immediate}");
        let status = digested_pdus(&got).pop().expect("SCSI Response");
        assert_eq!(status[3], 0, "{case}");
        let disk = std::fs::read(&path).expect("read back");
        assert_eq!(disk[..1024], pattern, "{case}");
        assert_eq!(disk[1024..], [0u8; 3072], "{case}");
        assert_eq!(command_counts(&seen).0, 2, "one copy per PDU: {case}");
    }
}

/// A 4 KiB write on a Target whose IoBufs hold just that, so that its data
/// fits and a Data-Digest behind the last byte does not. Returns the image,
/// and the copies the write made.
fn write_that_fills_the_iobuf(first: &[u8], data_out: &[Vec<u8>]) -> (Vec<u8>, u64) {
    IOBUF_BURST.set(4096);
    MAX_BURST.set(4096);
    let (_dir, bind, path) = blank_disk();
    let (local, mut peer) = nonblocking_pair();
    peer.write_all(first).unwrap();
    let mut got = Vec::new();
    let mut sent = false;
    let seen = drive_session(
        Digest::None,
        Digest::Crc32c,
        4096,
        local,
        peer,
        0,
        0,
        Some(bind),
        |ctx| {
            drain(ctx.peer, &mut got);
            if !sent && saw_r2t(&got) {
                ctx.peer.write_all(&data_out.concat()).unwrap();
                sent = true;
            }
            if answered(&got) {
                Hook::Close
            } else {
                Hook::Continue
            }
        },
    );
    MAX_BURST.set(riscsi_iscsi::MAX_BURST_LENGTH);
    IOBUF_BURST.set(riscsi_iscsi::MAX_BURST_LENGTH);
    let status = digested_pdus(&got).pop().expect("SCSI Response");
    assert_eq!(status[3], 0);
    let image = std::fs::read(&path).expect("read back");
    (image, command_counts(&seen).0)
}

/// A Data-Out whose Data-Digest would end past the IoBuf goes through a PDU
/// buffer, and is copied from there. One before it still goes straight into
/// the IoBuf (ADR-0136).
#[test]
fn a_data_out_whose_digest_does_not_fit_the_iobuf_goes_through_a_pdu_buffer() {
    let pattern: Vec<u8> = (0..4096u32).map(|byte| (byte % 251) as u8).collect();
    let data_out = [
        seal(data_out_pdu(0, 0, &pattern[..2048], false), true),
        seal(data_out_pdu(1, 2048, &pattern[2048..], true), true),
    ];
    let (image, copies) = write_that_fills_the_iobuf(&write10(1, 8, 0, false), &data_out);
    assert_eq!(image, pattern);
    assert_eq!(copies, 3, "one copy, then two");
}

/// Immediate data that fills the IoBuf leaves no room for its Data-Digest, so
/// it goes through a PDU buffer (ADR-0136).
#[test]
fn immediate_data_whose_digest_does_not_fit_the_iobuf_goes_through_a_pdu_buffer() {
    let pattern: Vec<u8> = (0..4096u32).map(|byte| (byte % 251) as u8).collect();
    let command = seal(with_immediate(write10(1, 8, 0, false), &pattern), true);
    let (image, copies) = write_that_fills_the_iobuf(&command, &[]);
    assert_eq!(image, pattern);
    assert_eq!(copies, 2);
}

/// ABORT TASK while a digested Data-Out is received into the IoBuf. The IoBuf
/// goes back to its region when the receive ends, whatever the digest says,
/// nothing is written, and the Connection goes on (ADR-0136).
#[test]
fn an_abort_during_a_digested_receive_gives_the_iobuf_back() {
    for good in [true, false] {
        take_close_lines();
        let (_dir, bind, path) = blank_disk();
        let first = seal(data_out_pdu(0, 0, &[0x5Au8; 2048], false), good);
        let (head, tail) = first.split_at(BHS_LENGTH + 1024);
        let last = seal(data_out_pdu(1, 2048, &[0x5Au8; 2048], true), true);
        let (local, mut peer) = nonblocking_pair();
        peer.write_all(&write10(1, 8, 0, false)).unwrap();
        let mut got = Vec::new();
        let (mut sent_head, mut aborted) = (false, false);
        let mut free_while_receiving = None;
        let mut free_after = None;
        drive_session(
            Digest::None,
            Digest::Crc32c,
            4096,
            local,
            peer,
            0,
            0,
            Some(bind),
            |ctx| {
                drain(ctx.peer, &mut got);
                if !sent_head && saw_r2t(&got) {
                    ctx.peer.write_all(head).unwrap();
                    sent_head = true;
                } else if sent_head && !aborted && receiving_into_the_iobuf(ctx.state) {
                    ctx.state
                        .on_task_management(ctx.ring, 0, &tmf_bhs(1, command_itt(), 1));
                    free_while_receiving = free_disk_buffers(ctx);
                    aborted = true;
                    ctx.peer.write_all(tail).unwrap();
                    ctx.peer.write_all(&last).unwrap();
                    ctx.peer
                        .write_all(&command_bhs(0x00, 0x80, 0, 1, 1))
                        .unwrap();
                }
                if answered(&got) {
                    free_after = free_disk_buffers(ctx);
                    Hook::Close
                } else {
                    Hook::Continue
                }
            },
        );
        assert!(aborted, "the first receive into the IoBuf ended short");
        assert_eq!(
            answer_opcodes(&got),
            [
                PduOpcode::ScsiTaskManagementResponse as u8,
                PduOpcode::ScsiResponse as u8
            ],
            "no Reject for data of an aborted task, good {good}"
        );
        assert!(take_close_lines().is_empty(), "the Connection stays");
        assert_eq!(free_while_receiving, Some(TASK_SLOTS.get()));
        assert_eq!(free_after, Some(TASK_SLOTS.get() + 1));
        assert_eq!(
            std::fs::read(&path).expect("image"),
            [0u8; 4096],
            "nothing was written"
        );
    }
}

/// The operation codes that take an IoBuf for their Immediate data at
/// header time are exactly those whose CDB parses as a write of guest data.
#[test]
fn only_write_cdbs_take_an_iobuf_for_their_immediate_data() {
    for opcode in 0..=u8::MAX {
        let mut cdb = [0u8; 16];
        cdb[0] = opcode;
        let writes = matches!(
            riscsi_scsi::parse_cdb(&cdb),
            Ok(riscsi_scsi::Cdb::Write6 { .. }
                | riscsi_scsi::Cdb::Write10 { .. }
                | riscsi_scsi::Cdb::Write12 { .. }
                | riscsi_scsi::Cdb::Write16 { .. }
                | riscsi_scsi::Cdb::WriteAndVerify { .. })
        );
        assert_eq!(
            super::command::collects_as_a_write(opcode),
            writes,
            "operation code {opcode:#04x}"
        );
    }
}

/// An IoBuf of Immediate data goes to the write only if it is of the binding
/// the write goes through. One of another binding, which a rebind left
/// behind, stays for a copy (ADR-0136).
#[test]
fn an_early_iobuf_is_taken_only_by_its_own_binding() {
    let dir = tempfile::tempdir().expect("tempdir");
    let ring = IORing::new(32, 12).expect("loop");
    let mut state = idle_state();
    let own = bound_device(&mut state, &ring, &dir, 1, "own");
    let other = bound_device(&mut state, &ring, &dir, 2, "other");
    let [own, other] = [own, other].map(|name| state.slot_named(&name).expect("bound"));
    let buffer = state.device(own).expect("bound").io.checkout(&ring);
    let buffer = buffer.expect("checkout");
    state.immediate = Some(super::ImmediateSegment::Medium { buffer, len: 512 });
    assert!(state.take_early_iobuf(other).is_none());
    assert!(matches!(
        state.immediate,
        Some(super::ImmediateSegment::Medium { len: 512, .. })
    ));
    let taken = state.take_early_iobuf(own).expect("its own binding");
    assert!(matches!(
        state.immediate,
        Some(super::ImmediateSegment::InPlace { len: 512 })
    ));
    taken.release(&ring);
    state.immediate = None;
}

/// A receive of Immediate data takes an IoBuf only while more task slots
/// are free than such receives hold, so a command a free slot admits always
/// finds a medium buffer (ADR-0136).
#[test]
fn free_task_slots_must_outnumber_early_iobufs() {
    let free = |count: usize| -> super::TaskSlots {
        let mut slots = super::TaskSlots::new(3);
        for index in count..3 {
            slots.set(
                index,
                Some(super::ScsiTask::new(
                    riscsi_scsi::LunNumber::new(1),
                    None,
                    1,
                )),
            );
        }
        slots
    };
    assert!(super::command::more_free_slots_than(&free(1), 0));
    assert!(!super::command::more_free_slots_than(&free(1), 1));
    assert!(super::command::more_free_slots_than(&free(2), 1));
    assert!(!super::command::more_free_slots_than(&free(0), 0));
}

/// The first of two 2 KiB Data-Out PDUs of a 4 KiB WRITE(10), handed to
/// `accept_pdu` with its data in a PDU buffer, allocates nothing and is copied once,
/// into the medium buffer. The second arrives on the socket and ends the write.
#[test]
fn accept_pdu_absorbs_data_out_without_allocating() {
    let _lock = baseline_lock();
    let first = vec![0x5Au8; 2048];
    let second = vec![0xA5u8; 2048];
    let (_dir, bind, path) = blank_disk();
    let (local, mut peer) = nonblocking_pair();
    peer.write_all(&write10(1, 8, 0, false)).unwrap();
    let mut got = Vec::new();
    let mut counted = None;
    drive_session(
        Digest::None,
        Digest::None,
        8192,
        local,
        peer,
        0,
        0,
        Some(bind),
        |ctx| {
            drain(ctx.peer, &mut got);
            if counted.is_none() && saw_r2t(&got) {
                let wire = data_out_pdu(0, 0, &first, false);
                let mut data = ctx
                    .state
                    .checkout_data(ctx.ring, 0, PduDirection::Transmit)
                    .expect("data");
                let header: [u8; BHS_LENGTH] = wire[..BHS_LENGTH].try_into().unwrap();
                data.as_mut_slice()[..first.len()].copy_from_slice(&wire[BHS_LENGTH..]);
                let allocs = uring::alloc_count::allocations();
                let copies = super::command::payload_copies();
                {
                    let _tracking = uring::alloc_count::TrackGuard::enter();
                    ctx.state.accept_pdu(ctx.ring, 0, header, Some(data));
                }
                counted = Some((
                    super::command::payload_copies() - copies,
                    uring::alloc_count::allocations() - allocs,
                ));
                ctx.peer
                    .write_all(&data_out_pdu(1, 2048, &second, true))
                    .unwrap();
            }
            if status_pdus(&got).len() == 1 {
                Hook::Close
            } else {
                Hook::Continue
            }
        },
    );
    assert_eq!(counted, Some((1, 0)));
    let statuses = status_pdus(&got);
    assert_eq!(statuses.len(), 1);
    assert_eq!(statuses[0][3], 0);
    let written = std::fs::read(&path).expect("read back");
    assert_eq!(written[..2048], first);
    assert_eq!(written[2048..4096], second);
}

/// Target-thread heap allocations for one 4 KiB READ(10), from the command
/// header completion through the status Data-In write completion, which covers
/// the READ of the Receive buffer armed while the command runs.
const RAW_4KIB_READ_ALLOCATIONS: u64 = 2;

/// Target-thread heap allocations for one 4 KiB WRITE(10), from the command
/// header completion through the SCSI Response write completion.
const RAW_4KIB_WRITE_ALLOCATIONS: u64 = 4;

/// Pins the payload copies and Target-thread allocations of a QCOW2 READ(10)
/// whose L2 table is cached, over the span [`command_counts_at`] describes.
///
/// The second of two 4 KiB READ(10)s on a QCOW2 image, so the L2 table is
/// already cached. As on a Raw File, no payload is copied.
#[test]
fn qcow2_4kib_read10_baseline_copy_and_allocation_counts() {
    let _lock = baseline_lock();
    let (copies, allocs) = qcow2_4kib_read_counts(2);
    assert_eq!(copies, 0);
    assert_eq!(allocs, QCOW2_4KIB_READ_ALLOCATIONS);
}

/// Pins the payload copies and Target-thread allocations of a QCOW2 READ(10)
/// that loads its L2 table, over the span [`command_counts_at`] describes.
///
/// The first 4 KiB READ(10) on a freshly opened QCOW2 image, so the L2 table
/// is read from the file and cached before the data. As on a Raw File, no
/// payload is copied.
#[test]
fn qcow2_4kib_cold_read10_baseline_copy_and_allocation_counts() {
    let _lock = baseline_lock();
    let (copies, allocs) = qcow2_4kib_read_counts(1);
    assert_eq!(copies, 0);
    assert_eq!(allocs, QCOW2_4KIB_COLD_READ_ALLOCATIONS);
}

/// Pins the payload copies and Target-thread allocations of a QCOW2 WRITE(10)
/// into an allocated cluster, over the span [`command_counts_at`] describes.
///
/// A 4 KiB WRITE(10) into half of an allocated cluster after a READ(10) has
/// cached its L2 table: the guest bytes go to the cluster from the medium
/// buffer they were copied into from the Receive buffer.
#[test]
fn qcow2_4kib_write10_baseline_copy_and_allocation_counts() {
    let _lock = baseline_lock();
    let (copies, allocs) = qcow2_4kib_write_counts();
    assert_eq!(copies, 1);
    assert_eq!(allocs, QCOW2_4KIB_WRITE_ALLOCATIONS);
}

/// Pins the payload copies and Target-thread allocations of a QCOW2 WRITE(10)
/// that allocates a cluster, over the span [`command_counts_at`] describes.
///
/// A 4 KiB WRITE(10) into half of an unallocated cluster with no backing
/// file, after a READ(10) has cached its L2 table: a cluster is allocated,
/// zero-filled in scratch, merged, and written.
#[test]
fn qcow2_4kib_alloc_write10_baseline_copy_and_allocation_counts() {
    let _lock = baseline_lock();
    let (_dir, bind) = qcow_of_8k_clusters(&[0xA5u8; 4096]);
    let mut cluster = vec![0x5Au8; 4096];
    cluster.resize(8192, 0);
    let (copies, allocs) = qcow2_cluster_write_counts(bind, 16, &cluster);
    assert_eq!(copies, 1);
    assert_eq!(allocs, QCOW2_4KIB_ALLOC_WRITE_ALLOCATIONS);
}

/// Pins the payload copies and Target-thread allocations of a QCOW2 WRITE(10)
/// that copies a cluster up, over the span [`command_counts_at`] describes.
///
/// A 4 KiB WRITE(10) into half of a cluster that only the raw-format backing
/// file holds, after a READ(10) has cached the L2 table: a cluster is
/// allocated, filled from the backing file in scratch, merged, and written.
#[test]
fn qcow2_4kib_copy_up_write10_baseline_copy_and_allocation_counts() {
    let _lock = baseline_lock();
    let (_dir, bind) = qcow_of_8k_clusters_over_raw(0xC3);
    let mut cluster = vec![0x5Au8; 4096];
    cluster.resize(8192, 0xC3);
    let (copies, allocs) = qcow2_cluster_write_counts(bind, 16, &cluster);
    assert_eq!(copies, 1);
    assert_eq!(allocs, QCOW2_4KIB_COPY_UP_WRITE_ALLOCATIONS);
}

/// Target-thread heap allocations for a 4 KiB WRITE(10) into an unallocated
/// QCOW2 cluster with no backing file, whose L2 table is cached, counted as
/// for [`RAW_4KIB_WRITE_ALLOCATIONS`].
const QCOW2_4KIB_ALLOC_WRITE_ALLOCATIONS: u64 = 4;

/// Target-thread heap allocations for a 4 KiB WRITE(10) into a QCOW2 cluster
/// held only by a raw-format backing file, whose L2 table is cached, counted
/// as for [`RAW_4KIB_WRITE_ALLOCATIONS`].
const QCOW2_4KIB_COPY_UP_WRITE_ALLOCATIONS: u64 = 4;

/// Target-thread heap allocations for a 4 KiB READ(10) on a QCOW2 image whose
/// L2 table is cached, counted as for [`RAW_4KIB_READ_ALLOCATIONS`].
const QCOW2_4KIB_READ_ALLOCATIONS: u64 = 2;

/// Target-thread heap allocations for a 4 KiB READ(10) on a QCOW2 image whose
/// L2 table is not cached yet, counted as for [`RAW_4KIB_READ_ALLOCATIONS`].
const QCOW2_4KIB_COLD_READ_ALLOCATIONS: u64 = 3;

/// Target-thread heap allocations for a 4 KiB WRITE(10) into an allocated
/// QCOW2 cluster whose L2 table is cached, counted as for
/// [`RAW_4KIB_WRITE_ALLOCATIONS`].
const QCOW2_4KIB_WRITE_ALLOCATIONS: u64 = 4;

/// Pins the payload copies and Target-thread allocations of a Raw File
/// SYNCHRONIZE CACHE(10), over the span [`command_counts_at`] describes.
///
/// A SYNCHRONIZE CACHE(10) after a 4 KiB WRITE(10). It moves no payload.
#[test]
fn raw_synchronize_cache10_baseline_copy_and_allocation_counts() {
    let _lock = baseline_lock();
    let (_dir, bind, _path) = blank_disk();
    let (copies, allocs) = sync_after_write_counts(bind, 0, 1);
    assert_eq!(copies, 0);
    assert_eq!(allocs, RAW_SYNCHRONIZE_CACHE10_ALLOCATIONS);
}

/// Pins the payload copies and Target-thread allocations of a QCOW2
/// SYNCHRONIZE CACHE(10) with dirty metadata, over the span
/// [`command_counts_at`] describes.
///
/// A SYNCHRONIZE CACHE(10) after a 4 KiB WRITE(10) into an unallocated
/// cluster, so the flush writes the dirty refcount block, fsyncs, writes the
/// L2 table, and fsyncs again. It moves no payload.
#[test]
fn qcow2_dirty_synchronize_cache10_baseline_copy_and_allocation_counts() {
    let _lock = baseline_lock();
    let (_dir, bind) = qcow_of_8k_clusters(&[0xA5u8; 4096]);
    // The barrier before L2 and L1, then the fsync that ends the flush.
    let (copies, allocs) = sync_after_write_counts(bind, 16, 2);
    assert_eq!(copies, 0);
    assert_eq!(allocs, QCOW2_DIRTY_SYNCHRONIZE_CACHE10_ALLOCATIONS);
}

/// Target-thread heap allocations for a SYNCHRONIZE CACHE(10) on a Raw File,
/// from the command header completion through the SCSI Response write
/// completion.
const RAW_SYNCHRONIZE_CACHE10_ALLOCATIONS: u64 = 2;

/// Target-thread heap allocations for a SYNCHRONIZE CACHE(10) on a QCOW2
/// image with dirty metadata, counted as for
/// [`RAW_SYNCHRONIZE_CACHE10_ALLOCATIONS`].
const QCOW2_DIRTY_SYNCHRONIZE_CACHE10_ALLOCATIONS: u64 = 5;

/// Counts for a SYNCHRONIZE CACHE(10) of the whole medium, sent after a
/// 4 KiB WRITE(10) at `lba` has completed, which submits `fsyncs` fsyncs.
fn sync_after_write_counts(bind: Bind, lba: u32, fsyncs: usize) -> (u64, u64) {
    let pattern = vec![0x5Au8; 4096];
    let mut write = write10(1, 8, 0, false);
    write[34..38].copy_from_slice(&lba.to_be_bytes());
    let commands = [write, command_bhs(0x35, 0x80, 0, 1, 1)];
    let _window = crate::alloc_count::TargetThreadWindow::enter();
    let (local, mut peer) = nonblocking_pair();
    peer.write_all(&commands[0]).unwrap();
    let mut got = Vec::new();
    let mut queued = 1;
    let mut sent_data = false;
    let seen = drive_session(
        Digest::None,
        Digest::None,
        8192,
        local,
        peer,
        0,
        0,
        Some(bind),
        |ctx| {
            drain(ctx.peer, &mut got);
            if !sent_data && saw_r2t(&got) {
                ctx.peer
                    .write_all(&data_out_pdu(0, 0, &pattern, true))
                    .unwrap();
                sent_data = true;
            }
            if push_ready(ctx.peer, &got, &commands, &mut queued) {
                Hook::Close
            } else {
                Hook::Continue
            }
        },
    );
    assert!(sent_data);
    let statuses = status_pdus(&got);
    assert_eq!(statuses.len(), 2);
    assert!(statuses.iter().all(|status| status[3] == 0));
    assert_eq!(
        seen.iter().filter(|snap| snap.kind == "fsync").count(),
        fsyncs
    );
    command_counts_at(&seen, 1)
}

/// With every scratch buffer of a QCOW2 LUN held, a WRITE(10) and a
/// SYNCHRONIZE CACHE(10) end with TASK SET FULL, as a READ does, so the
/// initiator retries them instead of seeing a MEDIUM ERROR.
#[test]
fn qcow2_write_and_flush_without_scratch_answer_task_set_full() {
    let (_dir, bind) = qcow_of_8k_clusters(&[0xA5u8; 4096]);
    let pattern = vec![0x5Au8; 4096];
    let commands = [write10(1, 8, 0, false), command_bhs(0x35, 0x80, 0, 1, 1)];
    let (local, mut peer) = nonblocking_pair();
    peer.write_all(&commands[0]).unwrap();
    let mut got = Vec::new();
    let mut queued = 1;
    let mut sent_data = false;
    let mut held: Option<Vec<uring::Buffer>> = None;
    drive_session(
        Digest::None,
        Digest::None,
        8192,
        local,
        peer,
        0,
        0,
        Some(bind),
        |ctx| {
            if held.is_none() {
                let entry = ctx
                    .state
                    .buffered_ios
                    .iter()
                    .flatten()
                    .next()
                    .expect("bound");
                let region = entry.io.scratch_region().expect("qcow2 scratch");
                let mut buffers = Vec::new();
                while let Ok(buffer) = ctx.ring.checkout(region) {
                    buffers.push(buffer);
                }
                held = Some(buffers);
            }
            drain(ctx.peer, &mut got);
            if !sent_data && saw_r2t(&got) {
                ctx.peer
                    .write_all(&data_out_pdu(0, 0, &pattern, true))
                    .unwrap();
                sent_data = true;
            }
            if push_ready(ctx.peer, &got, &commands, &mut queued) {
                ctx.ring.give_back_all(held.take().unwrap_or_default());
                Hook::Close
            } else {
                Hook::Continue
            }
        },
    );
    assert!(sent_data);
    let statuses = status_pdus(&got);
    assert_eq!(statuses.len(), 2);
    assert!(
        statuses
            .iter()
            .all(|status| status[3] == STATUS_TASK_SET_FULL)
    );
}

/// Pins the payload copies and Target-thread allocations of a Raw File UNMAP,
/// over the span [`command_counts_at`] describes.
///
/// An UNMAP of one descriptor covering the medium, after a READ(10). The
/// two copies are the Data-Out's bytes from the Receive buffer into the
/// medium buffer (ADR-0136), and the parameter list copy in
/// `schedule_unmap_list`.
#[test]
fn raw_unmap_baseline_copy_and_allocation_counts() {
    let _lock = baseline_lock();
    let (_dir, bind) = raw_with_pattern(&[0xA5u8; 4096]);
    let (copies, allocs) = unmap_counts(bind, 8);
    assert_eq!(copies, 2);
    assert_eq!(allocs, RAW_UNMAP_ALLOCATIONS);
}

/// Pins the payload copies and Target-thread allocations of a QCOW2 UNMAP,
/// over the span [`command_counts_at`] describes.
///
/// An UNMAP of one descriptor covering the allocated cluster, after a
/// READ(10) has cached its L2 table, counted as for the Raw File.
#[test]
fn qcow2_unmap_baseline_copy_and_allocation_counts() {
    let _lock = baseline_lock();
    let (_dir, bind) = qcow_of_8k_clusters(&[0xA5u8; 4096]);
    let (copies, allocs) = unmap_counts(bind, 16);
    assert_eq!(copies, 2);
    assert_eq!(allocs, QCOW2_UNMAP_ALLOCATIONS);
}

/// Target-thread heap allocations for an UNMAP of one descriptor on a Raw
/// File, from the command header completion through the SCSI Response write
/// completion.
const RAW_UNMAP_ALLOCATIONS: u64 = 6;

/// Target-thread heap allocations for an UNMAP of one allocated QCOW2 cluster
/// whose L2 table is cached, counted as for [`RAW_UNMAP_ALLOCATIONS`]. One
/// more than a Raw File's: the clusters in hand for a punch are boxed, so
/// that a read or a write does not carry them.
const QCOW2_UNMAP_ALLOCATIONS: u64 = 7;

/// An UNMAP whose punches fail still succeeds on QCOW2, because the map
/// makes its LBAs read zeros, and it warns once for all its descriptors
/// (ADR-0150). A sealed memfd refuses each punch.
#[test]
fn an_unmap_whose_punches_fail_succeeds_and_warns_once() {
    let (dir, _) = qcow_of_8k_clusters(&[0xA5u8; 4096]);
    let image = std::fs::read(dir.path().join("disk.qcow2")).expect("image");
    // SAFETY: the name is a C string literal, and the call returns a new
    // descriptor that nothing else owns.
    let memfd = unsafe { libc::memfd_create(c"disk".as_ptr(), libc::MFD_ALLOW_SEALING) };
    assert!(memfd >= 0, "{}", std::io::Error::last_os_error());
    // SAFETY: as above, `memfd` is open and owned by nothing else.
    let mut memfd = std::fs::File::from(unsafe { OwnedFd::from_raw_fd(memfd) });
    memfd.write_all(&image).expect("fill");
    let name = riscsi_blockdev::BlockDeviceName::new("qcow0").expect("name");
    let path = format!("/proc/self/fd/{}", memfd.as_raw_fd());
    let config = riscsi_blockdev::Qcow2BlockDeviceConfig::new(path);
    let device: Arc<dyn riscsi_blockdev::BlockDevice> =
        Arc::new(riscsi_blockdev::Qcow2BlockDevice::open(name.clone(), config).expect("open disk"));
    let bind = Bind {
        number: 1,
        removable: false,
        device: Some((name, device)),
    };

    // One block in each of the first two clusters of 16 blocks.
    let first = with_immediate(write10(1, 1, 0, false), &[0x5A; 512]);
    let mut second = write10(1, 1, 1, false);
    second[34..38].copy_from_slice(&16u32.to_be_bytes());
    let second = with_immediate(second, &[0x5A; 512]);
    let mut list = vec![0u8; 40];
    list[0..2].copy_from_slice(&38u16.to_be_bytes());
    list[2..4].copy_from_slice(&32u16.to_be_bytes());
    list[16..20].copy_from_slice(&16u32.to_be_bytes());
    list[24..32].copy_from_slice(&16u64.to_be_bytes());
    list[32..36].copy_from_slice(&16u32.to_be_bytes());
    let mut unmap = command_bhs(0x42, 0xA0, 40, 2, 1);
    unmap[39..41].copy_from_slice(&40u16.to_be_bytes());
    let commands = [first, second, unmap.to_vec(), read10(1, 8, 3).to_vec()];

    let (local, mut peer) = nonblocking_pair();
    peer.write_all(&commands[0]).unwrap();
    let mut got = Vec::new();
    let mut queued = 1;
    let mut sent_list = false;
    let seen = drive_session(
        Digest::None,
        Digest::None,
        8192,
        local,
        peer,
        0,
        0,
        Some(bind),
        |ctx| {
            drain(ctx.peer, &mut got);
            if !sent_list && saw_r2t(&got) {
                // SAFETY: `memfd` is open, and the call takes integers only.
                let sealed = unsafe {
                    libc::fcntl(
                        memfd.as_raw_fd(),
                        libc::F_ADD_SEALS,
                        libc::F_SEAL_FUTURE_WRITE,
                    )
                };
                assert_eq!(sealed, 0, "{}", std::io::Error::last_os_error());
                let data = data_out_pdu(0, 0, &list, true);
                ctx.peer.write_all(&data).unwrap();
                sent_list = true;
            }
            let answered = status_pdus(&got).len();
            if answered == queued && queued < commands.len() {
                ctx.peer.write_all(&commands[queued]).unwrap();
                queued += 1;
            }
            if answered == commands.len() {
                Hook::Close
            } else {
                Hook::Continue
            }
        },
    );
    assert!(sent_list);
    let statuses = status_pdus(&got);
    assert!(statuses.iter().all(|status| status[3] == 0));
    assert_eq!(data_in_payload(&got), [0u8; 4096]);
    let warnings = seen.iter().filter(|snap| snap.kind == "unpunched").count();
    assert_eq!(warnings, 1, "two punches failed");
}

/// Counts for an UNMAP of `blocks` from LBA 0 in one descriptor, sent between
/// two 4 KiB READ(10)s of LBA 0. The first read warms the medium, the second
/// proves the UNMAP took effect.
fn unmap_counts(bind: Bind, blocks: u32) -> (u64, u64) {
    let mut list = vec![0u8; 24];
    list[0..2].copy_from_slice(&22u16.to_be_bytes());
    list[2..4].copy_from_slice(&16u16.to_be_bytes());
    list[16..20].copy_from_slice(&blocks.to_be_bytes());
    let list_len = u16::try_from(list.len()).expect("list length");
    let mut unmap = command_bhs(0x42, 0xA0, u32::from(list_len), 1, 1);
    unmap[39..41].copy_from_slice(&list_len.to_be_bytes());
    let commands = [read10(1, 8, 0), unmap, read10(1, 8, 2)];
    let _window = crate::alloc_count::TargetThreadWindow::enter();
    let (local, mut peer) = nonblocking_pair();
    peer.write_all(&commands[0]).unwrap();
    let mut got = Vec::new();
    let mut queued = 1;
    let mut sent_data = false;
    let seen = drive_session(
        Digest::None,
        Digest::None,
        8192,
        local,
        peer,
        0,
        0,
        Some(bind),
        |ctx| {
            drain(ctx.peer, &mut got);
            if !sent_data && saw_r2t(&got) {
                ctx.peer
                    .write_all(&data_out_pdu(0, 0, &list, true))
                    .unwrap();
                sent_data = true;
            }
            if push_ready(ctx.peer, &got, &commands, &mut queued) {
                Hook::Close
            } else {
                Hook::Continue
            }
        },
    );
    assert!(sent_data);
    let statuses = status_pdus(&got);
    assert_eq!(statuses.len(), 3);
    assert!(statuses.iter().all(|status| status[3] == 0));
    let mut expected = vec![0xA5u8; 4096];
    expected.extend_from_slice(&[0u8; 4096]);
    assert_eq!(data_in_payload(&got), expected);
    command_counts_at(&seen, 1)
}

/// A QCOW2 image of 8 KiB clusters whose first cluster is allocated and
/// starts with `pattern`. A 4 KiB WRITE into it takes the partial-cluster
/// merge path of the `qemu-img` default of 64 KiB, and the open stays fast:
/// the refcount array covers every cluster the refcount table can address.
fn qcow_of_8k_clusters(pattern: &[u8]) -> (tempfile::TempDir, Bind) {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("disk.qcow2");
    let mut spec = riscsi_qcow2::ImageSpec::empty(65536);
    spec.cluster_bits = 13;
    spec.data_guest = Some(0);
    spec.data = pattern.to_vec();
    riscsi_qcow2::write_image(&path, &spec).expect("image");
    let name = riscsi_blockdev::BlockDeviceName::new("qcow0").expect("name");
    let device: std::sync::Arc<dyn riscsi_blockdev::BlockDevice> = std::sync::Arc::new(
        riscsi_blockdev::Qcow2BlockDevice::open(
            name.clone(),
            riscsi_blockdev::Qcow2BlockDeviceConfig::new(&path),
        )
        .expect("open disk"),
    );
    (
        dir,
        Bind {
            number: 1,
            removable: false,
            device: Some((name, device)),
        },
    )
}

/// The image of [`qcow_of_8k_clusters`] over a raw-format backing file of the
/// same size filled with `fill`.
fn qcow_of_8k_clusters_over_raw(fill: u8) -> (tempfile::TempDir, Bind) {
    let dir = tempfile::tempdir().expect("tempdir");
    std::fs::write(dir.path().join("base.raw"), vec![fill; 65536]).expect("base");
    let path = dir.path().join("disk.qcow2");
    let mut spec = riscsi_qcow2::ImageSpec::empty(65536);
    spec.cluster_bits = 13;
    spec.backing_name = Some("base.raw".into());
    spec.backing_kind = Some(riscsi_qcow2::BackingKind::Raw);
    spec.data_guest = Some(0);
    spec.data = vec![0xA5u8; 4096];
    riscsi_qcow2::write_image(&path, &spec).expect("image");
    let name = riscsi_blockdev::BlockDeviceName::new("qcow0").expect("name");
    let device: std::sync::Arc<dyn riscsi_blockdev::BlockDevice> = std::sync::Arc::new(
        riscsi_blockdev::Qcow2BlockDevice::open(
            name.clone(),
            riscsi_blockdev::Qcow2BlockDeviceConfig::new(&path),
        )
        .expect("open disk"),
    );
    (
        dir,
        Bind {
            number: 1,
            removable: false,
            device: Some((name, device)),
        },
    )
}

/// Counts for a 4 KiB WRITE(10) at `lba`, sent after a READ(10) of LBA 0 has
/// cached the L2 table. A READ(10) of the 8 KiB cluster at `lba` follows and
/// must return `cluster`.
fn qcow2_cluster_write_counts(bind: Bind, lba: u32, cluster: &[u8]) -> (u64, u64) {
    let pattern = vec![0x5Au8; 4096];
    let mut write = write10(1, 8, 1, false);
    write[34..38].copy_from_slice(&lba.to_be_bytes());
    let mut check = read10(1, 16, 2);
    check[34..38].copy_from_slice(&lba.to_be_bytes());
    let commands = [read10(1, 8, 0), write, check];
    let _window = crate::alloc_count::TargetThreadWindow::enter();
    let (local, mut peer) = nonblocking_pair();
    peer.write_all(&commands[0]).unwrap();
    let mut got = Vec::new();
    let mut queued = 1;
    let mut sent_data = false;
    let seen = drive_session(
        Digest::None,
        Digest::None,
        8192,
        local,
        peer,
        0,
        0,
        Some(bind),
        |ctx| {
            drain(ctx.peer, &mut got);
            if !sent_data && saw_r2t(&got) {
                ctx.peer
                    .write_all(&data_out_pdu(0, 0, &pattern, true))
                    .unwrap();
                sent_data = true;
            }
            if push_ready(ctx.peer, &got, &commands, &mut queued) {
                Hook::Close
            } else {
                Hook::Continue
            }
        },
    );
    assert!(sent_data);
    let statuses = status_pdus(&got);
    assert_eq!(statuses.len(), 3);
    assert!(statuses.iter().all(|status| status[3] == 0));
    let mut expected = vec![0xA5u8; 4096];
    expected.extend_from_slice(cluster);
    assert_eq!(data_in_payload(&got), expected);
    command_counts_at(&seen, 1)
}

/// Counts for the last of `reads` 4 KiB READ(10)s of the first cluster, sent
/// one after another on a freshly opened image.
fn qcow2_4kib_read_counts(reads: u32) -> (u64, u64) {
    let pattern = vec![0xA5u8; 4096];
    let (_dir, bind) = qcow_of_8k_clusters(&pattern);
    let commands: Vec<_> = (0..reads).map(|cmd_sn| read10(1, 8, cmd_sn)).collect();
    let _window = crate::alloc_count::TargetThreadWindow::enter();
    let (local, mut peer) = nonblocking_pair();
    peer.write_all(&commands[0]).unwrap();
    let mut got = Vec::new();
    let mut queued = 1;
    let seen = drive_session(
        Digest::None,
        Digest::None,
        8192,
        local,
        peer,
        0,
        0,
        Some(bind),
        |ctx| {
            drain(ctx.peer, &mut got);
            if push_ready(ctx.peer, &got, &commands, &mut queued) {
                Hook::Close
            } else {
                Hook::Continue
            }
        },
    );
    assert_eq!(data_in_payload(&got), pattern.repeat(commands.len()));
    command_counts_at(&seen, commands.len() - 1)
}

fn qcow2_4kib_write_counts() -> (u64, u64) {
    let pattern = vec![0x5Au8; 4096];
    let (_dir, bind) = qcow_of_8k_clusters(&[0xA5u8; 4096]);
    let commands = [read10(1, 8, 0), write10(1, 8, 1, false)];
    let _window = crate::alloc_count::TargetThreadWindow::enter();
    let (local, mut peer) = nonblocking_pair();
    peer.write_all(&commands[0]).unwrap();
    let mut got = Vec::new();
    let mut queued = 1;
    let mut sent_data = false;
    let seen = drive_session(
        Digest::None,
        Digest::None,
        8192,
        local,
        peer,
        0,
        0,
        Some(bind),
        |ctx| {
            drain(ctx.peer, &mut got);
            if !sent_data && saw_r2t(&got) {
                ctx.peer
                    .write_all(&data_out_pdu(0, 0, &pattern, true))
                    .unwrap();
                sent_data = true;
            }
            if push_ready(ctx.peer, &got, &commands, &mut queued) {
                Hook::Close
            } else {
                Hook::Continue
            }
        },
    );
    assert!(sent_data);
    let statuses = status_pdus(&got);
    assert_eq!(statuses.len(), 2);
    assert_eq!(statuses[1][3], 0);
    command_counts_at(&seen, 1)
}

fn raw_4kib_read_counts() -> (u64, u64) {
    let pattern = vec![0xA5u8; 4096];
    let (_dir, bind) = raw_with_pattern(&pattern);
    let _window = crate::alloc_count::TargetThreadWindow::enter();
    let (local, mut peer) = nonblocking_pair();
    peer.write_all(&read10(1, 8, 0)).unwrap();
    let mut got = Vec::new();
    let seen = drive_session(
        Digest::None,
        Digest::None,
        8192,
        local,
        peer,
        0,
        0,
        Some(bind),
        |ctx| {
            drain(ctx.peer, &mut got);
            if status_pdus(&got).len() == 1 {
                Hook::Close
            } else {
                Hook::Continue
            }
        },
    );
    assert_eq!(data_in_payload(&got), pattern);
    command_counts(&seen)
}

fn raw_4kib_write_counts() -> (u64, u64) {
    let pattern = vec![0x5Au8; 4096];
    let (_dir, bind, path) = blank_disk();
    let _window = crate::alloc_count::TargetThreadWindow::enter();
    let (local, mut peer) = nonblocking_pair();
    peer.write_all(&write10(1, 8, 0, false)).unwrap();
    let mut got = Vec::new();
    let mut sent_data = false;
    let seen = drive_session(
        Digest::None,
        Digest::None,
        8192,
        local,
        peer,
        0,
        0,
        Some(bind),
        |ctx| {
            drain(ctx.peer, &mut got);
            if !sent_data && saw_r2t(&got) {
                ctx.peer
                    .write_all(&data_out_pdu(0, 0, &pattern, true))
                    .unwrap();
                sent_data = true;
            }
            if status_pdus(&got).len() == 1 {
                Hook::Close
            } else {
                Hook::Continue
            }
        },
    );
    assert!(sent_data);
    assert_eq!(std::fs::read(&path).expect("read back")[..4096], pattern);
    let statuses = status_pdus(&got);
    assert_eq!(statuses.len(), 1);
    assert_eq!(statuses[0][3], 0);
    command_counts(&seen)
}

fn command_counts(seen: &[Snap]) -> (u64, u64) {
    command_counts_at(seen, 0)
}

/// Copies and Target-thread allocations for the `nth` SCSI Command of a
/// session, counted from zero. The counted span runs from the completion of
/// the READ that brought the command's header through the completion of the
/// write that ends its status, data segment included.
///
/// [`drive_session`] counts its Target thread steps, not the test hook. Each
/// step runs [`poll_turn`](super::poll_turn) under [`await_within`], whose
/// deadline is a ring sleep, cancelled when the turn ends. Production turns
/// issue no such sleep, so a count can move with the harness rather than with
/// the Target.
fn command_counts_at(seen: &[Snap], nth: usize) -> (u64, u64) {
    let start = seen
        .iter()
        .filter(|snap| {
            snap.kind == "read" && snap.bytes.first() == Some(&(PduOpcode::ScsiCommand as u8))
        })
        .nth(nth)
        .expect("scsi command header");
    let status_at = seen
        .iter()
        .enumerate()
        .filter(|(_, snap)| {
            snap.kind == "write"
                && snap.bytes.len() >= BHS_LENGTH
                && status_bhs(&snap.bytes[..BHS_LENGTH])
        })
        .nth(nth)
        .map(|(index, _)| index)
        .expect("status header");
    let header = &seen[status_at];
    let dsl = bhs_data_segment_length(&header.bytes[..BHS_LENGTH]);
    let end = if dsl == 0 || header.joined {
        header
    } else {
        seen.iter()
            .skip(status_at + 1)
            .find(|snap| snap.kind == "write")
            .expect("status data")
    };
    (end.copies - start.copies, end.allocs - start.allocs)
}

fn status_bhs(bhs: &[u8]) -> bool {
    let opcode = bhs[0];
    opcode == PduOpcode::ScsiResponse as u8
        || (opcode == PduOpcode::ScsiDataIn as u8 && bhs[1] & 0x01 != 0)
}

fn data_in_pages(buf: &[u8]) -> Vec<Vec<u8>> {
    let mut pages = Vec::new();
    each_pdu(buf, |pdu| {
        if pdu[0] == PduOpcode::ScsiDataIn as u8 && pdu[1] & 0x01 != 0 {
            let dsl = bhs_data_segment_length(&pdu[..BHS_LENGTH]);
            pages.push(pdu[BHS_LENGTH..BHS_LENGTH + dsl].to_vec());
        }
    });
    pages
}

fn idle_state() -> TargetThreadState {
    let (_cmd_tx, cmd_rx) = mpsc::channel();
    TargetThreadState::new(
        TargetThreadConfig {
            task_queue_length: 1,
            max_tcp_connections: 1,
            inquiry: InquiryIdentityDefaults::default(),
            lun0_peripheral_type: riscsi_scsi::DEFAULT_LUN0_PERIPHERAL_TYPE,
            portals: Arc::from([]),
            max_burst_length: riscsi_iscsi::MAX_BURST_LENGTH,
            max_io_workers: test_max_io_workers(),
        },
        cmd_rx,
    )
}

/// Bind a Raw File Block Device named `name` to LUN `number`.
fn bound_device(
    state: &mut TargetThreadState,
    ring: &IORing,
    dir: &tempfile::TempDir,
    number: u64,
    name: &str,
) -> riscsi_blockdev::BlockDeviceName {
    let path = dir.path().join(name);
    std::fs::write(&path, vec![0u8; 4096]).expect("image");
    let name = riscsi_blockdev::BlockDeviceName::new(name).expect("name");
    let device: std::sync::Arc<dyn riscsi_blockdev::BlockDevice> = std::sync::Arc::new(
        riscsi_blockdev::RawFileBlockDevice::open(
            name.clone(),
            riscsi_blockdev::RawFileBlockDeviceConfig::new(&path),
        )
        .expect("open disk"),
    );
    state
        .add_lun(
            ring,
            riscsi_scsi::LunNumber::new(number),
            Some((name.clone(), device)),
            false,
        )
        .expect("add lun");
    name
}

#[test]
fn poll_closes_takes_ready_closes_one_at_a_time() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("file");
    std::fs::write(&path, b"x").expect("file");
    let ring = IORing::new(8, 1).expect("loop");
    let parked = Rc::new(RefCell::new(ParkedClose {
        reply: None,
        left: 2,
        stop: false,
    }));
    let mut closes: Vec<TrackedClose> = (0..2)
        .map(|_| TrackedClose {
            future: ring.close(OwnedFd::from(std::fs::File::open(&path).expect("open"))),
            parked: Rc::clone(&parked),
            address: address(1),
        })
        .collect();
    let mut left_after_each = Vec::new();
    ring.block_on(std::future::poll_fn(|context| {
        while poll_closes(&mut closes, context).is_some() {
            left_after_each.push(closes.len());
        }
        if closes.is_empty() {
            std::task::Poll::Ready(())
        } else {
            std::task::Poll::Pending
        }
    }));
    assert_eq!(left_after_each, [1, 0]);
}

/// Fsyncs `left` times, then finishes, and notes how often it was polled and
/// the error it was abandoned with.
struct Fsyncs {
    fd: OwnedFd,
    left: usize,
    polls: Rc<std::cell::Cell<usize>>,
    abandoned: Rc<std::cell::Cell<Option<Option<i32>>>>,
}

impl riscsi_blockdev::MediumTransfer for Fsyncs {
    fn poll(
        &mut self,
        ring: &IORing,
        done: Option<uring::Completion>,
    ) -> Result<riscsi_blockdev::TransferStep, riscsi_blockdev::Error> {
        self.polls.set(self.polls.get() + 1);
        if let Some(done) = done
            && let Err(error) = done.value
        {
            return Err(riscsi_blockdev::Error::InvalidIo(error.to_string()));
        }
        if self.left == 0 {
            return Ok(riscsi_blockdev::TransferStep::Finished);
        }
        self.left -= 1;
        let fsync = ring.fsync(self.fd.as_raw_fd()).into_completion();
        Ok(riscsi_blockdev::TransferStep::Pending(fsync))
    }

    fn take_all(&mut self) -> uring::Buffers {
        uring::Buffers::new()
    }

    fn abandon(&mut self, last: &std::io::Result<usize>) {
        self.abandoned.set(Some(
            last.as_ref().err().and_then(std::io::Error::raw_os_error),
        ));
    }
}

/// A Target thread state with one task at slot 0 and no command, so a
/// transfer launched for it is the Background turn's.
fn medium_state() -> TargetThreadState {
    let (_cmd_tx, cmd_rx) = mpsc::channel();
    let mut state = TargetThreadState::new(
        TargetThreadConfig {
            task_queue_length: 4,
            max_tcp_connections: 1,
            inquiry: InquiryIdentityDefaults::default(),
            lun0_peripheral_type: riscsi_scsi::DEFAULT_LUN0_PERIPHERAL_TYPE,
            portals: Arc::from([]),
            max_burst_length: riscsi_iscsi::MAX_BURST_LENGTH,
            max_io_workers: test_max_io_workers(),
        },
        cmd_rx,
    );
    state.tasks.set(
        0,
        Some(ScsiTask::new(riscsi_scsi::LunNumber::new(0), None, 0xA1)),
    );
    state
}

/// The transfer of `left` fsyncs on a fresh file, with its counters.
#[allow(clippy::type_complexity)]
fn fsyncs(
    dir: &tempfile::TempDir,
    left: usize,
) -> (
    Box<dyn riscsi_blockdev::MediumTransfer>,
    Rc<std::cell::Cell<usize>>,
    Rc<std::cell::Cell<Option<Option<i32>>>>,
) {
    let file = std::fs::File::create(dir.path().join("disk")).expect("disk");
    let polls = Rc::new(std::cell::Cell::new(0));
    let abandoned = Rc::new(std::cell::Cell::new(None));
    let transfer = Box::new(Fsyncs {
        fd: OwnedFd::from(file),
        left,
        polls: Rc::clone(&polls),
        abandoned: Rc::clone(&abandoned),
    });
    (transfer, polls, abandoned)
}

/// Poll the Background turn's transfers until one ends.
async fn next_background_done(state: &mut TargetThreadState, ring: &IORing) -> super::ScsiDone {
    std::future::poll_fn(|context| {
        match state.poll_medium(ring, super::Owner::BACKGROUND, context) {
            Some(done) => std::task::Poll::Ready(done),
            None => std::task::Poll::Pending,
        }
    })
    .await
}

/// The turn that owns a transfer schedules each next Ring operation as the
/// last completes, with no Ring task of its own (ADR-0057).
#[test]
fn a_medium_transfer_runs_to_its_end_in_its_owners_turn() {
    let dir = tempfile::tempdir().expect("tempdir");
    let ring = IORing::new(8, 1).expect("loop");
    let mut state = medium_state();
    let (transfer, polls, abandoned) = fsyncs(&dir, 3);
    ring.block_on(async {
        state.launch_medium(&ring, 0, super::super::task::OpProgress::Flush, transfer);
        assert_eq!(state.background_ops, [0], "the Background turn owns it");
        let done = await_within(
            &ring,
            Duration::from_secs(10),
            "transfer",
            next_background_done(&mut state, &ring),
        )
        .await;
        assert!(!done.aborted && !done.failed);
        assert_eq!(done.task_index, 0);
    });
    assert_eq!(polls.get(), 4, "a first poll and one per fsync");
    assert_eq!(abandoned.get(), None);
    assert!(state.background_ops.is_empty());
    assert!(state.transfers.iter().all(Option::is_none));
}

/// An abort that comes before the owner's turn submits the operation ends
/// the transfer without submitting it.
#[test]
fn an_abort_before_the_first_operation_is_submitted_never_submits_it() {
    let dir = tempfile::tempdir().expect("tempdir");
    let ring = IORing::new(8, 1).expect("loop");
    let mut state = medium_state();
    let (transfer, polls, abandoned) = fsyncs(&dir, 1);
    ring.block_on(async {
        state.launch_medium(&ring, 0, super::super::task::OpProgress::Flush, transfer);
        if let Some(inflight) = state
            .tasks
            .get_mut(0)
            .and_then(|task| task.inflight.as_mut())
        {
            inflight.aborted = true;
        }
        state.cut_medium(0);
        let done = next_background_done(&mut state, &ring).await;
        assert!(done.aborted);
    });
    assert_eq!(polls.get(), 1, "only the poll that built the fsync");
    assert_eq!(abandoned.get(), Some(Some(libc::ECANCELED)));
    assert!(state.transfers.iter().all(Option::is_none));
}

/// An aborted transfer whose operation is in flight waits for it, and then
/// polls its transfer no more.
#[test]
fn an_abort_of_a_submitted_operation_abandons_the_transfer_on_its_completion() {
    let dir = tempfile::tempdir().expect("tempdir");
    let ring = IORing::new(8, 1).expect("loop");
    let mut state = medium_state();
    let (transfer, polls, abandoned) = fsyncs(&dir, 2);
    ring.block_on(async {
        state.launch_medium(&ring, 0, super::super::task::OpProgress::Flush, transfer);
        std::future::poll_fn(|context| {
            assert!(
                state
                    .poll_medium(&ring, super::Owner::BACKGROUND, context)
                    .is_none(),
                "the fsync is submitted, not done"
            );
            std::task::Poll::Ready(())
        })
        .await;
        if let Some(inflight) = state
            .tasks
            .get_mut(0)
            .and_then(|task| task.inflight.as_mut())
        {
            inflight.aborted = true;
        }
        state.cut_medium(0);
        let done = await_within(
            &ring,
            Duration::from_secs(10),
            "aborted transfer",
            next_background_done(&mut state, &ring),
        )
        .await;
        assert!(done.aborted);
    });
    assert_eq!(polls.get(), 1, "not polled after the abort");
    assert!(abandoned.get().is_some());
}

#[test]
fn shutdown_unbinds_every_device_at_once() {
    let dir = tempfile::tempdir().expect("tempdir");
    let ring = IORing::new(32, 12).expect("loop");
    let mut state = idle_state();
    let (reply_tx, mut reply_rx) = tokio::sync::oneshot::channel();
    bound_device(&mut state, &ring, &dir, 1, "first");
    bound_device(&mut state, &ring, &dir, 2, "second");
    assert!(state.close_everything(&ring, reply_tx, true) == Step::Stop);
    assert!(state.closes.is_empty(), "no device close waits on the ring");
    assert!(state.buffered_ios.is_empty());
    reply_rx.try_recv().expect("reply").expect("close");
}

#[test]
fn lun_detach_unbinds_the_device_at_once() {
    let dir = tempfile::tempdir().expect("tempdir");
    let ring = IORing::new(32, 12).expect("loop");
    let mut state = idle_state();
    let (reply_tx, mut reply_rx) = tokio::sync::oneshot::channel();
    let name = bound_device(&mut state, &ring, &dir, 1, "disk");
    assert!(state.close_lun(&ring, riscsi_scsi::LunNumber::new(1), reply_tx) == Step::Continue);
    assert!(state.closes.is_empty(), "no device close waits on the ring");
    assert!(state.slot_named(&name).is_none());
    reply_rx.try_recv().expect("reply").expect("detach");
}

/// Bind an empty QCOW2 image of 8 KiB clusters as LUN `number`, and write
/// one cluster of 0x5a through it, so its metadata is dirty in memory.
fn dirty_qcow2_device(
    state: &mut TargetThreadState,
    ring: &IORing,
    dir: &tempfile::TempDir,
    number: u64,
) -> std::path::PathBuf {
    let path = dir.path().join(format!("disk{number}.qcow2"));
    let mut spec = riscsi_qcow2::ImageSpec::empty(65536);
    spec.cluster_bits = 13;
    riscsi_qcow2::write_image(&path, &spec).expect("image");
    let name = riscsi_blockdev::BlockDeviceName::new(format!("qcow{number}")).expect("name");
    let device: std::sync::Arc<dyn riscsi_blockdev::BlockDevice> = std::sync::Arc::new(
        riscsi_blockdev::Qcow2BlockDevice::open(
            name.clone(),
            riscsi_blockdev::Qcow2BlockDeviceConfig::new(&path),
        )
        .expect("open disk"),
    );
    state
        .add_lun(
            ring,
            riscsi_scsi::LunNumber::new(number),
            Some((name.clone(), device)),
            false,
        )
        .expect("add lun");
    let slot = state.slot_named(&name).expect("bound");
    let io = &state.buffered_ios[slot.index()].as_ref().expect("entry").io;
    ring.block_on(async {
        let mut buf = io.checkout(ring).expect("buffer");
        buf.as_mut_slice()[..8192].fill(0x5a);
        let mut transfer = io.schedule_write(ring, 0, 8192, buf).expect("write");
        let mut done = None;
        while let riscsi_blockdev::TransferStep::Pending(op) =
            transfer.poll(ring, done.take()).expect("write step")
        {
            done = Some(op.await);
        }
        ring.give_back_all(transfer.take_all());
    });
    assert!(io.device().needs_flush());
    path
}

/// Drive the ring until every detach flush has ended and been reaped.
fn finish_detaches(state: &mut TargetThreadState, ring: &IORing) -> Step {
    ring.block_on(async {
        let mut step = Step::Continue;
        for _ in 0..5000 {
            ring.sleep(Duration::from_millis(1)).await.unwrap();
            if state.reap_detaches() == Step::Stop {
                step = Step::Stop;
            }
            if state.detaches.is_empty() {
                return step;
            }
        }
        panic!("a detach flush did not end");
    })
}

/// Guest cluster 0 of the QCOW2 image at `path`, as a fresh open sees it.
fn reopened_view(path: &std::path::Path) -> riscsi_qcow2::ClusterView {
    let image = riscsi_qcow2::Qcow2Image::open(path).expect("reopen").0;
    let riscsi_qcow2::ClusterView::NeedL2 { host_offset } = image.resolve(0, 0).expect("view")
    else {
        return image.resolve(0, 0).expect("view");
    };
    let file = std::fs::File::open(path).expect("image file");
    let mut table = vec![0_u8; 8192];
    std::os::unix::fs::FileExt::read_exact_at(&file, &mut table, host_offset).expect("l2");
    image.store_l2(0, host_offset, &table).expect("store l2");
    image.resolve(0, 0).expect("view")
}

#[test]
fn lun_detach_flushes_a_dirty_qcow2_device_before_it_unbinds() {
    let dir = tempfile::tempdir().expect("tempdir");
    let ring = IORing::new(32, 12).expect("loop");
    let mut state = idle_state();
    let path = dirty_qcow2_device(&mut state, &ring, &dir, 1);
    assert_eq!(reopened_view(&path), riscsi_qcow2::ClusterView::Hole);
    let (reply_tx, mut reply_rx) = tokio::sync::oneshot::channel();
    assert!(state.close_lun(&ring, riscsi_scsi::LunNumber::new(1), reply_tx) == Step::Continue);
    assert!(
        reply_rx.try_recv().is_err(),
        "the reply waits for the flush"
    );
    assert!(state.busy());
    assert!(finish_detaches(&mut state, &ring) == Step::Continue);
    reply_rx.try_recv().expect("reply").expect("detach");
    assert!(state.buffered_ios.iter().all(Option::is_none));
    assert!(matches!(
        reopened_view(&path),
        riscsi_qcow2::ClusterView::Data { copied: true, .. }
    ));
}

#[test]
fn shutdown_waits_for_a_dirty_qcow2_device_to_flush() {
    let dir = tempfile::tempdir().expect("tempdir");
    let ring = IORing::new(32, 12).expect("loop");
    let mut state = idle_state();
    bound_device(&mut state, &ring, &dir, 1, "raw");
    let path = dirty_qcow2_device(&mut state, &ring, &dir, 2);
    let (reply_tx, mut reply_rx) = tokio::sync::oneshot::channel();
    assert!(state.close_everything(&ring, reply_tx, true) == Step::Continue);
    assert!(
        reply_rx.try_recv().is_err(),
        "the reply waits for the flush"
    );
    assert!(state.buffered_ios.is_empty());
    assert!(finish_detaches(&mut state, &ring) == Step::Stop);
    reply_rx.try_recv().expect("reply").expect("close");
    assert!(matches!(
        reopened_view(&path),
        riscsi_qcow2::ClusterView::Data { copied: true, .. }
    ));
}

const TEXT_ITT: u32 = 0x7000_0001;
const NO_TTT: u32 = 0xFFFF_FFFF;
const TEXT_TARGET: &str = "iqn.target";

/// A Text Request with F (0x80), C (0x40) or neither set in `flags`.
fn text_request_bhs(
    flags: u8,
    immediate: bool,
    itt: u32,
    ttt: u32,
    cmd_sn: u32,
    dsl: usize,
) -> [u8; BHS_LENGTH] {
    let mut bhs = [0u8; BHS_LENGTH];
    bhs[0] = PduOpcode::TextRequest as u8 | if immediate { 0x40 } else { 0 };
    bhs[1] = flags;
    set_dsl(&mut bhs, dsl);
    write_u32_be(&mut bhs[16..20], itt);
    write_u32_be(&mut bhs[20..24], ttt);
    write_u32_be(&mut bhs[24..28], cmd_sn);
    bhs
}

/// A Text Request with its padded data segment, for a Connection with no
/// Data-Digest.
fn text_request(flags: u8, itt: u32, ttt: u32, cmd_sn: u32, text: &[u8]) -> Vec<u8> {
    let mut wire = text_request_bhs(flags, false, itt, ttt, cmd_sn, text.len()).to_vec();
    wire.extend_from_slice(text);
    wire.resize(BHS_LENGTH + data_segment_padded_len(text.len()), 0);
    wire
}

/// What a Text Response or a Reject says.
#[derive(Debug)]
struct Reply {
    opcode: u8,
    flags: u8,
    reason: u8,
    itt: u32,
    ttt: u32,
    stat_sn: u32,
    exp_cmd_sn: u32,
    text: Vec<u8>,
}

fn replies_in(pdus: &[Vec<u8>]) -> Vec<Reply> {
    pdus.iter()
        .filter(|pdu| opcode_is(pdu, PduOpcode::TextResponse) || opcode_is(pdu, PduOpcode::Reject))
        .map(|pdu| {
            let dsl = bhs_data_segment_length(&pdu[..BHS_LENGTH]);
            Reply {
                opcode: pdu[0] & 0x3F,
                flags: pdu[1],
                reason: pdu[2],
                itt: read_be_u32(&pdu[16..20]),
                ttt: read_be_u32(&pdu[20..24]),
                stat_sn: read_be_u32(&pdu[24..28]),
                exp_cmd_sn: read_be_u32(&pdu[28..32]),
                text: pdu[BHS_LENGTH..BHS_LENGTH + dsl].to_vec(),
            }
        })
        .collect()
}

fn plain_pdus(buf: &[u8]) -> Vec<Vec<u8>> {
    let mut pdus = Vec::new();
    each_pdu(buf, |pdu| pdus.push(pdu.to_vec()));
    pdus
}

fn text_replies(buf: &[u8]) -> Vec<Reply> {
    replies_in(&plain_pdus(buf))
}

fn tur(cmd_sn: u32) -> [u8; BHS_LENGTH] {
    command_bhs(0x00, 0x80, 0, cmd_sn, 0)
}

fn portal_list(count: u16) -> Arc<[crate::runtime::GroupPortal]> {
    (0..count)
        .map(|offset| crate::runtime::GroupPortal {
            portal: crate::runtime::NetworkPortal {
                key: crate::runtime::PortalKey::new("127.0.0.1".parse().unwrap(), 4000 + offset),
                interface: None,
            },
            tag: riscsi_iscsi::DEFAULT_TARGET_PORTAL_GROUP_TAG,
        })
        .collect()
}

fn records_for(count: u16) -> String {
    let mut text = format!("TargetName={TEXT_TARGET}\0");
    for offset in 0..count {
        text.push_str(&format!("TargetAddress=127.0.0.1:{},1\0", 4000 + offset));
    }
    text
}

/// Send one Text Request on an idle Connection, then a TEST UNIT READY with the
/// next CmdSN. Returns the output of the Target.
fn text_then_command(request: Vec<u8>, portals: u16, mrdsl: usize) -> Vec<u8> {
    text_then_command_at(request, portals, mrdsl, 1)
}

fn text_then_command_at(request: Vec<u8>, portals: u16, mrdsl: usize, cmd_sn: u32) -> Vec<u8> {
    let (local, mut peer) = nonblocking_pair();
    peer.write_all(&request).unwrap();
    let mut got = Vec::new();
    let mut commanded = false;
    let mut installed = false;
    drive_session(
        Digest::None,
        Digest::None,
        mrdsl,
        local,
        peer,
        0,
        0,
        None,
        |ctx| {
            if !installed {
                ctx.state.portals = portal_list(portals);
                installed = true;
            }
            drain(ctx.peer, &mut got);
            if !commanded && !text_replies(&got).is_empty() {
                ctx.peer.write_all(&tur(cmd_sn)).unwrap();
                commanded = true;
            }
            if status_pdus(&got).is_empty() {
                Hook::Continue
            } else {
                Hook::Close
            }
        },
    );
    got
}

#[test]
fn send_targets_with_no_value_lists_this_target_and_every_portal() {
    let got = text_then_command(
        text_request(0x80, TEXT_ITT, NO_TTT, 0, b"SendTargets=\0"),
        3,
        4096,
    );
    let replies = text_replies(&got);
    assert_eq!(replies.len(), 1);
    let reply = &replies[0];
    assert_eq!(reply.opcode, PduOpcode::TextResponse as u8);
    assert_eq!(reply.flags, 0x80, "F only");
    assert_eq!((reply.itt, reply.ttt), (TEXT_ITT, NO_TTT));
    assert_eq!((reply.stat_sn, reply.exp_cmd_sn), (0, 1));
    assert_eq!(
        String::from_utf8(reply.text.clone()).unwrap(),
        records_for(3)
    );
    let statuses = status_pdus(&got);
    assert_eq!(statuses.len(), 1, "the Connection survived");
    assert_eq!(statuses[0][3], 0, "GOOD");
    assert_eq!(read_be_u32(&statuses[0][24..28]), 1, "next StatSN");
}

#[test]
fn send_targets_all_is_rejected_and_another_name_has_no_record() {
    let got = text_then_command(
        text_request(0x80, TEXT_ITT, NO_TTT, 0, b"SendTargets=All\0"),
        2,
        4096,
    );
    assert_eq!(text_replies(&got)[0].text, b"SendTargets=Reject\0");
    let got = text_then_command(
        text_request(
            0x80,
            TEXT_ITT,
            NO_TTT,
            0,
            b"SendTargets=iqn.2026-01.com.example:other\0",
        ),
        2,
        4096,
    );
    let replies = text_replies(&got);
    assert_eq!(replies[0].text, b"");
    assert_eq!(replies[0].flags, 0x80);
    assert_eq!(status_pdus(&got).len(), 1, "the Connection survived");
    let got = text_then_command(
        text_request(
            0x80,
            TEXT_ITT,
            NO_TTT,
            0,
            format!("SendTargets={TEXT_TARGET}\0").as_bytes(),
        ),
        2,
        4096,
    );
    assert_eq!(
        String::from_utf8(text_replies(&got)[0].text.clone()).unwrap(),
        records_for(2)
    );
}

#[test]
fn a_key_that_cannot_be_negotiated_now_is_refused_and_the_connection_stays() {
    let got = text_then_command(
        text_request(
            0x80,
            TEXT_ITT,
            NO_TTT,
            0,
            b"InitialR2T=No\0HeaderDigest=CRC32C\0iSCSIProtocolLevel=1\0X-com.example.k=1\0IFMarker=Yes\0",
        ),
        0,
        4096,
    );
    assert_eq!(
        text_replies(&got)[0].text,
        b"InitialR2T=Reject\0HeaderDigest=Reject\0iSCSIProtocolLevel=Reject\0\
          X-com.example.k=NotUnderstood\0IFMarker=Reject\0"
    );
    assert_eq!(status_pdus(&got).len(), 1, "the Connection survived");
}

#[test]
fn an_immediate_request_does_not_use_up_a_cmd_sn() {
    let mut wire = text_request_bhs(0x80, true, TEXT_ITT, NO_TTT, 0, 0).to_vec();
    wire.truncate(BHS_LENGTH);
    let got = text_then_command_at(wire, 0, 4096, 0);
    let replies = text_replies(&got);
    assert_eq!(replies[0].exp_cmd_sn, 0, "ExpCmdSN did not move");
    assert_eq!(replies[0].text, b"", "no key, no answer");
    assert_eq!(status_pdus(&got).len(), 1, "CmdSN 0 is still free");
}

#[test]
fn a_request_split_by_the_c_bit_is_answered_with_empty_parts_then_whole() {
    let (local, mut peer) = nonblocking_pair();
    peer.write_all(&text_request(0x40, TEXT_ITT, NO_TTT, 0, b"SendTar"))
        .unwrap();
    let mut got = Vec::new();
    let mut second = false;
    let mut installed = false;
    drive_session(
        Digest::None,
        Digest::None,
        4096,
        local,
        peer,
        0,
        0,
        None,
        |ctx| {
            if !installed {
                ctx.state.portals = portal_list(1);
                installed = true;
            }
            drain(ctx.peer, &mut got);
            let replies = text_replies(&got);
            if !second && replies.len() == 1 {
                let ttt = replies[0].ttt;
                ctx.peer
                    .write_all(&text_request(0x80, TEXT_ITT, ttt, 1, b"gets=\0"))
                    .unwrap();
                second = true;
            }
            if replies.len() == 2 {
                Hook::Close
            } else {
                Hook::Continue
            }
        },
    );
    let replies = text_replies(&got);
    assert_eq!(replies[0].flags, 0, "F clear: more of the request follows");
    assert_ne!(replies[0].ttt, NO_TTT);
    assert!(replies[0].text.is_empty());
    assert_eq!(replies[1].flags, 0x80);
    assert_eq!(replies[1].ttt, NO_TTT);
    assert_eq!(
        String::from_utf8(replies[1].text.clone()).unwrap(),
        records_for(1)
    );
}

#[test]
fn a_long_answer_comes_in_parts_ending_with_the_final_one() {
    let (local, mut peer) = nonblocking_pair();
    peer.write_all(&text_request(0x80, TEXT_ITT, NO_TTT, 0, b"SendTargets=\0"))
        .unwrap();
    let mut got = Vec::new();
    let mut installed = false;
    let mut handled = 0usize;
    let mut next_cmd_sn = 1u32;
    let mut commanded = false;
    drive_session(
        Digest::None,
        Digest::None,
        128,
        local,
        peer,
        0,
        0,
        None,
        |ctx| {
            if !installed {
                ctx.state.portals = portal_list(20);
                installed = true;
            }
            drain(ctx.peer, &mut got);
            let replies = text_replies(&got);
            if replies.len() > handled {
                handled = replies.len();
                let last = &replies[handled - 1];
                if last.flags & 0x80 == 0 {
                    let request = text_request(0x80, TEXT_ITT, last.ttt, next_cmd_sn, b"");
                    ctx.peer.write_all(&request).unwrap();
                    next_cmd_sn += 1;
                } else if !commanded {
                    ctx.peer.write_all(&tur(next_cmd_sn)).unwrap();
                    commanded = true;
                }
            }
            if status_pdus(&got).is_empty() {
                Hook::Continue
            } else {
                Hook::Close
            }
        },
    );
    let replies = text_replies(&got);
    assert!(replies.len() >= 4, "parts: {}", replies.len());
    let (last, parts) = replies.split_last().unwrap();
    let tag = parts[0].ttt;
    assert_ne!(tag, NO_TTT);
    let mut whole = Vec::new();
    for (number, part) in parts.iter().enumerate() {
        assert_eq!(part.flags, 0x40, "part {number}: C only");
        assert_eq!((part.itt, part.ttt), (TEXT_ITT, tag), "part {number}");
        assert_eq!(part.stat_sn, number as u32);
        assert!(part.text.len() <= 128);
        whole.extend_from_slice(&part.text);
    }
    assert_eq!(last.flags, 0x80, "the last part: F only");
    assert_eq!((last.itt, last.ttt), (TEXT_ITT, NO_TTT));
    whole.extend_from_slice(&last.text);
    assert_eq!(String::from_utf8(whole).unwrap(), records_for(20));
    assert_eq!(status_pdus(&got).len(), 1, "the Connection survived");
}

/// Run the first part of a long answer, then `misstep`, then the correct
/// request for the next part with the CmdSN the Reject left alone.
fn long_answer_with(
    misstep: impl Fn(u32) -> Vec<u8>,
    next_cmd_sn: u32,
) -> (Vec<Reply>, Vec<Vec<u8>>) {
    let (local, mut peer) = nonblocking_pair();
    peer.write_all(&text_request(0x80, TEXT_ITT, NO_TTT, 0, b"SendTargets=\0"))
        .unwrap();
    let mut got = Vec::new();
    let mut installed = false;
    let mut stage = 0;
    drive_session(
        Digest::None,
        Digest::None,
        128,
        local,
        peer,
        0,
        0,
        None,
        |ctx| {
            if !installed {
                ctx.state.portals = portal_list(20);
                installed = true;
            }
            drain(ctx.peer, &mut got);
            let replies = text_replies(&got);
            let tag = replies.first().map(|reply| reply.ttt);
            match (stage, tag) {
                (0, Some(tag)) => {
                    ctx.peer.write_all(&misstep(tag)).unwrap();
                    stage = 1;
                }
                (1, Some(tag)) if replies.len() == 2 => {
                    let request = text_request(0x80, TEXT_ITT, tag, next_cmd_sn, b"");
                    ctx.peer.write_all(&request).unwrap();
                    stage = 2;
                }
                // The third reply can be a Reject, which uses up no CmdSN.
                (2, Some(_)) if replies.len() == 3 => {
                    ctx.peer.write_all(&tur(replies[2].exp_cmd_sn)).unwrap();
                    stage = 3;
                }
                _ => {}
            }
            if status_pdus(&got).is_empty() {
                Hook::Continue
            } else {
                Hook::Close
            }
        },
    );
    (text_replies(&got), status_pdus(&got))
}

#[test]
fn a_continuation_with_the_wrong_tag_is_rejected_and_leaves_the_exchange_open() {
    let (replies, statuses) =
        long_answer_with(|tag| text_request(0x80, TEXT_ITT, tag + 1, 1, b""), 1);
    assert_eq!(replies[1].opcode, PduOpcode::Reject as u8);
    assert_eq!(replies[1].reason, 0x09, "invalid PDU field");
    assert_eq!(
        replies[1].exp_cmd_sn, 1,
        "the rejected CmdSN was not received"
    );
    assert_eq!(replies[1].stat_sn, 1, "the Reject takes a StatSN");
    assert_eq!(replies[2].opcode, PduOpcode::TextResponse as u8);
    assert_eq!(replies[2].exp_cmd_sn, 2, "the same CmdSN then works");
    assert_eq!(replies[2].stat_sn, 2);
    assert_eq!(statuses.len(), 1, "the Connection survived");
}

#[test]
fn a_continuation_with_text_is_rejected() {
    let (replies, _) = long_answer_with(|tag| text_request(0x80, TEXT_ITT, tag, 1, b"A=1\0"), 1);
    assert_eq!(replies[1].opcode, PduOpcode::Reject as u8);
    assert_eq!(replies[2].opcode, PduOpcode::TextResponse as u8);
}

#[test]
fn a_new_request_resets_the_exchange_and_the_old_tag_is_refused() {
    let (replies, _) = long_answer_with(
        |_| {
            // A new SendTargets with the reserved tag, as RFC 7143 11.10.4 allows.
            text_request(0x80, TEXT_ITT + 1, NO_TTT, 1, b"SendTargets=All\0")
        },
        2,
    );
    assert_eq!(replies[1].text, b"SendTargets=Reject\0");
    assert_eq!(replies[1].itt, TEXT_ITT + 1);
    // The old tag no longer matches anything.
    assert_eq!(replies[2].opcode, PduOpcode::Reject as u8);
}

#[test]
fn a_text_request_with_unreadable_keys_is_rejected_and_ends_the_exchange() {
    let (local, mut peer) = nonblocking_pair();
    peer.write_all(&text_request(
        0x80,
        TEXT_ITT,
        NO_TTT,
        0,
        b"no equals sign\0",
    ))
    .unwrap();
    let mut got = Vec::new();
    let mut commanded = false;
    drive_session(
        Digest::None,
        Digest::None,
        4096,
        local,
        peer,
        0,
        0,
        None,
        |ctx| {
            drain(ctx.peer, &mut got);
            if !commanded && !text_replies(&got).is_empty() {
                ctx.peer.write_all(&tur(0)).unwrap();
                commanded = true;
            }
            if status_pdus(&got).is_empty() {
                Hook::Continue
            } else {
                Hook::Close
            }
        },
    );
    let replies = text_replies(&got);
    assert_eq!(replies[0].opcode, PduOpcode::Reject as u8);
    assert_eq!(replies[0].exp_cmd_sn, 0);
    assert_eq!(status_pdus(&got).len(), 1, "CmdSN 0 was still free");
}

#[test]
fn a_text_request_is_answered_while_a_write_collects_and_its_tag_may_not_be_the_writes() {
    let (_dir, bind, _path) = blank_disk();
    let (local, mut peer) = nonblocking_pair();
    peer.write_all(&write10(1, 1, 0, false)).unwrap();
    let mut got = Vec::new();
    let mut stage = 0;
    drive_session(
        Digest::None,
        Digest::None,
        4096,
        local,
        peer,
        0,
        0,
        Some(bind),
        |ctx| {
            drain(ctx.peer, &mut got);
            match stage {
                0 if saw_r2t(&got) => {
                    // The task tag of the write.
                    let request = text_request(0x80, command_itt(), NO_TTT, 1, b"SendTargets=\0");
                    ctx.peer.write_all(&request).unwrap();
                    stage = 1;
                }
                1 if !text_replies(&got).is_empty() => {
                    let request = text_request(0x80, TEXT_ITT, NO_TTT, 1, b"SendTargets=All\0");
                    ctx.peer.write_all(&request).unwrap();
                    stage = 2;
                }
                2 if text_replies(&got).len() == 2 => {
                    let mut data = data_out_pdu(0, 0, &[7u8; 512], true);
                    // The Data-Out answers the R2T of the write.
                    write_u32_be(&mut data[20..24], 1);
                    ctx.peer.write_all(&data).unwrap();
                    stage = 3;
                }
                _ => {}
            }
            if status_pdus(&got).is_empty() {
                Hook::Continue
            } else {
                Hook::Close
            }
        },
    );
    let replies = text_replies(&got);
    assert_eq!(
        replies[0].opcode,
        PduOpcode::Reject as u8,
        "the write's tag"
    );
    assert_eq!(replies[0].reason, 0x09);
    assert_eq!(replies[0].exp_cmd_sn, 1);
    assert_eq!(replies[1].opcode, PduOpcode::TextResponse as u8);
    assert_eq!(replies[1].exp_cmd_sn, 2, "the Reject left CmdSN 1 free");
    assert_eq!(status_pdus(&got)[0][3], 0, "the write still completed");
}

#[test]
fn abort_task_ends_a_text_exchange() {
    let (replies, got_tmf) = {
        let (local, mut peer) = nonblocking_pair();
        peer.write_all(&text_request(0x80, TEXT_ITT, NO_TTT, 0, b"SendTargets=\0"))
            .unwrap();
        let mut got = Vec::new();
        let mut installed = false;
        let mut stage = 0;
        let mut tag = 0;
        drive_session(
            Digest::None,
            Digest::None,
            128,
            local,
            peer,
            0,
            0,
            None,
            |ctx| {
                if !installed {
                    ctx.state.portals = portal_list(20);
                    installed = true;
                }
                drain(ctx.peer, &mut got);
                let replies = text_replies(&got);
                match stage {
                    0 if !replies.is_empty() => {
                        tag = replies[0].ttt;
                        ctx.peer.write_all(&tmf_bhs(1, TEXT_ITT, 1)).unwrap();
                        stage = 1;
                    }
                    1 if tmf_response(&got).is_some() => {
                        // The Function was immediate, so CmdSN 1 is still next.
                        let request = text_request(0x80, TEXT_ITT, tag, 1, b"");
                        ctx.peer.write_all(&request).unwrap();
                        stage = 2;
                    }
                    _ => {}
                }
                if stage == 2 && text_replies(&got).len() == 2 {
                    Hook::Close
                } else {
                    Hook::Continue
                }
            },
        );
        (text_replies(&got), tmf_response(&got))
    };
    assert_eq!(got_tmf, Some(TMF_FUNCTION_COMPLETE));
    assert_eq!(
        replies[1].opcode,
        PduOpcode::Reject as u8,
        "the exchange is gone"
    );
}

#[test]
fn a_status_and_a_text_response_never_share_a_stat_sn() {
    let (_dir, bind, _path) = blank_disk();
    let (local, mut peer) = nonblocking_pair();
    let mut both = read10(1, 1, 0).to_vec();
    both.extend_from_slice(&text_request(0x80, TEXT_ITT, NO_TTT, 1, b"SendTargets=\0"));
    peer.write_all(&both).unwrap();
    let mut got = Vec::new();
    drive_session(
        Digest::None,
        Digest::None,
        4096,
        local,
        peer,
        0,
        0,
        Some(bind),
        |ctx| {
            drain(ctx.peer, &mut got);
            if status_pdus(&got).is_empty() || text_replies(&got).is_empty() {
                Hook::Continue
            } else {
                Hook::Close
            }
        },
    );
    let mut stat_sns = vec![read_be_u32(&status_pdus(&got)[0][24..28])];
    stat_sns.push(text_replies(&got)[0].stat_sn);
    stat_sns.sort_unstable();
    assert_eq!(stat_sns, [0, 1]);
}

#[test]
fn a_text_request_that_finds_the_socket_busy_is_answered_once_it_is_free() {
    let (local, peer) = nonblocking_pair();
    let mut got = Vec::new();
    let mut stage = 0;
    drive_session(
        Digest::None,
        Digest::None,
        4096,
        local,
        peer,
        0,
        0,
        None,
        |ctx| {
            drain(ctx.peer, &mut got);
            if stage == 0 {
                let bhs = text_request_bhs(0x80, false, TEXT_ITT, NO_TTT, 0, 0);
                ctx.state.connections[0].as_mut().unwrap().rest_on_ring = true;
                ctx.state.on_text_request(ctx.ring, 0, &bhs, b"");
                let connection = ctx.state.connections[0].as_ref().unwrap();
                assert!(
                    matches!(connection.outgoing.front(), Some(super::Outgoing::Text(_))),
                    "its answer waits for the socket"
                );
                assert!(ctx.state.holds_incoming(0, &bhs), "a second request waits");
                assert_eq!(ctx.state.exp_cmd_sn(0), 1, "the request was taken");
                ctx.state.connections[0].as_mut().unwrap().rest_on_ring = false;
                ctx.state.release_held(ctx.ring, 0);
                assert!(
                    ctx.state.connections[0]
                        .as_ref()
                        .unwrap()
                        .outgoing
                        .is_empty()
                );
                stage = 1;
            }
            if text_replies(&got).is_empty() {
                Hook::Continue
            } else {
                Hook::Close
            }
        },
    );
    assert_eq!(text_replies(&got).len(), 1);
}

#[test]
fn a_declared_limit_applies_to_the_next_read_and_a_bad_one_does_not() {
    let (_dir, bind, _path) = blank_disk();
    let (local, mut peer) = nonblocking_pair();
    peer.write_all(&text_request(
        0x80,
        TEXT_ITT,
        NO_TTT,
        0,
        b"MaxRecvDataSegmentLength=511\0",
    ))
    .unwrap();
    let mut got = Vec::new();
    let mut stage = 0;
    drive_session(
        Digest::None,
        Digest::None,
        4096,
        local,
        peer,
        0,
        0,
        Some(bind),
        |ctx| {
            drain(ctx.peer, &mut got);
            let replies = text_replies(&got);
            let limit = ctx.state.connections[0].as_ref().map(|c| c.send_limit);
            match stage {
                0 if replies.len() == 1 => {
                    assert_eq!(limit, Some(4096), "511 is below the legal range");
                    let request = text_request(
                        0x80,
                        TEXT_ITT + 1,
                        NO_TTT,
                        1,
                        b"MaxRecvDataSegmentLength=512\0",
                    );
                    ctx.peer.write_all(&request).unwrap();
                    stage = 1;
                }
                1 if replies.len() == 2 => {
                    assert_eq!(limit, Some(512));
                    ctx.peer.write_all(&read10(1, 2, 2)).unwrap();
                    stage = 2;
                }
                _ => {}
            }
            if status_pdus(&got).is_empty() {
                Hook::Continue
            } else {
                Hook::Close
            }
        },
    );
    let replies = text_replies(&got);
    assert_eq!(replies[0].text, b"MaxRecvDataSegmentLength=Reject\0");
    assert_eq!(
        replies[1].text, b"MaxRecvDataSegmentLength=4096\0",
        "the Target declares what it receives"
    );
    let mut sizes = Vec::new();
    each_pdu(&got, |pdu| {
        if pdu[0] == PduOpcode::ScsiDataIn as u8 {
            sizes.push(bhs_data_segment_length(&pdu[..BHS_LENGTH]));
        }
    });
    assert_eq!(sizes, [512, 512], "two reads of 512 bytes, not one of 1024");
}

#[test]
fn a_bad_data_digest_on_a_text_request_is_rejected_and_the_same_cmd_sn_works() {
    let (local, mut peer) = nonblocking_pair();
    let bad = text_request(0x80, TEXT_ITT, NO_TTT, 0, b"SendTargets=\0");
    peer.write_all(&seal(bad, false)).unwrap();
    let mut got = Vec::new();
    let mut retried = false;
    let mut installed = false;
    drive(Digest::None, Digest::Crc32c, 4096, local, peer, |ctx| {
        if !installed {
            ctx.state.portals = portal_list(1);
            installed = true;
        }
        drain(ctx.peer, &mut got);
        let replies = replies_in(&digested_pdus(&got));
        if !retried && replies.len() == 1 {
            let good = text_request(0x80, TEXT_ITT, NO_TTT, 0, b"SendTargets=\0");
            ctx.peer.write_all(&seal(good, true)).unwrap();
            retried = true;
        }
        if replies.len() == 2 {
            Hook::Close
        } else {
            Hook::Continue
        }
    });
    let replies = replies_in(&digested_pdus(&got));
    assert_eq!(replies[0].opcode, PduOpcode::Reject as u8);
    assert_eq!(replies[0].reason, 0x02, "Data-Digest error");
    assert_eq!(replies[0].exp_cmd_sn, 0, "CmdSN 0 was not received");
    assert_eq!(replies[1].opcode, PduOpcode::TextResponse as u8);
    assert_eq!(replies[1].exp_cmd_sn, 1);
    assert_eq!(
        String::from_utf8(replies[1].text.clone()).unwrap(),
        records_for(1)
    );
}

#[test]
fn the_portal_list_comes_with_the_config_and_with_each_push() {
    let (cmd_tx, cmd_rx) = mpsc::channel();
    let mut state = TargetThreadState::new(
        TargetThreadConfig {
            task_queue_length: 1,
            max_tcp_connections: 1,
            inquiry: InquiryIdentityDefaults::default(),
            lun0_peripheral_type: riscsi_scsi::DEFAULT_LUN0_PERIPHERAL_TYPE,
            portals: portal_list(2),
            max_burst_length: riscsi_iscsi::MAX_BURST_LENGTH,
            max_io_workers: test_max_io_workers(),
        },
        cmd_rx,
    );
    assert_eq!(state.portals.len(), 2, "a Target that starts late has it");
    let (reply_tx, mut reply_rx) = tokio::sync::oneshot::channel();
    cmd_tx
        .send(TargetCommand::SetPortals {
            portals: portal_list(5),
            target_ports: Arc::from([2, 7]),
            reply: reply_tx,
        })
        .expect("enqueue");
    let ring = IORing::new(8, 4).expect("ring");
    state.on_inbox(&ring);
    reply_rx.try_recv().expect("reply").expect("accepted");
    assert_eq!(state.portals.len(), 5);
    assert_eq!(
        *state.target_ports,
        [2, 7],
        "the Target ports come with them"
    );
}

#[test]
fn set_max_io_workers_caps_the_ring_of_the_target_thread() {
    let (cmd_tx, cmd_rx) = mpsc::channel();
    let mut state = TargetThreadState::new(
        TargetThreadConfig {
            task_queue_length: 1,
            max_tcp_connections: 1,
            inquiry: InquiryIdentityDefaults::default(),
            lun0_peripheral_type: riscsi_scsi::DEFAULT_LUN0_PERIPHERAL_TYPE,
            portals: portal_list(1),
            max_burst_length: riscsi_iscsi::MAX_BURST_LENGTH,
            max_io_workers: test_max_io_workers(),
        },
        cmd_rx,
    );
    let (reply_tx, mut reply_rx) = tokio::sync::oneshot::channel();
    cmd_tx
        .send(TargetCommand::SetMaxIoWorkers {
            bounded: NonZeroU32::new(7).expect("non-zero"),
            reply: reply_tx,
        })
        .expect("enqueue");
    let ring = IORing::new(8, 4).expect("ring");
    state.on_inbox(&ring);
    reply_rx.try_recv().expect("reply").expect("accepted");
    assert_eq!(ring.max_io_workers().expect("read the cap"), 7);
}

/// Send each request in turn, one after the Target has answered the one before,
/// on a Connection that allows data segments of `mrdsl` bytes. Returns what the
/// Target sent.
fn text_script(mrdsl: usize, portals: u16, steps: Vec<Vec<u8>>) -> Vec<u8> {
    let (local, peer) = nonblocking_pair();
    let mut got = Vec::new();
    let mut installed = false;
    let mut sent = 0usize;
    drive_session(
        Digest::None,
        Digest::None,
        mrdsl,
        local,
        peer,
        0,
        0,
        None,
        |ctx| {
            if !installed {
                ctx.state.portals = portal_list(portals);
                installed = true;
            }
            drain(ctx.peer, &mut got);
            let answered = text_replies(&got).len();
            if sent < steps.len() && answered >= sent {
                ctx.peer.write_all(&steps[sent]).unwrap();
                sent += 1;
            }
            if answered == steps.len() {
                Hook::Close
            } else {
                Hook::Continue
            }
        },
    );
    got
}

#[test]
fn a_response_to_a_request_with_f_clear_has_f_clear_and_a_tag() {
    // The request has F clear and C clear, then the exchange is closed with F set.
    // The first tag a Connection hands out is 1.
    let got = text_script(
        4096,
        2,
        vec![
            text_request(0x00, TEXT_ITT, NO_TTT, 0, b"SendTargets=\0"),
            text_request(0x80, TEXT_ITT, 1, 1, b""),
        ],
    );
    let replies = text_replies(&got);
    assert_eq!(replies[0].flags, 0, "F clear, C clear");
    assert_ne!(
        replies[0].ttt, NO_TTT,
        "only F set may carry the reserved tag"
    );
    assert_eq!(
        String::from_utf8(replies[0].text.clone()).unwrap(),
        records_for(2)
    );
    assert_eq!(replies[1].flags, 0x80, "the closing response");
    assert_eq!(replies[1].ttt, NO_TTT);
    assert!(replies[1].text.is_empty());
    assert_eq!(replies[1].stat_sn, 1);
}

#[test]
fn another_request_with_f_clear_keeps_the_closing_exchange_waiting() {
    let got = text_script(
        4096,
        1,
        vec![
            text_request(0x00, TEXT_ITT, NO_TTT, 0, b"SendTargets=\0"),
            text_request(0x00, TEXT_ITT, 1, 1, b""),
            text_request(0x80, TEXT_ITT, 1, 2, b""),
        ],
    );
    let replies = text_replies(&got);
    assert_eq!((replies[1].flags, replies[1].ttt), (0, replies[0].ttt));
    assert_eq!((replies[2].flags, replies[2].ttt), (0x80, NO_TTT));
}

#[test]
fn the_last_part_of_a_long_answer_has_f_clear_when_the_requests_do() {
    let (local, mut peer) = nonblocking_pair();
    peer.write_all(&text_request(0x00, TEXT_ITT, NO_TTT, 0, b"SendTargets=\0"))
        .unwrap();
    let mut got = Vec::new();
    let mut installed = false;
    let mut handled = 0usize;
    let mut next_cmd_sn = 1u32;
    let mut commanded = false;
    drive_session(
        Digest::None,
        Digest::None,
        128,
        local,
        peer,
        0,
        0,
        None,
        |ctx| {
            if !installed {
                ctx.state.portals = portal_list(20);
                installed = true;
            }
            drain(ctx.peer, &mut got);
            let replies = text_replies(&got);
            if replies.len() > handled {
                handled = replies.len();
                let last = &replies[handled - 1];
                if last.ttt != NO_TTT {
                    // F stays clear until the last part (C clear) has come.
                    let flags = if last.flags & 0x40 == 0 { 0x80 } else { 0x00 };
                    let request = text_request(flags, TEXT_ITT, last.ttt, next_cmd_sn, b"");
                    ctx.peer.write_all(&request).unwrap();
                    next_cmd_sn += 1;
                } else if !commanded {
                    ctx.peer.write_all(&tur(next_cmd_sn)).unwrap();
                    commanded = true;
                }
            }
            if status_pdus(&got).is_empty() {
                Hook::Continue
            } else {
                Hook::Close
            }
        },
    );
    let replies = text_replies(&got);
    let (closing, rest) = replies.split_last().unwrap();
    assert_eq!((closing.flags, closing.ttt), (0x80, NO_TTT));
    assert!(closing.text.is_empty());
    let (last_part, parts) = rest.split_last().unwrap();
    for part in parts {
        assert_eq!(part.flags, 0x40, "C, with F clear");
    }
    assert_eq!(last_part.flags, 0, "the last part: F clear, C clear");
    assert_ne!(last_part.ttt, NO_TTT, "a tag, since F is clear");
    let mut whole = Vec::new();
    for part in rest {
        whole.extend_from_slice(&part.text);
    }
    assert_eq!(String::from_utf8(whole).unwrap(), records_for(20));
    assert_eq!(status_pdus(&got).len(), 1);
}

/// Two C-bit parts of a request that together pass the cap, then `then`.
fn overflowing_request(then: impl Fn(u32) -> Vec<u8>) -> Vec<Reply> {
    let (local, mut peer) = nonblocking_pair();
    let part = vec![b'a'; 40_000];
    peer.write_all(&text_request(0x40, TEXT_ITT, NO_TTT, 0, &part))
        .unwrap();
    let mut got = Vec::new();
    let mut stage = 0;
    let mut tag = 0;
    drive_session(
        Digest::None,
        Digest::None,
        40_960,
        local,
        peer,
        0,
        0,
        None,
        |ctx| {
            drain(ctx.peer, &mut got);
            let replies = text_replies(&got);
            match stage {
                0 if replies.len() == 1 => {
                    tag = replies[0].ttt;
                    let more = text_request(0x40, TEXT_ITT, tag, 1, &vec![b'a'; 40_000]);
                    ctx.peer.write_all(&more).unwrap();
                    stage = 1;
                }
                1 if replies.len() == 2 => {
                    ctx.peer.write_all(&then(tag)).unwrap();
                    stage = 2;
                }
                _ => {}
            }
            if stage == 2 && (replies.len() == 3 || tmf_response(&got).is_some()) {
                Hook::Close
            } else {
                Hook::Continue
            }
        },
    );
    let mut replies = text_replies(&got);
    if let Some(response) = tmf_response(&got) {
        // Stand the TMF result in as a reply with that code as its reason.
        replies.push(Reply {
            opcode: PduOpcode::ScsiTaskManagementResponse as u8,
            flags: 0,
            reason: response,
            itt: TMF_ITT,
            ttt: 0,
            stat_sn: 0,
            exp_cmd_sn: 0,
            text: Vec::new(),
        });
    }
    replies
}

#[test]
fn a_part_that_passes_the_cap_is_rejected_and_the_exchange_survives_for_abort() {
    let replies = overflowing_request(|_| tmf_bhs(1, TEXT_ITT, 1).to_vec());
    assert_eq!(replies[1].opcode, PduOpcode::Reject as u8);
    assert_eq!(replies[1].reason, 0x09);
    assert_eq!(replies[1].exp_cmd_sn, 1, "CmdSN 1 was not received");
    assert_eq!(
        replies[2].reason, TMF_FUNCTION_COMPLETE,
        "the exchange was still there to abort"
    );
}

#[test]
fn a_part_that_passes_the_cap_leaves_the_exchange_for_a_new_request() {
    let replies =
        overflowing_request(|_| text_request(0x80, TEXT_ITT + 1, NO_TTT, 1, b"SendTargets=All\0"));
    assert_eq!(replies[1].opcode, PduOpcode::Reject as u8);
    assert_eq!(replies[2].text, b"SendTargets=Reject\0");
    assert_eq!(replies[2].itt, TEXT_ITT + 1);
}

#[test]
fn unreadable_text_in_a_c_bit_sequence_is_rejected_and_the_same_part_can_be_resent() {
    let got = text_script(
        4096,
        1,
        vec![
            text_request(0x40, TEXT_ITT, NO_TTT, 0, b"SendTar"),
            // `SendTargets` with no `=`: the text cannot be read.
            text_request(0x80, TEXT_ITT, 1, 1, b"gets\0"),
            text_request(0x80, TEXT_ITT, 1, 1, b"gets=\0"),
        ],
    );
    let replies = text_replies(&got);
    assert_eq!(replies[1].opcode, PduOpcode::Reject as u8);
    assert_eq!(replies[1].exp_cmd_sn, 1);
    assert_eq!(replies[2].opcode, PduOpcode::TextResponse as u8);
    assert_eq!(
        String::from_utf8(replies[2].text.clone()).unwrap(),
        records_for(1)
    );
}

/// A key declared twice voids the request: a Reject with reason Protocol
/// Error, no Text Response, the CmdSN still free, and no limit taken from
/// either value (RFC 7143 6.4, 7.12).
#[test]
fn a_key_declared_twice_is_rejected_as_a_protocol_error_and_sets_no_limit() {
    let (local, mut peer) = nonblocking_pair();
    peer.write_all(&text_request(
        0x80,
        TEXT_ITT,
        NO_TTT,
        0,
        b"MaxRecvDataSegmentLength=512\0MaxRecvDataSegmentLength=1024\0",
    ))
    .unwrap();
    let mut got = Vec::new();
    let mut commanded = false;
    let mut limit = None;
    drive_session(
        Digest::None,
        Digest::None,
        4096,
        local,
        peer,
        0,
        0,
        None,
        |ctx| {
            drain(ctx.peer, &mut got);
            if !commanded && !text_replies(&got).is_empty() {
                limit = ctx.state.connections[0].as_ref().map(|c| c.send_limit);
                ctx.peer.write_all(&tur(0)).unwrap();
                commanded = true;
            }
            if status_pdus(&got).is_empty() {
                Hook::Continue
            } else {
                Hook::Close
            }
        },
    );
    let replies = text_replies(&got);
    assert_eq!(replies.len(), 1, "a Reject and no Text Response");
    assert_eq!(replies[0].opcode, PduOpcode::Reject as u8);
    assert_eq!(
        replies[0].reason,
        riscsi_iscsi::REJECT_REASON_PROTOCOL_ERROR
    );
    assert_eq!(replies[0].exp_cmd_sn, 0);
    assert_eq!(limit, Some(4096), "neither value took effect");
    assert_eq!(status_pdus(&got).len(), 1, "CmdSN 0 was still free");
}

/// A request split by the C bit is checked whole, and a new request resets
/// the negotiation after the Reject (RFC 7143 6.4).
#[test]
fn a_key_declared_twice_across_c_bit_parts_is_rejected_and_a_new_request_resets() {
    let got = text_script(
        4096,
        1,
        vec![
            text_request(0x40, TEXT_ITT, NO_TTT, 0, b"SendTargets=\0SendTar"),
            text_request(0x80, TEXT_ITT, 1, 1, b"gets=\0"),
            text_request(0x80, TEXT_ITT, NO_TTT, 1, b"SendTargets=\0"),
        ],
    );
    let replies = text_replies(&got);
    assert_eq!(replies[1].opcode, PduOpcode::Reject as u8);
    assert_eq!(
        replies[1].reason,
        riscsi_iscsi::REJECT_REASON_PROTOCOL_ERROR
    );
    assert_eq!(replies[1].exp_cmd_sn, 1);
    assert_eq!(replies[2].opcode, PduOpcode::TextResponse as u8);
    assert_eq!(
        String::from_utf8(replies[2].text.clone()).unwrap(),
        records_for(1)
    );
}

const CHANGED: UnitAttention = UnitAttention::ReportedLunsDataHasChanged;
const POWER_ON: UnitAttention = UnitAttention::PowerOnOccurred;
/// What `lun add` leaves on LUNs 0, 1 and the added one: the new I_T_L
/// starts with POWER ON OCCURRED, and REPORTED LUNS DATA HAS CHANGED queues
/// behind it (ADR-0128).
const AFTER_ADD: [Option<UnitAttention>; 3] = [Some(CHANGED), Some(CHANGED), Some(POWER_ON)];
const UNIT_ATTENTION_3F: (u8, u8) = (0x06, 0x3F);
const STATUS_TASK_SET_FULL: u8 = 0x28;
/// The LUN each attention test adds during the Session, on top of LUNs 0 and 1.
const ADDED: u64 = 2;

fn test_unit_ready(lun: u8, cmd_sn: u32) -> [u8; BHS_LENGTH] {
    command_bhs(0x00, 0x80, 0, cmd_sn, lun)
}

fn inquiry(lun: u8, cmd_sn: u32) -> [u8; BHS_LENGTH] {
    let mut bhs = command_bhs(0x12, 0xC0, 36, cmd_sn, lun);
    bhs[36] = 36;
    bhs
}

fn request_sense(lun: u8, cmd_sn: u32) -> [u8; BHS_LENGTH] {
    let mut bhs = command_bhs(0x03, 0xC0, 252, cmd_sn, lun);
    bhs[36] = 252;
    bhs
}

fn report_luns(lun: u8, select_report: u8, cmd_sn: u32) -> [u8; BHS_LENGTH] {
    let mut bhs = command_bhs(0xA0, 0xC0, 64, cmd_sn, lun);
    bhs[34] = select_report;
    bhs[41] = 64;
    bhs
}

fn attention_on(state: &TargetThreadState, lun: u64) -> Option<UnitAttention> {
    state.oldest_attention(0, riscsi_scsi::LunNumber::new(lun))
}

/// What a command script leaves behind.
struct AfterLunAdd {
    got: Vec<u8>,
    /// The condition pending on LUNs 0, 1 and 2 once the script has ended.
    pending: [Option<UnitAttention>; 3],
}

/// Add LUN 2 during a Session on bound LUN 1, then run `commands` in turn.
fn after_lun_add(commands: &[[u8; BHS_LENGTH]]) -> AfterLunAdd {
    let (_dir, bind, _path) = blank_disk();
    let (local, peer) = nonblocking_pair();
    let mut got = Vec::new();
    let mut added = false;
    let mut queued = 0;
    let mut pending = None;
    drive_session(
        Digest::None,
        Digest::None,
        4096,
        local,
        peer,
        0,
        0,
        Some(bind),
        |ctx| {
            if !added {
                ctx.state
                    .add_lun(ctx.ring, riscsi_scsi::LunNumber::new(ADDED), None, false)
                    .expect("add lun");
                added = true;
            }
            drain(ctx.peer, &mut got);
            if push_ready(ctx.peer, &got, commands, &mut queued) {
                pending = Some([0, 1, ADDED].map(|lun| attention_on(ctx.state, lun)));
                Hook::Close
            } else {
                Hook::Continue
            }
        },
    );
    AfterLunAdd {
        got,
        pending: pending.expect("the script ended"),
    }
}

#[test]
fn lun_add_raises_the_condition_on_every_i_t_l() {
    let after = after_lun_add(&[]);
    assert_eq!(after.pending, AFTER_ADD);
}

#[test]
fn the_added_i_t_l_hears_of_power_on_and_then_of_the_change() {
    let after = after_lun_add(&[
        test_unit_ready(ADDED as u8, 0),
        test_unit_ready(ADDED as u8, 1),
        test_unit_ready(ADDED as u8, 2),
    ]);
    let statuses = status_pdus(&after.got);
    assert_eq!(sense_key_asc(&statuses[0]), (0x06, 0x29));
    assert_eq!(statuses[0][BHS_LENGTH + 2 + 13], 0x01);
    assert_eq!(sense_key_asc(&statuses[1]), UNIT_ATTENTION_3F);
    assert_eq!(
        sense_key_asc(&statuses[2]),
        (0x02, 0x3A),
        "both heard, so the unbound LUN answers"
    );
    assert_eq!(after.pending, [Some(CHANGED), Some(CHANGED), None]);
}

/// Run `commands` in turn on a Session that keeps the POWER ON OCCURRED it
/// starts with, and return their statuses and what was pending on LUNs 0
/// and 1 before the first one.
fn after_login(
    bind: Bind,
    commands: &[[u8; BHS_LENGTH]],
) -> (Vec<Vec<u8>>, [Option<UnitAttention>; 2]) {
    let (local, peer) = nonblocking_pair();
    let mut got = Vec::new();
    let mut queued = 0;
    let mut pending = None;
    KEEP_POWER_ON.set(true);
    drive_session(
        Digest::None,
        Digest::None,
        4096,
        local,
        peer,
        0,
        0,
        Some(bind),
        |ctx| {
            pending.get_or_insert_with(|| [0, 1].map(|lun| attention_on(ctx.state, lun)));
            drain(ctx.peer, &mut got);
            if push_ready(ctx.peer, &got, commands, &mut queued) {
                Hook::Close
            } else {
                Hook::Continue
            }
        },
    );
    KEEP_POWER_ON.set(false);
    (status_pdus(&got), pending.expect("the script ended"))
}

/// Every I_T_L of a new Session starts with POWER ON OCCURRED, which the
/// first command on it reports once (SAM-3 6.3.4, ADR-0128).
#[test]
fn a_new_session_starts_with_power_on_on_every_i_t_l() {
    let (_dir, bind, _path) = blank_disk();
    let (statuses, pending) = after_login(
        bind,
        &[
            test_unit_ready(1, 0),
            test_unit_ready(1, 1),
            test_unit_ready(0, 2),
            test_unit_ready(0, 3),
        ],
    );
    assert_eq!(pending, [Some(POWER_ON); 2]);
    for (index, lun) in [(0, "LUN 1"), (2, "LUN 0")] {
        assert_eq!(sense_key_asc(&statuses[index]), (0x06, 0x29), "{lun}");
        assert_eq!(statuses[index][BHS_LENGTH + 2 + 13], 0x01, "{lun}");
        assert_eq!(statuses[index + 1][3], 0, "{lun} heard it once");
    }
}

#[test]
fn an_unbound_lun_reports_power_on_before_its_missing_medium() {
    let bind = Bind {
        number: 1,
        removable: false,
        device: None,
    };
    let (statuses, _) = after_login(bind, &[test_unit_ready(1, 0), test_unit_ready(1, 1)]);
    assert_eq!(sense_key_asc(&statuses[0]), (0x06, 0x29));
    assert_eq!(sense_key_asc(&statuses[1]), (0x02, 0x3A));
}

/// INQUIRY runs past the condition and leaves it for the next command, as
/// it does every unit attention.
#[test]
fn inquiry_leaves_power_on_pending() {
    let (_dir, bind, _path) = blank_disk();
    let (statuses, _) = after_login(bind, &[inquiry(1, 0), test_unit_ready(1, 1)]);
    assert_eq!(statuses[0][3], 0, "GOOD");
    assert_eq!(sense_key_asc(&statuses[1]), (0x06, 0x29));
}

#[test]
fn a_command_reports_the_condition_first_and_only_once() {
    let after = after_lun_add(&[
        test_unit_ready(1, 0),
        test_unit_ready(1, 1),
        test_unit_ready(0, 2),
    ]);
    let statuses = status_pdus(&after.got);
    assert_eq!(statuses[0][3], STATUS_CHECK_CONDITION);
    assert_eq!(sense_key_asc(&statuses[0]), UNIT_ATTENTION_3F);
    assert_eq!(statuses[0][BHS_LENGTH + 2 + 13], 0x0E);
    assert_eq!(statuses[1][3], 0, "cleared by the report");
    assert_eq!(statuses[2][3], STATUS_CHECK_CONDITION, "LUN 0 kept its own");
    assert_eq!(after.pending, [None, None, Some(POWER_ON)]);
}

#[test]
fn request_sense_reports_and_clears_one_i_t_l() {
    let after = after_lun_add(&[request_sense(1, 0), test_unit_ready(1, 1)]);
    let statuses = status_pdus(&after.got);
    assert_eq!(statuses[0][3], 0, "GOOD");
    let sense = data_in_payload(&after.got);
    assert_eq!(sense[2], 0x06);
    assert_eq!(sense[12..14], [0x3F, 0x0E]);
    assert_eq!(statuses[1][3], 0, "cleared by the report");
    assert_eq!(after.pending, [Some(CHANGED), None, Some(POWER_ON)]);
}

/// SPC-4 6.39: an ejected LU is not ready for access, so REQUEST SENSE
/// reports the open tray and leaves the condition for the next command.
#[test]
fn request_sense_of_an_ejected_lu_leaves_the_condition_pending() {
    let (_dir, mut bind, _path) = blank_disk();
    bind.removable = true;
    let (local, mut peer) = nonblocking_pair();
    peer.write_all(&start_stop_bhs(0, EJECT, 0)).unwrap();
    let mut got = Vec::new();
    let mut pending = Vec::new();
    drive_session(
        Digest::None,
        Digest::None,
        4096,
        local,
        peer,
        0,
        0,
        Some(bind),
        |ctx| {
            drain(ctx.peer, &mut got);
            let statuses = status_pdus(&got).len();
            if pending.len() < statuses {
                if statuses == 1 {
                    ctx.state
                        .add_lun(ctx.ring, riscsi_scsi::LunNumber::new(ADDED), None, false)
                        .expect("add lun");
                }
                pending.push(attention_on(ctx.state, 1));
                let next = match statuses {
                    1 => request_sense(1, 1),
                    2 => test_unit_ready(1, 2),
                    _ => return Hook::Close,
                };
                ctx.peer.write_all(&next).unwrap();
            }
            Hook::Continue
        },
    );
    let statuses = status_pdus(&got);
    assert_eq!(statuses.len(), 3);
    assert_eq!(statuses[0][3], 0, "eject");
    assert_eq!(statuses[1][3], 0, "REQUEST SENSE");
    let sense = data_in_payload(&got);
    assert_eq!((sense[2], sense[12], sense[13]), (0x02, 0x3A, 0x02));
    assert_eq!(sense_key_asc(&statuses[2]), UNIT_ATTENTION_3F);
    assert_eq!(pending, [Some(CHANGED), Some(CHANGED), None]);
}

#[test]
fn inquiry_leaves_the_condition_pending() {
    let after = after_lun_add(&[inquiry(1, 0), test_unit_ready(1, 1)]);
    let statuses = status_pdus(&after.got);
    assert_eq!(statuses[0][3], 0, "GOOD");
    assert_eq!(sense_key_asc(&statuses[1]), UNIT_ATTENTION_3F);
}

#[test]
fn report_luns_clears_every_i_t_l_of_its_i_t_nexus() {
    let after = after_lun_add(&[report_luns(1, 0x00, 0), test_unit_ready(1, 1)]);
    let statuses = status_pdus(&after.got);
    assert_eq!(statuses[0][3], 0, "GOOD");
    assert_eq!(statuses[1][3], 0, "nothing left to report");
    assert_eq!(after.pending, [None, None, Some(POWER_ON)]);
}

#[test]
fn report_luns_to_a_lun_that_does_not_exist_still_clears() {
    let after = after_lun_add(&[report_luns(9, 0x00, 0)]);
    assert_eq!(status_pdus(&after.got)[0][3], 0, "GOOD");
    assert_eq!(after.pending, [None, None, Some(POWER_ON)]);
}

#[test]
fn a_report_of_well_known_lus_leaves_the_condition_pending() {
    let after = after_lun_add(&[report_luns(1, 0x01, 0)]);
    assert_eq!(status_pdus(&after.got)[0][3], 0, "GOOD");
    assert_eq!(after.pending, AFTER_ADD);
}

#[test]
fn a_report_luns_that_fails_leaves_the_condition_pending() {
    let after = after_lun_add(&[report_luns(1, 0x03, 0)]);
    assert_eq!(sense_key_asc(&status_pdus(&after.got)[0]), (0x05, 0x24));
    assert_eq!(after.pending, AFTER_ADD);
}

#[test]
fn a_lun_that_does_not_exist_has_no_condition_to_report() {
    let after = after_lun_add(&[test_unit_ready(9, 0)]);
    assert_eq!(sense_key_asc(&status_pdus(&after.got)[0]), (0x05, 0x25));
    assert_eq!(after.pending, AFTER_ADD);
}

/// `presence_of` gives number 0 for a LUN field it cannot decode.
#[test]
fn a_lun_field_that_cannot_be_decoded_does_not_read_lun_0() {
    let mut undecodable = test_unit_ready(0, 0);
    undecodable[8] = 0x40;
    let after = after_lun_add(&[undecodable]);
    assert_eq!(sense_key_asc(&status_pdus(&after.got)[0]), (0x05, 0x25));
    assert_eq!(after.pending, AFTER_ADD);
}

/// Run `command` with the task table full, so that it ends in Task Set Full,
/// and then TEST UNIT READY. Returns both statuses and what `command` left
/// pending on LUN 1.
fn refused_by_a_full_task_set(command: [u8; BHS_LENGTH]) -> (Vec<Vec<u8>>, Option<UnitAttention>) {
    let (_dir, bind, _path) = blank_disk();
    let (local, peer) = nonblocking_pair();
    let number = riscsi_scsi::LunNumber::new(1);
    let mut got = Vec::new();
    let mut sent = 0;
    let mut pending = None;
    drive_session(
        Digest::None,
        Digest::None,
        4096,
        local,
        peer,
        0,
        0,
        Some(bind),
        |ctx| {
            drain(ctx.peer, &mut got);
            let statuses = status_pdus(&got).len();
            if sent == 0 {
                ctx.state
                    .add_lun(ctx.ring, riscsi_scsi::LunNumber::new(ADDED), None, false)
                    .expect("add lun");
                ctx.state.tasks.set(
                    0,
                    Some(super::super::task::ScsiTask::new(number, None, 0x99)),
                );
                ctx.peer.write_all(&command).unwrap();
                sent = 1;
            }
            if statuses == 1 && sent == 1 {
                pending = attention_on(ctx.state, 1);
                ctx.state.tasks.free(0);
                ctx.peer.write_all(&test_unit_ready(1, 1)).unwrap();
                sent = 2;
            }
            if statuses == 2 {
                Hook::Close
            } else {
                Hook::Continue
            }
        },
    );
    (status_pdus(&got), pending)
}

#[test]
fn task_set_full_does_not_consume_the_condition() {
    let (statuses, pending) = refused_by_a_full_task_set(test_unit_ready(1, 0));
    assert_eq!(statuses[0][3], STATUS_TASK_SET_FULL);
    assert_eq!(pending, Some(CHANGED));
    assert_eq!(sense_key_asc(&statuses[1]), UNIT_ATTENTION_3F);
}

#[test]
fn task_set_full_does_not_let_report_luns_clear() {
    let (statuses, pending) = refused_by_a_full_task_set(report_luns(1, 0x00, 0));
    assert_eq!(statuses[0][3], STATUS_TASK_SET_FULL);
    assert_eq!(pending, Some(CHANGED));
    assert_eq!(sense_key_asc(&statuses[1]), UNIT_ATTENTION_3F);
}

/// With too small a data segment the sense cannot go, and the response falls
/// back to Task Set Full, which reports nothing.
#[test]
fn the_fallback_to_task_set_full_does_not_consume_the_condition() {
    let (_dir, bind, _path) = blank_disk();
    let (local, peer) = nonblocking_pair();
    let mut got = Vec::new();
    let mut sent = false;
    let mut pending = None;
    drive_session(
        Digest::None,
        Digest::None,
        8,
        local,
        peer,
        0,
        0,
        Some(bind),
        |ctx| {
            if !sent {
                ctx.state
                    .add_lun(ctx.ring, riscsi_scsi::LunNumber::new(ADDED), None, false)
                    .expect("add lun");
                ctx.peer.write_all(&test_unit_ready(1, 0)).unwrap();
                sent = true;
            }
            drain(ctx.peer, &mut got);
            if status_pdus(&got).len() == 1 {
                pending = attention_on(ctx.state, 1);
                Hook::Close
            } else {
                Hook::Continue
            }
        },
    );
    assert_eq!(status_pdus(&got)[0][3], STATUS_TASK_SET_FULL);
    assert_eq!(pending, Some(CHANGED));
}

/// A REPORT LUNS is held behind a side PDU. Returns the condition on LUN 1
/// once its status has gone, with `raise` run while it was held.
fn report_luns_held_while(
    mut raise: impl FnMut(&mut HookCtx<'_, UnixStream>),
) -> Option<UnitAttention> {
    let (_dir, bind, _path) = blank_disk();
    let (local, peer) = nonblocking_pair();
    let mut got = Vec::new();
    let mut held = false;
    let mut pending = None;
    drive_session(
        Digest::None,
        Digest::None,
        4096,
        local,
        peer,
        0,
        0,
        Some(bind),
        |ctx| {
            if !held {
                ctx.state
                    .add_lun(ctx.ring, riscsi_scsi::LunNumber::new(ADDED), None, false)
                    .expect("add lun");
                ctx.state.connections[0].as_mut().unwrap().rest_on_ring = true;
                ctx.state
                    .on_scsi_command(ctx.ring, 0, report_luns(1, 0x00, 0));
                let connection = ctx.state.connections[0].as_ref().unwrap();
                assert!(
                    connection.queued_status_luns().next().is_some(),
                    "kept, not answered"
                );
                assert_eq!(attention_on(ctx.state, 1), Some(CHANGED));
                raise(ctx);
                ctx.state.connections[0].as_mut().unwrap().rest_on_ring = false;
                ctx.state.release_held(ctx.ring, 0);
                held = true;
            }
            drain(ctx.peer, &mut got);
            if status_pdus(&got).len() == 1 {
                pending = attention_on(ctx.state, 1);
                Hook::Close
            } else {
                Hook::Continue
            }
        },
    );
    pending
}

#[test]
fn a_held_status_clears_when_it_goes_out() {
    assert_eq!(report_luns_held_while(|_| {}), None);
}

/// The held inventory predates this change, so it must not clear the condition.
#[test]
fn a_change_during_a_held_report_luns_stays_pending() {
    let pending = report_luns_held_while(|ctx| {
        ctx.state
            .add_lun(ctx.ring, riscsi_scsi::LunNumber::new(3), None, false)
            .expect("add lun");
    });
    assert_eq!(pending, Some(CHANGED));
}

#[test]
fn lun_destroy_raises_on_the_rest_and_forgets_the_gone_i_t_l() {
    let (_dir, bind, _path) = blank_disk();
    let (local, peer) = nonblocking_pair();
    let number = riscsi_scsi::LunNumber::new(ADDED);
    let mut pending = None;
    drive_session(
        Digest::None,
        Digest::None,
        4096,
        local,
        peer,
        0,
        0,
        Some(bind),
        |ctx| {
            ctx.state
                .add_lun(ctx.ring, number, None, false)
                .expect("add lun");
            ctx.state.apply_clearing(0, Some(Clearing::Inventory));
            let (reply_tx, mut reply_rx) = tokio::sync::oneshot::channel();
            ctx.state.close_lun(ctx.ring, number, reply_tx);
            reply_rx.try_recv().expect("reply").expect("destroy");
            pending = Some([0, 1, ADDED].map(|lun| attention_on(ctx.state, lun)));
            Hook::Close
        },
    );
    assert_eq!(pending, Some([Some(CHANGED), Some(CHANGED), None]));
}

#[test]
fn a_refused_lun_verb_changes_no_inventory_and_raises_nothing() {
    let (_dir, bind, _path) = blank_disk();
    let (local, peer) = nonblocking_pair();
    let mut pending = None;
    drive_session(
        Digest::None,
        Digest::None,
        4096,
        local,
        peer,
        0,
        0,
        Some(bind),
        |ctx| {
            let bound = riscsi_scsi::LunNumber::new(1);
            ctx.state
                .add_lun(ctx.ring, bound, None, false)
                .expect_err("taken");
            let (reply_tx, mut reply_rx) = tokio::sync::oneshot::channel();
            let administrative = riscsi_scsi::LunNumber::ADMINISTRATIVE;
            ctx.state.close_lun(ctx.ring, administrative, reply_tx);
            reply_rx.try_recv().expect("reply").expect_err("refused");
            pending = Some([0, 1].map(|lun| attention_on(ctx.state, lun)));
            Hook::Close
        },
    );
    assert_eq!(pending, Some([None, None]));
}

/// Another Session on the Target, on LUNs 0 and 1, with no Connection.
fn other_session(tsih: u16) -> super::TargetSession {
    super::TargetSession {
        tsih,
        initiator_name: "iqn.other".into(),
        isid: [0; 6],
        tpgt: riscsi_iscsi::DEFAULT_TARGET_PORTAL_GROUP_TAG,
        connections: Vec::new(),
        max_connections: 1,
        max_burst_length: riscsi_iscsi::MAX_BURST_LENGTH as usize,
        immediate_limit: 0,
        iscsi_protocol_level: riscsi_iscsi::ISCSI_PROTOCOL_LEVEL,
        chap_name: None,
        reinstating: 0,
        ending: false,
        exp_cmd_sn: 0,
        itl: vec![
            riscsi_scsi::LunNumber::new(0),
            riscsi_scsi::LunNumber::new(1),
        ],
        prevented: Vec::new(),
        attentions: Default::default(),
        window: 1,
        in_flight: 0,
        ahead: Vec::new(),
        function_waits: Vec::new(),
    }
}

#[test]
fn each_session_clears_on_its_own() {
    let (_dir, bind, _path) = blank_disk();
    let (local, peer) = nonblocking_pair();
    let lun_1 = riscsi_scsi::LunNumber::new(1);
    let added = riscsi_scsi::LunNumber::new(ADDED);
    let mut got = Vec::new();
    let mut raised = false;
    let mut other = None;
    let mut own = None;
    drive_session(
        Digest::None,
        Digest::None,
        4096,
        local,
        peer,
        0,
        0,
        Some(bind),
        |ctx| {
            if !raised {
                ctx.state.sessions.push(Some(other_session(0x7777)));
                ctx.state
                    .add_lun(ctx.ring, added, None, false)
                    .expect("add lun");
                ctx.peer.write_all(&report_luns(1, 0x00, 0)).unwrap();
                raised = true;
            }
            drain(ctx.peer, &mut got);
            if status_pdus(&got).is_empty() {
                return Hook::Continue;
            }
            own = attention_on(ctx.state, 1);
            let session = ctx.state.session(0x7777).expect("other session");
            other = Some([lun_1, added].map(|lun| session.attentions.oldest(lun)));
            Hook::Close
        },
    );
    assert_eq!(own, None);
    assert_eq!(other, Some([Some(CHANGED), Some(POWER_ON)]));
}

/// A condition raised under a command that has passed admission does not
/// touch it. The next command on that I_T_L hears of it.
#[test]
fn a_command_waiting_for_a_sequence_runs_through_a_change() {
    let (_dir, bind, _path) = blank_disk();
    let (local, mut peer) = nonblocking_pair();
    peer.write_all(&test_unit_ready(1, 0)).unwrap();
    let number = riscsi_scsi::LunNumber::new(1);
    let mut got = Vec::new();
    let mut sent = false;
    let mut released = false;
    let mut followed = false;
    drive_session(
        Digest::None,
        Digest::None,
        4096,
        local,
        peer,
        0,
        0,
        Some(bind),
        |ctx| {
            drain(ctx.peer, &mut got);
            let statuses = status_pdus(&got).len();
            if statuses == 1 && !sent {
                push_task(ctx.state, Some(older_sequence(number, 1)));
                ctx.peer.write_all(&read10(1, 1, 1)).unwrap();
                sent = true;
            }
            if sent && !released && ctx.state.commands_waiting == 1 {
                ctx.state
                    .add_lun(ctx.ring, riscsi_scsi::LunNumber::new(ADDED), None, false)
                    .expect("add lun");
                pop_task(ctx.state);
                released = true;
                ctx.state.kick_ready();
            }
            if statuses == 2 && !followed {
                ctx.peer.write_all(&test_unit_ready(1, 2)).unwrap();
                followed = true;
            }
            if statuses == 3 {
                Hook::Close
            } else {
                Hook::Continue
            }
        },
    );
    let statuses = status_pdus(&got);
    assert_eq!(statuses[1][3], 0, "the waiting read was not touched");
    assert_eq!(sense_key_asc(&statuses[2]), UNIT_ATTENTION_3F);
}

/// As for a sequence wait: the format was admitted before the change.
#[test]
fn a_format_waiting_for_older_commands_runs_through_a_change() {
    let (_dir, bind, _path) = blank_disk();
    let (local, mut peer) = nonblocking_pair();
    peer.write_all(&test_unit_ready(1, 0)).unwrap();
    let number = riscsi_scsi::LunNumber::new(1);
    let mut got = Vec::new();
    let mut sent = false;
    let mut released = false;
    drive_session(
        Digest::None,
        Digest::None,
        4096,
        local,
        peer,
        0,
        0,
        Some(bind),
        |ctx| {
            drain(ctx.peer, &mut got);
            let statuses = status_pdus(&got).len();
            if statuses == 1 && !sent {
                push_task(
                    ctx.state,
                    Some(super::super::task::ScsiTask::new(number, None, 0x99)),
                );
                ctx.peer.write_all(&format_bhs(1)).unwrap();
                sent = true;
            }
            if sent && !released && ctx.state.formats_draining == 1 {
                ctx.state
                    .add_lun(ctx.ring, riscsi_scsi::LunNumber::new(ADDED), None, false)
                    .expect("add lun");
                pop_task(ctx.state);
                released = true;
                ctx.state.kick_ready();
            }
            if statuses == 2 {
                Hook::Close
            } else {
                Hook::Continue
            }
        },
    );
    assert_eq!(status_pdus(&got)[1][3], 0, "the format was not touched");
}

const ABORT_TASK_SET: u8 = 2;
const RESERVED_TAG: u32 = 0xFFFF_FFFF;
const SOLICIT_TTT: u32 = 2;

fn with_exp_stat_sn(mut bhs: [u8; BHS_LENGTH], exp_stat_sn: u32) -> [u8; BHS_LENGTH] {
    write_u32_be(&mut bhs[28..32], exp_stat_sn);
    bhs
}

fn abort_set(cmd_sn: u32, exp_stat_sn: u32) -> [u8; BHS_LENGTH] {
    with_exp_stat_sn(tmf_bhs(ABORT_TASK_SET, RESERVED_TAG, cmd_sn), exp_stat_sn)
}

/// The NOP-Out an initiator answers a solicit with.
fn solicit_answer(cmd_sn: u32, exp_stat_sn: u32) -> [u8; BHS_LENGTH] {
    let mut bhs = [0u8; BHS_LENGTH];
    bhs[0] = PduOpcode::NopOut as u8 | 0x40;
    bhs[1] = 0x80;
    write_u32_be(&mut bhs[16..20], RESERVED_TAG);
    write_u32_be(&mut bhs[20..24], SOLICIT_TTT);
    write_u32_be(&mut bhs[24..28], cmd_sn);
    with_exp_stat_sn(bhs, exp_stat_sn)
}

fn solicits(buf: &[u8]) -> Vec<Vec<u8>> {
    let mut found = Vec::new();
    each_pdu(buf, |pdu| {
        if pdu[0] == PduOpcode::NopIn as u8 && read_be_u32(&pdu[20..24]) == SOLICIT_TTT {
            found.push(pdu.to_vec());
        }
    });
    found
}

/// Tag, response and StatSN of each Task Management Function Response.
fn tmf_responses(buf: &[u8]) -> Vec<(u32, u8, u32)> {
    let mut found = Vec::new();
    each_pdu(buf, |pdu| {
        if pdu[0] & 0x3F == 0x22 {
            found.push((read_be_u32(&pdu[16..20]), pdu[2], read_be_u32(&pdu[24..28])));
        }
    });
    found
}

fn r2t_count(buf: &[u8]) -> usize {
    opcodes(buf)
        .iter()
        .filter(|opcode| **opcode == PduOpcode::ReadyToTransfer as u8)
        .count()
}

/// What a Collecting command has received, while there is one.
fn collected(state: &TargetThreadState) -> Option<usize> {
    match state.command_ref(0).map(|command| &command.stage) {
        Some(super::LiveStage::Collecting(collect)) => Some(collect.filled),
        _ => None,
    }
}

fn fence_stands(state: &TargetThreadState) -> bool {
    state.connections[0]
        .as_ref()
        .is_some_and(|connection| connection.fence.is_some())
}

fn closing(state: &TargetThreadState) -> bool {
    state.connections[0]
        .as_ref()
        .is_none_or(|connection| connection.closing)
}

/// Give the Connection a response timeout of one second.
fn impatient(state: &mut TargetThreadState) {
    let config = super::super::nop::NopConfig::from_secs(0, 1).expect("settings");
    if let Some(connection) = state.connections[0].as_mut() {
        connection.nop = super::super::nop::NopPing::new(config);
    }
}

/// The binding of the Block Device `name` on this Target, if it is bound.
fn device_named<'a>(
    state: &'a TargetThreadState,
    name: &riscsi_blockdev::BlockDeviceName,
) -> Option<&'a super::BufferedIoEntry> {
    state.device(state.slot_named(name)?)
}

#[test]
fn luns_share_a_binding_and_a_freed_slot_is_reused() {
    let dir = tempfile::tempdir().expect("tempdir");
    let ring = IORing::new(32, 12).expect("loop");
    let mut state = idle_state();
    let disk = bound_device(&mut state, &ring, &dir, 1, "disk");
    bound_device(&mut state, &ring, &dir, 2, "disk");
    let slot = state.slot_named(&disk).expect("bound");
    assert_eq!(
        state.luns[2].as_ref().and_then(|lun| lun.binding()),
        Some(slot)
    );
    assert_eq!(state.device(slot).expect("bound").lun_refs, 2);
    for (number, refs) in [(1, Some(1)), (2, None)] {
        let (reply_tx, mut reply_rx) = tokio::sync::oneshot::channel();
        let lun = riscsi_scsi::LunNumber::new(number);
        assert!(state.close_lun(&ring, lun, reply_tx) == Step::Continue);
        reply_rx.try_recv().expect("reply").expect("detach");
        assert_eq!(state.device(slot).map(|entry| entry.lun_refs), refs);
    }
    let other = bound_device(&mut state, &ring, &dir, 3, "other");
    assert_eq!(
        state.slot_named(&other),
        Some(slot),
        "the freed slot is reused"
    );
}

fn free_medium_buffers(ctx: &HookCtx<'_, UnixStream>) -> Option<usize> {
    let name = riscsi_blockdev::BlockDeviceName::new("disk").expect("name");
    let entry = device_named(ctx.state, &name)?;
    ctx.ring.free_buffers(entry.io.region()).ok()
}

/// A Session on a blank LUN 1 that starts with `first` and is steered by
/// `step`. Returns what the Target sent, and the image afterwards.
fn fence_session(
    stat_sn: u32,
    first: &[u8],
    mut step: impl FnMut(&mut HookCtx<'_, UnixStream>, &[u8]) -> Hook,
) -> (Vec<u8>, Vec<u8>) {
    let (_dir, bind, path) = blank_disk();
    let (local, mut peer) = nonblocking_pair();
    peer.write_all(first).unwrap();
    let mut got = Vec::new();
    drive_session(
        Digest::None,
        Digest::None,
        4096,
        local,
        peer,
        stat_sn,
        0,
        Some(bind),
        |ctx| {
            drain(ctx.peer, &mut got);
            step(ctx, &got)
        },
    );
    (got, std::fs::read(&path).expect("image"))
}

/// READ a block, then ask for ABORT TASK SET without acknowledging its status,
/// which took StatSN `stat_sn`, and hand on to `step` once the Target solicits.
fn held_on_exp_stat_sn(
    stat_sn: u32,
    step: impl FnMut(&mut HookCtx<'_, UnixStream>, &[u8]) -> Hook,
) -> Vec<u8> {
    held_behind(abort_set(1, stat_sn), stat_sn, step)
}

/// [`held_on_exp_stat_sn`] for any function that aborts a set of tasks.
fn held_behind(
    function: [u8; BHS_LENGTH],
    stat_sn: u32,
    mut step: impl FnMut(&mut HookCtx<'_, UnixStream>, &[u8]) -> Hook,
) -> Vec<u8> {
    let mut asked = false;
    fence_session(stat_sn, &read10(1, 1, 0), |ctx, got| {
        if !asked && !status_pdus(got).is_empty() {
            ctx.peer.write_all(&function).unwrap();
            asked = true;
        }
        if solicits(got).is_empty() {
            Hook::Continue
        } else {
            step(ctx, got)
        }
    })
    .0
}

#[test]
fn abort_task_set_with_no_task_completes() {
    assert_eq!(
        idle_tmf_response(tmf_bhs(ABORT_TASK_SET, RESERVED_TAG, 0)),
        TMF_FUNCTION_COMPLETE
    );
}

#[test]
fn abort_task_set_on_an_unknown_lun_says_so() {
    let mut bhs = tmf_bhs(ABORT_TASK_SET, RESERVED_TAG, 0);
    bhs[9] = 9;
    assert_eq!(idle_tmf_response(bhs), TMF_LUN_DOES_NOT_EXIST);
}

/// RFC 7143 11.5.1: the function acts only after the initiator has answered the
/// Target Transfer Tag, and all of the data arriving must not start the write.
#[test]
fn abort_task_set_waits_for_the_sequence_of_a_collecting_write() {
    let mut aborted = false;
    let mut sent_first = false;
    let mut sent_last = false;
    let mut early = None;
    let mut free_after = None;
    let (got, image) = fence_session(0, &write10(1, 2, 0, false), |ctx, got| {
        if !aborted && saw_r2t(got) {
            ctx.peer.write_all(&abort_set(1, 0)).unwrap();
            aborted = true;
        }
        if aborted && !sent_first && fence_stands(ctx.state) {
            ctx.peer
                .write_all(&data_out_pdu(0, 0, &[0x5Au8; 512], false))
                .unwrap();
            sent_first = true;
        }
        if sent_first && !sent_last && collected(ctx.state) == Some(512) {
            early = Some(tmf_response(got).is_some());
            ctx.peer
                .write_all(&data_out_pdu(1, 512, &[0x5Au8; 512], true))
                .unwrap();
            sent_last = true;
        }
        if tmf_response(got).is_some() {
            free_after = free_medium_buffers(ctx);
            Hook::Close
        } else {
            Hook::Continue
        }
    });
    assert_eq!(early, Some(false), "the response waited for the sequence");
    assert_eq!(tmf_response(&got), Some(TMF_FUNCTION_COMPLETE));
    assert!(status_pdus(&got).is_empty(), "no status follows the abort");
    assert_eq!(r2t_count(&got), 1, "no further R2T went out");
    assert_eq!(image, [0u8; 4096], "the write did not start");
    assert_eq!(free_after, Some(2), "the data buffer came back");
    assert_tmf_response_opens_the_window(&got);
}

/// `lun destroy` while ABORT TASK SET waits for a write's sequence: the
/// buffer goes back at once, the function keeps the task, and its response
/// is all the initiator hears of it (ADR-0089).
#[test]
fn lun_destroy_while_abort_task_set_drains_a_write_leaves_it_to_the_function() {
    let mut aborted = false;
    let mut destroyed = None;
    let (got, image) = fence_session(0, &write10(1, 2, 0, false), |ctx, got| {
        if !aborted && saw_r2t(got) {
            ctx.peer.write_all(&abort_set(1, 0)).unwrap();
            aborted = true;
        }
        if aborted && destroyed.is_none() && fence_stands(ctx.state) {
            let (reply, mut answer) = tokio::sync::oneshot::channel();
            let _ = ctx
                .state
                .close_lun(ctx.ring, riscsi_scsi::LunNumber::new(1), reply);
            destroyed = Some(answer.try_recv().expect("lun destroy answers at once"));
            ctx.peer
                .write_all(&data_out_pdu(0, 0, &[0x5Au8; 1024], true))
                .unwrap();
        }
        if tmf_response(got).is_some() {
            Hook::Close
        } else {
            Hook::Continue
        }
    });
    assert!(matches!(destroyed, Some(Ok(()))), "{destroyed:?}");
    assert_eq!(tmf_response(&got), Some(TMF_FUNCTION_COMPLETE));
    assert!(status_pdus(&got).is_empty(), "no status follows the abort");
    assert_eq!(image, [0u8; 4096], "the write did not start");
}

/// ABORT TASK of a write whose LUN was destroyed while it collected: the task
/// is still there, so the function completes and no status follows. Its late
/// Data-Out is dropped, and the Connection goes on (ADR-0089).
#[test]
fn abort_task_ends_a_write_whose_lun_was_destroyed() {
    let (_dir, bind, _path) = blank_disk();
    let (local, mut peer) = nonblocking_pair();
    peer.write_all(&write10(1, 2, 0, false)).unwrap();
    let mut got = Vec::new();
    let mut aborted = false;
    let mut late_sent = false;
    drive_session(
        Digest::None,
        Digest::None,
        4096,
        local,
        peer,
        0,
        0,
        Some(bind),
        |ctx| {
            drain(ctx.peer, &mut got);
            if !aborted && saw_r2t(&got) {
                let (reply, _answer) = tokio::sync::oneshot::channel();
                let _ = ctx
                    .state
                    .close_lun(ctx.ring, riscsi_scsi::LunNumber::new(1), reply);
                ctx.peer.write_all(&tmf_bhs(1, command_itt(), 1)).unwrap();
                aborted = true;
            }
            if !late_sent && tmf_response(&got).is_some() {
                ctx.peer
                    .write_all(&data_out_pdu(0, 0, &[0x5Au8; 1024], true))
                    .unwrap();
                ctx.peer
                    .write_all(&command_bhs(0x00, 0x80, 0, 1, 0))
                    .unwrap();
                late_sent = true;
            }
            if status_pdus(&got).is_empty() {
                Hook::Continue
            } else {
                Hook::Close
            }
        },
    );
    assert_eq!(tmf_response(&got), Some(TMF_FUNCTION_COMPLETE));
    let statuses = status_pdus(&got);
    assert_eq!(statuses.len(), 1, "only the TEST UNIT READY has a status");
    assert_eq!(read_be_u32(&statuses[0][16..20]), command_itt());
    assert_eq!(statuses[0][0], PduOpcode::ScsiResponse as u8);
    assert_tmf_response_opens_the_window(&got);
}

/// A LUN added under the number of a destroyed one is another logical unit:
/// ABORT TASK SET and `lun destroy` on it do not wait for the old write, which
/// still ends as a command of the gone LUN (ADR-0089).
#[test]
fn a_lun_added_under_the_same_number_does_not_see_the_old_write() {
    let (dir, bind, _path) = blank_disk();
    let (local, mut peer) = nonblocking_pair();
    peer.write_all(&write10(1, 2, 0, false)).unwrap();
    let mut got = Vec::new();
    let mut readded = false;
    let mut early_response = None;
    let mut second_destroy = None;
    let mut data_sent = false;
    drive_session(
        Digest::None,
        Digest::None,
        4096,
        local,
        peer,
        0,
        0,
        Some(bind),
        |ctx| {
            drain(ctx.peer, &mut got);
            if !readded && saw_r2t(&got) {
                let (reply, _answer) = tokio::sync::oneshot::channel();
                let number = riscsi_scsi::LunNumber::new(1);
                let _ = ctx.state.close_lun(ctx.ring, number, reply);
                bound_device(ctx.state, ctx.ring, &dir, 1, "again");
                ctx.peer.write_all(&abort_set(1, 0)).unwrap();
                readded = true;
            }
            if readded && early_response.is_none() && tmf_response(&got).is_some() {
                early_response = tmf_response(&got);
                let (reply, mut answer) = tokio::sync::oneshot::channel();
                let number = riscsi_scsi::LunNumber::new(1);
                let _ = ctx.state.close_lun(ctx.ring, number, reply);
                second_destroy = Some(answer.try_recv().expect("lun destroy answers at once"));
            }
            if early_response.is_some() && !data_sent {
                // The status on LUN 1 waits for the function's response to be
                // acknowledged, which this Data-Out does (ADR-0075).
                let mut data_out = data_out_pdu(0, 0, &[0x5Au8; 1024], true);
                write_u32_be(&mut data_out[28..32], 1);
                ctx.peer.write_all(&data_out).unwrap();
                data_sent = true;
            }
            if status_pdus(&got).is_empty() {
                Hook::Continue
            } else {
                Hook::Close
            }
        },
    );
    assert_eq!(
        early_response,
        Some(TMF_FUNCTION_COMPLETE),
        "the function did not wait for the old sequence"
    );
    assert!(matches!(second_destroy, Some(Ok(()))), "{second_destroy:?}");
    let statuses = status_pdus(&got);
    assert_eq!(statuses.len(), 1);
    assert_eq!(sense_key_asc(&statuses[0]), (0x05, 0x25));
}

/// RFC 7143 11.5.1 tells the initiator to end the sequence as quickly as
/// possible, so a short one is not an error. A Data-Out that lands after that
/// is dropped, and the Connection goes on.
#[test]
fn an_early_final_bit_ends_the_wait_and_late_data_out_is_dropped() {
    let mut aborted = false;
    let mut ended = false;
    let mut read_sent = false;
    let (got, image) = fence_session(0, &write10(1, 2, 0, false), |ctx, got| {
        if !aborted && saw_r2t(got) {
            ctx.peer.write_all(&abort_set(1, 0)).unwrap();
            aborted = true;
        }
        if aborted && !ended && fence_stands(ctx.state) {
            ctx.peer
                .write_all(&data_out_pdu(0, 0, &[0x5Au8; 512], true))
                .unwrap();
            ended = true;
        }
        if !read_sent && tmf_response(got).is_some() {
            ctx.peer
                .write_all(&data_out_pdu(1, 512, &[0x5Au8; 512], true))
                .unwrap();
            let read = with_exp_stat_sn(read10(1, 1, 1), 1);
            ctx.peer.write_all(&read).unwrap();
            read_sent = true;
        }
        if status_pdus(got).is_empty() {
            Hook::Continue
        } else {
            Hook::Close
        }
    });
    assert_eq!(tmf_response(&got), Some(TMF_FUNCTION_COMPLETE));
    let statuses = status_pdus(&got);
    assert_eq!(statuses.len(), 1, "only the READ has a status");
    assert_eq!(statuses[0][3], 0);
    assert_eq!(image, [0u8; 4096], "nothing was written");
}

/// All the data is in, but the sequence has not ended: only the F bit says so,
/// and a Data-Out with no data may carry it (RFC 7143 11.7.7).
#[test]
fn all_the_data_without_the_final_bit_is_not_the_end_of_the_sequence() {
    let mut aborted = false;
    let mut sent_data = false;
    let mut sent_end = false;
    let mut early = None;
    let (got, image) = fence_session(0, &write10(1, 1, 0, false), |ctx, got| {
        if !aborted && saw_r2t(got) {
            ctx.peer.write_all(&abort_set(1, 0)).unwrap();
            aborted = true;
        }
        if aborted && !sent_data && fence_stands(ctx.state) {
            ctx.peer
                .write_all(&data_out_pdu(0, 0, &[0x5Au8; 512], false))
                .unwrap();
            sent_data = true;
        }
        if sent_data && !sent_end && collected(ctx.state) == Some(512) {
            early = Some(tmf_response(got).is_some());
            ctx.peer
                .write_all(&data_out_pdu(1, 512, &[], true))
                .unwrap();
            sent_end = true;
        }
        if tmf_response(got).is_some() {
            Hook::Close
        } else {
            Hook::Continue
        }
    });
    assert_eq!(early, Some(false));
    assert_eq!(tmf_response(&got), Some(TMF_FUNCTION_COMPLETE));
    assert!(status_pdus(&got).is_empty());
    assert_eq!(image, [0u8; 4096], "the write did not start");
}

/// A write with all its data in, but not the F bit, still has its tag
/// outstanding, so a function that finds it so waits for that bit (RFC 7143
/// 11.5.1).
#[test]
fn a_function_waits_for_the_final_bit_of_a_full_burst() {
    let mut sent_data = false;
    let mut aborted = false;
    let mut early = None;
    let mut free_after = None;
    let (got, image) = fence_session(0, &write10(1, 1, 0, false), |ctx, got| {
        if !sent_data && saw_r2t(got) {
            ctx.peer
                .write_all(&data_out_pdu(0, 0, &[0x5Au8; 512], false))
                .unwrap();
            sent_data = true;
        }
        if !aborted && collected(ctx.state) == Some(512) {
            ctx.state.on_task_management(ctx.ring, 0, &abort_set(1, 0));
            early = Some((fence_stands(ctx.state), tmf_response(got).is_some()));
            ctx.peer
                .write_all(&data_out_pdu(1, 512, &[], true))
                .unwrap();
            aborted = true;
        }
        if tmf_response(got).is_some() {
            free_after = free_medium_buffers(ctx);
            Hook::Close
        } else {
            Hook::Continue
        }
    });
    assert_eq!(early, Some((true, false)), "the function waits");
    assert_eq!(tmf_response(&got), Some(TMF_FUNCTION_COMPLETE));
    assert!(status_pdus(&got).is_empty());
    assert_eq!(image, [0u8; 4096]);
    assert_eq!(free_after, Some(2));
}

/// RFC 7143 11.5.1: a Connection drop completes the function.
#[test]
fn a_digest_error_during_the_wait_closes_the_connection() {
    take_close_lines();
    let (_dir, bind, path) = blank_disk();
    let (local, mut peer) = nonblocking_pair();
    peer.write_all(&write10(1, 2, 0, false)).unwrap();
    let mut got = Vec::new();
    let mut aborted = false;
    let mut spoiled = false;
    let mut closed = false;
    drive_session(
        Digest::None,
        Digest::Crc32c,
        512,
        local,
        peer,
        0,
        0,
        Some(bind),
        |ctx| {
            drain(ctx.peer, &mut got);
            let r2t = digested_pdus(&got)
                .iter()
                .any(|pdu| opcode_is(pdu, PduOpcode::ReadyToTransfer));
            if !aborted && r2t {
                ctx.peer.write_all(&abort_set(1, 0)).unwrap();
                aborted = true;
            }
            if aborted && !spoiled && fence_stands(ctx.state) {
                let pdu = seal(data_out_pdu(0, 0, &[0x5Au8; 512], false), false);
                ctx.peer.write_all(&pdu).unwrap();
                spoiled = true;
            }
            closed = closed || closing(ctx.state);
            Hook::Continue
        },
    );
    assert!(closed, "the Connection closed");
    assert_eq!(
        digested_pdus(&got).len(),
        1,
        "only the R2T: no Reject and no response"
    );
    assert_eq!(std::fs::read(&path).unwrap(), [0u8; 4096]);
    assert!(warned_ending(
        "Data-Out for ITT 0x11112222 failed its Data-Digest while a Response Fence drains its task"
    ));
}

/// An initiator that never ends its sequence cannot hold the function open.
#[test]
fn the_wait_for_a_sequence_is_bounded() {
    take_close_lines();
    let mut aborted = false;
    let mut closed = false;
    let (got, image) = fence_session(0, &write10(1, 1, 0, false), |ctx, got| {
        if ctx.inbox {
            impatient(ctx.state);
        }
        if !aborted && saw_r2t(got) {
            ctx.peer.write_all(&abort_set(1, 0)).unwrap();
            aborted = true;
        }
        closed = closed || closing(ctx.state);
        Hook::Continue
    });
    assert!(closed, "the Connection closed");
    assert_eq!(tmf_response(&got), None);
    assert!(solicits(&got).is_empty(), "this wait is not for ExpStatSN");
    assert_eq!(image, [0u8; 4096]);
    assert!(warned_ending(
        "the Data-Out of ITT 0x11112222 did not end within 1 s"
    ));
}

/// A task a set function is draining stays answerable, whatever ABORT TASK says.
#[test]
fn abort_task_leaves_a_task_being_drained_alone() {
    let mut aborted = false;
    let mut again = false;
    let mut ended = false;
    let (got, _image) = fence_session(0, &write10(1, 1, 0, false), |ctx, got| {
        if !aborted && saw_r2t(got) {
            ctx.peer.write_all(&abort_set(1, 0)).unwrap();
            aborted = true;
        }
        if aborted && !again && fence_stands(ctx.state) {
            let mut abort = tmf_bhs(1, command_itt(), 1);
            write_u32_be(&mut abort[16..20], 0x78);
            ctx.peer.write_all(&abort).unwrap();
            again = true;
        }
        if !ended && tmf_responses(got).len() == 1 {
            assert_eq!(collected(ctx.state), Some(0), "still answerable");
            let mut data_out = data_out_pdu(0, 0, &[0x5Au8; 512], true);
            write_u32_be(&mut data_out[28..32], 1);
            ctx.peer.write_all(&data_out).unwrap();
            ended = true;
        }
        if tmf_responses(got).len() == 2 {
            Hook::Close
        } else {
            Hook::Continue
        }
    });
    assert_eq!(
        tmf_responses(&got),
        [(0x78, TMF_TASK_DOES_NOT_EXIST, 0), (TMF_ITT, 0, 1)]
    );
}

fn abort_set_while_reading() -> (Vec<u8>, bool, Option<usize>) {
    let mut aborted = false;
    let mut pending_seen = false;
    let mut free_after = None;
    let (got, _image) = fence_session(0, &read10(1, 8, 0), |ctx, got| {
        let running = ctx.state.tasks.tasks().any(|task| task.inflight.is_some());
        if !aborted && running {
            ctx.state.on_task_management(ctx.ring, 0, &abort_set(1, 0));
            aborted = true;
            pending_seen = tmf_response(got).is_none();
        }
        if tmf_response(got).is_some() {
            free_after = free_medium_buffers(ctx);
            Hook::Close
        } else {
            Hook::Continue
        }
    });
    (got, pending_seen, free_after)
}

#[test]
fn abort_task_set_of_running_medium_work_answers_after_the_operation_ends() {
    let (got, pending_seen, free_after) = abort_set_while_reading();
    assert!(pending_seen, "the response waited for the Ring operation");
    assert_eq!(tmf_response(&got), Some(TMF_FUNCTION_COMPLETE));
    assert!(status_pdus(&got).is_empty(), "no status follows the abort");
    assert_eq!(free_after, Some(2), "the medium buffer came back");
    assert_tmf_response_opens_the_window(&got);
}

/// An operation that finished before the abort reached it has no status either.
#[test]
fn abort_task_set_of_an_operation_that_completes_unaborted_sends_no_status() {
    UNABORTED.set(true);
    let (got, ..) = abort_set_while_reading();
    UNABORTED.set(false);
    assert_eq!(tmf_response(&got), Some(TMF_FUNCTION_COMPLETE));
    assert!(status_pdus(&got).is_empty());
}

#[test]
fn abort_task_set_takes_a_waiting_command_off_its_range() {
    let number = riscsi_scsi::LunNumber::new(1);
    let first = command_bhs(0x00, 0x80, 0, 0, 1);
    let mut sent = false;
    let mut aborted = false;
    let (got, _image) = fence_session(0, &first, |ctx, got| {
        if status_pdus(got).len() == 1 && !sent {
            push_task(ctx.state, Some(older_sequence(number, 1)));
            ctx.peer.write_all(&read10(1, 1, 1)).unwrap();
            sent = true;
        }
        if sent && !aborted && ctx.state.commands_waiting == 1 {
            ctx.peer.write_all(&abort_set(2, 1)).unwrap();
            aborted = true;
        }
        if tmf_response(got).is_some() {
            pop_task(ctx.state);
            Hook::Close
        } else {
            Hook::Continue
        }
    });
    assert_eq!(tmf_response(&got), Some(TMF_FUNCTION_COMPLETE));
    assert_eq!(status_pdus(&got).len(), 1, "the waiting READ has no status");
}

/// A format still waiting for older commands has erased nothing, so the LU
/// comes back as it was.
#[test]
fn abort_task_set_ends_a_format_that_waits_for_older_commands() {
    let number = riscsi_scsi::LunNumber::new(1);
    let first = command_bhs(0x00, 0x80, 0, 0, 1);
    let mut sent = false;
    let mut aborted = false;
    let mut read_sent = false;
    let (got, _image) = fence_session(0, &first, |ctx, got| {
        if status_pdus(got).len() == 1 && !sent {
            push_task(ctx.state, Some(older_sequence(number, 1)));
            ctx.peer.write_all(&format_bhs(1)).unwrap();
            sent = true;
        }
        if sent && !aborted && ctx.state.formats_draining == 1 {
            ctx.peer.write_all(&abort_set(2, 1)).unwrap();
            aborted = true;
        }
        if !read_sent && tmf_response(got).is_some() {
            pop_task(ctx.state);
            let read = with_exp_stat_sn(read10(1, 1, 2), 2);
            ctx.peer.write_all(&read).unwrap();
            read_sent = true;
        }
        if status_pdus(got).len() == 2 {
            Hook::Close
        } else {
            Hook::Continue
        }
    });
    assert_eq!(tmf_response(&got), Some(TMF_FUNCTION_COMPLETE));
    let statuses = status_pdus(&got);
    assert_eq!(statuses.len(), 2, "the format has no status");
    assert_eq!(statuses[1][3], 0, "the READ found the LU as it was");
}

/// Only tasks of this Session go, wherever the other task stands on the LU.
#[test]
fn abort_task_set_leaves_a_task_of_another_session_alone() {
    let number = riscsi_scsi::LunNumber::new(1);
    let other = ConnectionAddress { tsih: 2, cid: 1 };
    let first = command_bhs(0x00, 0x80, 0, 0, 2);
    let mut asked = false;
    let mut untouched = None;
    fence_session(0, &first, |ctx, got| {
        if !asked && !status_pdus(got).is_empty() {
            let mut task = super::super::task::ScsiTask::new(number, Some(other), 0x99);
            task.inflight = Some(super::super::task::InFlight { aborted: false });
            push_task(ctx.state, Some(task));
            ctx.peer.write_all(&abort_set(1, 1)).unwrap();
            asked = true;
        }
        if tmf_response(got).is_none() {
            return Hook::Continue;
        }
        let task = pop_task(ctx.state).flatten();
        untouched = task
            .and_then(|task| task.inflight)
            .map(|inflight| !inflight.aborted);
        Hook::Close
    });
    assert_eq!(untouched, Some(true));
}

/// RFC 7143 11.5.2 gives this PDU no data segment, but nothing refuses one, so
/// it can finish arriving after a status has started. The command is then past
/// aborting: its Data-In stays whole, and the response follows its status.
#[test]
fn abort_task_set_spares_a_command_that_is_sending_its_status() {
    let (_dir, bind, _path) = blank_disk();
    let (local, mut peer) = nonblocking_pair();
    peer.write_all(&command_bhs(0x00, 0x80, 0, 0, 1)).unwrap();
    let number = riscsi_scsi::LunNumber::new(1);
    let mut got = Vec::new();
    let mut phase = 0;
    let mut reached = false;
    drive_session(
        Digest::None,
        Digest::None,
        512,
        local,
        peer,
        0,
        0,
        Some(bind),
        |ctx| {
            drain(ctx.peer, &mut got);
            let sending = ctx.state.send_run_ref(0).is_some();
            if phase == 0 && status_pdus(&got).len() == 1 {
                push_task(ctx.state, Some(older_sequence(number, 1)));
                ctx.peer.write_all(&read10(1, 8, 1)).unwrap();
                phase = 1;
            } else if phase == 1 && ctx.state.commands_waiting == 1 {
                pop_task(ctx.state);
                ctx.state.kick_ready();
                phase = 2;
            } else if phase == 2 && sending {
                // The function is taken between two Data-In PDUs of the READ.
                ctx.state.note_exp_stat_sn(0, 1);
                ctx.state.on_task_management(ctx.ring, 0, &abort_set(2, 1));
                phase = 3;
            }
            reached = reached || (sending && fence_stands(ctx.state));
            if tmf_response(&got).is_some() {
                Hook::Close
            } else {
                Hook::Continue
            }
        },
    );
    assert!(reached, "the function ran while the status was going out");
    assert_eq!(
        data_in_payload(&got).len(),
        4096,
        "the Data-In stayed whole"
    );
    assert_eq!(status_pdus(&got).len(), 2, "the READ kept its status");
    assert_eq!(
        opcodes(&got).last(),
        Some(&(PduOpcode::ScsiTaskManagementResponse as u8)),
        "the response came last"
    );
}

/// The status went out before the function ran, and the initiator has not
/// acknowledged it. The Target asks, with pings off (RFC 7143 11.6.1, 4.2.2.3.3).
#[test]
fn the_response_waits_for_exp_stat_sn_and_the_target_solicits_it() {
    let mut answered = false;
    let mut early = None;
    let got = held_on_exp_stat_sn(0, |ctx, got| {
        if !answered {
            let interval = ctx.state.connections[0]
                .as_ref()
                .map(|connection| connection.nop.config().interval);
            assert_eq!(interval, Some(std::time::Duration::ZERO), "pings are off");
            early = Some(tmf_response(got).is_some());
            ctx.peer.write_all(&solicit_answer(1, 1)).unwrap();
            answered = true;
        }
        if tmf_response(got).is_some() {
            Hook::Close
        } else {
            Hook::Continue
        }
    });
    assert_eq!(early, Some(false), "the response waited");
    assert_eq!(
        opcodes(&got),
        [
            PduOpcode::ScsiDataIn as u8,
            PduOpcode::NopIn as u8,
            PduOpcode::ScsiTaskManagementResponse as u8
        ]
    );
    let solicit = &solicits(&got)[0];
    assert_eq!(read_be_u32(&solicit[16..20]), RESERVED_TAG);
    assert_eq!(read_be_u32(&solicit[24..28]), 1, "the next StatSN");
    assert_eq!(tmf_responses(&got), [(TMF_ITT, 0, 1)], "no StatSN was used");
}

#[test]
fn an_unanswered_solicit_closes_the_connection() {
    take_close_lines();
    let mut closed = false;
    let mut impatient_now = false;
    let mut asked = false;
    let (got, _image) = fence_session(0, &read10(1, 1, 0), |ctx, got| {
        if !impatient_now {
            impatient(ctx.state);
            impatient_now = true;
        }
        if !asked && !status_pdus(got).is_empty() {
            ctx.peer.write_all(&abort_set(1, 0)).unwrap();
            asked = true;
        }
        closed = closed || closing(ctx.state);
        Hook::Continue
    });
    assert!(closed, "the Connection closed");
    assert_eq!(solicits(&got).len(), 1, "one solicit");
    assert_eq!(tmf_response(&got), None);
    assert!(warned_ending("StatSN 0 was not acknowledged within 1 s"));
}

/// StatSN wraps, and both the wait and the fence compare modulo 2**32.
#[test]
fn exp_stat_sn_compares_across_a_wrap() {
    let last = u32::MAX;
    let mut answered = false;
    let mut read_sent = false;
    let got = held_on_exp_stat_sn(last, |ctx, got| {
        if !answered {
            ctx.peer.write_all(&solicit_answer(1, 0)).unwrap();
            answered = true;
        }
        if !read_sent && tmf_response(got).is_some() {
            let read = with_exp_stat_sn(read10(1, 1, 1), 1);
            ctx.peer.write_all(&read).unwrap();
            read_sent = true;
        }
        if status_pdus(got).len() == 2 {
            Hook::Close
        } else {
            Hook::Continue
        }
    });
    assert_eq!(tmf_responses(&got), [(TMF_ITT, 0, 0)]);
    let statuses = status_pdus(&got);
    assert_eq!(read_be_u32(&statuses[0][24..28]), last);
    assert_eq!(read_be_u32(&statuses[1][24..28]), 1);
    assert_eq!(solicits(&got).len(), 1, "the fence cleared with the READ");
}

/// libiscsi counts the StatSN of an R2T, so one past the next StatSN is taken
/// as all of it. Two past is not a value any initiator can mean.
#[test]
fn one_past_stat_sn_clears_the_wait_and_two_past_does_not() {
    let mut bogus_sent = None;
    let mut good_sent = false;
    let mut ignored = None;
    let got = held_on_exp_stat_sn(0, |ctx, got| {
        let read_so_far = reads(ctx.seen).len();
        let Some(before) = bogus_sent else {
            ctx.peer.write_all(&solicit_answer(1, 3)).unwrap();
            bogus_sent = Some(read_so_far);
            return Hook::Continue;
        };
        if !good_sent && read_so_far > before {
            let connection = ctx.state.connections[0].as_ref().expect("connection");
            ignored = Some((connection.exp_stat_sn, tmf_response(got).is_none()));
            ctx.peer.write_all(&solicit_answer(1, 2)).unwrap();
            good_sent = true;
        }
        if tmf_response(got).is_some() {
            Hook::Close
        } else {
            Hook::Continue
        }
    });
    assert_eq!(ignored, Some((0, true)), "two past changed nothing");
    assert_eq!(tmf_responses(&got), [(TMF_ITT, 0, 1)]);
}

/// A READ that was sent before the response arrived. Its status waits for the
/// acknowledgement of the response (RFC 7143 4.2.2.3.3 c, d), the Target asks
/// for that, and nothing deadlocks though the initiator now sends nothing else.
#[test]
fn the_fence_holds_a_later_status_until_the_response_is_acknowledged() {
    let mut read_sent = false;
    let mut answered = false;
    let mut held = None;
    let (got, _image) = fence_session(0, &abort_set(0, 0), |ctx, got| {
        if !read_sent && tmf_response(got).is_some() {
            ctx.peer.write_all(&read10(1, 1, 0)).unwrap();
            read_sent = true;
        }
        if !answered && !solicits(got).is_empty() {
            let connection = ctx.state.connections[0].as_ref().expect("connection");
            held = Some((
                connection.queued_status_luns().next().is_some(),
                connection.receive.is_some(),
                status_pdus(got).is_empty(),
            ));
            ctx.peer.write_all(&solicit_answer(1, 1)).unwrap();
            answered = true;
        }
        if status_pdus(got).is_empty() {
            Hook::Continue
        } else {
            Hook::Close
        }
    });
    assert_eq!(held, Some((true, true, true)), "held, and still reading");
    assert_eq!(
        opcodes(&got),
        [
            PduOpcode::ScsiTaskManagementResponse as u8,
            PduOpcode::NopIn as u8,
            PduOpcode::ScsiDataIn as u8,
        ]
    );
}

/// The usual case: the next PDU acknowledges the response itself.
#[test]
fn a_command_sent_after_the_response_clears_the_fence_itself() {
    let mut read_sent = false;
    let (got, _image) = fence_session(0, &abort_set(0, 0), |ctx, got| {
        if !read_sent && tmf_response(got).is_some() {
            let read = with_exp_stat_sn(read10(1, 1, 0), 1);
            ctx.peer.write_all(&read).unwrap();
            read_sent = true;
        }
        if status_pdus(got).is_empty() {
            Hook::Continue
        } else {
            assert!(!fence_stands(ctx.state));
            Hook::Close
        }
    });
    assert!(solicits(&got).is_empty());
}

/// With nothing held behind it, a fence costs an idle initiator nothing.
#[test]
fn a_fence_with_nothing_behind_it_runs_no_wait() {
    let mut deadline = None;
    fence_session(0, &abort_set(0, 0), |ctx, got| {
        if tmf_response(got).is_none() {
            return Hook::Continue;
        }
        let connection = ctx.state.connections[0].as_ref().expect("connection");
        deadline = Some(connection.nop.deadline());
        assert!(fence_stands(ctx.state));
        Hook::Close
    });
    assert_eq!(deadline, Some(super::super::nop::NopDeadline::None));
}

/// The fence is on one I_T_L (RFC 7143 4.2.2.3.3 d).
#[test]
fn the_fence_leaves_status_on_another_lu_alone() {
    let mut sent = false;
    let (got, _image) = fence_session(0, &abort_set(0, 0), |ctx, got| {
        if !sent && tmf_response(got).is_some() {
            ctx.peer
                .write_all(&command_bhs(0x00, 0x80, 0, 0, 0))
                .unwrap();
            sent = true;
        }
        if status_pdus(got).is_empty() {
            Hook::Continue
        } else {
            assert!(fence_stands(ctx.state));
            Hook::Close
        }
    });
    assert!(solicits(&got).is_empty());
}

/// A second function has nowhere to wait, and ABORT TASK does not run on a task
/// management request (RFC 7143 11.5.1). Neither delays the held response.
#[test]
fn what_overlaps_the_function_is_rejected_and_the_function_goes_on() {
    let mut rejected = false;
    let mut answered = false;
    let got = held_on_exp_stat_sn(0, |ctx, got| {
        if !rejected {
            let mut abort = tmf_bhs(1, TMF_ITT, 1);
            write_u32_be(&mut abort[16..20], 0x78);
            ctx.peer.write_all(&abort).unwrap();
            let mut second = abort_set(1, 0);
            write_u32_be(&mut second[16..20], 0x79);
            ctx.peer.write_all(&second).unwrap();
            rejected = true;
        }
        if !answered && tmf_responses(got).len() == 2 {
            ctx.peer.write_all(&solicit_answer(1, 3)).unwrap();
            answered = true;
        }
        if tmf_responses(got).len() == 3 {
            Hook::Close
        } else {
            Hook::Continue
        }
    });
    assert_eq!(
        tmf_responses(&got),
        [
            (0x78, TMF_FUNCTION_REJECTED, 1),
            (0x79, TMF_FUNCTION_REJECTED, 2),
            (TMF_ITT, TMF_FUNCTION_COMPLETE, 3),
        ]
    );
}

/// A held response stops no other PDU, which is how its acknowledgement arrives.
#[test]
fn a_nop_out_is_answered_while_a_response_is_held() {
    let mut pinged = false;
    let mut answered = false;
    let got = held_on_exp_stat_sn(0, |ctx, got| {
        if !pinged {
            let mut ping = nop_out_with_data(0x55, &[]);
            write_u32_be(&mut ping[24..28], 1);
            ctx.peer.write_all(&ping).unwrap();
            pinged = true;
        }
        let echoed = opcodes(got)
            .iter()
            .filter(|opcode| **opcode == PduOpcode::NopIn as u8)
            .count()
            == 2;
        if !answered && echoed {
            assert!(tmf_response(got).is_none());
            ctx.peer.write_all(&solicit_answer(1, 2)).unwrap();
            answered = true;
        }
        if tmf_response(got).is_some() {
            Hook::Close
        } else {
            Hook::Continue
        }
    });
    assert_eq!(tmf_response(&got), Some(TMF_FUNCTION_COMPLETE));
}

/// A command that arrives during the hold is not in the set. Its status comes
/// after the response, and after the acknowledgement of the response.
#[test]
fn a_command_during_the_hold_follows_the_response() {
    let mut read_sent = false;
    let mut first_answer = false;
    let mut second_answer = false;
    let got = held_on_exp_stat_sn(0, |ctx, got| {
        if !read_sent {
            ctx.peer.write_all(&read10(1, 1, 1)).unwrap();
            read_sent = true;
        }
        let held = ctx.state.connections[0]
            .as_ref()
            .is_some_and(|connection| connection.queued_status_luns().next().is_some());
        if !first_answer && held {
            ctx.peer.write_all(&solicit_answer(2, 1)).unwrap();
            first_answer = true;
        }
        if !second_answer && solicits(got).len() == 2 {
            assert_eq!(status_pdus(got).len(), 1, "the status waited");
            ctx.peer.write_all(&solicit_answer(2, 2)).unwrap();
            second_answer = true;
        }
        if status_pdus(got).len() == 2 {
            Hook::Close
        } else {
            Hook::Continue
        }
    });
    assert_eq!(
        opcodes(&got),
        [
            PduOpcode::ScsiDataIn as u8,
            PduOpcode::NopIn as u8,
            PduOpcode::ScsiTaskManagementResponse as u8,
            PduOpcode::NopIn as u8,
            PduOpcode::ScsiDataIn as u8,
        ]
    );
}

/// The status of a command is not out, so the window is closed: a SCSI Command
/// now is outside it and goes unanswered, and the held status still comes.
#[test]
fn a_command_behind_a_held_status_is_ignored() {
    let mut read_sent = false;
    let mut second_sent = false;
    let mut answered = false;
    let mut closed = false;
    let (got, _) = fence_session(0, &abort_set(0, 0), |ctx, got| {
        if !read_sent && tmf_response(got).is_some() {
            ctx.peer.write_all(&read10(1, 1, 0)).unwrap();
            read_sent = true;
        }
        if !second_sent && !solicits(got).is_empty() {
            ctx.peer.write_all(&read10(1, 1, 1)).unwrap();
            second_sent = true;
        }
        let held = ctx.state.connections[0]
            .as_ref()
            .is_some_and(|connection| connection.queued_status_luns().next().is_some());
        if second_sent && !answered && held {
            ctx.peer.write_all(&solicit_answer(1, 1)).unwrap();
            answered = true;
        }
        closed = closed || closing(ctx.state);
        if status_pdus(got).is_empty() {
            Hook::Continue
        } else {
            Hook::Close
        }
    });
    assert!(!closed, "the Connection survived");
    assert_eq!(status_pdus(&got).len(), 1, "only the first READ has one");
    assert_eq!(window_of(&solicits(&got)[0]), (1, 0), "a closed window");
    assert_eq!(window_of(&status_pdus(&got)[0]), (1, 1), "an open window");
}

/// Logout ends the function: its response cannot be sent, and nothing is left
/// to wait for.
#[test]
fn logout_during_the_wait_for_exp_stat_sn_answers_and_closes() {
    let mut sent = false;
    let mut gone = false;
    let got = held_on_exp_stat_sn(0, |ctx, _got| {
        if !sent {
            ctx.peer.write_all(&logout_bhs(0, 0, 1)).unwrap();
            sent = true;
        }
        gone = closing(ctx.state);
        Hook::Continue
    });
    assert_eq!(tmf_response(&got), None);
    assert_eq!(logout_response(&got).map(|(code, _)| code), Some(0));
    assert!(gone, "the Connection closed");
}

#[test]
fn logout_during_the_wait_for_a_sequence_gives_the_data_buffer_back() {
    let mut aborted = false;
    let mut sent = false;
    let mut free_after = None;
    let (got, image) = fence_session(0, &write10(1, 1, 0, false), |ctx, got| {
        if !aborted && saw_r2t(got) {
            ctx.peer.write_all(&abort_set(1, 0)).unwrap();
            aborted = true;
        }
        if aborted && !sent && fence_stands(ctx.state) {
            ctx.peer.write_all(&logout_bhs(0, 0, 1)).unwrap();
            sent = true;
        }
        if free_after.is_none() && ctx.state.is_logging_out(0) {
            free_after = free_medium_buffers(ctx);
        }
        Hook::Continue
    });
    assert_eq!(logout_response(&got).map(|(code, _)| code), Some(0));
    assert_eq!(tmf_response(&got), None);
    assert_eq!(free_after, Some(2));
    assert_eq!(image, [0u8; 4096]);
}

#[test]
fn closing_during_the_wait_for_a_sequence_gives_the_data_buffer_back() {
    let mut aborted = false;
    let mut free_after = None;
    fence_session(0, &write10(1, 1, 0, false), |ctx, got| {
        if !aborted && saw_r2t(got) {
            ctx.peer.write_all(&abort_set(1, 0)).unwrap();
            aborted = true;
        }
        if aborted && free_after.is_none() && fence_stands(ctx.state) {
            ctx.state
                .fault_close(ctx.ring, 0, CloseCause::Internal("test"));
            free_after = free_medium_buffers(ctx);
        }
        Hook::Continue
    });
    assert_eq!(free_after, Some(2));
}

/// Closing behind a held status leaves no task and no wait behind.
#[test]
fn closing_while_a_status_is_held_frees_its_task() {
    let mut read_sent = false;
    let mut released = None;
    fence_session(0, &abort_set(0, 0), |ctx, got| {
        if !read_sent && tmf_response(got).is_some() {
            ctx.peer.write_all(&read10(1, 1, 0)).unwrap();
            read_sent = true;
        }
        if released.is_none() && !solicits(got).is_empty() {
            ctx.state
                .fault_close(ctx.ring, 0, CloseCause::Internal("test"));
            let connection = ctx.state.connections[0].as_ref().expect("connection");
            released = Some((
                connection.fence.is_none(),
                connection.queued_status_luns().next().is_none(),
                ctx.state.tasks.tasks().count(),
            ));
        }
        Hook::Continue
    });
    assert_eq!(released, Some((true, true, 0)));
}

/// The unit attention of a status that never went out is still pending: it
/// clears only when a status carries it (SAM-3 7.2, 7.3).
#[test]
fn a_dropped_status_leaves_its_unit_attention_pending() {
    let number = riscsi_scsi::LunNumber::new(1);
    let mut read_sent = false;
    let mut abort_sent = false;
    let mut next_sent = false;
    let (got, _image) = fence_session(0, &abort_set(0, 0), |ctx, got| {
        if !read_sent && tmf_response(got).is_some() {
            ctx.state
                .raise_on_every_itl(UnitAttention::ReportedLunsDataHasChanged);
            ctx.peer.write_all(&read10(1, 1, 0)).unwrap();
            read_sent = true;
        }
        if !abort_sent && !solicits(got).is_empty() {
            let mut abort = tmf_bhs(1, command_itt(), 1);
            write_u32_be(&mut abort[16..20], 0x78);
            ctx.peer.write_all(&with_exp_stat_sn(abort, 0)).unwrap();
            abort_sent = true;
        }
        if !next_sent && tmf_responses(got).len() == 2 {
            assert!(ctx.state.oldest_attention(0, number).is_some());
            let read = with_exp_stat_sn(read10(1, 1, 1), 2);
            ctx.peer.write_all(&read).unwrap();
            next_sent = true;
        }
        if status_pdus(got).is_empty() {
            Hook::Continue
        } else {
            Hook::Close
        }
    });
    assert_eq!(
        tmf_responses(&got),
        [(TMF_ITT, 0, 0), (0x78, TMF_FUNCTION_COMPLETE, 1)]
    );
    let statuses = status_pdus(&got);
    assert_eq!(statuses.len(), 1, "the dropped status never went out");
    assert_eq!(statuses[0][3], STATUS_CHECK_CONDITION);
    assert_eq!(sense_key_asc(&statuses[0]), (0x06, 0x3F), "still pending");
}

/// `IMMED=1` asks for status first, but a held status starts no transmit to
/// hang the flush on, and the flush must still run.
#[test]
fn a_stop_with_immed_behind_a_fence_still_flushes() {
    let mut sent = false;
    let mut answered = false;
    let mut flushed = None;
    let (got, _image) = fence_session(0, &abort_set(0, 0), |ctx, got| {
        if !sent && tmf_response(got).is_some() {
            ctx.peer.write_all(&start_stop_bhs(0x01, 0, 0)).unwrap();
            sent = true;
        }
        if !answered && !solicits(got).is_empty() {
            flushed = Some(ctx.seen.iter().any(|snap| snap.kind == "fsync"));
            ctx.peer.write_all(&solicit_answer(1, 1)).unwrap();
            answered = true;
        }
        if status_pdus(got).is_empty() {
            Hook::Continue
        } else {
            Hook::Close
        }
    });
    assert_eq!(flushed, Some(true), "the flush came before the status");
    assert_eq!(status_pdus(&got)[0][3], 0);
}

#[test]
fn a_sync_cache_with_immed_behind_a_fence_flushes_before_its_status() {
    for opcode in SYNC_CACHE_OPCODES {
        let mut sent = false;
        let mut answered = false;
        let mut flushed = None;
        let (got, _image) = fence_session(0, &abort_set(0, 0), |ctx, got| {
            if !sent && tmf_response(got).is_some() {
                ctx.peer
                    .write_all(&immediate_sync_cache(opcode, 0))
                    .unwrap();
                sent = true;
            }
            if !answered && !solicits(got).is_empty() {
                flushed = Some(ctx.seen.iter().any(|snap| snap.kind == "fsync"));
                ctx.peer.write_all(&solicit_answer(1, 1)).unwrap();
                answered = true;
            }
            if status_pdus(got).is_empty() {
                Hook::Continue
            } else {
                Hook::Close
            }
        });
        assert_eq!(
            flushed,
            Some(true),
            "{opcode:#04x}: flushed before the status"
        );
        assert_eq!(status_pdus(&got)[0][3], 0, "{opcode:#04x}");
    }
}

/// ExpStatSN is read before anything can hold the PDU that carries it.
#[test]
fn exp_stat_sn_of_a_held_header_counts_at_once() {
    let mut phase = 0;
    let mut read_before = 0;
    let mut seen = None;
    fence_session(0, &read10(1, 1, 0), |ctx, got| {
        if phase == 0 && !status_pdus(got).is_empty() {
            // As if a side PDU were on the socket, with the answer to a
            // NOP-Out queued behind it: a second ping waits.
            if let Some(connection) = ctx.state.connections[0].as_mut() {
                connection.rest_on_ring = true;
                connection.outgoing.push_back(super::Outgoing::NopIn {
                    itt: 0x44,
                    payload: Vec::new(),
                });
            }
            let mut ping = solicit_answer(1, 1);
            write_u32_be(&mut ping[16..20], 0x45);
            write_u32_be(&mut ping[20..24], RESERVED_TAG);
            ctx.peer.write_all(&ping).unwrap();
            read_before = reads(ctx.seen).len();
            phase = 1;
        }
        if phase == 1 && reads(ctx.seen).len() > read_before {
            let connection = ctx.state.connections[0].as_mut().expect("connection");
            seen = Some((connection.exp_stat_sn, connection.held));
            connection.rest_on_ring = false;
            ctx.state.release_held(ctx.ring, 0);
            return Hook::Close;
        }
        Hook::Continue
    });
    assert_eq!(seen, Some((1, true)));
}

#[test]
fn exp_stat_sn_of_a_data_out_counts() {
    let mut phase = 0;
    let mut seen = None;
    let first = command_bhs(0x00, 0x80, 0, 0, 1);
    fence_session(0, &first, |ctx, got| {
        if phase == 0 && !status_pdus(got).is_empty() {
            ctx.peer.write_all(&write10(1, 2, 1, false)).unwrap();
            phase = 1;
        }
        if phase == 1 && saw_r2t(got) {
            let mut data_out = data_out_pdu(0, 0, &[0x5Au8; 512], false);
            write_u32_be(&mut data_out[28..32], 1);
            ctx.peer.write_all(&data_out).unwrap();
            phase = 2;
        }
        if phase == 2 && collected(ctx.state) == Some(512) {
            seen = ctx.state.connections[0]
                .as_ref()
                .map(|connection| connection.exp_stat_sn);
            return Hook::Close;
        }
        Hook::Continue
    });
    assert_eq!(seen, Some(1));
}

/// A READ with a tag of its own, for a command sent while another may run.
fn read10_tagged(blocks: u16, cmd_sn: u32, itt: u32) -> [u8; BHS_LENGTH] {
    let mut bhs = read10(1, blocks, cmd_sn);
    write_u32_be(&mut bhs[16..20], itt);
    bhs
}

/// RFC 7143 4.2.2.1. ExpCmdSN moves at admission, so a MaxCmdSN equal to it on
/// an R2T invites the next command while this one runs, and libiscsi takes it.
#[test]
fn a_write_keeps_the_window_closed_until_its_status() {
    let pattern = [0x5Au8; 512];
    let mut sent = false;
    let (got, _) = fence_session(0, &write10(1, 1, 0, false), |ctx, got| {
        if !sent && saw_r2t(got) {
            ctx.peer
                .write_all(&data_out_pdu(0, 0, &pattern, true))
                .unwrap();
            sent = true;
        }
        if status_pdus(got).is_empty() {
            Hook::Continue
        } else {
            Hook::Close
        }
    });
    let r2t = last_pdu(&got, PduOpcode::ReadyToTransfer as u8);
    assert_eq!(window_of(&r2t), (1, 0), "closed while the write runs");
    assert_eq!(
        window_of(&status_pdus(&got)[0]),
        (1, 1),
        "open at the status"
    );
}

/// A READ that takes several Data-In PDUs opens the window on the last, which
/// carries its status.
#[test]
fn a_read_in_several_pdus_opens_the_window_on_its_status() {
    let (_dir, bind, _path) = blank_disk();
    let (local, mut peer) = nonblocking_pair();
    peer.write_all(&read10(1, 2, 0)).unwrap();
    let mut got = Vec::new();
    drive_session(
        Digest::None,
        Digest::None,
        512,
        local,
        peer,
        0,
        0,
        Some(bind),
        |ctx| {
            drain(ctx.peer, &mut got);
            if status_pdus(&got).is_empty() {
                Hook::Continue
            } else {
                Hook::Close
            }
        },
    );
    let mut windows = Vec::new();
    each_pdu(&got, |pdu| windows.push(window_of(pdu)));
    assert_eq!(windows, [(1, 0), (1, 1)]);
}

/// A PDU nobody owns says what the window is now, so it must not open it early.
#[test]
fn a_nop_in_shows_the_window_as_it_stands() {
    let pattern = [0x5Au8; 512];
    let mut first = nop_out_ping();
    write_u32_be(&mut first[24..28], 1);
    let mut second = first;
    write_u32_be(&mut second[16..20], 0x3333_4444);
    let mut pinged = false;
    let mut sent = false;
    let mut pinged_again = false;
    let (got, _) = fence_session(0, &write10(1, 1, 0, false), |ctx, got| {
        let nop_ins = opcodes(got)
            .iter()
            .filter(|opcode| **opcode == PduOpcode::NopIn as u8)
            .count();
        if !pinged && saw_r2t(got) {
            ctx.peer.write_all(&first).unwrap();
            pinged = true;
        }
        if !sent && nop_ins == 1 {
            let closed = window_of(&last_pdu(got, PduOpcode::NopIn as u8));
            assert_eq!(closed, (1, 0), "a command is running");
            ctx.peer
                .write_all(&data_out_pdu(0, 0, &pattern, true))
                .unwrap();
            sent = true;
        }
        if !pinged_again && !status_pdus(got).is_empty() {
            ctx.peer.write_all(&second).unwrap();
            pinged_again = true;
        }
        if nop_ins == 2 {
            Hook::Close
        } else {
            Hook::Continue
        }
    });
    let open = window_of(&last_pdu(&got, PduOpcode::NopIn as u8));
    assert_eq!(open, (1, 1), "nothing is running");
}

/// The command libiscsi sent when the R2T left the window open: its CmdSN is
/// ExpCmdSN, but a command is running, so it is outside the window. The running
/// command must not notice, and the same CmdSN works once the window opens.
#[test]
fn a_second_command_while_one_runs_is_ignored() {
    let pattern = [0x5Au8; 512];
    let mut second_sent = false;
    let mut third_sent = false;
    let mut closed = false;
    let (got, image) = fence_session(0, &write10(1, 1, 0, false), |ctx, got| {
        if !second_sent && saw_r2t(got) {
            ctx.peer.write_all(&read10_tagged(1, 1, 0x77)).unwrap();
            ctx.peer
                .write_all(&data_out_pdu(0, 0, &pattern, true))
                .unwrap();
            second_sent = true;
        }
        if !third_sent && status_pdus(got).len() == 1 {
            ctx.peer.write_all(&read10_tagged(1, 1, 0x88)).unwrap();
            third_sent = true;
        }
        closed = closed || closing(ctx.state);
        if status_pdus(got).len() == 2 {
            Hook::Close
        } else {
            Hook::Continue
        }
    });
    assert!(!closed, "the Connection survived");
    let statuses = status_pdus(&got);
    assert_eq!(statuses.len(), 2, "the ignored READ has no status");
    assert_eq!(read_be_u32(&statuses[0][16..20]), command_itt());
    assert_eq!(statuses[0][3], 0, "the write went through");
    assert_eq!(read_be_u32(&statuses[1][16..20]), 0x88);
    assert_eq!(data_in_payload(&got), pattern);
    assert_eq!(&image[..512], pattern);
}

/// RFC 7143 4.2.2.1: outside the window, or a duplicate, and nothing happens.
#[test]
fn a_command_outside_the_window_is_ignored() {
    let mut next_sent = false;
    let mut closed = false;
    let mut first = read10_tagged(1, 7, 0x10).to_vec();
    first.extend_from_slice(&read10_tagged(1, 0, 0x20));
    let (got, _) = fence_session(0, &first, |ctx, got| {
        if !next_sent && status_pdus(got).len() == 1 {
            ctx.peer.write_all(&read10_tagged(1, 0, 0x30)).unwrap();
            ctx.peer.write_all(&read10_tagged(1, 1, 0x40)).unwrap();
            next_sent = true;
        }
        closed = closed || closing(ctx.state);
        if status_pdus(got).len() == 2 {
            Hook::Close
        } else {
            Hook::Continue
        }
    });
    assert!(!closed, "the Connection survived");
    let tags: Vec<u32> = status_pdus(&got)
        .iter()
        .map(|status| read_be_u32(&status[16..20]))
        .collect();
    assert_eq!(tags, [0x20, 0x40]);
}

/// A peer that closes with data unread resets the connection, so the read fails
/// rather than returning zero. Nothing else would end the Connection, and its
/// slot would be lost.
#[test]
fn a_failed_read_closes_the_connection() {
    take_close_lines();
    let (_dir, bind, _path) = blank_disk();
    let (local, mut peer) = nonblocking_pair();
    peer.write_all(&write10(1, 1, 0, false)).unwrap();
    SOCKET_MAY_FAIL.set(true);
    let mut reset = false;
    let mut closed = false;
    drive_session(
        Digest::None,
        Digest::None,
        4096,
        local,
        Some(peer),
        0,
        0,
        Some(bind),
        |ctx| {
            if !reset && !writes(ctx.seen).is_empty() {
                *ctx.peer = None;
                reset = true;
            }
            closed = closing(ctx.state);
            if closed { Hook::Close } else { Hook::Continue }
        },
    );
    SOCKET_MAY_FAIL.set(false);
    assert!(reset, "the R2T went out");
    assert!(closed);
    let (level, line) = the_close();
    assert_eq!(level, CloseLevel::Debug);
    assert!(line.starts_with("receive failed: "), "{line}");
}

const CLEAR_TASK_SET: u8 = 4;
const CLEARED: UnitAttention = UnitAttention::CommandsClearedByAnotherInitiator;
/// The issuer of a CLEAR TASK SET that the Connection under test suffers as a
/// Third-party Session. This drive has one Connection, so the issuer is only
/// an address.
const ISSUER: ConnectionAddress = ConnectionAddress { tsih: 9, cid: 1 };

fn clear_set(cmd_sn: u32, exp_stat_sn: u32) -> [u8; BHS_LENGTH] {
    with_exp_stat_sn(tmf_bhs(CLEAR_TASK_SET, RESERVED_TAG, cmd_sn), exp_stat_sn)
}

fn clear_from_issuer(ctx: &mut HookCtx<'_, UnixStream>) -> Vec<usize> {
    ctx.state
        .clear_elsewhere(ISSUER, riscsi_scsi::LunNumber::new(1), &[CLEARED], None)
}

/// NOP-Ins that want no answer: they exist only to carry the window.
fn window_updates(buf: &[u8]) -> Vec<Vec<u8>> {
    let mut found = Vec::new();
    each_pdu(buf, |pdu| {
        if pdu[0] == PduOpcode::NopIn as u8
            && read_be_u32(&pdu[16..20]) == RESERVED_TAG
            && read_be_u32(&pdu[20..24]) == RESERVED_TAG
        {
            found.push(pdu.to_vec());
        }
    });
    found
}

fn assert_opens_the_window(pdu: &[u8]) {
    let (exp_cmd_sn, max_cmd_sn) = window_of(pdu);
    assert_eq!(max_cmd_sn, exp_cmd_sn, "an open window");
}

fn data_in_on_the_socket(state: &TargetThreadState) -> bool {
    state.connections[0]
        .as_ref()
        .is_some_and(|connection| connection.sending.is_some() || !connection.batch.is_empty())
}

fn a_task_runs(state: &TargetThreadState) -> bool {
    state.tasks.tasks().any(|task| task.inflight.is_some())
}

#[test]
fn clear_task_set_with_no_task_completes() {
    assert_eq!(
        idle_tmf_response(tmf_bhs(CLEAR_TASK_SET, RESERVED_TAG, 0)),
        TMF_FUNCTION_COMPLETE
    );
}

#[test]
fn clear_task_set_on_an_unknown_lun_says_so() {
    let mut bhs = tmf_bhs(CLEAR_TASK_SET, RESERVED_TAG, 0);
    bhs[9] = 9;
    assert_eq!(idle_tmf_response(bhs), TMF_LUN_DOES_NOT_EXIST);
}

/// On the issuing Session the function is ABORT TASK SET, and SAM-3 5.7.2 gives
/// that Session no notice but the response.
#[test]
fn clear_task_set_ends_its_own_session_like_abort_task_set() {
    let mut aborted = false;
    let mut pending = None;
    let (got, _image) = fence_session(0, &read10(1, 8, 0), |ctx, got| {
        if !aborted && a_task_runs(ctx.state) {
            ctx.state.on_task_management(ctx.ring, 0, &clear_set(1, 0));
            aborted = true;
        }
        if tmf_response(got).is_some() {
            pending = attention_on(ctx.state, 1);
            Hook::Close
        } else {
            Hook::Continue
        }
    });
    assert_eq!(tmf_response(&got), Some(TMF_FUNCTION_COMPLETE));
    assert!(status_pdus(&got).is_empty(), "no status follows the abort");
    assert_eq!(pending, None);
    assert_tmf_response_opens_the_window(&got);
}

#[test]
fn clear_task_set_is_rejected_while_a_function_stands() {
    let mut sent = false;
    let got = held_on_exp_stat_sn(0, |ctx, got| {
        if !sent {
            ctx.peer.write_all(&clear_set(1, 0)).unwrap();
            sent = true;
        }
        if tmf_response(got).is_some() {
            Hook::Close
        } else {
            Hook::Continue
        }
    });
    assert_eq!(tmf_response(&got), Some(TMF_FUNCTION_REJECTED));
}

/// RFC 7143 11.6.1: the response follows the function, which here includes a
/// Ring operation of another Session. That task ends in another Connection's
/// turn, so what moves this fence is a kick.
#[test]
fn clear_task_set_waits_for_the_ring_operation_of_another_session() {
    let number = riscsi_scsi::LunNumber::new(1);
    let other = ConnectionAddress { tsih: 2, cid: 1 };
    let mut asked = false;
    let mut ended = false;
    let mut waited = false;
    let (got, _image) = fence_session(0, &test_unit_ready(1, 0), |ctx, got| {
        if !asked && !status_pdus(got).is_empty() {
            let mut task = super::super::task::ScsiTask::new(number, Some(other), 0x99);
            task.inflight = Some(super::super::task::InFlight { aborted: false });
            push_task(ctx.state, Some(task));
            ctx.peer.write_all(&clear_set(1, 1)).unwrap();
            asked = true;
        }
        if !ended && fence_stands(ctx.state) {
            waited = tmf_response(got).is_none();
            let task_index = ctx.state.tasks.slot_count() - 1;
            ctx.state.apply_scsi(
                ctx.ring,
                super::ScsiDone {
                    task_index,
                    progress: super::super::task::OpProgress::Read,
                    aborted: true,
                    failed: false,
                    buffers: uring::Buffers::new(),
                },
            );
            ended = true;
        }
        if tmf_response(got).is_some() {
            Hook::Close
        } else {
            Hook::Continue
        }
    });
    assert!(waited, "the response waited for the Ring operation");
    assert_eq!(tmf_response(&got), Some(TMF_FUNCTION_COMPLETE));
}

/// RFC 7143 4.2.3.3 a: nothing waits for a third party's Data-Out. The kick
/// ends the task, the window opens, and the late Data-Out is dropped.
#[test]
fn a_cleared_collecting_write_ends_at_once() {
    let mut phase = 0;
    let mut running = None;
    let (got, image) = fence_session(0, &write10(1, 1, 0, false), |ctx, got| {
        if phase == 0 && collected(ctx.state).is_some() {
            running = Some(clear_from_issuer(ctx));
            phase = 1;
        }
        if phase == 1 && !window_updates(got).is_empty() {
            assert!(ctx.state.command_ref(0).is_none(), "the slot emptied");
            ctx.peer
                .write_all(&data_out_pdu(0, 0, &[0x5Au8; 512], true))
                .unwrap();
            ctx.peer.write_all(&test_unit_ready(1, 1)).unwrap();
            phase = 2;
        }
        if status_pdus(got).is_empty() {
            Hook::Continue
        } else {
            Hook::Close
        }
    });
    assert_eq!(running, Some(Vec::new()), "no Ring operation to outlast");
    let updates = window_updates(&got);
    assert_eq!(updates.len(), 1);
    assert_opens_the_window(&updates[0]);
    assert_eq!(read_be_u32(&updates[0][24..28]), 0, "it took no StatSN");
    assert_eq!(status_pdus(&got)[0][3], STATUS_CHECK_CONDITION);
    assert_eq!(sense_key_asc(&status_pdus(&got)[0]), (0x06, 0x2F));
    assert!(image.iter().all(|byte| *byte == 0), "nothing was written");
}

/// An R2T on the socket is no status, so its task is not past aborting. The
/// task ends at once, and the window update waits for the transmit that holds
/// the socket.
#[test]
fn an_r2t_on_the_socket_is_cleared_when_its_transmit_ends() {
    let mut asked = false;
    let mut pending = None;
    let (got, _image) = fence_session(0, &write10(1, 1, 0, false), |ctx, got| {
        if !asked && r2t_on_the_socket(ctx.state) {
            assert!(clear_from_issuer(ctx).is_empty());
            pending = attention_on(ctx.state, 1);
            asked = true;
        }
        if window_updates(got).is_empty() {
            Hook::Continue
        } else {
            Hook::Close
        }
    });
    assert!(asked);
    assert_eq!(pending, Some(CLEARED));
    assert_eq!(
        opcodes(&got),
        [PduOpcode::ReadyToTransfer as u8, PduOpcode::NopIn as u8]
    );
}

/// The window waits for the Ring operation, as a response to ABORT TASK does.
fn clear_while_reading() -> (Vec<u8>, Option<Vec<usize>>, bool, Option<UnitAttention>) {
    let mut running = None;
    let mut waited = false;
    let mut pending = None;
    let (got, _image) = fence_session(0, &read10(1, 8, 0), |ctx, got| {
        if running.is_none() && a_task_runs(ctx.state) {
            running = Some(clear_from_issuer(ctx));
            ctx.state.on_kick(ctx.ring, 0);
            waited = window_updates(got).is_empty() && a_task_runs(ctx.state);
            pending = attention_on(ctx.state, 1);
        }
        if window_updates(got).is_empty() {
            Hook::Continue
        } else {
            Hook::Close
        }
    });
    (got, running, waited, pending)
}

#[test]
fn a_cleared_read_ends_with_its_ring_operation_and_no_status() {
    let (got, running, waited, pending) = clear_while_reading();
    assert_eq!(running, Some(vec![0]));
    assert!(waited, "the window waited for the Ring operation");
    assert_eq!(pending, Some(CLEARED));
    assert!(status_pdus(&got).is_empty());
    assert_opens_the_window(&window_updates(&got)[0]);
}

/// An operation that finished before the abort reached it has no status either.
#[test]
fn a_cleared_read_that_completes_unaborted_has_no_status() {
    UNABORTED.set(true);
    let (got, ..) = clear_while_reading();
    UNABORTED.set(false);
    assert!(status_pdus(&got).is_empty());
    assert_eq!(window_updates(&got).len(), 1);
}

/// Data-In on the socket is past aborting, so the command finishes and its
/// Session has lost nothing to hear of.
#[test]
fn a_command_sending_its_data_is_spared() {
    let mut asked = false;
    let mut pending = None;
    let (got, _image) = fence_session(0, &read10(1, 1, 0), |ctx, got| {
        if !asked && data_in_on_the_socket(ctx.state) {
            assert!(clear_from_issuer(ctx).is_empty());
            pending = attention_on(ctx.state, 1);
            asked = true;
        }
        if status_pdus(got).is_empty() {
            Hook::Continue
        } else {
            Hook::Close
        }
    });
    assert!(asked);
    assert_eq!(pending, None);
    assert_eq!(status_pdus(&got)[0][3], 0, "GOOD");
    assert!(window_updates(&got).is_empty());
}

/// SAM-3 7.5: a status that has not started is the pending status it clears,
/// and that task counts as aborted.
#[test]
fn a_held_status_of_a_third_party_is_dropped() {
    let mut phase = 0;
    let mut pending = None;
    let (got, _image) = fence_session(0, &[], |ctx, got| {
        if phase == 0 && ctx.state.connections[0].is_some() {
            ctx.state.connections[0].as_mut().unwrap().rest_on_ring = true;
            ctx.state
                .on_scsi_command(ctx.ring, 0, test_unit_ready(1, 0));
            let held = ctx.state.connections[0].as_ref().unwrap();
            assert!(held.queued_status_luns().next().is_some());
            assert!(clear_from_issuer(ctx).is_empty());
            pending = attention_on(ctx.state, 1);
            ctx.state.connections[0].as_mut().unwrap().rest_on_ring = false;
            phase = 1;
        }
        if window_updates(got).is_empty() {
            Hook::Continue
        } else {
            Hook::Close
        }
    });
    assert_eq!(pending, Some(CLEARED));
    assert!(status_pdus(&got).is_empty(), "the status was dropped");
    assert_opens_the_window(&window_updates(&got)[0]);
}

/// ABORT TASK already has this task, and its response is the notice. The
/// function still has to outlast the Ring operation.
#[test]
fn a_task_its_own_session_is_aborting_stays_with_that_function() {
    let mut aborted = false;
    let mut running = None;
    let mut pending = None;
    let mut cleared = None;
    let (got, _image) = fence_session(0, &read10(1, 8, 0), |ctx, got| {
        if !aborted && a_task_runs(ctx.state) {
            ctx.state
                .on_task_management(ctx.ring, 0, &tmf_bhs(1, command_itt(), 1));
            running = Some(clear_from_issuer(ctx));
            pending = attention_on(ctx.state, 1);
            cleared = ctx.state.tasks.get(0).map(|task| task.cleared);
            aborted = true;
        }
        if tmf_response(got).is_some() {
            Hook::Close
        } else {
            Hook::Continue
        }
    });
    assert_eq!(running, Some(vec![0]));
    assert_eq!(pending, None);
    assert_eq!(cleared, Some(false));
    assert_eq!(tmf_response(&got), Some(TMF_FUNCTION_COMPLETE));
    assert!(window_updates(&got).is_empty(), "the response opens it");
}

/// A condition describes the logical unit to an I_T_L, so SAM-3 7.5 leaves it.
#[test]
fn clear_task_set_leaves_a_pending_condition() {
    let mut asked = false;
    let mut pending = Vec::new();
    fence_session(0, &write10(1, 1, 0, false), |ctx, _got| {
        if !asked && collected(ctx.state).is_some() {
            ctx.state.raise_on_every_itl(CHANGED);
            clear_from_issuer(ctx);
            asked = true;
            let session = ctx.state.session(1).expect("session");
            pending.push(session.attentions.oldest(riscsi_scsi::LunNumber::new(1)));
            return Hook::Close;
        }
        Hook::Continue
    });
    assert_eq!(pending, [Some(CHANGED)], "older, so reported first");
}

/// Abort a WRITE from outside, have `report` tell of it, and return what the
/// Target sent once the status behind the report has gone. The READ that
/// follows carries a stale ExpStatSN, so the fence still stands when it ends.
fn fenced_after(report: [u8; BHS_LENGTH]) -> (Vec<u8>, Option<(usize, bool)>) {
    fenced_after_notice(report, CLEARED)
}

/// [`fenced_after`], with the notice the function leaves the third party.
fn fenced_after_notice(
    report: [u8; BHS_LENGTH],
    notice: UnitAttention,
) -> (Vec<u8>, Option<(usize, bool)>) {
    let mut phase = 0;
    let mut held = None;
    let (got, _image) = fence_session(0, &write10(1, 1, 0, false), |ctx, got| {
        if phase == 0 && collected(ctx.state).is_some() {
            ctx.state
                .clear_elsewhere(ISSUER, riscsi_scsi::LunNumber::new(1), &[notice], None);
            phase = 1;
        }
        if phase == 1 && !window_updates(got).is_empty() {
            ctx.peer.write_all(&report).unwrap();
            phase = 2;
        }
        if phase == 2 && status_pdus(got).len() == 1 {
            ctx.peer.write_all(&read10(1, 1, 2)).unwrap();
            phase = 3;
        }
        if phase == 3 && !solicits(got).is_empty() {
            let connection = ctx.state.connections[0].as_ref().unwrap();
            held = Some((
                connection.attention_fences.len(),
                connection.queued_status_luns().next().is_some(),
            ));
            ctx.peer.write_all(&solicit_answer(3, 1)).unwrap();
            phase = 4;
        }
        if status_pdus(got).len() == 2 {
            Hook::Close
        } else {
            Hook::Continue
        }
    });
    (got, held)
}

/// RFC 7143 4.2.3.3 e, for the CHECK CONDITION that reports the condition.
#[test]
fn the_status_that_reports_the_condition_is_fenced() {
    let (got, held) = fenced_after(test_unit_ready(1, 1));
    assert_eq!(held, Some((1, true)), "held behind the fence");
    let statuses = status_pdus(&got);
    assert_eq!(statuses[0][3], STATUS_CHECK_CONDITION);
    assert_eq!(statuses[1][3], 0, "the READ went once acknowledged");
}

/// SAM-3 5.9.7 option b: REQUEST SENSE reports it too, as parameter data.
#[test]
fn request_sense_that_reports_the_condition_is_fenced() {
    let (got, held) = fenced_after(request_sense(1, 1));
    assert_eq!(held, Some((1, true)), "held behind the fence");
    assert_eq!(status_pdus(&got).len(), 2);
    assert_eq!(data_in_payload(&got)[12..14], [0x2F, 0x00]);
}

/// A status of this kind on one LU leaves another LU alone, and an idle fence
/// waits for nothing.
#[test]
fn a_third_party_fence_covers_one_lu_and_clears_on_its_acknowledgement() {
    let lun: [u8; 8] = [0, 1, 0, 0, 0, 0, 0, 0];
    let mut phase = 0;
    let mut covered = None;
    let (_got, _image) = fence_session(0, &test_unit_ready(1, 0), |ctx, got| {
        if phase == 0 && status_pdus(got).len() == 1 {
            ctx.state.fence_status(0, lun, 0);
            let connection = ctx.state.connections[0].as_ref().unwrap();
            covered = Some((connection.fences(&lun), connection.fences(&[0; 8])));
            ctx.peer
                .write_all(&with_exp_stat_sn(test_unit_ready(1, 1), 1))
                .unwrap();
            phase = 1;
        }
        let cleared = ctx.state.connections[0]
            .as_ref()
            .is_some_and(|connection| connection.attention_fences.is_empty());
        if phase == 1 && cleared {
            Hook::Close
        } else {
            Hook::Continue
        }
    });
    assert_eq!(covered, Some((true, false)));
}

/// How the flush of a [`FlushFails`] disk fails.
#[derive(Clone, Copy, Debug)]
enum FlushFailure {
    /// The Block Device refuses the flush before any Ring operation.
    BeforeRing,
    /// An fsync runs on the Ring, and the transfer fails once it completes.
    AfterFsync,
    /// None: the flush succeeds without a Ring operation.
    Never,
}

/// A Block Device whose flush fails and which moves no data.
struct FlushFails {
    name: riscsi_blockdev::BlockDeviceName,
    path: std::path::PathBuf,
    fd: OwnedFd,
    failure: FlushFailure,
    /// Whether it holds changes that only a flush puts on disk, so its last
    /// unbind flushes first.
    dirty: bool,
    writeback: Option<Arc<riscsi_blockdev::Writeback>>,
    /// Its flushes succeed and its reads give the buffer back as it is, each
    /// once the test opens the gate it began at. They take the gates in turn.
    gates: Vec<Arc<Gate>>,
    begun: AtomicUsize,
}

/// Holds a medium transfer on the Ring until the test lets it end.
struct Gate {
    number: usize,
    opened: Arc<AtomicU32>,
    /// The gates whose transfers ended by themselves, not cut off by an
    /// abort, in that order.
    ended: Arc<Mutex<Vec<usize>>>,
    /// Opened by the end of this one's transfer.
    next: OnceLock<Arc<Gate>>,
}

impl Gate {
    fn open(&self) {
        self.opened.store(1, Ordering::Release);
        uring::futex_wake_all(&self.opened);
    }
}

fn gates(count: usize) -> Vec<Arc<Gate>> {
    let ended = Arc::default();
    (0..count)
        .map(|number| {
            Arc::new(Gate {
                number,
                opened: Arc::default(),
                ended: Arc::clone(&ended),
                next: OnceLock::new(),
            })
        })
        .collect()
}

fn ended(gates: &[Arc<Gate>]) -> Vec<usize> {
    gates[0].ended.lock().expect("gates").clone()
}

/// A transfer whose one Ring operation ends when its gate opens.
struct GatedTransfer {
    gate: Arc<Gate>,
    buffer: Option<uring::Buffer>,
}

impl riscsi_blockdev::MediumTransfer for GatedTransfer {
    fn poll(
        &mut self,
        ring: &IORing,
        done: Option<uring::Completion>,
    ) -> Result<riscsi_blockdev::TransferStep, riscsi_blockdev::Error> {
        if let Some(done) = done {
            done.value.expect("the gate opened");
            let mut ended = self.gate.ended.lock().expect("gates");
            ended.push(self.gate.number);
            if let Some(next) = self.gate.next.get() {
                next.open();
            }
            return Ok(riscsi_blockdev::TransferStep::Finished);
        }
        let opened = Arc::clone(&self.gate.opened);
        Ok(riscsi_blockdev::TransferStep::Pending(
            ring.futex_wait(opened, 0).into_completion(),
        ))
    }

    fn take_all(&mut self) -> uring::Buffers {
        uring::Buffers::from(self.buffer.take())
    }
}

impl FlushFails {
    fn next_gate(&self) -> Option<Arc<Gate>> {
        let begun = self.begun.fetch_add(1, Ordering::Relaxed);
        self.gates.get(begun).cloned()
    }
}

fn flush_fails_disk(failure: FlushFailure) -> (tempfile::TempDir, Bind) {
    flush_fails_disk_dirty(failure, false)
}

fn flush_fails_disk_dirty(failure: FlushFailure, dirty: bool) -> (tempfile::TempDir, Bind) {
    flush_fails_disk_with(failure, dirty, None)
}

/// A [`FlushFails`] disk that reports `writeback` as its writeback state.
fn flush_fails_disk_with(
    failure: FlushFailure,
    dirty: bool,
    writeback: Option<Arc<riscsi_blockdev::Writeback>>,
) -> (tempfile::TempDir, Bind) {
    flush_disk(failure, dirty, writeback, Vec::new())
}

/// A [`FlushFails`] disk whose reads and flushes wait at `gates`.
fn gated_disk(gates: &[Arc<Gate>]) -> (tempfile::TempDir, Bind) {
    flush_disk(FlushFailure::Never, false, None, gates.to_vec())
}

fn flush_disk(
    failure: FlushFailure,
    dirty: bool,
    writeback: Option<Arc<riscsi_blockdev::Writeback>>,
    gates: Vec<Arc<Gate>>,
) -> (tempfile::TempDir, Bind) {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("disk");
    let file = std::fs::File::create(&path).expect("disk");
    let name = riscsi_blockdev::BlockDeviceName::new("disk").expect("name");
    let device: std::sync::Arc<dyn riscsi_blockdev::BlockDevice> =
        std::sync::Arc::new(FlushFails {
            name: name.clone(),
            path,
            fd: OwnedFd::from(file),
            failure,
            dirty,
            writeback,
            gates,
            begun: AtomicUsize::new(0),
        });
    (
        dir,
        Bind {
            number: 1,
            removable: false,
            device: Some((name, device)),
        },
    )
}

/// A flush with nothing to do.
struct Flushed;

impl riscsi_blockdev::MediumTransfer for Flushed {
    fn poll(
        &mut self,
        _ring: &IORing,
        _done: Option<uring::Completion>,
    ) -> Result<riscsi_blockdev::TransferStep, riscsi_blockdev::Error> {
        Ok(riscsi_blockdev::TransferStep::Finished)
    }

    fn take_all(&mut self) -> uring::Buffers {
        uring::Buffers::new()
    }
}

/// One fsync, then a failure whatever the fsync returned.
struct FsyncThenFail {
    fds: Rc<[OwnedFd]>,
    armed: bool,
}

impl riscsi_blockdev::MediumTransfer for FsyncThenFail {
    fn poll(
        &mut self,
        ring: &IORing,
        done: Option<uring::Completion>,
    ) -> Result<riscsi_blockdev::TransferStep, riscsi_blockdev::Error> {
        if done.is_some() || self.armed {
            return Err(riscsi_blockdev::Error::InvalidIo("flush failed".into()));
        }
        self.armed = true;
        let fsync = ring.fsync(self.fds[0].as_raw_fd()).into_completion();
        Ok(riscsi_blockdev::TransferStep::Pending(fsync))
    }

    fn take_all(&mut self) -> uring::Buffers {
        uring::Buffers::new()
    }
}

impl riscsi_blockdev::BlockDevice for FlushFails {
    fn name(&self) -> &riscsi_blockdev::BlockDeviceName {
        &self.name
    }

    fn logical_block_size(&self) -> riscsi_blockdev::LogicalBlockSize {
        riscsi_blockdev::LogicalBlockSize::DEFAULT
    }

    fn capacity_bytes(&self) -> u64 {
        4096
    }

    fn path(&self) -> &std::path::Path {
        &self.path
    }

    fn layer_fds(&self) -> &[OwnedFd] {
        std::slice::from_ref(&self.fd)
    }

    fn backend_kind(&self) -> riscsi_blockdev::BlockDeviceBackendKind {
        riscsi_blockdev::BlockDeviceBackendKind::RawFile
    }

    fn provisioning(&self) -> riscsi_blockdev::Provisioning {
        riscsi_blockdev::Provisioning::Full
    }

    fn needs_flush(&self) -> bool {
        self.dirty
    }

    fn writeback(&self) -> Option<&Arc<riscsi_blockdev::Writeback>> {
        self.writeback.as_ref()
    }

    fn begin_read(
        &self,
        ring: &IORing,
        _fds: &Rc<[OwnedFd]>,
        _offset: u64,
        buf: uring::Buffer,
        _len: usize,
        scratch: Option<uring::Buffer>,
    ) -> Result<Box<dyn riscsi_blockdev::MediumTransfer>, riscsi_blockdev::Error> {
        drop(scratch);
        if let Some(gate) = self.next_gate() {
            let buffer = Some(buf);
            return Ok(Box::new(GatedTransfer { gate, buffer }));
        }
        // A refused transfer hands its buffer back at once.
        ring.give_back(buf);
        Err(riscsi_blockdev::Error::InvalidIo("not read".into()))
    }

    fn begin_write(
        &self,
        _ring: &IORing,
        _fds: &Rc<[OwnedFd]>,
        _offset: u64,
        _buf: uring::Buffer,
        _len: usize,
        scratch: Option<uring::Buffer>,
    ) -> Result<Box<dyn riscsi_blockdev::MediumTransfer>, riscsi_blockdev::Error> {
        drop(scratch);
        Err(riscsi_blockdev::Error::InvalidIo("not written".into()))
    }

    fn begin_flush(
        &self,
        _ring: &IORing,
        fds: &Rc<[OwnedFd]>,
        scratch: Option<uring::Buffer>,
    ) -> Result<Box<dyn riscsi_blockdev::MediumTransfer>, riscsi_blockdev::Error> {
        drop(scratch);
        if let Some(gate) = self.next_gate() {
            return Ok(Box::new(GatedTransfer { gate, buffer: None }));
        }
        match self.failure {
            FlushFailure::BeforeRing => {
                Err(riscsi_blockdev::Error::InvalidIo("flush failed".into()))
            }
            FlushFailure::AfterFsync => Ok(Box::new(FsyncThenFail {
                fds: Rc::clone(fds),
                armed: false,
            })),
            FlushFailure::Never => Ok(Box::new(Flushed)),
        }
    }

    fn begin_unmap(
        &self,
        _ring: &IORing,
        _fds: &Rc<[OwnedFd]>,
        _offset: u64,
        _len: u64,
        scratch: Option<uring::Buffer>,
    ) -> Result<Box<dyn riscsi_blockdev::MediumTransfer>, riscsi_blockdev::Error> {
        drop(scratch);
        Err(riscsi_blockdev::Error::InvalidIo("not unmapped".into()))
    }
}

/// A LUN whose last flush fails still gives its Block Device up, and the
/// answer says so, so that Main drops its binding too (ADR-0058).
#[test]
fn a_lun_whose_last_flush_fails_is_unbound_and_says_so() {
    for failure in [FlushFailure::BeforeRing, FlushFailure::AfterFsync] {
        let (_dir, bind) = flush_fails_disk_dirty(failure, true);
        let (_cmd_tx, cmd_rx) = mpsc::channel();
        let mut state = TargetThreadState::new(
            TargetThreadConfig {
                task_queue_length: 2,
                max_tcp_connections: 2,
                inquiry: InquiryIdentityDefaults::default(),
                lun0_peripheral_type: riscsi_scsi::DEFAULT_LUN0_PERIPHERAL_TYPE,
                portals: Arc::from([]),
                max_burst_length: riscsi_iscsi::MAX_BURST_LENGTH,
                max_io_workers: test_max_io_workers(),
            },
            cmd_rx,
        );
        let ring = IORing::new(32, 6).expect("loop");
        ring.block_on(async {
            state
                .add_lun(&ring, riscsi_scsi::LunNumber::new(1), bind.device, false)
                .expect("add lun 1");
            let (reply, mut receiver) = tokio::sync::oneshot::channel();
            let _ = state.close_lun(&ring, riscsi_scsi::LunNumber::new(1), reply);
            let deadline = Instant::now() + Duration::from_secs(10);
            let answer = loop {
                // The flush runs on a Ring task, which a sleep lets run.
                ring.sleep(Duration::from_millis(1))
                    .await
                    .expect("a Ring sleep");
                let _ = state.reap_detaches();
                if let Ok(answer) = receiver.try_recv() {
                    break answer;
                }
                assert!(
                    Instant::now() < deadline,
                    "{failure:?}: the close of LUN 1 did not answer"
                );
            };
            assert!(
                matches!(answer, Err(TargetError::UnboundWithError(_))),
                "{failure:?}: {answer:?}"
            );
            assert!(state.buffered_ios.iter().all(Option::is_none));
        });
    }
}

/// START STOP UNIT with `IMMED=1` and `START=0` on LUN 1.
fn immediate_stop(cmd_sn: u32) -> [u8; BHS_LENGTH] {
    start_stop_bhs(0x01, 0, cmd_sn)
}

/// Run `commands` in order on LUN 1 of a disk whose flush fails. Each goes
/// once the flush after an `IMMED=1` stop or SYNCHRONIZE CACHE has ended,
/// since headers are read while it runs.
fn run_after_failed_flush(
    failure: FlushFailure,
    commands: &[[u8; BHS_LENGTH]],
) -> (Vec<u8>, Vec<Vec<u8>>) {
    let (_dir, bind) = flush_fails_disk(failure);
    let (local, peer) = nonblocking_pair();
    let mut got = Vec::new();
    let mut queued = 0;
    drive_session(
        Digest::None,
        Digest::None,
        4096,
        local,
        peer,
        0,
        0,
        Some(bind),
        |ctx| {
            drain(ctx.peer, &mut got);
            if silent_flush_runs(ctx.state) {
                return Hook::Continue;
            }
            if push_ready(ctx.peer, &got, commands, &mut queued) {
                Hook::Close
            } else {
                Hook::Continue
            }
        },
    );
    let statuses = status_pdus(&got);
    (got, statuses)
}

/// The sense key, ASC and ASCQ of a CHECK CONDITION that reports a deferred
/// error in fixed format.
fn deferred_sense(pdu: &[u8]) -> (u8, u8, u8) {
    assert_eq!(pdu[3], STATUS_CHECK_CONDITION, "CHECK CONDITION");
    let segment = &pdu[BHS_LENGTH..];
    assert!(segment.len() >= 16, "sense segment {}", segment.len());
    assert_eq!(segment[2] & 0x7F, 0x71, "deferred response code");
    (segment[4], segment[14], segment[15])
}

fn lun_1() -> riscsi_scsi::LunNumber {
    riscsi_scsi::LunNumber::new(1)
}

#[test]
fn a_failed_immediate_stop_is_a_deferred_error_on_the_next_command() {
    for failure in [FlushFailure::BeforeRing, FlushFailure::AfterFsync] {
        let (_, statuses) = run_after_failed_flush(
            failure,
            &[
                immediate_stop(0),
                command_bhs(0x00, 0x80, 0, 1, 1),
                command_bhs(0x00, 0x80, 0, 2, 1),
            ],
        );
        assert_eq!(statuses.len(), 3, "{failure:?}");
        assert_eq!(statuses[0][3], 0, "{failure:?}: the stop returned GOOD");
        assert_eq!(deferred_sense(&statuses[1]), (0x03, 0x11, 0x00));
        assert_eq!(
            sense_key_asc(&statuses[2]),
            (0x02, 0x04),
            "{failure:?}: reported once, and the LU is still stopped"
        );
    }
}

/// SYNCHRONIZE CACHE (10) and (16).
const SYNC_CACHE_OPCODES: [u8; 2] = [0x35, 0x91];

/// SYNCHRONIZE CACHE `opcode` with `IMMED=1` on LUN 1, over the whole medium.
fn immediate_sync_cache(opcode: u8, cmd_sn: u32) -> [u8; BHS_LENGTH] {
    let mut bhs = command_bhs(opcode, 0x80, 0, cmd_sn, 1);
    bhs[33] = 0x02;
    bhs
}

#[test]
fn a_failed_immediate_sync_cache_is_a_deferred_error_on_the_next_command() {
    for opcode in SYNC_CACHE_OPCODES {
        for failure in [FlushFailure::BeforeRing, FlushFailure::AfterFsync] {
            let (_, statuses) = run_after_failed_flush(
                failure,
                &[
                    immediate_sync_cache(opcode, 0),
                    command_bhs(0x00, 0x80, 0, 1, 1),
                    command_bhs(0x00, 0x80, 0, 2, 1),
                ],
            );
            let what = format!("{opcode:#04x} {failure:?}");
            assert_eq!(statuses.len(), 3, "{what}");
            assert_eq!(statuses[0][3], 0, "{what}: GOOD before the flush");
            assert_eq!(deferred_sense(&statuses[1]), (0x03, 0x11, 0x00), "{what}");
            assert_eq!(statuses[2][3], 0, "{what}: reported once");
        }
    }
}

/// ADR-0125: a failed flush is MEDIUM ERROR, UNRECOVERED READ ERROR, and not a
/// WRITE ERROR code, because Linux retries MEDIUM ERROR with any other ASC and
/// a retried flush would answer GOOD. The bytes are spelled out so that a
/// change to `SenseData::medium_error` fails here.
#[test]
fn a_failed_sync_cache_is_an_unrecovered_read_error() {
    const SENSE: [u8; 20] = [
        0x00, 0x12, // SenseLength
        0x70, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x0A, 0x00, 0x00, 0x00, 0x00, 0x11, 0x00, 0x00,
        0x00, 0x00, 0x00,
    ];
    for opcode in SYNC_CACHE_OPCODES {
        for failure in [FlushFailure::BeforeRing, FlushFailure::AfterFsync] {
            let (_, statuses) =
                run_after_failed_flush(failure, &[command_bhs(opcode, 0x80, 0, 0, 1)]);
            let what = format!("{opcode:#04x} {failure:?}");
            assert_eq!(statuses.len(), 1, "{what}");
            assert_eq!(statuses[0][3], STATUS_CHECK_CONDITION, "{what}");
            assert_eq!(statuses[0][BHS_LENGTH..], SENSE, "{what}");
        }
    }
}

/// SBC-4 5.31: with `IMMED=1` the status goes out ahead of the flush, and the
/// flush runs once it is on the socket.
#[test]
fn an_immediate_sync_cache_answers_before_its_flush() {
    for opcode in SYNC_CACHE_OPCODES {
        let (_dir, bind, _path) = blank_disk();
        let (local, mut peer) = nonblocking_pair();
        peer.write_all(&immediate_sync_cache(opcode, 0)).unwrap();
        let mut got = Vec::new();
        let mut ran = false;
        let seen = drive_session(
            Digest::None,
            Digest::None,
            4096,
            local,
            peer,
            0,
            0,
            Some(bind),
            |ctx| {
                drain(ctx.peer, &mut got);
                ran |= silent_flush_runs(ctx.state);
                if status_pdus(&got).len() == 1 && !silent_flush_runs(ctx.state) {
                    Hook::Close
                } else {
                    Hook::Continue
                }
            },
        );
        assert!(ran, "{opcode:#04x}: the flush ran after the status");
        assert_eq!(status_pdus(&got)[0][3], 0, "{opcode:#04x}");
        let response = seen.iter().position(|snap| {
            snap.kind == "write" && snap.bytes[0] & 0x3F == PduOpcode::ScsiResponse as u8
        });
        let fsync = seen.iter().position(|snap| snap.kind == "fsync");
        assert!(
            response.is_some() && fsync.is_some() && response < fsync,
            "{opcode:#04x}: GOOD went before the fsync"
        );
    }
}

#[test]
fn inquiry_and_report_luns_leave_a_deferred_error_pending() {
    let (_, statuses) = run_after_failed_flush(
        FlushFailure::BeforeRing,
        &[
            immediate_stop(0),
            inquiry(1, 1),
            report_luns(1, 0, 2),
            command_bhs(0x00, 0x80, 0, 3, 1),
        ],
    );
    assert_eq!(statuses.len(), 4);
    assert_eq!(statuses[1][3], 0, "INQUIRY");
    assert_eq!(statuses[2][3], 0, "REPORT LUNS");
    assert_eq!(deferred_sense(&statuses[3]), (0x03, 0x11, 0x00));
}

/// SPC-4 5.11.7 makes the stopped power condition pollable sense data, which
/// SPC-4 6.39 reports after a deferred error.
#[test]
fn request_sense_reports_a_deferred_error_ahead_of_a_stopped_lu() {
    let (got, statuses) = run_after_failed_flush(
        FlushFailure::BeforeRing,
        &[
            immediate_stop(0),
            request_sense(1, 1),
            command_bhs(0x00, 0x80, 0, 2, 1),
        ],
    );
    assert_eq!(statuses.len(), 3);
    assert_eq!(statuses[1][3], 0, "REQUEST SENSE");
    let data = data_in_payload(&got);
    assert_eq!(data[0], 0x71, "deferred sense");
    assert_eq!((data[2], data[12], data[13]), (0x03, 0x11, 0x00));
    assert_eq!(
        sense_key_asc(&statuses[2]),
        (0x02, 0x04),
        "cleared by the report"
    );
}

/// A status that turns into TASK SET FULL does not report the error, so it
/// stays for the next command.
#[test]
fn task_set_full_leaves_a_deferred_error_pending() {
    let (_dir, bind) = flush_fails_disk(FlushFailure::BeforeRing);
    let (local, mut peer) = nonblocking_pair();
    peer.write_all(&immediate_stop(0)).unwrap();
    let mut got = Vec::new();
    let mut step = 0;
    drive_session(
        Digest::None,
        Digest::None,
        4096,
        local,
        peer,
        0,
        0,
        Some(bind),
        |ctx| {
            drain(ctx.peer, &mut got);
            let statuses = status_pdus(&got).len();
            if step == 0 && statuses == 1 {
                // The only task slot is taken, so the next command finds none.
                let busy = super::super::task::ScsiTask::new(lun_1(), None, 0x99);
                ctx.state.tasks.set(0, Some(busy));
                ctx.peer
                    .write_all(&command_bhs(0x00, 0x80, 0, 1, 1))
                    .unwrap();
                step = 1;
            } else if step == 1 && statuses == 2 {
                ctx.state.tasks.free(0);
                ctx.peer
                    .write_all(&command_bhs(0x00, 0x80, 0, 2, 1))
                    .unwrap();
                step = 2;
            } else if step == 2 && statuses == 3 {
                return Hook::Close;
            }
            Hook::Continue
        },
    );
    let statuses = status_pdus(&got);
    assert_eq!(statuses.len(), 3);
    assert_eq!(statuses[1][3], riscsi_scsi::STATUS_TASK_SET_FULL);
    assert_eq!(deferred_sense(&statuses[2]), (0x03, 0x11, 0x00));
}

#[test]
fn another_session_never_sees_a_deferred_error() {
    let (_dir, bind, _path) = blank_disk();
    let (local, mut peer) = nonblocking_pair();
    peer.write_all(&command_bhs(0x00, 0x80, 0, 0, 1)).unwrap();
    let mut got = Vec::new();
    let mut raised = false;
    let mut still_pending = false;
    drive_session(
        Digest::None,
        Digest::None,
        4096,
        local,
        peer,
        0,
        0,
        Some(bind),
        |ctx| {
            if !raised {
                let sense = riscsi_scsi::SenseData::medium_error().deferred();
                ctx.state.deferred_errors.raise(2, lun_1(), sense);
                raised = true;
            }
            drain(ctx.peer, &mut got);
            if status_pdus(&got).len() == 1 {
                still_pending = ctx.state.deferred_errors.get(2, lun_1()).is_some();
                return Hook::Close;
            }
            Hook::Continue
        },
    );
    let statuses = status_pdus(&got);
    assert_eq!(statuses[0][3], 0, "TEST UNIT READY on Session 1");
    assert!(still_pending, "Session 2 keeps its error");
}

#[test]
fn a_deferred_error_ends_with_its_session_and_its_lun() {
    let (_cmd_tx, cmd_rx) = mpsc::channel();
    let mut state = TargetThreadState::new(
        TargetThreadConfig {
            task_queue_length: 2,
            max_tcp_connections: 2,
            inquiry: InquiryIdentityDefaults::default(),
            lun0_peripheral_type: riscsi_scsi::DEFAULT_LUN0_PERIPHERAL_TYPE,
            portals: Arc::from([]),
            max_burst_length: riscsi_iscsi::MAX_BURST_LENGTH,
            max_io_workers: test_max_io_workers(),
        },
        cmd_rx,
    );
    state.sessions[0] = Some(other_session(1));
    state.sessions[1] = Some(other_session(2));
    let lun_0 = riscsi_scsi::LunNumber::new(0);
    let sense = riscsi_scsi::SenseData::medium_error().deferred();
    state.deferred_errors.raise(1, lun_1(), sense);
    state.deferred_errors.raise(2, lun_0, sense);
    state.deferred_errors.raise(2, lun_1(), sense);
    state.leave_session(1, 0);
    assert_eq!(state.deferred_errors.get(1, lun_1()), None, "Session ended");
    assert_eq!(state.deferred_errors.get(2, lun_1()), Some(sense));
    state.remove_itl(lun_1());
    assert_eq!(state.deferred_errors.get(2, lun_1()), None, "LUN destroyed");
    assert_eq!(state.deferred_errors.get(2, lun_0), Some(sense));
}

/// SAM-3 5.5: I_T nexus loss does not abort the flush of an `IMMED=1` stop, so
/// a close waits for it to run to its end.
#[test]
fn a_closed_connection_lets_the_flush_of_a_stop_finish() {
    let (_dir, bind) = flush_fails_disk(FlushFailure::AfterFsync);
    let (local, mut peer) = nonblocking_pair();
    peer.write_all(&immediate_stop(0)).unwrap();
    let mut got = Vec::new();
    let mut closed_in_flight = false;
    let seen = drive_session(
        Digest::None,
        Digest::None,
        4096,
        local,
        peer,
        0,
        0,
        Some(bind),
        |ctx| {
            drain(ctx.peer, &mut got);
            let running = ctx.state.tasks.tasks().any(|task| task.inflight.is_some());
            if status_pdus(&got).len() == 1 && running {
                closed_in_flight = true;
                return Hook::Close;
            }
            Hook::Continue
        },
    );
    assert!(closed_in_flight, "the flush was running at the close");
    assert!(
        seen.iter().any(|snap| snap.kind == "fsync"),
        "the fsync completed and was not abandoned"
    );
}

/// The flush of an `IMMED=1` SYNCHRONIZE CACHE outlives a close as a stop's
/// does (ADR-0116).
#[test]
fn a_closed_connection_lets_the_flush_of_a_sync_cache_finish() {
    for opcode in SYNC_CACHE_OPCODES {
        let (_dir, bind) = flush_fails_disk(FlushFailure::AfterFsync);
        let (local, mut peer) = nonblocking_pair();
        peer.write_all(&immediate_sync_cache(opcode, 0)).unwrap();
        let mut got = Vec::new();
        let mut closed_in_flight = false;
        let seen = drive_session(
            Digest::None,
            Digest::None,
            4096,
            local,
            peer,
            0,
            0,
            Some(bind),
            |ctx| {
                drain(ctx.peer, &mut got);
                if status_pdus(&got).len() == 1 && silent_flush_runs(ctx.state) {
                    closed_in_flight = true;
                    return Hook::Close;
                }
                Hook::Continue
            },
        );
        assert!(
            closed_in_flight,
            "{opcode:#04x}: the flush ran at the close"
        );
        assert!(
            seen.iter().any(|snap| snap.kind == "fsync"),
            "{opcode:#04x}: the fsync completed and was not abandoned"
        );
    }
}

/// A Logout waits for the flush of an `IMMED=1` stop, whose failure is still
/// raised on the Session before the Logout ends it.
#[test]
fn a_logout_lets_the_flush_of_a_stop_finish() {
    let (_dir, bind) = flush_fails_disk(FlushFailure::AfterFsync);
    let (local, mut peer) = nonblocking_pair();
    peer.write_all(&immediate_stop(0)).unwrap();
    let mut got = Vec::new();
    let mut logged_out_in_flight = false;
    let mut pending_at_response = None;
    let mut raised = false;
    let seen = drive_session(
        Digest::None,
        Digest::None,
        4096,
        local,
        peer,
        0,
        0,
        Some(bind),
        |ctx| {
            drain(ctx.peer, &mut got);
            let running = ctx.state.tasks.tasks().any(|task| task.inflight.is_some());
            if !logged_out_in_flight && status_pdus(&got).len() == 1 && running {
                ctx.state.on_logout(ctx.ring, 0, &logout_bhs(0, 0, 1));
                logged_out_in_flight = true;
                pending_at_response = Some(logout_response(&got).is_none());
            }
            raised |= ctx.state.deferred_errors.get(1, lun_1()).is_some();
            Hook::Continue
        },
    );
    assert!(logged_out_in_flight, "the flush was running at the Logout");
    assert_eq!(pending_at_response, Some(true), "the response waited");
    assert_eq!(logout_response(&got), Some((0, 1)));
    assert!(seen.iter().any(|snap| snap.kind == "fsync"));
    assert!(raised, "the failure was raised on the Session");
}

const LOGICAL_UNIT_RESET: u8 = 5;
const RESET: UnitAttention = UnitAttention::LogicalUnitReset;

/// LOGICAL UNIT RESET of LUN 1, marked for immediate delivery.
fn lu_reset(cmd_sn: u32, exp_stat_sn: u32) -> [u8; BHS_LENGTH] {
    with_exp_stat_sn(
        tmf_bhs(LOGICAL_UNIT_RESET, RESERVED_TAG, cmd_sn),
        exp_stat_sn,
    )
}

/// The sense key, ASC and ASCQ of a CHECK CONDITION with current sense.
fn sense_of(pdu: &[u8]) -> (u8, u8, u8) {
    assert_eq!(pdu[3], STATUS_CHECK_CONDITION, "CHECK CONDITION");
    let (key, asc) = sense_key_asc(pdu);
    (key, asc, pdu[BHS_LENGTH + 15])
}

const RESET_SENSE: (u8, u8, u8) = (0x06, 0x29, 0x03);

/// The statuses a script got, and its Task Management Function Responses as
/// tag, response and StatSN.
type ScriptAnswers = (Vec<Vec<u8>>, Vec<(u32, u8, u32)>);

/// Run `script` in order on `bind`, sending each PDU once every one before it
/// has its status or its Task Management Function Response. `inspect` sees
/// the Target after each answer, with the count of answers so far. Returns
/// the statuses and the responses.
fn run_script(
    bind: Bind,
    script: &[[u8; BHS_LENGTH]],
    mut inspect: impl FnMut(&mut HookCtx<'_, UnixStream>, usize),
) -> ScriptAnswers {
    let (local, peer) = nonblocking_pair();
    let mut got = Vec::new();
    let mut sent = 0;
    let mut seen = 0;
    drive_session(
        Digest::None,
        Digest::None,
        4096,
        local,
        peer,
        0,
        0,
        Some(bind),
        |ctx| {
            drain(ctx.peer, &mut got);
            let answers = status_pdus(&got).len() + tmf_responses(&got).len();
            if answers > seen {
                seen = answers;
                inspect(ctx, answers);
            }
            if answers >= sent && sent < script.len() {
                ctx.peer.write_all(&script[sent]).unwrap();
                sent += 1;
            }
            if answers == script.len() {
                Hook::Close
            } else {
                Hook::Continue
            }
        },
    );
    (status_pdus(&got), tmf_responses(&got))
}

fn blank_bind() -> (tempfile::TempDir, Bind) {
    let (dir, bind, _path) = blank_disk();
    (dir, bind)
}

#[test]
fn logical_unit_reset_with_no_task_completes() {
    assert_eq!(idle_tmf_response(lu_reset(0, 0)), TMF_FUNCTION_COMPLETE);
}

#[test]
fn logical_unit_reset_of_an_unknown_lun_says_so() {
    let mut bhs = lu_reset(0, 0);
    bhs[9] = 9;
    assert_eq!(idle_tmf_response(bhs), TMF_LUN_DOES_NOT_EXIST);
}

/// SAM-3 5.7.2: a reset unit attention is the one notice the issuer gets
/// beyond its response, and it is reported once.
#[test]
fn the_issuer_hears_of_its_own_reset_once() {
    let (_dir, bind) = blank_bind();
    let (statuses, responses) = run_script(
        bind,
        &[
            test_unit_ready(1, 0),
            lu_reset(1, 1),
            with_exp_stat_sn(test_unit_ready(1, 1), 2),
            with_exp_stat_sn(test_unit_ready(1, 2), 3),
        ],
        |_, _| {},
    );
    assert_eq!(responses, [(TMF_ITT, TMF_FUNCTION_COMPLETE, 1)]);
    assert_eq!(statuses[0][3], 0);
    assert_eq!(sense_of(&statuses[1]), RESET_SENSE);
    assert_eq!(statuses[2][3], 0, "reported once");
}

/// The issuer hears of its own reset behind a fence too (RFC 7143
/// 4.2.2.3.4 a).
#[test]
fn the_issuer_report_of_a_reset_is_fenced() {
    let (_dir, bind) = blank_bind();
    let mut fences = None;
    run_script(
        bind,
        &[lu_reset(0, 0), with_exp_stat_sn(test_unit_ready(1, 0), 1)],
        |ctx, answers| {
            if answers == 2 {
                let connection = ctx.state.connections[0].as_ref().unwrap();
                fences = Some(connection.attention_fences.len());
            }
        },
    );
    assert_eq!(fences, Some(1));
}

/// LUN 0 has tasks and I_T_Ls like any other, and an unbound LUN has no
/// medium state to keep.
#[test]
fn lun_0_and_an_unbound_lun_are_reset_too() {
    let (_dir, bind) = blank_bind();
    let mut lun_0 = lu_reset(0, 0);
    lun_0[9] = 0;
    let (statuses, responses) = run_script(
        bind,
        &[
            lun_0,
            with_exp_stat_sn(test_unit_ready(0, 0), 1),
            with_exp_stat_sn(test_unit_ready(0, 1), 2),
        ],
        |_, _| {},
    );
    assert_eq!(responses[0].1, TMF_FUNCTION_COMPLETE);
    assert_eq!(sense_of(&statuses[0]), RESET_SENSE);
    assert_eq!(statuses[1][3], 0);
    let unbound = Bind {
        number: 1,
        removable: false,
        device: None,
    };
    let (statuses, responses) = run_script(
        unbound,
        &[
            lu_reset(0, 0),
            with_exp_stat_sn(test_unit_ready(1, 0), 1),
            with_exp_stat_sn(test_unit_ready(1, 1), 2),
        ],
        |_, _| {},
    );
    assert_eq!(responses[0].1, TMF_FUNCTION_COMPLETE);
    assert_eq!(sense_of(&statuses[0]), RESET_SENSE);
    assert_eq!(sense_key_asc(&statuses[1]), (0x02, 0x3A), "no medium");
}

/// A Session with nothing on the LU still hears of the reset, where CLEAR
/// TASK SET leaves it alone, and later Sessions do not.
#[test]
fn every_i_t_l_of_the_lu_gets_the_condition() {
    let (_dir, bind) = blank_bind();
    let number = riscsi_scsi::LunNumber::new(1);
    let mut pending = None;
    run_script(
        bind,
        &[test_unit_ready(1, 0), lu_reset(1, 1)],
        |ctx, answers| {
            if answers == 1 {
                ctx.state.sessions.push(Some(super::TargetSession {
                    tsih: 2,
                    initiator_name: "iqn.idle".into(),
                    isid: [0; 6],
                    tpgt: riscsi_iscsi::DEFAULT_TARGET_PORTAL_GROUP_TAG,
                    connections: Vec::new(),
                    max_connections: 1,
                    max_burst_length: riscsi_iscsi::MAX_BURST_LENGTH as usize,
                    immediate_limit: 0,
                    iscsi_protocol_level: riscsi_iscsi::ISCSI_PROTOCOL_LEVEL,
                    chap_name: None,
                    reinstating: 0,
                    ending: false,
                    exp_cmd_sn: 0,
                    itl: vec![riscsi_scsi::LunNumber::ADMINISTRATIVE, number],
                    prevented: Vec::new(),
                    attentions: PendingAttentions::default(),
                    window: 1,
                    in_flight: 0,
                    ahead: Vec::new(),
                    function_waits: Vec::new(),
                }));
            }
            if answers == 2 {
                let idle = ctx.state.session(2).expect("idle session");
                pending = Some((
                    idle.attentions.oldest(number),
                    idle.attentions
                        .oldest(riscsi_scsi::LunNumber::ADMINISTRATIVE),
                    attention_on(ctx.state, 1),
                ));
            }
        },
    );
    assert_eq!(pending, Some((Some(RESET), None, Some(RESET))));
}

/// SBC-4 5.14 d: every prevention on the LU ends, its own and another
/// Session's, and no Ring operation runs for it.
#[test]
fn a_reset_ends_every_prevention_without_a_flush() {
    let (_dir, bind) = blank_bind();
    let number = riscsi_scsi::LunNumber::new(1);
    let mut seen = Vec::new();
    run_script(
        bind,
        &[prevent_allow_bhs(1, 0), lu_reset(1, 1)],
        |ctx, answers| {
            if answers == 1 {
                ctx.state.sessions.push(Some(super::TargetSession {
                    tsih: 2,
                    initiator_name: "iqn.other".into(),
                    isid: [0; 6],
                    tpgt: riscsi_iscsi::DEFAULT_TARGET_PORTAL_GROUP_TAG,
                    connections: Vec::new(),
                    max_connections: 1,
                    max_burst_length: riscsi_iscsi::MAX_BURST_LENGTH as usize,
                    immediate_limit: 0,
                    iscsi_protocol_level: riscsi_iscsi::ISCSI_PROTOCOL_LEVEL,
                    chap_name: None,
                    reinstating: 0,
                    ending: false,
                    exp_cmd_sn: 0,
                    itl: vec![number],
                    prevented: vec![number],
                    attentions: PendingAttentions::default(),
                    window: 1,
                    in_flight: 0,
                    ahead: Vec::new(),
                    function_waits: Vec::new(),
                }));
            }
            seen.push((ctx.state.removal_prevented(number), a_task_runs(ctx.state)));
        },
    );
    assert_eq!(seen, [(true, false), (false, false)]);
}

/// SPC-4 5.11.3 lets a reset change the power condition, and riscsi does
/// not: a stopped LU stays stopped until a START.
#[test]
fn a_stopped_lu_stays_stopped_through_a_reset() {
    let (_dir, bind) = blank_bind();
    let (statuses, _) = run_script(
        bind,
        &[
            start_stop_bhs(0, 0, 0),
            lu_reset(1, 1),
            with_exp_stat_sn(test_unit_ready(1, 1), 2),
            with_exp_stat_sn(test_unit_ready(1, 2), 3),
        ],
        |_, _| {},
    );
    assert_eq!(statuses[0][3], 0, "stop");
    assert_eq!(sense_of(&statuses[1]), RESET_SENSE);
    assert_eq!(sense_key_asc(&statuses[2]), (0x02, 0x04), "still stopped");
}

/// SBC-4 4.35: only a format that succeeds clears format corrupt.
#[test]
fn a_corrupt_lu_stays_corrupt_through_a_reset() {
    let (_dir, bind) = blank_bind();
    let lun = riscsi_scsi::lun_to_iscsi(riscsi_scsi::LunNumber::new(1)).expect("lun");
    let (statuses, _) = run_script(
        bind,
        &[
            test_unit_ready(1, 0),
            lu_reset(1, 1),
            with_exp_stat_sn(read10(1, 1, 1), 2),
            with_exp_stat_sn(read10(1, 1, 2), 3),
        ],
        |ctx, answers| {
            if answers == 1 {
                ctx.state.lu_state_mut(&lun).expect("data LU").format = super::FormatState::Corrupt;
            }
        },
    );
    assert_eq!(sense_of(&statuses[1]), RESET_SENSE);
    assert_eq!(sense_key_asc(&statuses[2]), (0x03, 0x31), "still corrupt");
}

/// A format still waiting for older commands has erased nothing, so a reset
/// leaves the LU as it was (ADR-0069, ADR-0074).
#[test]
fn a_reset_ends_a_format_that_waits_for_older_commands() {
    let number = riscsi_scsi::LunNumber::new(1);
    let mut sent = false;
    let mut reset = false;
    let mut phase = 0;
    let (got, _image) = fence_session(0, &test_unit_ready(1, 0), |ctx, got| {
        if !sent && status_pdus(got).len() == 1 {
            push_task(ctx.state, Some(older_sequence(number, 1)));
            ctx.peer.write_all(&format_bhs(1)).unwrap();
            sent = true;
        }
        if sent && !reset && ctx.state.formats_draining == 1 {
            ctx.peer.write_all(&lu_reset(2, 1)).unwrap();
            reset = true;
        }
        if phase == 0 && tmf_response(got).is_some() {
            pop_task(ctx.state);
            ctx.peer
                .write_all(&with_exp_stat_sn(read10(1, 1, 2), 2))
                .unwrap();
            phase = 1;
        }
        if phase == 1 && status_pdus(got).len() == 2 {
            ctx.peer
                .write_all(&with_exp_stat_sn(read10(1, 1, 3), 3))
                .unwrap();
            phase = 2;
        }
        if status_pdus(got).len() == 3 {
            Hook::Close
        } else {
            Hook::Continue
        }
    });
    assert_eq!(tmf_response(&got), Some(TMF_FUNCTION_COMPLETE));
    let statuses = status_pdus(&got);
    assert_eq!(statuses.len(), 3, "the format has no status");
    assert_eq!(sense_of(&statuses[1]), RESET_SENSE);
    assert_eq!(statuses[2][3], 0, "the READ found the LU as it was");
}

/// The reset queues behind a condition already pending, which keeps its
/// place, and a deferred error still comes after every unit attention.
#[test]
fn a_reset_queues_behind_pending_conditions_and_a_deferred_error() {
    let (_dir, bind) = flush_fails_disk(FlushFailure::BeforeRing);
    let mut pending = Vec::new();
    let (statuses, _) = run_script(
        bind,
        &[
            immediate_stop(0),
            lu_reset(1, 1),
            with_exp_stat_sn(test_unit_ready(1, 1), 2),
            test_unit_ready(1, 2),
            with_exp_stat_sn(test_unit_ready(1, 3), 4),
            test_unit_ready(1, 4),
        ],
        |ctx, answers| {
            if answers == 1 {
                ctx.state.raise_on_every_itl(CHANGED);
            }
            if answers == 2 {
                pending.push(attention_on(ctx.state, 1));
            }
        },
    );
    assert_eq!(pending, [Some(CHANGED)], "older, so reported first");
    assert_eq!(sense_key_asc(&statuses[1]), UNIT_ATTENTION_3F);
    assert_eq!(sense_of(&statuses[2]), RESET_SENSE);
    assert_eq!(deferred_sense(&statuses[3]), (0x03, 0x11, 0x00));
    assert_eq!(sense_key_asc(&statuses[4]), (0x02, 0x04), "still stopped");
}

#[test]
fn logical_unit_reset_is_rejected_while_a_function_stands() {
    let mut sent = false;
    let got = held_on_exp_stat_sn(0, |ctx, got| {
        if !sent {
            ctx.peer.write_all(&lu_reset(1, 0)).unwrap();
            sent = true;
        }
        if tmf_response(got).is_some() {
            Hook::Close
        } else {
            Hook::Continue
        }
    });
    assert_eq!(tmf_response(&got), Some(TMF_FUNCTION_REJECTED));
}

/// ABORT TASK does not run on a task management request (RFC 7143 11.5.1).
#[test]
fn abort_task_of_a_reset_is_rejected() {
    let mut rejected = false;
    let mut answered = false;
    let got = held_behind(lu_reset(1, 0), 0, |ctx, got| {
        if !rejected {
            let mut abort = tmf_bhs(1, TMF_ITT, 1);
            write_u32_be(&mut abort[16..20], 0x78);
            ctx.peer.write_all(&abort).unwrap();
            rejected = true;
        }
        if !answered && tmf_responses(got).len() == 1 {
            ctx.peer.write_all(&solicit_answer(1, 2)).unwrap();
            answered = true;
        }
        if tmf_responses(got).len() == 2 {
            Hook::Close
        } else {
            Hook::Continue
        }
    });
    assert_eq!(
        tmf_responses(&got),
        [
            (0x78, TMF_FUNCTION_REJECTED, 1),
            (TMF_ITT, TMF_FUNCTION_COMPLETE, 2),
        ]
    );
}

/// A third party hears of its lost task by the reset condition alone, and
/// that status is fenced (RFC 7143 4.2.3.3 e).
#[test]
fn a_third_party_hears_of_a_reset_behind_a_fence() {
    let (got, held) = fenced_after_notice(test_unit_ready(1, 1), RESET);
    assert_eq!(held, Some((1, true)), "held behind the fence");
    let statuses = status_pdus(&got);
    assert_eq!(sense_of(&statuses[0]), RESET_SENSE);
    assert_eq!(statuses[1][3], 0, "the READ went once acknowledged");
}

/// A Session that lost no task hears of the reset behind a fence as well.
#[test]
fn a_session_that_lost_no_task_hears_of_a_reset_behind_a_fence() {
    let mut phase = 0;
    let mut held = None;
    let (got, _image) = fence_session(0, &test_unit_ready(1, 0), |ctx, got| {
        if phase == 0 && status_pdus(got).len() == 1 {
            ctx.state
                .raise_on_lu(riscsi_scsi::LunNumber::new(1), RESET, None);
            ctx.peer
                .write_all(&with_exp_stat_sn(test_unit_ready(1, 1), 1))
                .unwrap();
            phase = 1;
        }
        if phase == 1 && status_pdus(got).len() == 2 {
            ctx.peer.write_all(&read10(1, 1, 2)).unwrap();
            phase = 2;
        }
        if phase == 2 && !solicits(got).is_empty() {
            let connection = ctx.state.connections[0].as_ref().unwrap();
            held = Some((
                connection.attention_fences.len(),
                connection.queued_status_luns().next().is_some(),
            ));
            ctx.peer.write_all(&solicit_answer(3, 2)).unwrap();
            phase = 3;
        }
        if status_pdus(got).len() == 3 {
            Hook::Close
        } else {
            Hook::Continue
        }
    });
    assert_eq!(held, Some((1, true)), "held behind the fence");
    let statuses = status_pdus(&got);
    assert_eq!(statuses[0][3], 0);
    assert_eq!(sense_of(&statuses[1]), RESET_SENSE);
    assert_eq!(statuses[2][3], 0, "the READ went once acknowledged");
}

/// The flush after an `IMMED=1` stop is no task of the Task Set, so another
/// Session's reset leaves it running and does not wait for it (ADR-0085).
#[test]
fn a_reset_spares_the_flush_of_an_immediate_stop() {
    let (_dir, bind) = blank_bind();
    let number = riscsi_scsi::LunNumber::new(1);
    let mut spared = None;
    run_script(bind, &[immediate_stop(0)], |ctx, _| {
        if a_task_runs(ctx.state) && spared.is_none() {
            let running = ctx.state.clear_elsewhere(ISSUER, number, &[RESET], None);
            spared = Some((running, attention_on(ctx.state, 1)));
        }
    });
    assert_eq!(spared, Some((Vec::new(), None)));
}

#[test]
fn a_reset_spares_the_flush_of_an_immediate_sync_cache() {
    for opcode in SYNC_CACHE_OPCODES {
        let (_dir, bind) = blank_bind();
        let number = riscsi_scsi::LunNumber::new(1);
        let mut spared = None;
        run_script(bind, &[immediate_sync_cache(opcode, 0)], |ctx, _| {
            if silent_flush_runs(ctx.state) && spared.is_none() {
                let running = ctx.state.clear_elsewhere(ISSUER, number, &[RESET], None);
                spared = Some(running);
            }
        });
        assert_eq!(spared, Some(Vec::new()), "{opcode:#04x}");
    }
}

const TARGET_WARM_RESET: u8 = 6;

/// TARGET WARM RESET, marked for immediate delivery. Its LUN field is
/// reserved, and `tmf_bhs` leaves LUN 1 there.
fn warm_reset(cmd_sn: u32, exp_stat_sn: u32) -> [u8; BHS_LENGTH] {
    with_exp_stat_sn(
        tmf_bhs(TARGET_WARM_RESET, RESERVED_TAG, cmd_sn),
        exp_stat_sn,
    )
}

#[test]
fn target_warm_reset_with_no_task_completes() {
    assert_eq!(idle_tmf_response(warm_reset(0, 0)), TMF_FUNCTION_COMPLETE);
}

/// RFC 7143 11.5.3: the LUN field of a target reset is reserved.
#[test]
fn target_warm_reset_ignores_its_lun_field() {
    let mut bhs = warm_reset(0, 0);
    bhs[9] = 9;
    assert_eq!(idle_tmf_response(bhs), TMF_FUNCTION_COMPLETE);
}

/// The issuer hears of the reset once on every LU of the Target, LUN 0
/// included (SAM-2 6.7).
#[test]
fn target_warm_reset_reaches_every_lu_of_the_issuer() {
    let (_dir, bind) = blank_bind();
    let (statuses, responses) = run_script(
        bind,
        &[
            warm_reset(0, 0),
            with_exp_stat_sn(test_unit_ready(0, 0), 1),
            test_unit_ready(1, 1),
            with_exp_stat_sn(test_unit_ready(0, 2), 3),
            test_unit_ready(1, 3),
        ],
        |_, _| {},
    );
    assert_eq!(responses, [(TMF_ITT, TMF_FUNCTION_COMPLETE, 0)]);
    assert_eq!(sense_of(&statuses[0]), RESET_SENSE, "LUN 0");
    assert_eq!(sense_of(&statuses[1]), RESET_SENSE, "LUN 1");
    assert_eq!(statuses[2][3], 0, "LUN 0 reported once");
    assert_eq!(statuses[3][3], 0, "LUN 1 reported once");
}

/// Every I_T_L of every LU gets the reset condition, on a Session that had
/// nothing on the Target too.
#[test]
fn target_warm_reset_reaches_every_i_t_l_of_an_idle_session() {
    let (_dir, bind) = blank_bind();
    let number = riscsi_scsi::LunNumber::new(1);
    let mut pending = None;
    run_script(
        bind,
        &[test_unit_ready(1, 0), warm_reset(1, 1)],
        |ctx, answers| {
            if answers == 1 {
                ctx.state.sessions.push(Some(super::TargetSession {
                    tsih: 2,
                    initiator_name: "iqn.idle".into(),
                    isid: [0; 6],
                    tpgt: riscsi_iscsi::DEFAULT_TARGET_PORTAL_GROUP_TAG,
                    connections: Vec::new(),
                    max_connections: 1,
                    max_burst_length: riscsi_iscsi::MAX_BURST_LENGTH as usize,
                    immediate_limit: 0,
                    iscsi_protocol_level: riscsi_iscsi::ISCSI_PROTOCOL_LEVEL,
                    chap_name: None,
                    reinstating: 0,
                    ending: false,
                    exp_cmd_sn: 0,
                    itl: vec![riscsi_scsi::LunNumber::ADMINISTRATIVE, number],
                    prevented: vec![number],
                    attentions: PendingAttentions::default(),
                    window: 1,
                    in_flight: 0,
                    ahead: Vec::new(),
                    function_waits: Vec::new(),
                }));
            }
            if answers == 2 {
                let idle = ctx.state.session(2).expect("idle session");
                pending = Some((
                    idle.attentions
                        .oldest(riscsi_scsi::LunNumber::ADMINISTRATIVE),
                    idle.attentions.oldest(number),
                    ctx.state.removal_prevented(number),
                ));
            }
        },
    );
    assert_eq!(pending, Some((Some(RESET), Some(RESET), false)));
}

/// The fence of a target reset holds status on every LU, where that of a
/// function on one LU lets another LU's status pass.
#[test]
fn the_fence_of_a_target_reset_holds_status_on_every_lu() {
    let mut sent = false;
    let (got, _image) = fence_session(0, &warm_reset(0, 0), |ctx, got| {
        if !sent && tmf_response(got).is_some() {
            ctx.peer.write_all(&test_unit_ready(0, 0)).unwrap();
            sent = true;
        }
        if solicits(got).is_empty() {
            Hook::Continue
        } else {
            assert!(fence_stands(ctx.state));
            Hook::Close
        }
    });
    assert!(status_pdus(&got).is_empty(), "the LUN 0 status is held");
}

#[test]
fn target_warm_reset_is_rejected_while_a_function_stands() {
    let mut sent = false;
    let got = held_on_exp_stat_sn(0, |ctx, got| {
        if !sent {
            ctx.peer.write_all(&warm_reset(1, 0)).unwrap();
            sent = true;
        }
        if tmf_response(got).is_some() {
            Hook::Close
        } else {
            Hook::Continue
        }
    });
    assert_eq!(tmf_response(&got), Some(TMF_FUNCTION_REJECTED));
}

const TARGET_COLD_RESET: u8 = 7;

/// TARGET COLD RESET, marked for immediate delivery.
fn cold_reset(cmd_sn: u32) -> [u8; BHS_LENGTH] {
    tmf_bhs(TARGET_COLD_RESET, RESERVED_TAG, cmd_sn)
}

/// What the Target sent on a Session that starts with `first` on LUN 1, and
/// whether its Connection was gone at the end. `step` sees each turn.
fn cold_session(
    first: &[u8],
    mut step: impl FnMut(&mut HookCtx<'_, UnixStream>),
) -> (Vec<u8>, bool) {
    let (_dir, bind, _path) = blank_disk();
    let (local, mut peer) = nonblocking_pair();
    peer.write_all(first).unwrap();
    let mut got = Vec::new();
    let mut gone = false;
    drive_session(
        Digest::None,
        Digest::None,
        4096,
        local,
        peer,
        0,
        0,
        Some(bind),
        |ctx| {
            drain(ctx.peer, &mut got);
            step(ctx);
            gone = ctx.state.connections[0].is_none();
            Hook::Continue
        },
    );
    (got, gone)
}

/// RFC 7143 11.5.1: the response goes, then the Connection closes.
#[test]
fn target_cold_reset_answers_and_closes() {
    let (got, gone) = cold_session(&cold_reset(0), |_| {});
    assert_eq!(tmf_response(&got), Some(TMF_FUNCTION_COMPLETE));
    assert_eq!(opcodes(&got), [PduOpcode::ScsiTaskManagementResponse as u8]);
    assert!(gone, "the Connection closed");
}

/// RFC 7143 11.6.1: the response waits for the Ring operation of a task it
/// ends, and no status follows it.
#[test]
fn target_cold_reset_answers_after_the_ring_operation_ends() {
    let mut waited = None;
    let (got, gone) = cold_session(&read10(1, 8, 0), |ctx| {
        if waited.is_none() && a_task_runs(ctx.state) {
            ctx.state.on_task_management(ctx.ring, 0, &cold_reset(1));
            waited = Some(ctx.state.is_logging_out(0) && a_task_runs(ctx.state));
        }
    });
    assert_eq!(waited, Some(true), "the response waited for the operation");
    assert_eq!(opcodes(&got), [PduOpcode::ScsiTaskManagementResponse as u8]);
    assert_eq!(tmf_response(&got), Some(TMF_FUNCTION_COMPLETE));
    assert!(gone);
}

/// RFC 7143 4.2.3.3 b: a target reset may plug the CmdSN gap below it. TARGET
/// COLD RESET answers at once, whether or not it is immediate, and the
/// commands of the gap never come.
#[test]
fn target_cold_reset_plugs_a_cmd_sn_gap() {
    for immediate in [true, false] {
        let mut request = cold_reset(2);
        if !immediate {
            request[0] &= !0x40;
        }
        let mut gone = false;
        let got = order_session(4, &request, |ctx, _| {
            gone = ctx.state.connections[0].is_none();
            Hook::Continue
        });
        assert_eq!(
            tmf_response(&got),
            Some(TMF_FUNCTION_COMPLETE),
            "immediate {immediate}"
        );
        assert!(gone, "immediate {immediate}");
    }
}

/// A function that stands on the Connection never answers: TARGET COLD RESET
/// goes through it, as a Logout would.
#[test]
fn target_cold_reset_goes_through_a_standing_function() {
    let mut sent = false;
    let mut gone = false;
    let got = held_on_exp_stat_sn(0, |ctx, _| {
        if !sent {
            assert!(fence_stands(ctx.state));
            ctx.peer.write_all(&cold_reset(1)).unwrap();
            sent = true;
        }
        gone = ctx.state.connections[0].is_none();
        Hook::Continue
    });
    let answers: Vec<_> = tmf_responses(&got)
        .into_iter()
        .map(|(itt, response, _)| (itt, response))
        .collect();
    assert_eq!(answers, [(TMF_ITT, TMF_FUNCTION_COMPLETE)], "COLD alone");
    assert!(gone);
}

/// A Logout holds every header behind it, so TARGET COLD RESET waits for a
/// Logout that leaves the Connection open, and then runs.
#[test]
fn target_cold_reset_behind_a_logout_runs_once_the_logout_is_answered() {
    let mut first = logout_bhs(1, 5, 0).to_vec();
    first.extend_from_slice(&cold_reset(1));
    let (got, gone) = cold_session(&first, |_| {});
    assert_eq!(logout_response(&got).map(|(code, _)| code), Some(1));
    assert_eq!(
        opcodes(&got),
        [
            PduOpcode::LogoutResponse as u8,
            PduOpcode::ScsiTaskManagementResponse as u8
        ]
    );
    assert!(gone);
}

/// SAM-3 6.3.1: a power-on starts a stopped LU. SBC-4 4.35: only a format
/// that succeeds clears format corrupt. An ejected medium stays out
/// (ADR-0100).
#[test]
fn target_cold_reset_starts_a_stopped_lu_and_keeps_format_corrupt_and_ejected() {
    let lun = riscsi_scsi::lun_to_iscsi(riscsi_scsi::LunNumber::new(1)).expect("lun");
    let mut set = false;
    let mut after = None;
    let (got, _) = cold_session(&[], |ctx| {
        if !set {
            let state = ctx.state.lu_state_mut(&lun).expect("data LU");
            state.power = super::Power::Stopped;
            state.format = super::FormatState::Corrupt;
            state.medium = super::Medium::Ejected;
            ctx.peer.write_all(&cold_reset(0)).unwrap();
            set = true;
        }
        after = ctx.state.lu_state_mut(&lun).copied();
    });
    assert_eq!(tmf_response(&got), Some(TMF_FUNCTION_COMPLETE));
    let after = after.expect("LU state");
    assert_eq!(after.power, super::Power::Active);
    assert_eq!(after.format, super::FormatState::Corrupt);
    assert_eq!(after.medium, super::Medium::Ejected);
}

// Several commands of one Connection. `drive_session` runs a Target of one
// task slot, and so a Command window of one; these tests raise both.

const ITT_A: u32 = 0xA1;
const ITT_B: u32 = 0xB2;
const ITT_C: u32 = 0xC3;

/// [`drive_session`] on a Target of `window` task slots, whose Session's
/// Command window holds `window` commands.
fn drive_window(
    window: u32,
    mrdsl: usize,
    local: OwnedFd,
    peer: UnixStream,
    bind: Option<Bind>,
    hook: impl FnMut(&mut HookCtx<'_, UnixStream>) -> Hook,
) -> Vec<Snap> {
    TASK_SLOTS.set(window as usize);
    let seen = drive_session(
        Digest::None,
        Digest::None,
        mrdsl,
        local,
        peer,
        0,
        0,
        bind,
        hook,
    );
    TASK_SLOTS.set(1);
    seen
}

fn with_itt(mut bhs: [u8; BHS_LENGTH], itt: u32) -> [u8; BHS_LENGTH] {
    write_u32_be(&mut bhs[16..20], itt);
    bhs
}

/// WRITE(10) of `blocks` at `lba` on LUN 1, with the tag `itt`.
fn write10_at(lba: u32, blocks: u16, cmd_sn: u32, itt: u32) -> [u8; BHS_LENGTH] {
    let mut bhs = with_itt(write10(1, blocks, cmd_sn, false), itt);
    bhs[34..38].copy_from_slice(&lba.to_be_bytes());
    bhs
}

/// A Data-Out of the task `itt`, for the R2T that carried `ttt`.
fn data_out_of(
    itt: u32,
    ttt: u32,
    data_sn: u32,
    offset: u32,
    payload: &[u8],
    final_pdu: bool,
) -> Vec<u8> {
    let mut wire = data_out_pdu(data_sn, offset, payload, final_pdu);
    write_u32_be(&mut wire[16..20], itt);
    write_u32_be(&mut wire[20..24], ttt);
    wire
}

/// The R2T of the task `itt` in `buf`.
fn r2t_of(buf: &[u8], itt: u32) -> Option<Vec<u8>> {
    plain_pdus(buf)
        .into_iter()
        .find(|pdu| pdu[0] == PduOpcode::ReadyToTransfer as u8 && read_be_u32(&pdu[16..20]) == itt)
}

/// The Target Transfer Tag of the R2T of the task `itt`.
fn ttt_of(buf: &[u8], itt: u32) -> Option<u32> {
    r2t_of(buf, itt).map(|pdu| read_be_u32(&pdu[20..24]))
}

/// Each status in `buf` as its tag, StatSN and status, in socket order.
fn statuses_by_tag(buf: &[u8]) -> Vec<(u32, u32, u8)> {
    status_pdus(buf)
        .iter()
        .map(|pdu| (read_be_u32(&pdu[16..20]), read_be_u32(&pdu[24..28]), pdu[3]))
        .collect()
}

fn in_flight(state: &TargetThreadState) -> Option<u32> {
    state
        .sessions
        .iter()
        .flatten()
        .next()
        .map(|session| state.commands_in_flight(session))
}

fn no_command_left(state: &TargetThreadState) -> bool {
    state.commands.iter().all(Option::is_none)
}

/// The tags of the statuses in the Transmit queue, oldest first.
fn queued_statuses(state: &TargetThreadState) -> Vec<u32> {
    state.connections[0]
        .as_ref()
        .map(|connection| {
            connection
                .outgoing
                .iter()
                .filter_map(|outgoing| match outgoing {
                    super::Outgoing::Status { admitted, .. } => Some(admitted.itt),
                    _ => None,
                })
                .collect()
        })
        .unwrap_or_default()
}

/// Hold the socket as a side PDU on it would, or let it go.
fn hold_socket(state: &mut TargetThreadState, held: bool) {
    if let Some(connection) = state.connections[0].as_mut() {
        connection.rest_on_ring = held;
    }
}

#[test]
fn responses_behind_a_side_pdu_leave_in_order_with_consecutive_stat_sns() {
    let (local, mut peer) = nonblocking_pair();
    let mut abort = tmf_bhs(1, 0x99, 0);
    abort[9] = 0;
    let text = b"SendTargets=All\0";
    peer.write_all(&abort).unwrap();
    peer.write_all(&with_itt(nop_out_ping(), 0x61)).unwrap();
    let request = text_request_bhs(0x80, true, TEXT_ITT, NO_TTT, 0, text.len());
    peer.write_all(&request).unwrap();
    peer.write_all(text).unwrap();
    let mut got = Vec::new();
    let mut released = false;
    drive_session(
        Digest::None,
        Digest::None,
        4096,
        local,
        peer,
        0,
        0,
        None,
        |ctx| {
            drain(ctx.peer, &mut got);
            if ctx.inbox {
                hold_socket(ctx.state, true);
            }
            let queued = ctx.state.connections[0]
                .as_ref()
                .map_or(0, |connection| connection.outgoing.len());
            if !released && queued == 3 {
                hold_socket(ctx.state, false);
                ctx.state.release_held(ctx.ring, 0);
                released = true;
            }
            if text_replies(&got).is_empty() {
                Hook::Continue
            } else {
                Hook::Close
            }
        },
    );
    assert!(released, "all three waited for the socket");
    let sent: Vec<(u8, u32)> = plain_pdus(&got)
        .iter()
        .map(|pdu| (pdu[0] & 0x3F, read_be_u32(&pdu[24..28])))
        .collect();
    assert_eq!(
        sent,
        [
            (PduOpcode::ScsiTaskManagementResponse as u8, 0),
            (PduOpcode::NopIn as u8, 1),
            (PduOpcode::TextResponse as u8, 2),
        ]
    );
}

#[test]
fn a_read_finishes_while_an_older_write_waits_for_its_data_out() {
    let (_dir, bind) = raw_with_pattern(&[0x3Cu8; 4096]);
    let (local, mut peer) = nonblocking_pair();
    peer.write_all(&write10_at(4, 1, 0, ITT_A)).unwrap();
    peer.write_all(&with_itt(read10(1, 1, 1), ITT_B)).unwrap();
    let mut got = Vec::new();
    let mut collecting_at_read = None;
    drive_window(2, 4096, local, peer, Some(bind), |ctx| {
        drain(ctx.peer, &mut got);
        let statuses = statuses_by_tag(&got);
        if collecting_at_read.is_none() && statuses.iter().any(|status| status.0 == ITT_B) {
            collecting_at_read = Some(collecting(ctx.state));
            let ttt = ttt_of(&got, ITT_A).expect("the WRITE's R2T");
            let data = data_out_of(ITT_A, ttt, 0, 0, &[0x5Au8; 512], true);
            ctx.peer.write_all(&data).unwrap();
        }
        if statuses.len() == 2 {
            Hook::Close
        } else {
            Hook::Continue
        }
    });
    assert_eq!(collecting_at_read, Some(true), "the WRITE still collected");
    assert_eq!(statuses_by_tag(&got), [(ITT_B, 0, 0), (ITT_A, 1, 0)]);
    assert_eq!(data_in_payload(&got), vec![0x3Cu8; 512]);
}

/// Two WRITEs on LUN 1, and the Data-Out that `data_out` builds from their
/// Target Transfer Tags once both R2Ts are out. Returns what the initiator
/// got, the image and whether the Connection closed.
fn two_collecting_writes(
    data_out: impl FnOnce(u32, u32) -> Vec<Vec<u8>>,
) -> (Vec<u8>, Vec<u8>, bool) {
    let (_dir, bind, path) = blank_disk();
    let (local, mut peer) = nonblocking_pair();
    peer.write_all(&write10_at(0, 2, 0, ITT_A)).unwrap();
    peer.write_all(&write10_at(4, 2, 1, ITT_B)).unwrap();
    let mut got = Vec::new();
    let mut data_out = Some(data_out);
    let mut closed = false;
    drive_window(2, 4096, local, peer, Some(bind), |ctx| {
        drain(ctx.peer, &mut got);
        if let (Some(a), Some(b)) = (ttt_of(&got, ITT_A), ttt_of(&got, ITT_B))
            && let Some(data_out) = data_out.take()
        {
            for pdu in data_out(a, b) {
                ctx.peer.write_all(&pdu).unwrap();
            }
        }
        closed = closed || closing(ctx.state);
        if closed || status_pdus(&got).len() == 2 {
            Hook::Close
        } else {
            Hook::Continue
        }
    });
    let image = std::fs::read(path).expect("image");
    (got, image, closed)
}

#[test]
fn data_out_of_two_writes_interleaves_and_each_finds_its_own_task() {
    let (got, image, closed) = two_collecting_writes(|a, b| {
        assert_ne!(a, b, "each task has its own Target Transfer Tag");
        vec![
            data_out_of(ITT_A, a, 0, 0, &[0xAAu8; 512], false),
            data_out_of(ITT_B, b, 0, 0, &[0xBBu8; 512], false),
            data_out_of(ITT_A, a, 1, 512, &[0xAAu8; 512], true),
            data_out_of(ITT_B, b, 1, 512, &[0xBBu8; 512], true),
        ]
    });
    assert!(!closed);
    let mut statuses: Vec<(u32, u8)> = statuses_by_tag(&got)
        .iter()
        .map(|status| (status.0, status.2))
        .collect();
    statuses.sort_unstable();
    assert_eq!(statuses, [(ITT_A, 0), (ITT_B, 0)]);
    assert_eq!(image[..1024], [0xAAu8; 1024]);
    assert_eq!(image[1024..2048], [0u8; 1024]);
    assert_eq!(image[2048..3072], [0xBBu8; 1024]);
}

/// A Data-Out whose Target Transfer Tag is another task's continues no
/// sequence, which closes the Connection as it did with one task.
#[test]
fn a_data_out_with_the_target_transfer_tag_of_another_task_closes_the_connection() {
    take_close_lines();
    let (got, image, closed) =
        two_collecting_writes(|_, b| vec![data_out_of(ITT_A, b, 0, 0, &[0xAAu8; 512], false)]);
    assert!(closed);
    assert!(status_pdus(&got).is_empty());
    assert!(image.iter().all(|byte| *byte == 0), "nothing was written");
    assert!(ended_the_session(
        "with TTT 0x2, which names no task awaiting data"
    ));
}

/// Reading goes on while the socket sends, so ABORT TASK reaches a WRITE
/// whose R2T still waits for the socket, and that R2T never goes.
#[test]
fn abort_task_finds_a_write_whose_r2t_waits_for_the_socket() {
    let (_dir, bind, _path) = blank_disk();
    let (local, peer) = nonblocking_pair();
    let mut got = Vec::new();
    let mut phase = 0;
    let mut taken_while_busy = None;
    drive_session(
        Digest::None,
        Digest::None,
        4096,
        local,
        peer,
        0,
        0,
        Some(bind),
        |ctx| {
            drain(ctx.peer, &mut got);
            if phase == 0 {
                hold_socket(ctx.state, true);
                ctx.peer.write_all(&write10(1, 1, 0, false)).unwrap();
                phase = 1;
            } else if phase == 1 && collecting(ctx.state) {
                ctx.peer.write_all(&tmf_bhs(1, command_itt(), 1)).unwrap();
                phase = 2;
            } else if phase == 2 && ctx.state.command_ref(0).is_none() {
                let connection = ctx.state.connections[0].as_ref().expect("connection");
                taken_while_busy =
                    Some(connection.rest_on_ring && connection.aborted.contains(command_itt()));
                hold_socket(ctx.state, false);
                ctx.state.release_held(ctx.ring, 0);
                // Its Data-Out was already on the wire, and goes unanswered.
                let late = data_out_pdu(0, 0, &[0x5Au8; 512], true);
                ctx.peer.write_all(&late).unwrap();
                ctx.peer.write_all(&test_unit_ready(0, 1)).unwrap();
                phase = 3;
            }
            if status_pdus(&got).is_empty() {
                Hook::Continue
            } else {
                Hook::Close
            }
        },
    );
    assert_eq!(taken_while_busy, Some(true));
    assert_eq!(
        opcodes(&got),
        [
            PduOpcode::ScsiTaskManagementResponse as u8,
            PduOpcode::ScsiResponse as u8
        ],
        "no R2T went out"
    );
    assert_eq!(tmf_response(&got), Some(TMF_FUNCTION_COMPLETE));
    assert_tmf_response_opens_the_window(&got);
}

/// RFC 7143 4.2.2.1: one immediate request of a kind at a time. A second
/// NOP-Out stops reading until the answer to the first is on the socket.
#[test]
fn a_second_nop_out_waits_until_the_first_answer_is_on_the_socket() {
    let (local, mut peer) = nonblocking_pair();
    peer.write_all(&with_itt(nop_out_ping(), 0x51)).unwrap();
    peer.write_all(&with_itt(nop_out_ping(), 0x52)).unwrap();
    let mut got = Vec::new();
    let mut stopped = None;
    let mut resumed = None;
    drive_session(
        Digest::None,
        Digest::None,
        4096,
        local,
        peer,
        0,
        0,
        None,
        |ctx| {
            drain(ctx.peer, &mut got);
            if ctx.inbox {
                hold_socket(ctx.state, true);
            }
            let held = ctx.state.connections[0]
                .as_ref()
                .is_some_and(|connection| connection.held);
            if stopped.is_none() && held {
                let kept = ctx.state.connections[0]
                    .as_ref()
                    .map(|connection| connection.incoming.end - connection.incoming.start);
                assert_eq!(
                    kept,
                    Some(BHS_LENGTH),
                    "the held PDU stays in the Receive buffer"
                );
                stopped = Some(!receive_armed(ctx.state));
                hold_socket(ctx.state, false);
                ctx.state.release_held(ctx.ring, 0);
                let connection = ctx.state.connections[0].as_ref().expect("connection");
                resumed = Some(!connection.held && receive_armed(ctx.state));
            }
            let answers = plain_pdus(&got)
                .iter()
                .filter(|pdu| pdu[0] == PduOpcode::NopIn as u8)
                .count();
            if answers == 2 {
                Hook::Close
            } else {
                Hook::Continue
            }
        },
    );
    assert_eq!(stopped, Some(true), "no read while the second waited");
    assert_eq!(resumed, Some(true), "reading resumed with the first answer");
    let answers: Vec<(u32, u32)> = plain_pdus(&got)
        .iter()
        .map(|pdu| (read_be_u32(&pdu[16..20]), read_be_u32(&pdu[24..28])))
        .collect();
    assert_eq!(answers, [(0x51, 0), (0x52, 1)]);
}

/// PDUs that arrive together come in one READ of the Receive buffer, and
/// each is taken in order (ADR-0041).
#[test]
fn several_pdus_come_in_one_read_and_each_is_taken() {
    let (local, mut peer) = nonblocking_pair();
    let mut wire = Vec::new();
    for cmd_sn in 0..3u32 {
        wire.extend_from_slice(&with_itt(tur(cmd_sn), 0x10 + cmd_sn));
    }
    peer.write_all(&wire).unwrap();
    let mut got = Vec::new();
    let seen = drive_window(4, 8192, local, peer, None, |ctx| {
        drain(ctx.peer, &mut got);
        if status_pdus(&got).len() == 3 {
            Hook::Close
        } else {
            Hook::Continue
        }
    });
    let first = reads(&seen).first().map(|snap| snap.transferred);
    assert_eq!(first, Some(3 * BHS_LENGTH));
    let tags: Vec<u32> = status_pdus(&got)
        .iter()
        .map(|pdu| read_be_u32(&pdu[16..20]))
        .collect();
    assert_eq!(tags, [0x10, 0x11, 0x12]);
}

/// A BHS that arrives in two parts waits in the Receive buffer for the rest,
/// and is taken whole.
#[test]
fn a_bhs_split_across_reads_is_taken_whole() {
    let (local, mut peer) = nonblocking_pair();
    let command = tur(0);
    peer.write_all(&command[..20]).unwrap();
    let mut got = Vec::new();
    let mut kept = None;
    drive(Digest::None, Digest::None, 8192, local, peer, |ctx| {
        drain(ctx.peer, &mut got);
        if kept.is_none() && !reads(ctx.seen).is_empty() {
            kept = ctx.state.connections[0]
                .as_ref()
                .map(|connection| connection.incoming.end - connection.incoming.start);
            ctx.peer.write_all(&command[20..]).unwrap();
        }
        if status_pdus(&got).len() == 1 {
            Hook::Close
        } else {
            Hook::Continue
        }
    });
    assert_eq!(
        kept,
        Some(20),
        "the first part waited in the Receive buffer"
    );
    assert_eq!(status_pdus(&got).len(), 1);
}

/// First ready, first sent: each READ's Data-In and status go out together,
/// and StatSN follows the socket.
#[test]
fn one_commands_data_in_and_status_are_not_interleaved_with_another() {
    let image: Vec<u8> = (0..4096u32).map(|at| (at * 7 % 251) as u8).collect();
    let (_dir, bind) = raw_with_pattern(&image);
    let (local, mut peer) = nonblocking_pair();
    peer.write_all(&with_itt(read10(1, 8, 0), ITT_A)).unwrap();
    peer.write_all(&with_itt(read10(1, 8, 1), ITT_B)).unwrap();
    let mut got = Vec::new();
    let mut ready = None;
    drive_window(2, 1024, local, peer, Some(bind), |ctx| {
        drain(ctx.peer, &mut got);
        if ctx.inbox {
            hold_socket(ctx.state, true);
        }
        let queued = queued_statuses(ctx.state);
        if ready.is_none() && queued.len() == 2 {
            ready = Some(queued);
            hold_socket(ctx.state, false);
            ctx.state.release_held(ctx.ring, 0);
        }
        if status_pdus(&got).len() == 2 {
            Hook::Close
        } else {
            Hook::Continue
        }
    });
    let ready = ready.expect("both READs finished while the socket was held");
    let data_in: Vec<(u32, u32)> = plain_pdus(&got)
        .iter()
        .filter(|pdu| pdu[0] == PduOpcode::ScsiDataIn as u8)
        .map(|pdu| (read_be_u32(&pdu[16..20]), read_be_u32(&pdu[36..40])))
        .collect();
    let expected: Vec<(u32, u32)> = ready
        .iter()
        .flat_map(|itt| (0..4).map(move |data_sn| (*itt, data_sn)))
        .collect();
    assert_eq!(data_in, expected, "one run, then the other");
    assert_eq!(statuses_by_tag(&got), [(ready[0], 0, 0), (ready[1], 1, 0)]);
    let mut twice = image.clone();
    twice.extend_from_slice(&image);
    assert_eq!(data_in_payload(&got), twice);
}

/// A status on a fenced LU waits while one on another LU passes it, and two
/// on the fenced LU keep their order. ADR-0075 closed the Connection on the
/// second.
#[test]
fn a_fenced_status_waits_while_another_lus_status_passes_it() {
    let (_dir, bind, _path) = blank_disk();
    let (local, peer) = nonblocking_pair();
    let lun = riscsi_scsi::lun_to_iscsi(riscsi_scsi::LunNumber::new(1)).expect("lun");
    let mut got = Vec::new();
    let mut waiting = None;
    drive_window(3, 4096, local, peer, Some(bind), |ctx| {
        drain(ctx.peer, &mut got);
        if ctx.inbox {
            // As if a status had told this Session of an aborted task with
            // StatSN 0, which the initiator has not acknowledged.
            let connection = ctx.state.connections[0].as_mut().expect("connection");
            connection.stat_sn = 1;
            connection
                .attention_fences
                .push(super::ResponseFence::behind_status(lun, 0));
            let commands = [
                with_itt(test_unit_ready(1, 0), ITT_A),
                with_itt(test_unit_ready(1, 1), ITT_B),
                with_itt(test_unit_ready(0, 2), ITT_C),
            ];
            for command in commands {
                ctx.peer.write_all(&command).unwrap();
            }
        }
        if waiting.is_none() && !status_pdus(&got).is_empty() {
            waiting = Some((queued_statuses(ctx.state), closing(ctx.state)));
            // The acknowledgement of StatSN 0 clears the fence.
            ctx.peer.write_all(&solicit_answer(3, 1)).unwrap();
        }
        if status_pdus(&got).len() == 3 {
            Hook::Close
        } else {
            Hook::Continue
        }
    });
    assert_eq!(waiting, Some((vec![ITT_A, ITT_B], false)));
    assert_eq!(
        statuses_by_tag(&got),
        [(ITT_C, 1, 0), (ITT_A, 2, 0), (ITT_B, 3, 0)]
    );
}

#[test]
fn abort_task_of_one_write_leaves_the_other_running() {
    let (_dir, bind, path) = blank_disk();
    let (local, mut peer) = nonblocking_pair();
    peer.write_all(&write10_at(0, 1, 0, ITT_A)).unwrap();
    peer.write_all(&write10_at(4, 1, 1, ITT_B)).unwrap();
    let mut got = Vec::new();
    let mut sent = false;
    let mut closed = false;
    let mut aborted = None;
    drive_window(2, 4096, local, peer, Some(bind), |ctx| {
        drain(ctx.peer, &mut got);
        if let (false, Some(a), Some(b)) = (sent, ttt_of(&got, ITT_A), ttt_of(&got, ITT_B)) {
            ctx.peer.write_all(&tmf_bhs(1, ITT_A, 2)).unwrap();
            // Already on the wire when the abort came.
            let late = data_out_of(ITT_A, a, 0, 0, &[0xAAu8; 512], true);
            ctx.peer.write_all(&late).unwrap();
            let data = data_out_of(ITT_B, b, 0, 0, &[0xBBu8; 512], true);
            ctx.peer.write_all(&data).unwrap();
            sent = true;
        }
        closed = closed || closing(ctx.state);
        if aborted.is_none() && tmf_response(&got).is_some() {
            let connection = ctx.state.connections[0].as_ref().expect("connection");
            aborted = Some(connection.aborted.contains(ITT_A));
        }
        if closed || !status_pdus(&got).is_empty() {
            Hook::Close
        } else {
            Hook::Continue
        }
    });
    assert!(!closed, "the late Data-Out was dropped");
    assert_eq!(aborted, Some(true));
    assert_eq!(tmf_response(&got), Some(TMF_FUNCTION_COMPLETE));
    assert_eq!(statuses_by_tag(&got), [(ITT_B, 1, 0)]);
    let image = std::fs::read(path).expect("image");
    assert_eq!(image[..512], [0u8; 512], "the aborted WRITE wrote nothing");
    assert_eq!(image[2048..2560], [0xBBu8; 512]);
}

#[test]
fn the_aborted_tags_keep_at_most_one_per_task_slot() {
    let mut tags = super::AbortedTags::new(2);
    for itt in 1..=4 {
        tags.insert(itt);
    }
    assert_eq!(tags.tags.len(), 2, "bounded by the task slots");
    assert!(!tags.contains(1) && !tags.contains(2), "the oldest went");
    assert!(tags.contains(3) && tags.contains(4));
    tags.insert(4);
    assert_eq!(tags.tags.len(), 2, "a tag is kept once");
    tags.forget(3);
    assert!(!tags.contains(3), "a new command took the tag");
    assert_eq!(tags.tags.len(), 1);
}

/// `function` on LUN 1 while two WRITEs there collect: each ends with no
/// status once its sequence does (RFC 7143 11.5.1). Returns what the
/// initiator got, and whether no command was left in flight at the response.
fn a_set_function_ends_every_write(function: [u8; BHS_LENGTH]) -> (Vec<u8>, Option<bool>) {
    let (_dir, bind, _path) = blank_disk();
    let (local, mut peer) = nonblocking_pair();
    peer.write_all(&write10_at(0, 2, 0, ITT_A)).unwrap();
    peer.write_all(&write10_at(4, 2, 1, ITT_B)).unwrap();
    let mut got = Vec::new();
    let mut sent = false;
    let mut ended = None;
    drive_window(3, 4096, local, peer, Some(bind), |ctx| {
        drain(ctx.peer, &mut got);
        if let (false, Some(a), Some(b)) = (sent, ttt_of(&got, ITT_A), ttt_of(&got, ITT_B)) {
            ctx.peer.write_all(&function).unwrap();
            // The F bit ends each sequence early.
            let a = data_out_of(ITT_A, a, 0, 0, &[0xAAu8; 512], true);
            ctx.peer.write_all(&a).unwrap();
            let b = data_out_of(ITT_B, b, 0, 0, &[0xBBu8; 512], true);
            ctx.peer.write_all(&b).unwrap();
            sent = true;
        }
        if tmf_response(&got).is_some() {
            ended = Some(no_command_left(ctx.state) && in_flight(ctx.state) == Some(0));
            Hook::Close
        } else {
            Hook::Continue
        }
    });
    (got, ended)
}

#[test]
fn abort_task_set_ends_every_task_of_the_connection_on_the_lu() {
    let (got, ended) = a_set_function_ends_every_write(abort_set(2, 0));
    assert_eq!(ended, Some(true));
    assert_eq!(tmf_response(&got), Some(TMF_FUNCTION_COMPLETE));
    assert!(status_pdus(&got).is_empty(), "no status follows");
}

#[test]
fn logical_unit_reset_ends_every_task_of_the_connection_on_the_lu() {
    let (got, ended) = a_set_function_ends_every_write(lu_reset(2, 0));
    assert_eq!(ended, Some(true));
    assert_eq!(tmf_response(&got), Some(TMF_FUNCTION_COMPLETE));
    assert!(status_pdus(&got).is_empty(), "no status follows");
}

#[test]
fn a_closing_connection_ends_all_of_its_commands() {
    let (_dir, bind, _path) = blank_disk();
    let (local, mut peer) = nonblocking_pair();
    peer.write_all(&write10_at(0, 1, 0, ITT_A)).unwrap();
    peer.write_all(&write10_at(4, 1, 1, ITT_B)).unwrap();
    let mut got = Vec::new();
    let mut ended = None;
    drive_window(2, 4096, local, peer, Some(bind), |ctx| {
        drain(ctx.peer, &mut got);
        if ended.is_none() && r2t_count(&got) == 2 {
            let (reply, _waiting) = tokio::sync::oneshot::channel();
            let _ = ctx.state.close_connection(ctx.ring, address(1), reply);
            let tasks_left = ctx.state.tasks.tasks().count();
            ended = Some((no_command_left(ctx.state), tasks_left, in_flight(ctx.state)));
        }
        Hook::Continue
    });
    assert_eq!(ended, Some((true, 0, Some(0))));
    assert!(status_pdus(&got).is_empty());
}

#[test]
fn a_logout_ends_all_of_its_commands() {
    let (_dir, bind, _path) = blank_disk();
    let (local, mut peer) = nonblocking_pair();
    peer.write_all(&write10_at(0, 1, 0, ITT_A)).unwrap();
    peer.write_all(&write10_at(4, 1, 1, ITT_B)).unwrap();
    let mut got = Vec::new();
    let mut sent = false;
    let mut ended = None;
    drive_window(2, 4096, local, peer, Some(bind), |ctx| {
        drain(ctx.peer, &mut got);
        if !sent && r2t_count(&got) == 2 {
            ctx.peer.write_all(&logout_bhs(0, 0, 2)).unwrap();
            sent = true;
        }
        if ended.is_none() && logout_response(&got).is_some() {
            ended = Some(no_command_left(ctx.state));
        }
        Hook::Continue
    });
    assert_eq!(ended, Some(true));
    assert_eq!(logout_response(&got), Some((0, 0)));
    assert!(status_pdus(&got).is_empty());
}

/// MaxCmdSN = ExpCmdSN - 1 + (window - in flight). A command is in flight
/// from admission until its status, or the end that aborts it.
#[test]
fn the_window_counts_commands_in_flight_until_their_status_or_abort() {
    let (_dir, bind, _path) = blank_disk();
    let (local, mut peer) = nonblocking_pair();
    peer.write_all(&write10_at(0, 1, 0, ITT_A)).unwrap();
    peer.write_all(&write10_at(4, 1, 1, ITT_B)).unwrap();
    let mut got = Vec::new();
    let mut phase = 0;
    let mut counted = Vec::new();
    drive_window(2, 4096, local, peer, Some(bind), |ctx| {
        drain(ctx.peer, &mut got);
        if phase == 0 && r2t_count(&got) == 2 {
            counted.push(in_flight(ctx.state));
            ctx.peer.write_all(&tmf_bhs(1, ITT_A, 2)).unwrap();
            phase = 1;
        } else if phase == 1 && tmf_response(&got).is_some() {
            counted.push(in_flight(ctx.state));
            let ttt = ttt_of(&got, ITT_B).expect("R2T");
            let data = data_out_of(ITT_B, ttt, 0, 0, &[0xBBu8; 512], true);
            ctx.peer.write_all(&data).unwrap();
            phase = 2;
        } else if phase == 2 && !status_pdus(&got).is_empty() {
            counted.push(in_flight(ctx.state));
            return Hook::Close;
        }
        Hook::Continue
    });
    assert_eq!(counted, [Some(2), Some(1), Some(0)]);
    let window = |pdu: Option<Vec<u8>>| window_of(&pdu.expect("the PDU went out"));
    assert_eq!(window(r2t_of(&got, ITT_A)), (1, 1), "one place left");
    assert_eq!(window(r2t_of(&got, ITT_B)), (2, 1), "the window is full");
    let response = last_pdu(&got, PduOpcode::ScsiTaskManagementResponse as u8);
    assert_eq!(window_of(&response), (2, 2), "the abort gave a place back");
    assert_eq!(window_of(&status_pdus(&got)[0]), (2, 3), "and the status");
}

/// On a Target of one task slot, whose Command window holds one command, a
/// second command while the first collects is outside the window and ignored
/// (ADR-0093).
#[test]
fn with_a_window_of_one_a_second_command_is_ignored() {
    let (_dir, bind, _path) = blank_disk();
    let (local, mut peer) = nonblocking_pair();
    peer.write_all(&write10_at(0, 1, 0, ITT_A)).unwrap();
    peer.write_all(&with_itt(test_unit_ready(1, 1), ITT_B))
        .unwrap();
    let mut got = Vec::new();
    let mut sent = false;
    let mut exp_cmd_sn = None;
    drive_window(1, 4096, local, peer, Some(bind), |ctx| {
        drain(ctx.peer, &mut got);
        if let (false, Some(ttt)) = (sent, ttt_of(&got, ITT_A)) {
            let data = data_out_of(ITT_A, ttt, 0, 0, &[0xAAu8; 512], true);
            ctx.peer.write_all(&data).unwrap();
            sent = true;
        }
        if status_pdus(&got).is_empty() {
            Hook::Continue
        } else {
            exp_cmd_sn = Some(ctx.state.exp_cmd_sn(0));
            Hook::Close
        }
    });
    assert_eq!(window_of(&r2t_of(&got, ITT_A).expect("R2T")), (1, 0));
    assert_eq!(statuses_by_tag(&got), [(ITT_A, 0, 0)]);
    assert_eq!(window_of(&status_pdus(&got)[0]), (1, 1));
    assert_eq!(exp_cmd_sn, Some(1), "the TEST UNIT READY was not taken");
}

/// Every PDU in a stream with no digests, which must parse with nothing left
/// over: a PDU cut short would leave its header claiming bytes that never
/// came.
fn whole_pdus(buf: &[u8]) -> Vec<Vec<u8>> {
    let pdus = plain_pdus(buf);
    let used: usize = pdus.iter().map(Vec::len).sum();
    assert_eq!(used, buf.len(), "the stream parses with nothing left over");
    pdus
}

fn opcodes_of(pdus: &[Vec<u8>]) -> Vec<u8> {
    pdus.iter().map(|pdu| pdu[0] & 0x3F).collect()
}

/// A PDU of the send run before its status is on the socket.
fn mid_pdu(state: &TargetThreadState) -> bool {
    let Some(connection) = state.connections[0].as_ref() else {
        return false;
    };
    connection
        .sending
        .as_ref()
        .is_some_and(|run| !connection.batch.is_empty() && !run.current_is_status)
}

/// Take a Logout Request that closes the Session once `due` holds, and run
/// until its response is out.
fn logout_once(
    window: u32,
    mrdsl: usize,
    bind: Bind,
    first: [u8; BHS_LENGTH],
    due: impl Fn(&TargetThreadState) -> bool,
) -> (Vec<u8>, Vec<Snap>, bool) {
    let (local, mut peer) = nonblocking_pair();
    peer.write_all(&first).unwrap();
    let mut got = Vec::new();
    let mut taken = false;
    let seen = drive_window(window, mrdsl, local, peer, Some(bind), |ctx| {
        drain(ctx.peer, &mut got);
        if !taken && due(ctx.state) {
            ctx.state.on_logout(ctx.ring, 0, &logout_bhs(0, 0, 1));
            taken = true;
        }
        // The Logout closes the Connection by itself.
        Hook::Continue
    });
    (got, seen, taken)
}

/// A Logout taken while a READ's Data-In is on the socket lets the run go
/// out whole, status included, ahead of the Logout Response.
#[test]
fn a_logout_during_a_data_in_run_lets_the_run_finish_whole() {
    let image: Vec<u8> = (0..4096u32).map(|at| (at * 11 % 251) as u8).collect();
    let (_dir, bind) = raw_with_pattern(&image);
    let (got, _, taken) = logout_once(1, 1024, bind, read10(1, 8, 0), mid_pdu);
    assert!(taken, "the Logout came mid-run");
    let pdus = whole_pdus(&got);
    let data_in = PduOpcode::ScsiDataIn as u8;
    assert_eq!(
        opcodes_of(&pdus),
        [
            data_in,
            data_in,
            data_in,
            data_in,
            PduOpcode::LogoutResponse as u8
        ]
    );
    assert_eq!(data_in_payload(&got), image);
    assert_eq!(statuses_by_tag(&got), [(command_itt(), 0, 0)]);
    assert_eq!(logout_response(&got), Some((0, 1)));
}

/// The same with a status alone, whose sense segment goes in one send with
/// its header (ADR-0105).
#[test]
fn a_logout_during_a_status_with_sense_lets_it_finish_whole() {
    let (_dir, bind, _path) = blank_disk();
    let mut beyond = read10(1, 1, 0);
    beyond[34..38].copy_from_slice(&100u32.to_be_bytes());
    let status_sends = |state: &TargetThreadState| {
        state.connections[0]
            .as_ref()
            .is_some_and(|connection| !connection.batch.is_empty())
    };
    let (got, _, taken) = logout_once(1, 4096, bind, beyond, status_sends);
    assert!(taken, "the Logout came during the status");
    let pdus = whole_pdus(&got);
    assert_eq!(
        opcodes_of(&pdus),
        [
            PduOpcode::ScsiResponse as u8,
            PduOpcode::LogoutResponse as u8
        ]
    );
    assert_eq!(pdus[0][3], STATUS_CHECK_CONDITION);
    assert_eq!(sense_key_asc(&pdus[0]).0, 0x05);
    assert_eq!(logout_response(&got), Some((0, 1)));
}

/// The status of a stop with `IMMED=1` is on the socket when the Logout
/// comes. Its flush starts after it, and the Logout Response waits for it.
#[test]
fn a_logout_during_the_status_of_an_immediate_stop_waits_for_its_flush() {
    let (_dir, bind, _path) = blank_disk();
    let flushes_after = |state: &TargetThreadState| {
        state
            .send_run_ref(0)
            .is_some_and(|run| matches!(run.after, super::AfterSend::Flush(..)))
    };
    let (got, seen, taken) = logout_once(1, 4096, bind, immediate_stop(0), flushes_after);
    assert!(taken, "the Logout came during the status");
    let pdus = whole_pdus(&got);
    assert_eq!(
        opcodes_of(&pdus),
        [
            PduOpcode::ScsiResponse as u8,
            PduOpcode::LogoutResponse as u8
        ]
    );
    let fsync = seen.iter().position(|snap| snap.kind == "fsync");
    let response = seen.iter().position(|snap| {
        snap.kind == "write" && snap.bytes[0] & 0x3F == PduOpcode::LogoutResponse as u8
    });
    assert!(fsync.is_some() && fsync < response, "flushed first");
}

/// Any PDU can earn a Reject, so every header waits while one waits in the
/// Transmit queue. That bounds the queue.
#[test]
fn a_queued_reject_holds_the_next_header_until_it_is_on_the_socket() {
    let (_dir, bind, _path) = blank_disk();
    let (local, mut peer) = nonblocking_pair();
    peer.write_all(&write10(1, 2, 0, false)).unwrap();
    let mut got = Vec::new();
    let mut sent = false;
    let mut waiting = None;
    drive_session(
        Digest::None,
        Digest::Crc32c,
        512,
        local,
        peer,
        0,
        0,
        Some(bind),
        |ctx| {
            drain(ctx.peer, &mut got);
            let r2t = digested_pdus(&got)
                .iter()
                .any(|pdu| opcode_is(pdu, PduOpcode::ReadyToTransfer));
            if !sent && r2t && ctx.state.side_transmit_free(0) {
                hold_socket(ctx.state, true);
                let first = seal(data_out_pdu(0, 0, &[0x5Au8; 512], false), false);
                let last = seal(data_out_pdu(1, 512, &[0xA5u8; 512], true), false);
                ctx.peer.write_all(&first).unwrap();
                ctx.peer.write_all(&last).unwrap();
                sent = true;
            }
            let connection = ctx.state.connections[0].as_ref();
            let held = connection.is_some_and(|connection| connection.held);
            if waiting.is_none() && held {
                let rejects = connection.map_or(0, |connection| {
                    connection
                        .outgoing
                        .iter()
                        .filter(|outgoing| matches!(outgoing, super::Outgoing::Reject { .. }))
                        .count()
                });
                waiting = Some((rejects, receive_armed(ctx.state)));
                hold_socket(ctx.state, false);
                ctx.state.release_held(ctx.ring, 0);
            }
            if digested_pdus(&got)
                .iter()
                .any(|pdu| opcode_is(pdu, PduOpcode::ScsiResponse))
            {
                Hook::Close
            } else {
                Hook::Continue
            }
        },
    );
    assert_eq!(waiting, Some((1, false)), "one Reject queued, no read");
    let pdus = digested_pdus(&got);
    let order: Vec<u8> = pdus
        .iter()
        .map(|pdu| bhs_opcode(&pdu[..BHS_LENGTH]))
        .collect();
    assert_eq!(
        order,
        [
            PduOpcode::ReadyToTransfer as u8,
            PduOpcode::Reject as u8,
            PduOpcode::Reject as u8,
            PduOpcode::ScsiResponse as u8
        ]
    );
    let status = &pdus[3];
    assert_eq!(status[3], STATUS_CHECK_CONDITION);
    let (key, asc) = sense_key_asc(&status[..status.len() - 4]);
    assert_eq!((key, asc), (0x0B, 0x47), "the digest error");
}

/// A collecting command that ends takes its R2T out of the Transmit queue,
/// so a later command in its slot with its tag cannot get that R2T.
#[test]
fn abort_task_takes_the_queued_r2t_of_its_write_out_of_the_queue() {
    let (_dir, bind, _path) = blank_disk();
    let (local, peer) = nonblocking_pair();
    let mut got = Vec::new();
    let mut phase = 0;
    let mut queued = None;
    drive_session(
        Digest::None,
        Digest::None,
        4096,
        local,
        peer,
        0,
        0,
        Some(bind),
        |ctx| {
            drain(ctx.peer, &mut got);
            let r2ts = |state: &TargetThreadState| {
                state.connections[0].as_ref().map_or(0, |connection| {
                    connection
                        .outgoing
                        .iter()
                        .filter(|outgoing| matches!(outgoing, super::Outgoing::R2t { .. }))
                        .count()
                })
            };
            if phase == 0 {
                hold_socket(ctx.state, true);
                ctx.peer.write_all(&write10(1, 1, 0, false)).unwrap();
                phase = 1;
            } else if phase == 1 && r2ts(ctx.state) == 1 {
                let abort = tmf_bhs(1, command_itt(), 1);
                ctx.state.on_task_management(ctx.ring, 0, &abort);
                queued = Some(r2ts(ctx.state));
                hold_socket(ctx.state, false);
                ctx.state.release_held(ctx.ring, 0);
                phase = 2;
            }
            if tmf_response(&got).is_some() {
                Hook::Close
            } else {
                Hook::Continue
            }
        },
    );
    assert_eq!(queued, Some(0), "the R2T left the queue with its command");
    assert_eq!(r2t_count(&got), 0);
    assert_eq!(tmf_response(&got), Some(TMF_FUNCTION_COMPLETE));
}

/// Join a second Connection to the Session of the one at 0, with CID 2, at
/// slot 1. Its socket is held, so what it sends stays in its Transmit queue.
fn join_second_connection(ctx: &mut HookCtx<'_, UnixStream>) -> UnixStream {
    let (fd, peer) = nonblocking_pair();
    let mut incoming = IncomingConnection::with_defaults(2, "iqn.target", fd);
    incoming.tsih = 2;
    incoming.max_recv_data_segment_length = 4096;
    ctx.state
        .add_connection(ctx.ring, incoming)
        .expect("second connection");
    join_first_session(ctx.state, 1);
    let connection = ctx.state.connections[1].as_mut().expect("joined");
    connection.address = ConnectionAddress { tsih: 1, cid: 2 };
    connection.rest_on_ring = true;
    peer
}

/// ABORT TASK on another Connection of the Session ends one of two tasks
/// here, in this Connection's turn (ADR-0090). The other runs to its status,
/// and both Connections carry the one Session window.
#[test]
fn abort_task_from_another_connection_ends_one_of_two_tasks() {
    let (_dir, bind, path) = blank_disk();
    let (local, mut peer) = nonblocking_pair();
    peer.write_all(&write10_at(0, 1, 0, ITT_A)).unwrap();
    peer.write_all(&write10_at(4, 1, 1, ITT_B)).unwrap();
    let mut got = Vec::new();
    let mut second = None;
    let mut phase = 0;
    let mut windows = Vec::new();
    let mut answer = None;
    CONNECTION_SLOTS.set(2);
    drive_window(2, 4096, local, peer, Some(bind), |ctx| {
        drain(ctx.peer, &mut got);
        if second.is_none() {
            second = Some(join_second_connection(ctx));
        }
        let window = |state: &TargetThreadState| {
            (in_flight(state), state.max_cmd_sn(0), state.max_cmd_sn(1))
        };
        if phase == 0 && r2t_count(&got) == 2 {
            ctx.state
                .on_task_management(ctx.ring, 1, &tmf_bhs(1, ITT_A, 2));
            answer = ctx.state.connections[1].as_ref().and_then(|connection| {
                match connection.outgoing.front() {
                    Some(super::Outgoing::TaskManagement { response, .. }) => Some(*response),
                    _ => None,
                }
            });
            windows.push(window(ctx.state));
            phase = 1;
        } else if phase == 1 && ctx.state.command_ref(0).is_none() {
            windows.push(window(ctx.state));
            let ttt = ttt_of(&got, ITT_B).expect("R2T");
            let data = data_out_of(ITT_B, ttt, 0, 0, &[0xBBu8; 512], true);
            ctx.peer.write_all(&data).unwrap();
            phase = 2;
        } else if phase == 2 && !status_pdus(&got).is_empty() {
            windows.push(window(ctx.state));
            return Hook::Close;
        }
        Hook::Continue
    });
    CONNECTION_SLOTS.set(1);
    assert_eq!(answer, Some(TMF_FUNCTION_COMPLETE));
    assert_eq!(
        windows,
        [(Some(2), 1, 1), (Some(1), 2, 2), (Some(0), 3, 3)],
        "in flight, then MaxCmdSN on each Connection"
    );
    assert_eq!(statuses_by_tag(&got), [(ITT_B, 0, 0)]);
    let updates = window_updates(&got);
    assert_eq!(updates.len(), 1, "the window reopened without a status");
    assert_eq!(window_of(&updates[0]), (2, 2));
    let image = std::fs::read(path).expect("image");
    assert_eq!(image[..512], [0u8; 512], "the aborted WRITE wrote nothing");
    assert_eq!(image[2048..2560], [0xBBu8; 512]);
}

/// A WRITE collecting on task 0 and a READ in a Ring operation on task 1,
/// both of one Connection on LUN 1.
fn write_collects_and_read_runs(state: &TargetThreadState) -> bool {
    collecting(state)
        && state
            .tasks
            .get(1)
            .is_some_and(|task| task.inflight.is_some())
}

/// `lun destroy` reaches both: the WRITE drains its sequence and the READ's
/// operation is aborted, and each ends as a command of a gone LU (ADR-0089).
#[test]
fn lun_destroy_ends_two_commands_of_one_connection() {
    let (_dir, bind) = raw_with_pattern(&[0x3Cu8; 4096]);
    let (local, mut peer) = nonblocking_pair();
    peer.write_all(&write10_at(4, 1, 0, ITT_A)).unwrap();
    peer.write_all(&with_itt(read10(1, 1, 1), ITT_B)).unwrap();
    let mut got = Vec::new();
    let mut receiver = None;
    let mut answer = None;
    let mut left = None;
    drive_window(2, 4096, local, peer, Some(bind), |ctx| {
        drain(ctx.peer, &mut got);
        if receiver.is_none()
            && write_collects_and_read_runs(ctx.state)
            && ttt_of(&got, ITT_A).is_some()
        {
            let (reply, waiting) = tokio::sync::oneshot::channel();
            let _ = ctx
                .state
                .close_lun(ctx.ring, riscsi_scsi::LunNumber::new(1), reply);
            receiver = Some(waiting);
            let ttt = ttt_of(&got, ITT_A).expect("R2T");
            let data = data_out_of(ITT_A, ttt, 0, 0, &[0xAAu8; 512], true);
            ctx.peer.write_all(&data).unwrap();
        }
        if answer.is_none()
            && let Some(waiting) = receiver.as_mut()
        {
            answer = waiting.try_recv().ok();
            // The change is reported once the LUN is gone, which is when
            // `lun destroy` answers.
            if answer.is_some() {
                ctx.peer
                    .write_all(&with_itt(test_unit_ready(0, 2), ITT_C))
                    .unwrap();
            }
        }
        if status_pdus(&got).len() == 3 && answer.is_some() {
            left = Some((no_command_left(ctx.state), in_flight(ctx.state)));
            Hook::Close
        } else {
            Hook::Continue
        }
    });
    assert!(matches!(answer, Some(Ok(()))), "{answer:?}");
    assert_eq!(left, Some((true, Some(0))));
    let mut statuses = status_pdus(&got);
    statuses.sort_by_key(|pdu| read_be_u32(&pdu[16..20]));
    let tags: Vec<u32> = statuses
        .iter()
        .map(|pdu| read_be_u32(&pdu[16..20]))
        .collect();
    assert_eq!(tags, [ITT_A, ITT_B, ITT_C]);
    assert_eq!(sense_key_asc(&statuses[0]), (0x05, 0x25), "the WRITE");
    assert_eq!(sense_key_asc(&statuses[1]), (0x05, 0x25), "the READ");
    assert_eq!(
        sense_key_asc(&statuses[2]),
        (0x06, 0x3F),
        "LUN 0 goes on, and hears of the change"
    );
}

/// The READ's operation finished before `lun destroy` reached it, so it
/// reports no abort. The destroy still counts it and answers, and the READ
/// ends as a command of a gone LU, not with the data it read.
#[test]
fn lun_destroy_counts_an_operation_that_completes_unaborted() {
    let mut receiver = None;
    let mut answer = None;
    let mut left = None;
    UNABORTED.set(true);
    let (got, _image) = fence_session(0, &read10(1, 8, 0), |ctx, got| {
        if receiver.is_none() && a_task_runs(ctx.state) {
            let (reply, waiting) = tokio::sync::oneshot::channel();
            let _ = ctx
                .state
                .close_lun(ctx.ring, riscsi_scsi::LunNumber::new(1), reply);
            receiver = Some(waiting);
        }
        if answer.is_none()
            && let Some(waiting) = receiver.as_mut()
        {
            answer = waiting.try_recv().ok();
        }
        if !status_pdus(got).is_empty() && answer.is_some() {
            let tasks_left = ctx.state.tasks.tasks().count();
            left = Some((no_command_left(ctx.state), tasks_left));
            Hook::Close
        } else {
            Hook::Continue
        }
    });
    UNABORTED.set(false);
    assert!(matches!(answer, Some(Ok(()))), "{answer:?}");
    assert_eq!(left, Some((true, 0)));
    let statuses = status_pdus(&got);
    assert_eq!(statuses.len(), 1);
    assert_eq!(sense_key_asc(&statuses[0]), (0x05, 0x25));
    assert!(
        !opcodes(&got).contains(&(PduOpcode::ScsiDataIn as u8)),
        "no Data-In goes out"
    );
}

/// Target shutdown with a WRITE collecting and a READ in a Ring operation on
/// one Connection completes, and leaves no task slot, command or medium
/// buffer behind.
#[test]
fn target_shutdown_ends_two_commands_of_one_connection() {
    let (_dir, bind) = raw_with_pattern(&[0x3Cu8; 4096]);
    let (local, mut peer) = nonblocking_pair();
    peer.write_all(&write10_at(4, 1, 0, ITT_A)).unwrap();
    peer.write_all(&with_itt(read10(1, 1, 1), ITT_B)).unwrap();
    let mut region = None;
    let mut receiver = None;
    let mut answer = None;
    let mut left = None;
    drive_window(2, 4096, local, peer, Some(bind), |ctx| {
        if receiver.is_none() && write_collects_and_read_runs(ctx.state) {
            region = ctx
                .state
                .buffered_ios
                .iter()
                .flatten()
                .next()
                .map(|entry| entry.io.region());
            let (reply, waiting) = tokio::sync::oneshot::channel();
            let _ = ctx.state.begin_shutdown(ctx.ring, reply, false);
            receiver = Some(waiting);
        }
        if answer.is_none()
            && let Some(waiting) = receiver.as_mut()
        {
            answer = waiting.try_recv().ok();
        }
        if answer.is_some() {
            let tasks = ctx.state.tasks.tasks().count();
            let unregistered = region.map(|region| ctx.ring.free_buffers(region).is_err());
            left = Some((tasks, no_command_left(ctx.state), unregistered));
            Hook::Close
        } else {
            Hook::Continue
        }
    });
    assert!(matches!(answer, Some(Ok(()))), "{answer:?}");
    assert_eq!(left, Some((0, true, Some(true))));
}

/// ABORT TASK of a collecting WRITE while a READ's Data-In is on the socket
/// leaves the run whole, and its response follows the run.
#[test]
fn abort_task_during_another_tasks_data_in_waits_behind_the_run() {
    let image: Vec<u8> = (0..4096u32).map(|at| (at * 5 % 251) as u8).collect();
    let (_dir, bind) = raw_with_pattern(&image);
    let (local, mut peer) = nonblocking_pair();
    peer.write_all(&write10_at(6, 1, 0, ITT_B)).unwrap();
    peer.write_all(&with_itt(read10(1, 4, 1), ITT_A)).unwrap();
    let mut got = Vec::new();
    let mut taken = false;
    drive_window(2, 512, local, peer, Some(bind), |ctx| {
        drain(ctx.peer, &mut got);
        if !taken && mid_pdu(ctx.state) {
            ctx.state
                .on_task_management(ctx.ring, 0, &tmf_bhs(1, ITT_B, 2));
            taken = true;
        }
        if tmf_response(&got).is_some() {
            Hook::Close
        } else {
            Hook::Continue
        }
    });
    assert!(taken, "the function came mid-run");
    let pdus = whole_pdus(&got);
    let data_in = PduOpcode::ScsiDataIn as u8;
    assert_eq!(
        opcodes_of(&pdus),
        [
            PduOpcode::ReadyToTransfer as u8,
            data_in,
            data_in,
            data_in,
            data_in,
            PduOpcode::ScsiTaskManagementResponse as u8
        ]
    );
    assert_eq!(data_in_payload(&got), image[..2048]);
    assert_eq!(statuses_by_tag(&got), [(ITT_A, 0, 0)]);
    assert_eq!(tmf_response(&got), Some(TMF_FUNCTION_COMPLETE));
}

/// A Logout answered at once, here for connection recovery, still waits for
/// the send run on the socket, and the Connection goes on.
#[test]
fn a_logout_answered_at_once_waits_for_the_run_on_the_socket() {
    let image: Vec<u8> = (0..4096u32).map(|at| (at * 3 % 251) as u8).collect();
    let (_dir, bind) = raw_with_pattern(&image);
    let (local, mut peer) = nonblocking_pair();
    peer.write_all(&read10(1, 8, 0)).unwrap();
    let mut got = Vec::new();
    let mut taken = false;
    drive_window(1, 1024, local, peer, Some(bind), |ctx| {
        drain(ctx.peer, &mut got);
        if !taken && mid_pdu(ctx.state) {
            ctx.state.on_logout(ctx.ring, 0, &logout_bhs(2, 1, 1));
            taken = true;
        }
        if logout_response(&got).is_some() {
            Hook::Close
        } else {
            Hook::Continue
        }
    });
    assert!(taken, "the Logout came mid-run");
    let pdus = whole_pdus(&got);
    let data_in = PduOpcode::ScsiDataIn as u8;
    assert_eq!(
        opcodes_of(&pdus),
        [
            data_in,
            data_in,
            data_in,
            data_in,
            PduOpcode::LogoutResponse as u8
        ]
    );
    assert_eq!(data_in_payload(&got), image);
    assert_eq!(logout_response(&got), Some((2, 1)), "recovery refused");
}

const ATTR_ORDERED: u8 = 2;
const ATTR_HEAD_OF_QUEUE: u8 = 3;
const ATTR_ACA: u8 = 4;

fn with_attribute(mut bhs: [u8; BHS_LENGTH], attribute: u8) -> [u8; BHS_LENGTH] {
    bhs[1] = (bhs[1] & !0x07) | attribute;
    bhs
}

/// An older task on LUN 1 with no command behind it, of the Session
/// `address` names, or of another Session.
fn older_task(
    address: Option<ConnectionAddress>,
    attribute: Attribute,
    reach: Option<(Access, ReachStage)>,
) -> ScsiTask {
    let other = ConnectionAddress {
        tsih: 0x7777,
        cid: 0,
    };
    let mut task = ScsiTask::new(
        riscsi_scsi::LunNumber::new(1),
        address.or(Some(other)),
        0x99,
    );
    task.attribute = attribute;
    task.reach = reach
        .and_then(|(access, stage)| Reach::new(0, 2, access).map(|reach| Reach { stage, ..reach }));
    task
}

/// What became of the commands sent behind an older task.
struct Behind {
    /// A command was held at some point.
    waited: bool,
    /// The statuses that had gone out while one was held.
    early: Vec<Vec<u8>>,
    got: Vec<u8>,
    image: Vec<u8>,
}

/// Answer a TEST UNIT READY, plant the task `older` builds from the
/// Session's address, and send `commands`. Once a command is held, `held`
/// may send more, and then the older task ends. Runs until every command has
/// its status.
fn behind_older(
    older: impl FnOnce(Option<ConnectionAddress>) -> ScsiTask,
    commands: &[[u8; BHS_LENGTH]],
    mut held: impl FnMut(&mut HookCtx<'_, UnixStream>, &[u8]),
) -> Behind {
    let (_dir, bind, path) = blank_disk();
    let (local, mut peer) = nonblocking_pair();
    peer.write_all(&test_unit_ready(1, 0)).unwrap();
    let mut got = Vec::new();
    let mut older = Some(older);
    let mut planted = false;
    let mut waited = false;
    let mut early = Vec::new();
    drive_window(4, 4096, local, peer, Some(bind), |ctx| {
        drain(ctx.peer, &mut got);
        let statuses = status_pdus(&got);
        if statuses.len() == 1
            && let Some(older) = older.take()
        {
            let address = ctx.state.address(0);
            push_task(ctx.state, Some(older(address)));
            planted = true;
            for command in commands {
                ctx.peer.write_all(command).unwrap();
            }
        }
        if planted && ctx.state.commands_waiting > 0 {
            waited = true;
            early = statuses[1..].to_vec();
            held(ctx, &got);
            pop_task(ctx.state);
            planted = false;
            ctx.state.kick_ready();
        }
        if statuses.len() == commands.len() + 1 {
            if planted {
                pop_task(ctx.state);
                planted = false;
            }
            Hook::Close
        } else {
            Hook::Continue
        }
    });
    Behind {
        waited,
        early,
        got,
        image: std::fs::read(path).expect("image"),
    }
}

fn nothing_more(_ctx: &mut HookCtx<'_, UnixStream>, _got: &[u8]) {}

/// Whether a TEST UNIT READY with `attribute` waited behind a task with
/// `older`, of another Session, and the status it got.
fn tur_behind(older: Attribute, attribute: u8) -> (bool, Vec<u8>) {
    let command = with_attribute(test_unit_ready(1, 1), attribute);
    let behind = behind_older(|_| older_task(None, older, None), &[command], nothing_more);
    (behind.waited, status_pdus(&behind.got).remove(1))
}

/// SAM-3 8.6.3: the Task Set is the LU's, so the older task of another
/// Session counts.
#[test]
fn an_ordered_command_waits_for_every_older_task_on_the_lu() {
    for older in [
        Attribute::Simple,
        Attribute::Ordered,
        Attribute::HeadOfQueue,
    ] {
        let (waited, status) = tur_behind(older, ATTR_ORDERED);
        assert!(waited, "behind {older:?}");
        assert_eq!(status[3], 0);
    }
}

/// SAM-3 8.6.2. An untagged command is a SIMPLE one.
#[test]
fn a_simple_command_waits_for_an_older_ordered_or_head_of_queue_task() {
    for attribute in [0, 1] {
        let (waited, status) = tur_behind(Attribute::Simple, attribute);
        assert!(!waited, "ATTR {attribute} behind a SIMPLE task");
        assert_eq!(status[3], 0);
        for older in [Attribute::Ordered, Attribute::HeadOfQueue] {
            let (waited, status) = tur_behind(older, attribute);
            assert!(waited, "ATTR {attribute} behind {older:?}");
            assert_eq!(status[3], 0);
        }
    }
}

/// SAM-3 8.6.4.
#[test]
fn a_head_of_queue_command_waits_for_no_older_task() {
    for older in [
        Attribute::Simple,
        Attribute::Ordered,
        Attribute::HeadOfQueue,
    ] {
        let (waited, status) = tur_behind(older, ATTR_HEAD_OF_QUEUE);
        assert!(!waited, "behind {older:?}");
        assert_eq!(status[3], 0);
    }
}

/// SAM-3 5.9.5. The command enters no Task Set, so it waits for nothing.
#[test]
fn a_task_attribute_that_is_not_valid_ends_the_command_at_once() {
    for attribute in [ATTR_ACA, 5, 6, 7] {
        let (waited, status) = tur_behind(Attribute::Ordered, attribute);
        assert!(!waited, "ATTR {attribute}");
        assert_eq!(sense_key_asc(&status), (0x05, 0x49), "ATTR {attribute}");
    }
}

/// A command on a LUN that does not exist enters no Task Set either.
#[test]
fn an_ordered_command_on_a_missing_lun_waits_for_nothing() {
    let command = with_attribute(test_unit_ready(9, 1), ATTR_ORDERED);
    let older = |_| {
        let mut task = older_task(None, Attribute::Simple, None);
        // Where `presence_of` puts a LUN it cannot find.
        task.lun = riscsi_scsi::LunNumber::new(0);
        task
    };
    let behind = behind_older(older, &[command], nothing_more);
    assert!(!behind.waited);
    assert_eq!(sense_key_asc(&status_pdus(&behind.got)[1]), (0x05, 0x25));
}

/// Restricted reordering. The READ returns what the older WRITE of its
/// Session put there, and the WRITE still collected while the READ waited.
#[test]
fn a_read_waits_for_an_older_overlapping_write_of_its_session() {
    let (_dir, bind) = raw_with_pattern(&[0x3Cu8; 4096]);
    let (local, mut peer) = nonblocking_pair();
    peer.write_all(&write10_at(0, 1, 0, ITT_A)).unwrap();
    peer.write_all(&with_itt(read10(1, 1, 1), ITT_B)).unwrap();
    let mut got = Vec::new();
    let mut waited = false;
    drive_window(2, 4096, local, peer, Some(bind), |ctx| {
        drain(ctx.peer, &mut got);
        if !waited
            && ctx.state.commands_waiting == 1
            && let Some(ttt) = ttt_of(&got, ITT_A)
        {
            waited = true;
            assert!(status_pdus(&got).is_empty(), "the READ has not run");
            let data = data_out_of(ITT_A, ttt, 0, 0, &[0x5Au8; 512], true);
            ctx.peer.write_all(&data).unwrap();
        }
        if status_pdus(&got).len() == 2 {
            Hook::Close
        } else {
            Hook::Continue
        }
    });
    assert!(waited, "the READ waited for the WRITE");
    assert_eq!(statuses_by_tag(&got), [(ITT_A, 0, 0), (ITT_B, 1, 0)]);
    assert_eq!(data_in_payload(&got), vec![0x5Au8; 512]);
}

/// The second WRITE has its Data-Out first, and still lands second.
#[test]
fn two_overlapping_writes_of_a_session_land_in_the_order_they_came() {
    let (_dir, bind, path) = blank_disk();
    let (local, mut peer) = nonblocking_pair();
    peer.write_all(&write10_at(0, 1, 0, ITT_A)).unwrap();
    peer.write_all(&write10_at(0, 1, 1, ITT_B)).unwrap();
    let mut got = Vec::new();
    let mut second_sent = false;
    let mut waited = false;
    drive_window(2, 4096, local, peer, Some(bind), |ctx| {
        drain(ctx.peer, &mut got);
        if let (Some(first), Some(second)) = (ttt_of(&got, ITT_A), ttt_of(&got, ITT_B)) {
            if !second_sent {
                // Both have their R2T, whatever the second waits for.
                let data = data_out_of(ITT_B, second, 0, 0, &[0xBBu8; 512], true);
                ctx.peer.write_all(&data).unwrap();
                second_sent = true;
            }
            if !waited && ctx.state.commands_waiting == 1 {
                waited = true;
                assert!(status_pdus(&got).is_empty(), "the second has not run");
                let data = data_out_of(ITT_A, first, 0, 0, &[0xAAu8; 512], true);
                ctx.peer.write_all(&data).unwrap();
            }
        }
        if status_pdus(&got).len() == 2 {
            Hook::Close
        } else {
            Hook::Continue
        }
    });
    assert!(waited, "the second WRITE waited with its data collected");
    assert_eq!(statuses_by_tag(&got), [(ITT_A, 0, 0), (ITT_B, 1, 0)]);
    let image = std::fs::read(path).expect("image");
    assert_eq!(image[..512], [0xBBu8; 512]);
}

/// A WRITE that waits for an older READ of its Session still gets its R2T
/// and collects, and only its medium work waits.
#[test]
fn a_write_behind_an_older_read_collects_and_then_waits() {
    let older = |address| {
        older_task(
            address,
            Attribute::Simple,
            Some((Access::Read, ReachStage::Running)),
        )
    };
    let (_dir, bind, path) = blank_disk();
    let (local, mut peer) = nonblocking_pair();
    peer.write_all(&write10_at(0, 1, 0, ITT_A)).unwrap();
    let mut got = Vec::new();
    let mut older = Some(older);
    let mut sent = false;
    let mut waited = false;
    drive_window(2, 4096, local, peer, Some(bind), |ctx| {
        drain(ctx.peer, &mut got);
        if let Some(older) = older.take() {
            let address = ctx.state.address(0);
            push_task(ctx.state, Some(older(address)));
        }
        if !sent && let Some(ttt) = ttt_of(&got, ITT_A) {
            assert_eq!(ctx.state.commands_waiting, 0);
            let data = data_out_of(ITT_A, ttt, 0, 0, &[0x5Au8; 512], true);
            ctx.peer.write_all(&data).unwrap();
            sent = true;
        }
        if sent && !waited && ctx.state.commands_waiting == 1 {
            waited = true;
            assert!(status_pdus(&got).is_empty());
            pop_task(ctx.state);
            ctx.state.kick_ready();
        }
        if status_pdus(&got).len() == 1 {
            Hook::Close
        } else {
            Hook::Continue
        }
    });
    assert!(waited, "the WRITE waited with its data collected");
    assert_eq!(status_pdus(&got)[0][3], 0);
    assert_eq!(std::fs::read(path).expect("image")[..512], [0x5Au8; 512]);
}

/// Whether `command` waited behind an older task with `reach`, of its own
/// Session or of another.
fn waits_behind_reach(
    command: [u8; BHS_LENGTH],
    same_session: bool,
    reach: (Access, ReachStage),
) -> bool {
    let older = |address: Option<ConnectionAddress>| {
        older_task(
            address.filter(|_| same_session),
            Attribute::Simple,
            Some(reach),
        )
    };
    let behind = behind_older(older, &[command], nothing_more);
    assert_eq!(status_pdus(&behind.got)[1][3], 0);
    behind.waited
}

/// Restricted reordering is for one Session, and an Uninterrupted sequence
/// holds off every Session once its Data-Out is in (ADR-0071).
#[test]
fn a_read_waits_for_a_write_of_its_session_and_for_a_sequence_of_any() {
    use ReachStage::{Claimed, Collected, Running};
    let read = read10(1, 1, 1);
    assert!(waits_behind_reach(read, true, (Access::Write, Claimed)));
    assert!(waits_behind_reach(read, true, (Access::Unknown, Claimed)));
    assert!(waits_behind_reach(read, true, (Access::Sequence, Claimed)));
    assert!(!waits_behind_reach(read, true, (Access::Read, Running)));
    assert!(!waits_behind_reach(read, true, (Access::Flush, Running)));
    assert!(!waits_behind_reach(read, false, (Access::Write, Running)));
    assert!(!waits_behind_reach(
        read,
        false,
        (Access::Sequence, Claimed)
    ));
    assert!(waits_behind_reach(
        read,
        false,
        (Access::Sequence, Collected)
    ));
    assert!(waits_behind_reach(read, false, (Access::Sequence, Running)));
}

#[test]
fn a_head_of_queue_read_passes_a_write_of_its_session_and_not_a_sequence() {
    use ReachStage::{Claimed, Running};
    let read = with_attribute(read10(1, 1, 1), ATTR_HEAD_OF_QUEUE);
    assert!(!waits_behind_reach(read, true, (Access::Write, Claimed)));
    assert!(waits_behind_reach(read, true, (Access::Sequence, Claimed)));
    assert!(waits_behind_reach(read, false, (Access::Sequence, Running)));
}

/// What the older writes of its Session wrote is what it puts on the medium.
#[test]
fn synchronize_cache_waits_for_an_older_write_of_its_session() {
    use ReachStage::{Claimed, Running};
    let flush = command_bhs(0x35, 0x80, 0, 1, 1);
    assert!(waits_behind_reach(flush, true, (Access::Write, Claimed)));
    assert!(waits_behind_reach(flush, true, (Access::Sequence, Claimed)));
    assert!(waits_behind_reach(flush, true, (Access::Unknown, Claimed)));
    assert!(!waits_behind_reach(flush, true, (Access::Read, Running)));
    assert!(!waits_behind_reach(flush, false, (Access::Write, Running)));
    assert!(!waits_behind_reach(
        flush,
        false,
        (Access::Sequence, Running)
    ));
}

/// An UNMAP parameter list of one descriptor.
fn unmap_list(lba: u64, blocks: u32) -> Vec<u8> {
    let mut list = vec![0u8; 24];
    list[0..2].copy_from_slice(&22u16.to_be_bytes());
    list[2..4].copy_from_slice(&16u16.to_be_bytes());
    list[8..16].copy_from_slice(&lba.to_be_bytes());
    list[16..20].copy_from_slice(&blocks.to_be_bytes());
    list
}

fn unmap_bhs(cmd_sn: u32, itt: u32) -> [u8; BHS_LENGTH] {
    let mut unmap = with_itt(command_bhs(0x42, 0xA0, 24, cmd_sn, 1), itt);
    unmap[39..41].copy_from_slice(&24u16.to_be_bytes());
    unmap
}

/// Until its parameter list is in, an UNMAP may write any LBA, so a newer
/// command of its Session waits. The list names other LBAs, and it goes on.
#[test]
fn a_read_waits_while_an_older_unmap_of_its_session_has_no_list() {
    let (_dir, bind) = raw_with_pattern(&[0xA5u8; 4096]);
    let (local, mut peer) = nonblocking_pair();
    peer.write_all(&unmap_bhs(0, ITT_A)).unwrap();
    peer.write_all(&with_itt(read10(1, 1, 1), ITT_B)).unwrap();
    let mut got = Vec::new();
    let mut waited = false;
    drive_window(2, 4096, local, peer, Some(bind), |ctx| {
        drain(ctx.peer, &mut got);
        if !waited
            && ctx.state.commands_waiting == 1
            && let Some(ttt) = ttt_of(&got, ITT_A)
        {
            waited = true;
            assert!(status_pdus(&got).is_empty(), "the READ has not run");
            let data = data_out_of(ITT_A, ttt, 0, 0, &unmap_list(4, 2), true);
            ctx.peer.write_all(&data).unwrap();
        }
        if status_pdus(&got).len() == 2 {
            Hook::Close
        } else {
            Hook::Continue
        }
    });
    assert!(waited, "the READ waited for the list");
    let mut statuses = statuses_by_tag(&got);
    statuses.sort_unstable();
    assert_eq!(statuses.iter().map(|status| status.2).max(), Some(0));
    assert_eq!(data_in_payload(&got), vec![0xA5u8; 512]);
}

/// Whether an UNMAP of `blocks` from `lba` waited, once its list was in,
/// for an older READ of LBAs 0 and 1 by its Session.
fn unmap_behind_a_read(lba: u64, blocks: u32) -> bool {
    let (_dir, bind) = raw_with_pattern(&[0xA5u8; 4096]);
    let (local, mut peer) = nonblocking_pair();
    peer.write_all(&unmap_bhs(0, ITT_A)).unwrap();
    let mut got = Vec::new();
    let mut planted = false;
    let mut sent = false;
    let mut waited = false;
    drive_window(2, 4096, local, peer, Some(bind), |ctx| {
        drain(ctx.peer, &mut got);
        if !planted {
            let address = ctx.state.address(0);
            let reach = Some((Access::Read, ReachStage::Running));
            push_task(
                ctx.state,
                Some(older_task(address, Attribute::Simple, reach)),
            );
            planted = true;
        }
        if !sent && let Some(ttt) = ttt_of(&got, ITT_A) {
            assert_eq!(ctx.state.commands_waiting, 0, "its LBAs are not known");
            let data = data_out_of(ITT_A, ttt, 0, 0, &unmap_list(lba, blocks), true);
            ctx.peer.write_all(&data).unwrap();
            sent = true;
        }
        if sent && !waited && ctx.state.commands_waiting == 1 {
            waited = true;
            assert!(status_pdus(&got).is_empty());
            pop_task(ctx.state);
            ctx.state.kick_ready();
        }
        if status_pdus(&got).len() == 1 {
            if !waited {
                pop_task(ctx.state);
            }
            Hook::Close
        } else {
            Hook::Continue
        }
    });
    assert_eq!(status_pdus(&got)[0][3], 0);
    waited
}

#[test]
fn an_unmap_waits_for_an_older_read_of_the_lbas_its_list_names() {
    assert!(unmap_behind_a_read(0, 8));
    assert!(unmap_behind_a_read(1, 1));
    assert!(!unmap_behind_a_read(2, 6));
    assert!(
        !unmap_behind_a_read(0, 0),
        "a list of no blocks claims nothing"
    );
}

/// One SCSI Response: its Initiator Task Tag, its status, and the sense key
/// and additional sense code of a CHECK CONDITION.
type TaggedStatus = (u32, u8, Option<(u8, u8)>);

/// The statuses of a SIMPLE TEST UNIT READY that arrives under a unit
/// attention and is held behind an ORDERED task, and of `other`, sent while
/// it is held. A last TEST UNIT READY follows both.
fn held_under_a_change(other: Option<[u8; BHS_LENGTH]>) -> Vec<TaggedStatus> {
    let (_dir, bind, _path) = blank_disk();
    let (local, mut peer) = nonblocking_pair();
    peer.write_all(&test_unit_ready(1, 0)).unwrap();
    let mut got = Vec::new();
    let mut step = 0;
    let (expected, last_cmd_sn) = if other.is_some() { (4, 3) } else { (3, 2) };
    drive_window(4, 4096, local, peer, Some(bind), |ctx| {
        drain(ctx.peer, &mut got);
        let statuses = status_pdus(&got).len();
        if step == 0 && statuses == 1 {
            ctx.state
                .add_lun(ctx.ring, riscsi_scsi::LunNumber::new(ADDED), None, false)
                .expect("add lun");
            push_task(ctx.state, Some(older_task(None, Attribute::Ordered, None)));
            ctx.peer
                .write_all(&with_itt(test_unit_ready(1, 1), ITT_A))
                .unwrap();
            step = 1;
        }
        if step == 1 && ctx.state.commands_waiting == 1 {
            if let Some(other) = other {
                ctx.peer.write_all(&with_itt(other, ITT_B)).unwrap();
            }
            step = 2;
        }
        if step == 2 && statuses == expected - 2 {
            pop_task(ctx.state);
            ctx.state.kick_ready();
            step = 3;
        }
        if step == 3 && statuses == expected - 1 {
            ctx.peer
                .write_all(&with_itt(test_unit_ready(1, last_cmd_sn), ITT_C))
                .unwrap();
            step = 4;
        }
        if statuses == expected {
            Hook::Close
        } else {
            Hook::Continue
        }
    });
    status_pdus(&got)[1..]
        .iter()
        .map(|pdu| {
            let sense = (pdu[3] != 0).then(|| sense_key_asc(pdu));
            (read_be_u32(&pdu[16..20]), pdu[3], sense)
        })
        .collect()
}

/// The condition was there when the command arrived, so the command reports
/// it when its wait ends (SAM-3 5.9.7).
#[test]
fn a_held_command_reports_the_unit_attention_it_arrived_under() {
    assert_eq!(
        held_under_a_change(None),
        [
            (ITT_A, STATUS_CHECK_CONDITION, Some(UNIT_ATTENTION_3F)),
            (ITT_C, 0, None)
        ]
    );
}

/// A HEAD OF QUEUE command passes the held one and reports the condition,
/// which then goes to no other command.
#[test]
fn a_held_command_does_not_repeat_a_unit_attention_another_reported() {
    let passing = with_attribute(test_unit_ready(1, 2), ATTR_HEAD_OF_QUEUE);
    assert_eq!(
        held_under_a_change(Some(passing)),
        [
            (ITT_B, STATUS_CHECK_CONDITION, Some(UNIT_ATTENTION_3F)),
            (ITT_A, 0, None),
            (ITT_C, 0, None)
        ]
    );
}

/// An ORDERED command behind a format waits for it, and the format waits
/// for older tasks only, so the two do not wait for each other.
#[test]
fn a_format_does_not_wait_for_the_ordered_command_behind_it() {
    let (_dir, bind, _path) = blank_disk();
    let (local, mut peer) = nonblocking_pair();
    peer.write_all(&with_itt(format_bhs(0), ITT_A)).unwrap();
    let mut got = Vec::new();
    let mut step = 0;
    drive_window(2, 4096, local, peer, Some(bind), |ctx| {
        drain(ctx.peer, &mut got);
        if step == 0 {
            push_task(ctx.state, Some(older_task(None, Attribute::Simple, None)));
            step = 1;
        }
        if step == 1 && ctx.state.formats_draining == 1 {
            let ordered = with_attribute(test_unit_ready(1, 1), ATTR_ORDERED);
            ctx.peer.write_all(&with_itt(ordered, ITT_B)).unwrap();
            step = 2;
        }
        if step == 2 && ctx.state.commands_waiting == 1 {
            assert_eq!(ctx.state.formats_draining, 1, "both wait");
            pop_task(ctx.state);
            ctx.state.kick_ready();
            step = 3;
        }
        if status_pdus(&got).len() == 2 {
            Hook::Close
        } else {
            Hook::Continue
        }
    });
    assert_eq!(
        step, 3,
        "the ORDERED command waited behind the waiting format"
    );
    assert_eq!(statuses_by_tag(&got), [(ITT_A, 0, 0), (ITT_B, 1, 0)]);
}

/// A held command is planned when its wait ends, on the LU as the commands
/// ahead of it left it: here a stop that was held with it.
#[test]
fn a_held_command_sees_the_lu_as_the_commands_ahead_of_it_left_it() {
    let stop = with_itt(start_stop_bhs(0, 0, 1), ITT_A);
    let read = with_itt(read10(1, 1, 2), ITT_B);
    let behind = behind_older(
        |_| older_task(None, Attribute::Ordered, None),
        &[stop, read],
        nothing_more,
    );
    assert!(behind.waited);
    assert!(
        behind.early.is_empty(),
        "neither ran ahead of the older task"
    );
    let statuses = status_pdus(&behind.got);
    let by_tag = |itt: u32| {
        statuses
            .iter()
            .find(|pdu| read_be_u32(&pdu[16..20]) == itt)
            .expect("status")
    };
    assert_eq!(by_tag(ITT_A)[3], 0, "the stop");
    assert_eq!(sense_key_asc(by_tag(ITT_B)), (0x02, 0x04), "the READ");
    assert_eq!(behind.image, vec![0u8; 4096]);
}

/// A unit attention goes to one command. The first status that reports it
/// waits for the socket, so it has cleared nothing when the next command
/// arrives, and that command still runs.
#[test]
fn a_unit_attention_whose_status_is_queued_goes_to_no_second_command() {
    let image: Vec<u8> = (0..4096u32).map(|at| (at * 7 % 251) as u8).collect();
    let (_dir, bind) = raw_with_pattern(&image);
    let (local, mut peer) = nonblocking_pair();
    peer.write_all(&with_itt(read10(1, 4, 0), ITT_A)).unwrap();
    let mut got = Vec::new();
    let mut queued = None;
    drive_window(3, 512, local, peer, Some(bind), |ctx| {
        drain(ctx.peer, &mut got);
        if queued.is_none() && mid_pdu(ctx.state) {
            ctx.state
                .raise_on_every_itl(UnitAttention::ReportedLunsDataHasChanged);
            for (cmd_sn, itt) in [(1, ITT_B), (2, ITT_C)] {
                let command = with_itt(test_unit_ready(1, cmd_sn), itt);
                ctx.state.on_scsi_command(ctx.ring, 0, command);
            }
            queued = Some(queued_statuses(ctx.state));
        }
        if status_pdus(&got).len() == 3 {
            Hook::Close
        } else {
            Hook::Continue
        }
    });
    assert_eq!(
        queued,
        Some(vec![ITT_B, ITT_C]),
        "both waited for the socket"
    );
    let statuses = status_pdus(&got);
    assert_eq!(read_be_u32(&statuses[1][16..20]), ITT_B);
    assert_eq!(sense_key_asc(&statuses[1]), UNIT_ATTENTION_3F);
    assert_eq!(statuses_by_tag(&got)[2], (ITT_C, 2, 0));
    assert_eq!(data_in_payload(&got), image[..2048]);
}

/// A Session on a blank LUN 1 whose Command window holds `window` commands.
/// It starts with `first` and is steered by `step`. Returns what the Target
/// sent.
fn order_session(
    window: u32,
    first: &[u8],
    mut step: impl FnMut(&mut HookCtx<'_, UnixStream>, &[u8]) -> Hook,
) -> Vec<u8> {
    let (_dir, bind, _path) = blank_disk();
    let (local, mut peer) = nonblocking_pair();
    peer.write_all(first).unwrap();
    let mut got = Vec::new();
    drive_window(window, 4096, local, peer, Some(bind), |ctx| {
        drain(ctx.peer, &mut got);
        step(ctx, &got)
    });
    got
}

/// TEST UNIT READY on LUN 1 with the tag `itt`. Its status is queued when it
/// is admitted, so statuses come in the order commands ran.
fn ready_check(cmd_sn: u32, itt: u32) -> [u8; BHS_LENGTH] {
    with_itt(test_unit_ready(1, cmd_sn), itt)
}

/// The tag of each status in `buf`, in socket order.
fn status_tags(buf: &[u8]) -> Vec<u32> {
    statuses_by_tag(buf).iter().map(|status| status.0).collect()
}

/// An immediate ABORT TASK of the task `referenced`, sent with `cmd_sn` for a
/// command that took `ref_cmd_sn`.
fn abort_task_of(referenced: u32, ref_cmd_sn: u32, cmd_sn: u32) -> [u8; BHS_LENGTH] {
    let mut bhs = tmf_bhs(1, referenced, cmd_sn);
    write_u32_be(&mut bhs[32..36], ref_cmd_sn);
    bhs
}

/// RFC 7143 4.2.2.1: commands are delivered for execution in CmdSN order. The
/// ones that came ahead of a CmdSN gap wait for it to fill.
#[test]
fn commands_ahead_of_a_cmd_sn_gap_wait_for_it_to_fill() {
    let mut first = ready_check(2, ITT_C).to_vec();
    first.extend_from_slice(&ready_check(1, ITT_B));
    let mut held = None;
    let got = order_session(4, &first, |ctx, got| {
        if held.is_none() && ctx.state.held_ahead(0) == 2 {
            held = Some((status_pdus(got).len(), ctx.state.exp_cmd_sn(0)));
            ctx.peer.write_all(&ready_check(0, ITT_A)).unwrap();
        }
        if status_pdus(got).len() == 3 {
            assert_eq!(ctx.state.held_ahead(0), 0);
            Hook::Close
        } else {
            Hook::Continue
        }
    });
    assert_eq!(held, Some((0, 0)), "nothing ran, and ExpCmdSN stayed");
    assert_eq!(status_tags(&got), [ITT_A, ITT_B, ITT_C]);
    let last = status_pdus(&got).pop().expect("a status");
    assert_eq!(window_of(&last).0, 3);
}

/// A CmdSN that has come ahead of the gap is not taken twice, and one past
/// MaxCmdSN is not held (RFC 7143 4.2.2.1).
#[test]
fn a_duplicate_ahead_of_the_gap_and_a_command_past_the_window_are_ignored() {
    let mut first = ready_check(1, ITT_B).to_vec();
    first.extend_from_slice(&ready_check(1, ITT_C));
    first.extend_from_slice(&ready_check(2, 0x99));
    first.extend_from_slice(&ready_check(0, ITT_A));
    let mut next_sent = false;
    let mut closed = false;
    let got = order_session(2, &first, |ctx, got| {
        if !next_sent && status_pdus(got).len() == 2 {
            assert_eq!(ctx.state.held_ahead(0), 0, "CmdSN 2 was not held");
            ctx.peer.write_all(&ready_check(2, 0x55)).unwrap();
            next_sent = true;
        }
        closed = closed || closing(ctx.state);
        if status_pdus(got).len() == 3 {
            Hook::Close
        } else {
            Hook::Continue
        }
    });
    assert!(!closed, "the Connection survived");
    assert_eq!(status_tags(&got), [ITT_A, ITT_B, 0x55]);
}

/// A NOP-Out that is not immediate takes a CmdSN, so it waits for the gap
/// like a command, and its ping data waits with it.
#[test]
fn a_nop_out_ahead_of_the_gap_is_answered_in_its_turn() {
    let mut ping = nop_out_with_data(0x3333_4444, b"ping");
    ping[0] &= !0x40;
    write_u32_be(&mut ping[24..28], 1);
    let mut held = None;
    let got = order_session(2, &ping, |ctx, got| {
        if held.is_none() && ctx.state.held_ahead(0) == 1 {
            held = Some(got.len());
            ctx.peer.write_all(&ready_check(0, ITT_A)).unwrap();
        }
        let seen = opcodes(got);
        if seen.contains(&(PduOpcode::NopIn as u8)) && !status_pdus(got).is_empty() {
            Hook::Close
        } else {
            Hook::Continue
        }
    });
    assert_eq!(held, Some(0), "nothing answered it ahead of the gap");
    assert_eq!(
        opcodes(&got),
        [PduOpcode::ScsiResponse as u8, PduOpcode::NopIn as u8]
    );
    let pong = last_pdu(&got, PduOpcode::NopIn as u8);
    assert_eq!(read_be_u32(&pong[16..20]), 0x3333_4444);
    assert_eq!(&pong[BHS_LENGTH..BHS_LENGTH + 4], b"ping");
    assert_eq!(window_of(&pong).0, 2, "both took a CmdSN");
}

/// The tags of the statuses in the Transmit queue of the Connection at
/// `index`, oldest first.
fn queued_statuses_of(state: &TargetThreadState, index: usize) -> Vec<u32> {
    state.connections[index]
        .as_ref()
        .map(|connection| {
            connection
                .outgoing
                .iter()
                .filter_map(|outgoing| match outgoing {
                    super::Outgoing::Status { admitted, .. } => Some(admitted.itt),
                    _ => None,
                })
                .collect()
        })
        .unwrap_or_default()
}

fn kicked(state: &TargetThreadState, index: usize) -> bool {
    state.connections[index]
        .as_ref()
        .is_some_and(|connection| connection.kicked)
}

/// Two Connections of a Session deliver in any order: the command that came
/// first on one waits for the CmdSN that comes later on the other, and runs
/// in its own Connection's turn.
#[test]
fn a_command_waits_for_the_cmd_sn_gap_another_connection_fills() {
    let mut second = None;
    let mut phase = 0;
    let mut waited = None;
    let mut ran = None;
    CONNECTION_SLOTS.set(2);
    let got = order_session(2, &[], |ctx, got| {
        if second.is_none() {
            second = Some(join_second_connection(ctx));
        }
        if phase == 0 {
            ctx.state
                .take_numbered(ctx.ring, 1, ready_check(1, ITT_B), Vec::new());
            waited = Some((
                ctx.state.held_ahead(1),
                queued_statuses_of(ctx.state, 1),
                kicked(ctx.state, 1),
            ));
            ctx.peer.write_all(&ready_check(0, ITT_A)).unwrap();
            phase = 1;
        } else if phase == 1 && !status_pdus(got).is_empty() {
            let woken = kicked(ctx.state, 1);
            let before = queued_statuses_of(ctx.state, 1);
            ctx.state.on_kick(ctx.ring, 1);
            ran = Some((
                woken,
                before,
                queued_statuses_of(ctx.state, 1),
                ctx.state.held_ahead(1),
                ctx.state.exp_cmd_sn(0),
            ));
            return Hook::Close;
        }
        Hook::Continue
    });
    CONNECTION_SLOTS.set(1);
    assert_eq!(waited, Some((1, Vec::new(), false)));
    assert_eq!(
        ran,
        Some((true, Vec::new(), vec![ITT_B], 0, 2)),
        "it ran in its own turn, once the gap was filled"
    );
    assert_eq!(status_tags(&got), [ITT_A]);
}

/// RFC 7143 11.6.1 b: ABORT TASK for a command the Target never received
/// counts its CmdSN as received. The commands behind the gap run, and the
/// command is ignored if it comes after all.
#[test]
fn abort_task_closes_the_gap_of_a_command_that_never_came() {
    let mut phase = 0;
    let mut closed = false;
    let got = order_session(4, &ready_check(1, ITT_B), |ctx, got| {
        if phase == 0 && ctx.state.held_ahead(0) == 1 {
            ctx.peer.write_all(&abort_task_of(ITT_A, 0, 2)).unwrap();
            phase = 1;
        } else if phase == 1 && tmf_response(got).is_some() && !status_pdus(got).is_empty() {
            ctx.peer.write_all(&ready_check(0, ITT_A)).unwrap();
            ctx.peer.write_all(&ready_check(2, ITT_C)).unwrap();
            phase = 2;
        }
        closed = closed || closing(ctx.state);
        if status_pdus(got).len() == 2 {
            Hook::Close
        } else {
            Hook::Continue
        }
    });
    assert!(!closed, "the Connection survived");
    assert_eq!(tmf_response(&got), Some(TMF_FUNCTION_COMPLETE));
    assert_eq!(status_tags(&got), [ITT_B, ITT_C], "CmdSN 0 never ran");
}

/// ABORT TASK reaches a command that waits ahead of a gap. The command never
/// runs, its CmdSN stays taken, and a copy that comes later is ignored.
#[test]
fn abort_task_ends_a_command_held_ahead_of_the_gap() {
    let mut phase = 0;
    let mut held_after = None;
    let got = order_session(4, &ready_check(1, ITT_B), |ctx, got| {
        if phase == 0 && ctx.state.held_ahead(0) == 1 {
            ctx.peer.write_all(&abort_task_of(ITT_B, 1, 2)).unwrap();
            phase = 1;
        } else if phase == 1 && tmf_response(got).is_some() {
            held_after = Some((ctx.state.held_ahead(0), ctx.state.exp_cmd_sn(0)));
            ctx.peer.write_all(&ready_check(0, ITT_A)).unwrap();
            ctx.peer.write_all(&ready_check(1, ITT_B)).unwrap();
            ctx.peer.write_all(&ready_check(2, ITT_C)).unwrap();
            phase = 2;
        }
        if status_pdus(got).len() == 2 {
            Hook::Close
        } else {
            Hook::Continue
        }
    });
    assert_eq!(tmf_response(&got), Some(TMF_FUNCTION_COMPLETE));
    assert_eq!(held_after, Some((0, 0)), "the gap at CmdSN 0 still stands");
    assert_eq!(status_tags(&got), [ITT_A, ITT_C]);
}

/// `bhs` marked for immediate delivery (RFC 7143 11.2.1.1).
fn immediate(mut bhs: [u8; BHS_LENGTH]) -> [u8; BHS_LENGTH] {
    bhs[0] |= 0x40;
    bhs
}

/// The reason and the ITT of the rejected header, for each Reject.
fn rejects(buf: &[u8]) -> Vec<(u8, u32)> {
    plain_pdus(buf)
        .iter()
        .filter(|pdu| opcode_is(pdu, PduOpcode::Reject))
        .map(|pdu| (pdu[2], read_be_u32(&pdu[BHS_LENGTH + 16..BHS_LENGTH + 20])))
        .collect()
}

/// An immediate SCSI Command runs, wherever its CmdSN lies, and takes no
/// CmdSN: the next command has the one it would have had (ADR-0094).
#[test]
fn an_immediate_command_runs_and_takes_no_cmd_sn() {
    take_close_lines();
    for cmd_sn in [0, 1, 0x8000_0000, u32::MAX] {
        let first = immediate(ready_check(cmd_sn, ITT_A));
        let mut sent = false;
        let got = order_session(2, &first, |ctx, got| {
            if !sent && status_pdus(got).len() == 1 {
                ctx.peer.write_all(&ready_check(0, ITT_B)).unwrap();
                sent = true;
            }
            if status_pdus(got).len() == 2 {
                Hook::Close
            } else {
                Hook::Continue
            }
        });
        assert_eq!(
            statuses_by_tag(&got),
            [(ITT_A, 0, 0), (ITT_B, 1, 0)],
            "CmdSN {cmd_sn:#x}"
        );
        let statuses = status_pdus(&got);
        assert_eq!(window_of(&statuses[0]), (0, 1), "nothing moved");
        assert_eq!(window_of(&statuses[1]), (1, 2));
    }
    assert!(take_close_lines().is_empty());
}

/// An immediate command in flight is counted, and leaves MaxCmdSN alone: it
/// moved no ExpCmdSN, so a place taken from the window would move MaxCmdSN
/// back (RFC 7143 4.2.2.1).
#[test]
fn an_immediate_command_in_flight_takes_no_place_in_the_window() {
    let (_dir, bind, path) = blank_disk();
    let (local, mut peer) = nonblocking_pair();
    peer.write_all(&immediate(write10_at(0, 1, 0, ITT_A)))
        .unwrap();
    let mut got = Vec::new();
    let mut phase = 0;
    let mut counted = Vec::new();
    drive_window(3, 4096, local, peer, Some(bind), |ctx| {
        drain(ctx.peer, &mut got);
        if phase == 0 && saw_r2t(&got) {
            counted.push(in_flight(ctx.state));
            ctx.peer.write_all(&write10_at(4, 1, 0, ITT_B)).unwrap();
            phase = 1;
        } else if phase == 1 && r2t_count(&got) == 2 {
            counted.push(in_flight(ctx.state));
            let ttt = ttt_of(&got, ITT_A).expect("R2T");
            let data = data_out_of(ITT_A, ttt, 0, 0, &[0xAAu8; 512], true);
            ctx.peer.write_all(&data).unwrap();
            phase = 2;
        } else if phase == 2 && status_pdus(&got).len() == 1 {
            counted.push(in_flight(ctx.state));
            let ttt = ttt_of(&got, ITT_B).expect("R2T");
            let data = data_out_of(ITT_B, ttt, 0, 0, &[0xBBu8; 512], true);
            ctx.peer.write_all(&data).unwrap();
            phase = 3;
        } else if phase == 3 && status_pdus(&got).len() == 2 {
            counted.push(in_flight(ctx.state));
            return Hook::Close;
        }
        Hook::Continue
    });
    assert_eq!(counted, [Some(1), Some(2), Some(1), Some(0)]);
    let window = |pdu: Option<Vec<u8>>| window_of(&pdu.expect("the PDU went out"));
    assert_eq!(window(r2t_of(&got, ITT_A)), (0, 2), "three places left");
    assert_eq!(window(r2t_of(&got, ITT_B)), (1, 2), "one place taken");
    assert_eq!(window_of(&status_pdus(&got)[0]), (1, 2), "none given back");
    assert_eq!(window_of(&status_pdus(&got)[1]), (1, 3));
    let image = std::fs::read(path).expect("image");
    assert_eq!(image[..512], [0xAAu8; 512]);
    assert_eq!(image[2048..2560], [0xBBu8; 512]);
}

/// One immediate SCSI Command of a Connection is in flight at a time. The
/// next gets a Reject that warns, its Immediate data is dropped, and it can
/// come again once the first has its status (ADR-0094).
#[test]
fn a_second_immediate_command_is_rejected_until_the_first_ends() {
    take_close_lines();
    super::REJECT_LINES.with_borrow_mut(std::mem::take);
    let (_dir, bind, path) = blank_disk();
    let (local, mut peer) = nonblocking_pair();
    peer.write_all(&immediate(write10_at(0, 1, 0, ITT_A)))
        .unwrap();
    let second = with_immediate(immediate(write10_at(4, 1, 0, ITT_B)), &[0xBBu8; 512]);
    peer.write_all(&second).unwrap();
    let mut got = Vec::new();
    let mut phase = 0;
    let mut dropped = None;
    drive_window(3, 4096, local, peer, Some(bind), |ctx| {
        drain(ctx.peer, &mut got);
        if phase == 0 && saw_r2t(&got) && rejects(&got).len() == 1 {
            dropped = Some((ctx.state.immediate.is_none(), in_flight(ctx.state)));
            let ttt = ttt_of(&got, ITT_A).expect("R2T");
            let data = data_out_of(ITT_A, ttt, 0, 0, &[0xAAu8; 512], true);
            ctx.peer.write_all(&data).unwrap();
            phase = 1;
        } else if phase == 1 && status_pdus(&got).len() == 1 {
            ctx.peer.write_all(&second).unwrap();
            phase = 2;
        }
        if status_pdus(&got).len() == 2 {
            Hook::Close
        } else {
            Hook::Continue
        }
    });
    assert_eq!(
        rejects(&got),
        [(
            riscsi_iscsi::REJECT_REASON_TOO_MANY_IMMEDIATE_COMMANDS,
            ITT_B
        )]
    );
    assert_eq!(dropped, Some((true, Some(1))));
    let tags: Vec<_> = statuses_by_tag(&got)
        .iter()
        .map(|&(itt, _, status)| (itt, status))
        .collect();
    assert_eq!(tags, [(ITT_A, 0), (ITT_B, 0)]);
    let image = std::fs::read(path).expect("image");
    assert_eq!(image[..512], [0xAAu8; 512]);
    assert_eq!(image[2048..2560], [0xBBu8; 512]);
    assert_eq!(
        super::REJECT_LINES.with_borrow_mut(std::mem::take),
        ["immediate SCSI Command ITT 0xb2 while another is in flight"]
    );
    assert!(take_close_lines().is_empty(), "the Connection went on");
}

/// The limit of one immediate command in flight is of each Connection, not of
/// the Session.
#[test]
fn each_connection_has_its_own_immediate_command() {
    CONNECTION_SLOTS.set(2);
    let mut checked = false;
    let mut second = None;
    order_session(2, &[], |ctx, _got| {
        if second.is_none() {
            second = Some(join_second_connection(ctx));
            let state = &mut *ctx.state;
            assert!(state.begin_immediate(0, ITT_A));
            assert!(!state.begin_immediate(0, ITT_B), "one is in flight");
            assert!(state.begin_immediate(1, ITT_B));
            assert_eq!(in_flight(state), Some(2));
            assert_eq!(state.max_cmd_sn(0), 1, "the window is whole");
            state.end_in_flight(0, ITT_A);
            assert_eq!(in_flight(state), Some(1));
            assert!(!state.begin_immediate(1, ITT_A), "the other still has one");
            state.end_in_flight(1, ITT_B);
            assert_eq!(in_flight(state), Some(0));
            checked = true;
        }
        Hook::Close
    });
    CONNECTION_SLOTS.set(1);
    assert!(checked);
}

/// The tag of a read is free from its first Data-In on, so a command can take
/// the tag of an immediate one still in flight. The counts end at nothing in
/// either order.
#[test]
fn a_reused_tag_of_an_immediate_command_leaves_no_count_behind() {
    let mut checked = false;
    order_session(2, &[], |ctx, _got| {
        let state = &mut *ctx.state;
        assert!(state.begin_immediate(0, ITT_A));
        state.begin_in_flight(0);
        assert_eq!(in_flight(state), Some(2));
        state.end_in_flight(0, ITT_A);
        assert_eq!(in_flight(state), Some(1));
        state.end_in_flight(0, ITT_A);
        assert_eq!(in_flight(state), Some(0));
        assert_eq!(state.max_cmd_sn(0), 1);
        checked = true;
        Hook::Close
    });
    assert!(checked);
}

/// An immediate command takes a task slot as any other, so the window can
/// promise a slot that is gone. The command that finds none ends with TASK
/// SET FULL, whichever of the two it is (ADR-0094).
#[test]
fn with_every_task_slot_taken_a_command_is_task_set_full() {
    let commands = [
        (immediate(write10_at(0, 1, 0, ITT_A)), ready_check(0, ITT_B)),
        (write10_at(0, 1, 0, ITT_A), immediate(ready_check(1, ITT_B))),
    ];
    for (first, second) in commands {
        let mut phase = 0;
        let mut counted = None;
        let got = order_session(1, &first, |ctx, got| {
            if phase == 0 && saw_r2t(got) {
                ctx.peer.write_all(&second).unwrap();
                phase = 1;
            } else if phase == 1 && status_pdus(got).len() == 1 {
                counted = in_flight(ctx.state);
                let ttt = ttt_of(got, ITT_A).expect("R2T");
                let data = data_out_of(ITT_A, ttt, 0, 0, &[0xAAu8; 512], true);
                ctx.peer.write_all(&data).unwrap();
                phase = 2;
            }
            if status_pdus(got).len() == 2 {
                Hook::Close
            } else {
                Hook::Continue
            }
        });
        assert_eq!(
            statuses_by_tag(&got),
            [(ITT_B, 0, STATUS_TASK_SET_FULL), (ITT_A, 1, 0)]
        );
        assert_eq!(counted, Some(1), "only the write is left");
    }
}

/// The I bit excuses no fault that ends the Session, and the one immediate
/// command in flight hides none.
#[test]
fn a_fault_in_an_immediate_command_still_ends_the_session() {
    let mut both_bits = read10_tagged(1, 0, ITT_B);
    both_bits[1] = 0xE0;
    let cases = [
        (
            both_bits,
            "SCSI Command ITT 0xb2 with both the R and W bits set",
        ),
        (ready_check(0, ITT_A), "ITT 0xa1"),
    ];
    for (second, cause) in cases {
        take_close_lines();
        let mut wire = immediate(write10_at(0, 1, 0, ITT_A)).to_vec();
        wire.extend_from_slice(&immediate(second));
        let mut closed = false;
        let got = order_session(3, &wire, |ctx, _got| {
            closed = closing(ctx.state);
            if closed { Hook::Close } else { Hook::Continue }
        });
        assert!(closed, "{cause}");
        assert!(rejects(&got).is_empty(), "{cause}");
        let lines = take_close_lines();
        assert!(
            lines.iter().any(|(_, line)| line.contains(cause)),
            "{cause}: {lines:?}"
        );
    }
}

/// A function on a set aborts an immediate command admitted before it,
/// whatever the CmdSN of either (RFC 7143 11.5.1).
#[test]
fn a_function_on_a_set_aborts_an_immediate_command_in_flight() {
    for cmd_sn in [0, 5] {
        let mut phase = 0;
        let mut counted = None;
        let first = immediate(write10_at(0, 1, cmd_sn, ITT_A));
        let got = order_session(2, &first, |ctx, got| {
            if phase == 0
                && let Some(ttt) = ttt_of(got, ITT_A)
            {
                ctx.peer.write_all(&abort_set(0, 0)).unwrap();
                let data = data_out_of(ITT_A, ttt, 0, 0, &[0xAAu8; 512], true);
                ctx.peer.write_all(&data).unwrap();
                phase = 1;
            } else if phase == 1 && tmf_response(got).is_some() {
                counted = in_flight(ctx.state);
                let next = immediate(with_exp_stat_sn(ready_check(0, ITT_B), 1));
                ctx.peer.write_all(&next).unwrap();
                phase = 2;
            }
            if status_pdus(got).is_empty() {
                Hook::Continue
            } else {
                Hook::Close
            }
        });
        assert_eq!(tmf_response(&got), Some(TMF_FUNCTION_COMPLETE), "{cmd_sn}");
        assert_eq!(counted, Some(0), "{cmd_sn}");
        assert_eq!(status_tags(&got), [ITT_B], "{cmd_sn}");
    }
}

/// While a function on a set waits for the commands below its CmdSN, an
/// immediate command below it ends under the function and takes no CmdSN,
/// and one from there on runs (RFC 7143 4.2.3.3).
#[test]
fn a_waiting_function_takes_the_immediate_commands_below_its_cmd_sn() {
    for (cmd_sn, runs) in [(0, false), (1, false), (2, true), (3, true)] {
        let mut phase = 0;
        let mut after = None;
        let got = order_session(4, &abort_set(2, 0), |ctx, got| {
            if phase == 0 && fence_stands(ctx.state) {
                ctx.peer
                    .write_all(&immediate(ready_check(cmd_sn, ITT_A)))
                    .unwrap();
                ctx.peer.write_all(&ready_check(0, ITT_B)).unwrap();
                phase = 1;
            } else if phase == 1 && ctx.state.exp_cmd_sn(0) == 1 {
                after = Some(tmf_response(got));
                ctx.peer.write_all(&ready_check(1, ITT_B)).unwrap();
                phase = 2;
            } else if phase == 2 && tmf_response(got).is_some() {
                let next = with_exp_stat_sn(ready_check(2, ITT_C), 1);
                ctx.peer.write_all(&next).unwrap();
                phase = 3;
            }
            if status_tags(got).contains(&ITT_C) {
                Hook::Close
            } else {
                Hook::Continue
            }
        });
        assert_eq!(after, Some(None), "{cmd_sn}: CmdSN 1 has yet to come");
        assert_eq!(tmf_response(&got), Some(TMF_FUNCTION_COMPLETE), "{cmd_sn}");
        assert_eq!(status_tags(&got).contains(&ITT_A), runs, "{cmd_sn}");
        assert!(!status_tags(&got).contains(&ITT_B), "{cmd_sn}");
    }
}

/// RFC 7143 11.6.1 b and c: which RefCmdSN counts as a command that was lost.
#[test]
fn abort_task_counts_only_a_ref_cmd_sn_in_the_window_and_below_its_own() {
    let mut first = ready_check(0, ITT_A).to_vec();
    first.extend_from_slice(&ready_check(1, ITT_B));
    let mut answers = Vec::new();
    order_session(4, &first, |ctx, got| {
        if status_pdus(got).len() < 2 || in_flight(ctx.state) != Some(0) {
            return Hook::Continue;
        }
        // The Command window is CmdSN 2 to 5.
        for (ref_cmd_sn, cmd_sn) in [(1, 6), (6, 7), (3, 3), (3, 6), (3, 6), (2, 6)] {
            let abort = abort_task_of(0x1234, ref_cmd_sn, cmd_sn);
            let answer = ctx.state.abort_unreceived(0, 0x1234, &abort);
            answers.push((answer, ctx.state.exp_cmd_sn(0)));
        }
        Hook::Close
    });
    assert_eq!(
        answers,
        [
            (TMF_TASK_DOES_NOT_EXIST, 2),
            (TMF_TASK_DOES_NOT_EXIST, 2),
            (TMF_TASK_DOES_NOT_EXIST, 2),
            (TMF_FUNCTION_COMPLETE, 2),
            (TMF_FUNCTION_COMPLETE, 2),
            (TMF_FUNCTION_COMPLETE, 4),
        ],
        "below ExpCmdSN, past MaxCmdSN, not below its own CmdSN, ahead of the \
         gap, the same again, and the gap itself"
    );
}

/// ABORT TASK that is not immediate and comes ahead of a gap acts at once: it
/// may be what closes the gap (RFC 7143 7.11). Its own CmdSN counts as
/// received.
#[test]
fn abort_task_ahead_of_the_gap_acts_at_once_and_its_cmd_sn_counts() {
    let mut phase = 0;
    let first = write10_at(0, 1, 0, ITT_A);
    let got = order_session(4, &first, |ctx, got| {
        if phase == 0 && saw_r2t(got) {
            let mut abort = abort_task_of(ITT_A, 0, 2);
            abort[0] &= !0x40;
            ctx.peer.write_all(&abort).unwrap();
            phase = 1;
        } else if phase == 1 && tmf_response(got).is_some() {
            ctx.peer.write_all(&ready_check(1, ITT_B)).unwrap();
            phase = 2;
        }
        if status_pdus(got).is_empty() {
            Hook::Continue
        } else {
            Hook::Close
        }
    });
    assert_eq!(tmf_response(&got), Some(TMF_FUNCTION_COMPLETE));
    let answer = last_pdu(&got, PduOpcode::ScsiTaskManagementResponse as u8);
    assert_eq!(window_of(&answer).0, 1, "CmdSN 1 has not come");
    assert_eq!(status_tags(&got), [ITT_B]);
    let status = status_pdus(&got).pop().expect("a status");
    assert_eq!(window_of(&status).0, 3, "the function's CmdSN was passed");
}

/// RFC 7143 4.2.3.3 b: a function on a set of tasks waits for the commands of
/// its Session below its CmdSN. They take their CmdSNs and never run, and
/// the command at the function's CmdSN runs.
#[test]
fn a_function_on_a_set_waits_for_the_commands_below_its_cmd_sn() {
    for function in [
        ABORT_TASK_SET,
        CLEAR_TASK_SET,
        LOGICAL_UNIT_RESET,
        TARGET_WARM_RESET,
    ] {
        let mut phase = 0;
        let mut waited = None;
        let request = tmf_bhs(function, RESERVED_TAG, 2);
        let got = order_session(4, &request, |ctx, got| {
            if phase == 0 && fence_stands(ctx.state) {
                waited = Some(tmf_response(got));
                ctx.peer.write_all(&ready_check(0, ITT_A)).unwrap();
                ctx.peer.write_all(&ready_check(1, ITT_B)).unwrap();
                phase = 1;
            } else if phase == 1 && tmf_response(got).is_some() {
                let next = with_exp_stat_sn(ready_check(2, ITT_C), 1);
                ctx.peer.write_all(&next).unwrap();
                phase = 2;
            }
            if status_pdus(got).is_empty() {
                Hook::Continue
            } else {
                Hook::Close
            }
        });
        assert_eq!(waited, Some(None), "{function}: no response yet");
        assert_eq!(
            tmf_responses(&got),
            [(TMF_ITT, TMF_FUNCTION_COMPLETE, 0)],
            "function {function}"
        );
        let answer = last_pdu(&got, PduOpcode::ScsiTaskManagementResponse as u8);
        assert_eq!(window_of(&answer), (2, 5), "function {function}");
        assert_eq!(status_tags(&got), [ITT_C], "{function}: only CmdSN 2 ran");
        let updates = window_updates(&got);
        let last = updates
            .last()
            .expect("an unanswered command moves MaxCmdSN");
        assert_eq!(window_of(last), (2, 5), "function {function}");
    }
}

/// The commands below the function's CmdSN may never come. The wait for them
/// is on the clock of the fence.
#[test]
fn the_wait_for_the_commands_below_a_function_is_bounded() {
    take_close_lines();
    let mut closed = false;
    let (got, _image) = fence_session(0, &abort_set(2, 0), |ctx, _got| {
        if ctx.inbox {
            impatient(ctx.state);
        }
        closed = closed || closing(ctx.state);
        Hook::Continue
    });
    assert!(closed, "the Connection closed");
    assert_eq!(tmf_response(&got), None);
    assert!(warned_ending("CmdSN 0 did not arrive within 1 s"));
}

/// The CmdSN of an immediate PDU is the next one its initiator would use, so
/// one behind ExpCmdSN is a protocol error.
#[test]
fn a_function_on_a_set_behind_exp_cmd_sn_closes_the_connection() {
    take_close_lines();
    let mut sent = false;
    let mut closed = false;
    let (got, _image) = fence_session(0, &test_unit_ready(1, 0), |ctx, got| {
        if !sent && !status_pdus(got).is_empty() {
            ctx.peer.write_all(&abort_set(0, 1)).unwrap();
            sent = true;
        }
        closed = closing(ctx.state);
        if closed { Hook::Close } else { Hook::Continue }
    });
    assert!(closed);
    assert_eq!(tmf_response(&got), None);
    assert!(warned_ending("with CmdSN 0 behind ExpCmdSN 1"));
}

/// A Connection that closes takes the commands held for it along, and their
/// CmdSNs are free again for another Connection of the Session.
#[test]
fn a_closing_connection_drops_what_it_held_ahead_of_the_gap() {
    let mut second = None;
    let mut dropped = None;
    CONNECTION_SLOTS.set(2);
    let got = order_session(2, &[], |ctx, got| {
        if second.is_none() {
            second = Some(join_second_connection(ctx));
        }
        if dropped.is_none() {
            ctx.state
                .take_numbered(ctx.ring, 1, ready_check(1, ITT_B), Vec::new());
            let held = ctx.state.held_ahead(0);
            ctx.state
                .fault_close(ctx.ring, 1, CloseCause::Internal("test"));
            dropped = Some((held, ctx.state.held_ahead(0)));
            ctx.peer.write_all(&ready_check(0, ITT_A)).unwrap();
            ctx.peer.write_all(&ready_check(1, ITT_C)).unwrap();
        }
        if status_pdus(got).len() == 2 {
            Hook::Close
        } else {
            Hook::Continue
        }
    });
    CONNECTION_SLOTS.set(1);
    assert_eq!(dropped, Some((1, 0)));
    assert_eq!(status_tags(&got), [ITT_A, ITT_C]);
}

/// A Logout ends the commands of its Connection, the ones ahead of a gap
/// among them.
#[test]
fn a_logout_drops_what_its_connection_held_ahead_of_the_gap() {
    let mut sent = false;
    let mut held_at_end = None;
    let got = order_session(4, &ready_check(1, ITT_B), |ctx, got| {
        if !sent && ctx.state.held_ahead(0) == 1 {
            ctx.peer.write_all(&logout_bhs(0, 0, 0)).unwrap();
            sent = true;
        }
        if held_at_end.is_none() && logout_response(got).is_some() {
            held_at_end = Some(ctx.state.held_ahead(0));
        }
        if ctx.state.connections[0].is_none() {
            Hook::Close
        } else {
            Hook::Continue
        }
    });
    assert_eq!(logout_response(&got).map(|(code, _)| code), Some(0));
    assert!(status_pdus(&got).is_empty(), "the held command never ran");
    assert_eq!(held_at_end, Some(0));
}

/// One R2T as the initiator reads it: R2TSN, Buffer Offset and Desired Data
/// Transfer Length.
type R2tFields = (u32, u32, u32);

/// One Data-In PDU: F bit, S bit, DataSN, Buffer Offset and length.
type DataInFields = (bool, bool, u32, u32, usize);

fn r2t_fields(buf: &[u8]) -> Vec<R2tFields> {
    let mut r2ts = Vec::new();
    each_pdu(buf, |pdu| {
        if pdu[0] == PduOpcode::ReadyToTransfer as u8 {
            r2ts.push((
                read_be_u32(&pdu[36..40]),
                read_be_u32(&pdu[40..44]),
                read_be_u32(&pdu[44..48]),
            ));
        }
    });
    r2ts
}

/// Run `command` with MaxBurstLength `max_burst` on an image of 0x77, and
/// answer each R2T with its share of `data` in Data-Outs of 512 bytes, the
/// last of each Burst with the F bit. Returns the R2Ts, the status and the
/// image.
fn answer_bursts(
    max_burst: u32,
    command: [u8; BHS_LENGTH],
    data: &[u8],
) -> (Vec<R2tFields>, Vec<u8>, Vec<u8>) {
    answer_bursts_after(max_burst, command, data, 0)
}

/// `command` with the first `immediate` bytes of `data` as Immediate data
/// (ADR-0103).
fn with_immediate(mut command: [u8; BHS_LENGTH], immediate: &[u8]) -> Vec<u8> {
    set_dsl(&mut command, immediate.len());
    let mut wire = command.to_vec();
    wire.extend_from_slice(immediate);
    wire.resize(BHS_LENGTH + data_segment_padded_len(immediate.len()), 0);
    wire
}

/// As `answer_bursts`, with the first `immediate` bytes of `data` sent as
/// Immediate data in the command PDU.
fn answer_bursts_after(
    max_burst: u32,
    command: [u8; BHS_LENGTH],
    data: &[u8],
    immediate: usize,
) -> (Vec<R2tFields>, Vec<u8>, Vec<u8>) {
    MAX_BURST.set(max_burst);
    let (_dir, bind, path) = blank_disk();
    std::fs::write(&path, vec![0x77u8; 4096]).expect("fill");
    let (local, mut peer) = nonblocking_pair();
    if immediate == 0 {
        peer.write_all(&command).unwrap();
    } else {
        peer.write_all(&with_immediate(command, &data[..immediate]))
            .unwrap();
    }
    let mut got = Vec::new();
    let mut answered = 0;
    drive_session(
        Digest::None,
        Digest::None,
        4096,
        local,
        peer,
        0,
        0,
        Some(bind),
        |ctx| {
            drain(ctx.peer, &mut got);
            for &(_, offset, length) in &r2t_fields(&got)[answered..] {
                let (start, end) = (offset as usize, (offset + length) as usize);
                for (data_sn, chunk_start) in (start..end).step_by(512).enumerate() {
                    let chunk_end = end.min(chunk_start + 512);
                    let pdu = data_out_pdu(
                        u32::try_from(data_sn).expect("DataSN"),
                        u32::try_from(chunk_start).expect("offset"),
                        &data[chunk_start..chunk_end],
                        chunk_end == end,
                    );
                    ctx.peer.write_all(&pdu).unwrap();
                }
                answered += 1;
            }
            if status_pdus(&got).is_empty() {
                Hook::Continue
            } else {
                Hook::Close
            }
        },
    );
    MAX_BURST.set(riscsi_iscsi::MAX_BURST_LENGTH);
    let status = status_pdus(&got).remove(0);
    (
        r2t_fields(&got),
        status,
        std::fs::read(&path).expect("image"),
    )
}

/// Each R2T solicits at most MaxBurstLength from where the last Burst ended,
/// with the next R2TSN, and the next goes out only once that Burst is in
/// (RFC 7143 11.8). Each Burst's Data-Out starts again at DataSN 0.
#[test]
fn a_write_is_solicited_one_burst_at_a_time() {
    let data: Vec<u8> = (0..2048).map(|byte| (byte / 512 + 1) as u8).collect();
    for (max_burst, r2ts) in [
        (1024, vec![(0, 0, 1024), (1, 1024, 1024)]),
        (1536, vec![(0, 0, 1536), (1, 1536, 512)]),
        (2048, vec![(0, 0, 2048)]),
        (riscsi_iscsi::MAX_BURST_LENGTH, vec![(0, 0, 2048)]),
    ] {
        let (got, status, image) = answer_bursts(max_burst, write10(1, 4, 0, false), &data);
        assert_eq!(got, r2ts, "MaxBurstLength {max_burst}");
        assert_eq!(status[3], 0, "MaxBurstLength {max_burst}");
        assert_eq!(image[..2048], data[..], "MaxBurstLength {max_burst}");
        assert_eq!(image[2048..], [0x77u8; 2048], "MaxBurstLength {max_burst}");
    }
}

/// Immediate data that covers the write needs no R2T (RFC 7143 11.3.4,
/// ADR-0103).
#[test]
fn a_write_covered_by_immediate_data_takes_no_r2t() {
    let data: Vec<u8> = (0..2048).map(|byte| (byte / 512 + 1) as u8).collect();
    let (r2ts, status, image) = answer_bursts_after(1024, write10(1, 4, 0, false), &data, 2048);
    assert_eq!(r2ts, vec![]);
    assert_eq!(status[3], 0);
    assert_eq!(image[..2048], data[..]);
    assert_eq!(image[2048..], [0x77u8; 2048]);
}

/// After Immediate data, the first R2T has R2TSN 0 and solicits a whole
/// MaxBurstLength from where the Immediate data ended (ADR-0103).
#[test]
fn a_write_longer_than_its_immediate_data_solicits_the_rest() {
    let data: Vec<u8> = (0..2048).map(|byte| (byte / 512 + 1) as u8).collect();
    for (max_burst, r2ts) in [
        (1024, vec![(0, 512, 1024), (1, 1536, 512)]),
        (riscsi_iscsi::MAX_BURST_LENGTH, vec![(0, 512, 1536)]),
    ] {
        let (got, status, image) =
            answer_bursts_after(max_burst, write10(1, 4, 0, false), &data, 512);
        assert_eq!(got, r2ts, "MaxBurstLength {max_burst}");
        assert_eq!(status[3], 0, "MaxBurstLength {max_burst}");
        assert_eq!(image[..2048], data[..], "MaxBurstLength {max_burst}");
    }
}

/// Immediate data past the CDB's byte count, within the Expected Data
/// Transfer Length, is taken and the rest dropped, with an underflow
/// (ADR-0056, ADR-0103).
#[test]
fn immediate_data_past_the_cdb_writes_only_the_cdb_bytes() {
    let data = vec![0x5Au8; 1024];
    let mut command = write10(1, 1, 0, false);
    write_u32_be(&mut command[20..24], 1024);
    let (r2ts, status, image) = answer_bursts_after(1024, command, &data, 1024);
    assert_eq!(r2ts, vec![]);
    assert_eq!(status[3], 0);
    assert_eq!(status[1] & 0x02, 0x02, "underflow");
    assert_eq!(read_be_u32(&status[44..48]), 512);
    assert_eq!(image[..512], data[..512]);
    assert_eq!(image[512..], [0x77u8; 3584]);
}

/// A COMPARE AND WRITE whose two instances come as Immediate data runs
/// without an R2T.
#[test]
fn compare_and_write_takes_its_instances_as_immediate_data() {
    let mut data = vec![0x77u8; 512];
    data.extend_from_slice(&[0x5Au8; 512]);
    let (r2ts, status, image) = answer_bursts_after(512, compare_and_write_bhs(0, 1), &data, 1024);
    assert_eq!(r2ts, vec![]);
    assert_eq!(status[3], 0);
    assert_eq!(image[512..1024], [0x5Au8; 512]);
}

/// Run `wire` and then a TEST UNIT READY with CmdSN 1 on one Session, and
/// return their statuses, and whether the data buffers were all back at the
/// end.
fn refused_then_ready(wire: &[u8]) -> (Vec<Vec<u8>>, bool) {
    let (_dir, bind, _path) = blank_disk();
    let (local, mut peer) = nonblocking_pair();
    peer.write_all(wire).unwrap();
    peer.write_all(&test_unit_ready(1, 1)).unwrap();
    let mut got = Vec::new();
    let mut all_back = false;
    drive_session(
        Digest::None,
        Digest::None,
        8192,
        local,
        peer,
        0,
        0,
        Some(bind),
        |ctx| {
            drain(ctx.peer, &mut got);
            if status_pdus(&got).len() == 2 {
                all_back = ctx.state.immediate.is_none();
                Hook::Close
            } else {
                Hook::Continue
            }
        },
    );
    (status_pdus(&got), all_back)
}

/// A command that a SCSI check refuses drops its Immediate data, and the
/// Connection goes on.
#[test]
fn a_refused_write_drops_its_immediate_data() {
    let mut command = write10(1, 1, 0, false);
    command[34..38].copy_from_slice(&1000u32.to_be_bytes());
    let (statuses, all_back) = refused_then_ready(&with_immediate(command, &[0x5Au8; 512]));
    assert_eq!(
        sense_key_asc(&statuses[0]),
        (0x05, 0x21),
        "LBA out of range"
    );
    assert_eq!(statuses[1][3], 0, "TEST UNIT READY");
    assert!(all_back);
}

/// Each iSCSI condition of RFC 7143 11.4.7.2 ends the command with ABORTED
/// COMMAND, and the Connection goes on (ADR-0103).
#[test]
fn too_much_immediate_data_is_an_incorrect_amount_and_the_connection_goes_on() {
    let command = write10(1, 1, 0, false);
    let (statuses, all_back) = refused_then_ready(&with_immediate(command, &[0x5Au8; 1024]));
    assert_eq!(sense_of(&statuses[0]), (0x0B, 0x0C, 0x0D));
    assert_eq!(statuses[1][3], 0, "TEST UNIT READY");
    assert!(all_back);
}

#[test]
fn immediate_data_on_a_read_is_unexpected_unsolicited_data() {
    let command = read10(1, 1, 0);
    let (statuses, all_back) = refused_then_ready(&with_immediate(command, &[0x5Au8; 512]));
    assert_eq!(sense_of(&statuses[0]), (0x0B, 0x0C, 0x0C));
    assert_eq!(statuses[1][3], 0, "TEST UNIT READY");
    assert!(all_back);
}

/// A write held ahead of a CmdSN gap keeps a copy of its Immediate data,
/// and writes it once the gap closes (ADR-0093, ADR-0103).
#[test]
fn a_write_ahead_of_a_gap_keeps_its_immediate_data() {
    let data = vec![0x5Au8; 512];
    let (_dir, bind, path) = blank_disk();
    let (local, mut peer) = nonblocking_pair();
    peer.write_all(&with_immediate(
        with_itt(write10(1, 1, 1, false), ITT_B),
        &data,
    ))
    .unwrap();
    let mut got = Vec::new();
    let mut held = None;
    drive_window(4, 4096, local, peer, Some(bind), |ctx| {
        drain(ctx.peer, &mut got);
        if held.is_none() && ctx.state.held_ahead(0) == 1 {
            held = Some(ctx.state.immediate.is_none());
            ctx.peer.write_all(&ready_check(0, ITT_A)).unwrap();
        }
        if status_pdus(&got).len() == 2 {
            Hook::Close
        } else {
            Hook::Continue
        }
    });
    assert_eq!(held, Some(true), "the data buffer went back");
    assert_eq!(status_tags(&got), [ITT_A, ITT_B]);
    assert!(status_pdus(&got).iter().all(|status| status[3] == 0));
    assert!(!saw_r2t(&got));
    assert_eq!(std::fs::read(&path).expect("image")[..512], data[..]);
}

/// COMPARE AND WRITE collects its two instances in Bursts too.
#[test]
fn compare_and_write_is_solicited_in_bursts() {
    let mut data = vec![0x77u8; 512];
    data.extend_from_slice(&[0x5Au8; 512]);
    let (r2ts, status, image) = answer_bursts(512, compare_and_write_bhs(0, 1), &data);
    assert_eq!(r2ts, vec![(0, 0, 512), (1, 512, 512)]);
    assert_eq!(status[3], 0);
    assert_eq!(image[512..1024], [0x5Au8; 512]);
}

/// The F bit before the end of a Burst does not continue it, so the
/// Connection closes, as for any Data-Out out of place.
#[test]
fn a_final_bit_before_the_end_of_a_burst_closes_the_connection() {
    take_close_lines();
    MAX_BURST.set(1024);
    let (_dir, bind, _path) = blank_disk();
    let (local, mut peer) = nonblocking_pair();
    peer.write_all(&write10(1, 4, 0, false)).unwrap();
    let mut got = Vec::new();
    let mut sent_data = false;
    drive_session(
        Digest::None,
        Digest::None,
        4096,
        local,
        peer,
        0,
        0,
        Some(bind),
        |ctx| {
            drain(ctx.peer, &mut got);
            if !sent_data && saw_r2t(&got) {
                ctx.peer
                    .write_all(&data_out_pdu(0, 0, &[0u8; 512], true))
                    .unwrap();
                sent_data = true;
            }
            let closing = ctx.state.connections[0]
                .as_ref()
                .is_some_and(|connection| connection.closing);
            if sent_data && closing {
                return Hook::Close;
            }
            Hook::Continue
        },
    );
    MAX_BURST.set(riscsi_iscsi::MAX_BURST_LENGTH);
    assert!(status_pdus(&got).is_empty());
    assert_eq!(r2t_count(&got), 1);
    assert!(ended_the_session(
        "with the F bit set before the end of its Burst at byte 1024"
    ));
}

/// RFC 7143 11.7.7 makes a target take a Data-Out with no data. It moves no
/// bytes and counts in DataSN, wherever in the Burst it falls, and it may
/// carry the F bit that ends a Burst whose bytes are all in (11.7.1).
#[test]
fn a_write_takes_empty_data_outs_anywhere_in_its_burst() {
    let (first, second) = ([0x5Au8; 512], [0xA5u8; 512]);
    let cases = [
        (
            "at the start",
            vec![
                data_out_pdu(0, 0, &[], false),
                data_out_pdu(1, 0, &first, false),
                data_out_pdu(2, 512, &second, true),
            ],
        ),
        (
            "in the middle",
            vec![
                data_out_pdu(0, 0, &first, false),
                data_out_pdu(1, 512, &[], false),
                data_out_pdu(2, 512, &[], false),
                data_out_pdu(3, 512, &second, true),
            ],
        ),
        (
            "at the end",
            vec![
                data_out_pdu(0, 0, &first, false),
                data_out_pdu(1, 512, &second, false),
                data_out_pdu(2, 1024, &[], false),
                data_out_pdu(3, 1024, &[], true),
            ],
        ),
    ];
    for (place, pdus) in cases {
        take_close_lines();
        let mut sent = false;
        let (got, image) = fence_session(0, &write10(1, 2, 0, false), |ctx, got| {
            if !sent && saw_r2t(got) {
                ctx.peer.write_all(&pdus.concat()).unwrap();
                sent = true;
            }
            if closing(ctx.state) || !status_pdus(got).is_empty() {
                Hook::Close
            } else {
                Hook::Continue
            }
        });
        assert_eq!(take_close_lines(), [], "empty {place}");
        let statuses = status_pdus(&got);
        assert_eq!(statuses.len(), 1, "empty {place}");
        assert_eq!(statuses[0][3], 0, "empty {place}");
        assert_eq!(image[..512], first, "empty {place}");
        assert_eq!(image[512..1024], second, "empty {place}");
        assert_eq!(image[1024..], [0u8; 3072], "empty {place}");
    }
}

/// All the bytes of a Burst do not end it: the R2T for the next Burst waits
/// for the F bit, here on an empty Data-Out.
#[test]
fn the_next_burst_waits_for_the_final_bit() {
    MAX_BURST.set(512);
    let mut answered = 0;
    let mut ended = 0;
    let (got, image) = fence_session(0, &write10(1, 2, 0, false), |ctx, got| {
        let offset = answered * 512;
        if ended == answered && r2t_count(got) > answered {
            let pdu = data_out_pdu(0, u32::try_from(offset).unwrap(), &[0x5Au8; 512], false);
            ctx.peer.write_all(&pdu).unwrap();
            answered += 1;
        } else if ended < answered && collected(ctx.state) == Some(offset) {
            assert_eq!(r2t_count(got), answered, "no R2T before the F bit");
            assert!(status_pdus(got).is_empty(), "no status before the F bit");
            let pdu = data_out_pdu(1, u32::try_from(offset).unwrap(), &[], true);
            ctx.peer.write_all(&pdu).unwrap();
            ended += 1;
        }
        if closing(ctx.state) || !status_pdus(got).is_empty() {
            Hook::Close
        } else {
            Hook::Continue
        }
    });
    MAX_BURST.set(riscsi_iscsi::MAX_BURST_LENGTH);
    assert_eq!(r2t_fields(&got), [(0, 0, 512), (1, 512, 512)]);
    assert_eq!(status_pdus(&got)[0][3], 0);
    assert_eq!(image[..1024], [0x5Au8; 1024]);
}

/// `lun destroy` of a write whose bytes are all in, but not the F bit, leaves
/// its status to that bit too (ADR-0089).
#[test]
fn lun_destroy_of_a_full_burst_waits_for_the_final_bit() {
    let mut sent_data = false;
    let mut destroyed = false;
    let (got, image) = fence_session(0, &write10(1, 1, 0, false), |ctx, got| {
        if !sent_data && saw_r2t(got) {
            ctx.peer
                .write_all(&data_out_pdu(0, 0, &[0x5Au8; 512], false))
                .unwrap();
            sent_data = true;
        }
        if !destroyed && collected(ctx.state) == Some(512) {
            let (reply, mut answer) = tokio::sync::oneshot::channel();
            let number = riscsi_scsi::LunNumber::new(1);
            let _ = ctx.state.close_lun(ctx.ring, number, reply);
            assert!(matches!(answer.try_recv(), Ok(Ok(()))));
            assert!(status_pdus(got).is_empty(), "no status before the F bit");
            ctx.peer
                .write_all(&data_out_pdu(1, 512, &[], true))
                .unwrap();
            destroyed = true;
        }
        if closing(ctx.state) || !status_pdus(got).is_empty() {
            Hook::Close
        } else {
            Hook::Continue
        }
    });
    assert_eq!(sense_key_asc(&status_pdus(&got)[0]), (0x05, 0x25));
    assert_eq!(image, [0u8; 4096], "nothing was written");
}

/// A failed Data-Digest on the last bytes of a Burst ends the write only at
/// the F bit, which an empty Data-Out, with no digest of its own, may carry.
#[test]
fn a_bad_digest_without_the_final_bit_waits_for_an_empty_data_out() {
    let (_dir, bind, path) = blank_disk();
    let (local, mut peer) = nonblocking_pair();
    peer.write_all(&write10(1, 1, 0, false)).unwrap();
    let mut got = Vec::new();
    let mut sent_data = false;
    let mut sent_end = false;
    drive_session(
        Digest::None,
        Digest::Crc32c,
        512,
        local,
        peer,
        0,
        0,
        Some(bind),
        |ctx| {
            drain(ctx.peer, &mut got);
            let pdus = digested_pdus(&got);
            let saw = |opcode| pdus.iter().any(|pdu| opcode_is(pdu, opcode));
            if !sent_data && saw(PduOpcode::ReadyToTransfer) {
                let pdu = seal(data_out_pdu(0, 0, &[0x5Au8; 512], false), false);
                ctx.peer.write_all(&pdu).unwrap();
                sent_data = true;
            }
            if !sent_end && saw(PduOpcode::Reject) {
                assert_eq!(collected(ctx.state), Some(512), "the write still waits");
                ctx.peer
                    .write_all(&data_out_pdu(1, 512, &[], true))
                    .unwrap();
                sent_end = true;
            }
            if closing(ctx.state) || saw(PduOpcode::ScsiResponse) {
                Hook::Close
            } else {
                Hook::Continue
            }
        },
    );
    assert_crc_check_condition(&digested_pdus(&got));
    assert_eq!(std::fs::read(&path).unwrap(), [0u8; 4096]);
}

/// A Data-Out whose digest fails ends the write with its Burst: no later
/// Burst is solicited, since its bytes could not be used.
#[test]
fn a_bad_digest_ends_the_write_with_its_burst() {
    MAX_BURST.set(512);
    let (_dir, bind, path) = blank_disk();
    let (local, mut peer) = nonblocking_pair();
    peer.write_all(&write10(1, 2, 0, false)).unwrap();
    let mut got = Vec::new();
    let mut sent = false;
    drive_session(
        Digest::None,
        Digest::Crc32c,
        512,
        local,
        peer,
        0,
        0,
        Some(bind),
        |ctx| {
            drain(ctx.peer, &mut got);
            let pdus = digested_pdus(&got);
            if !sent
                && pdus
                    .iter()
                    .any(|pdu| opcode_is(pdu, PduOpcode::ReadyToTransfer))
            {
                let pdu = seal(data_out_pdu(0, 0, &[0x5Au8; 512], true), false);
                ctx.peer.write_all(&pdu).unwrap();
                sent = true;
            }
            if pdus
                .iter()
                .any(|pdu| opcode_is(pdu, PduOpcode::ScsiResponse))
            {
                Hook::Close
            } else {
                Hook::Continue
            }
        },
    );
    MAX_BURST.set(riscsi_iscsi::MAX_BURST_LENGTH);
    let pdus = digested_pdus(&got);
    let r2ts = pdus
        .iter()
        .filter(|pdu| opcode_is(pdu, PduOpcode::ReadyToTransfer))
        .count();
    assert_eq!(r2ts, 1, "no second Burst was solicited");
    assert_crc_check_condition(&pdus);
    assert_eq!(std::fs::read(&path).unwrap(), [0u8; 4096]);
}

/// Each Data-In PDU of a READ (10) with MaxBurstLength `max_burst` and
/// MaxRecvDataSegmentLength 512, once its bytes are checked.
fn read_in_bursts(max_burst: u32, blocks: u16) -> Vec<DataInFields> {
    MAX_BURST.set(max_burst);
    let (_dir, bind, path) = blank_disk();
    let image: Vec<u8> = (0..4096).map(|byte| (byte % 251) as u8).collect();
    std::fs::write(&path, &image).expect("fill");
    let (local, mut peer) = nonblocking_pair();
    peer.write_all(&read10(1, blocks, 0)).unwrap();
    let mut got = Vec::new();
    drive_session(
        Digest::None,
        Digest::None,
        512,
        local,
        peer,
        0,
        0,
        Some(bind),
        |ctx| {
            drain(ctx.peer, &mut got);
            if status_pdus(&got).is_empty() {
                Hook::Continue
            } else {
                Hook::Close
            }
        },
    );
    MAX_BURST.set(riscsi_iscsi::MAX_BURST_LENGTH);
    let mut data_in = Vec::new();
    each_pdu(&got, |pdu| {
        if pdu[0] == PduOpcode::ScsiDataIn as u8 {
            data_in.push((
                pdu[1] & 0x80 != 0,
                pdu[1] & 0x01 != 0,
                read_be_u32(&pdu[36..40]),
                read_be_u32(&pdu[40..44]),
                bhs_data_segment_length(&pdu[..BHS_LENGTH]),
            ));
        }
    });
    assert_eq!(data_in_payload(&got), image[..usize::from(blocks) * 512]);
    data_in
}

/// A read longer than MaxBurstLength goes out in several Bursts, each ended
/// by the F bit. No PDU crosses the end of a Burst, DataSN counts on across
/// them, and only the last PDU carries the status (RFC 7143 11.7.1).
#[test]
fn a_read_ends_each_burst_with_the_final_bit() {
    let pdus = read_in_bursts(1024, 4);
    assert_eq!(
        pdus,
        vec![
            (false, false, 0, 0, 512),
            (true, false, 1, 512, 512),
            (false, false, 2, 1024, 512),
            (true, true, 3, 1536, 512),
        ]
    );
    let pdus = read_in_bursts(768, 4);
    assert_eq!(
        pdus,
        vec![
            (false, false, 0, 0, 512),
            (true, false, 1, 512, 256),
            (false, false, 2, 768, 512),
            (true, false, 3, 1280, 256),
            (true, true, 4, 1536, 512),
        ]
    );
    let pdus = read_in_bursts(riscsi_iscsi::MAX_BURST_LENGTH, 2);
    assert_eq!(
        pdus,
        vec![(false, false, 0, 0, 512), (true, true, 1, 512, 512)]
    );
}

/// `lun destroy` while a WRITE collects its first of two Bursts: the command
/// reads that Burst only, solicits no second one, and ends as gone
/// (ADR-0089).
#[test]
fn lun_destroy_during_a_burst_reads_only_that_burst() {
    MAX_BURST.set(1024);
    let (_dir, bind, _path) = blank_disk();
    let data_out = vec![
        data_out_pdu(0, 0, &[0x5Au8; 512], false),
        data_out_pdu(1, 512, &[0x5Au8; 512], true),
    ];
    let outcome = destroy_while_collecting(bind, write10(1, 4, 0, false), collecting, &data_out);
    MAX_BURST.set(riscsi_iscsi::MAX_BURST_LENGTH);
    assert_ended_as_gone(&outcome);
    assert_eq!(r2t_fields(&outcome.got), vec![(0, 0, 1024)]);
}

/// A FORMAT UNIT parameter list header with `IMMED=1`.
const IMMED_HEADER: [u8; 4] = [0, 0x02, 0, 0];

/// FORMAT UNIT with `IMMED=1` on LUN 1 of `bind`. `step` sees each turn with
/// what the peer has received.
fn immed_format_session(
    bind: Bind,
    mut step: impl FnMut(&mut HookCtx<'_, UnixStream>, &[u8]) -> Hook,
) -> Vec<u8> {
    let (local, mut peer) = nonblocking_pair();
    let mut command = command_bhs(0x04, 0xA0, 4, 0, 1);
    command[33] = 0x10;
    peer.write_all(&command).unwrap();
    let mut got = Vec::new();
    let mut sent = false;
    drive_session(
        Digest::None,
        Digest::None,
        4096,
        local,
        peer,
        0,
        0,
        Some(bind),
        |ctx| {
            drain(ctx.peer, &mut got);
            if !sent && saw_r2t(&got) {
                ctx.peer
                    .write_all(&data_out_pdu(0, 0, &IMMED_HEADER, true))
                    .unwrap();
                sent = true;
            }
            step(ctx, &got)
        },
    );
    got
}

fn lu_format(state: &TargetThreadState) -> super::FormatState {
    let lun = riscsi_scsi::lun_to_iscsi(lun_1()).expect("lun");
    match state.presence_of(&lun).0 {
        super::LunPresence::Bound { state, .. } => state.format,
        other => panic!("unexpected presence {other:?}"),
    }
}

/// The task slot of the format that waits on the Background turn.
fn background_format(state: &TargetThreadState) -> Option<usize> {
    state
        .commands
        .iter()
        .flatten()
        .find(|command| {
            command.connection.is_background()
                && matches!(
                    command.stage,
                    super::LiveStage::Medium(super::MediumKind::FormatDraining { .. })
                )
        })
        .map(|command| command.task_index)
}

fn free_disk_buffers(ctx: &HookCtx<'_, UnixStream>) -> Option<usize> {
    let name = riscsi_blockdev::BlockDeviceName::new("disk").expect("name");
    let entry = device_named(ctx.state, &name).expect("device");
    ctx.ring.free_buffers(entry.io.region()).ok()
}

/// GOOD goes out first, and the format erases the LU on the Background turn,
/// then gives its task slot and its buffer of zeros back (ADR-0099).
#[test]
fn a_format_with_immed_answers_good_and_erases_on_the_background_turn() {
    for full in [false, true] {
        let (_dir, bind, path) = if full { full_disk() } else { blank_disk() };
        std::fs::write(&path, vec![0x77u8; 4096]).expect("fill");
        let mut detached = false;
        let mut after = None;
        let got = immed_format_session(bind, |ctx, got| {
            detached |= !ctx.state.background.is_empty();
            if status_pdus(got).is_empty() || !detached || !ctx.state.background.is_empty() {
                return Hook::Continue;
            }
            let idle = ctx.state.tasks.occupied_count() == 0;
            after = Some((lu_format(ctx.state), idle, free_disk_buffers(ctx)));
            Hook::Close
        });
        assert_eq!(status_pdus(&got)[0][3], 0, "full {full}");
        assert_eq!(after, Some((super::FormatState::Idle, true, Some(2))));
        assert_eq!(std::fs::read(&path).expect("image"), vec![0u8; 4096]);
    }
}

/// A Connection that drops the GOOD while it still waits in the Transmit
/// queue takes the format with it: the initiator never got GOOD, nothing was
/// erased, and the LU is as it was (ADR-0099).
#[test]
fn a_queued_immed_good_that_is_dropped_leaves_the_lu_idle_and_unerased() {
    let (_dir, bind, path) = full_disk();
    let mut seen = None;
    immed_format_session(bind, |ctx, got| {
        let Some(connection) = ctx.state.connections[0].as_mut() else {
            return Hook::Continue;
        };
        // A send the ring has yet to finish queues the status behind it.
        if saw_r2t(got) && seen.is_none() {
            connection.rest_on_ring = true;
        }
        let queued = connection.outgoing.iter().any(|outgoing| {
            matches!(
                outgoing,
                super::Outgoing::Status {
                    after: super::AfterSend::Format(_),
                    ..
                }
            )
        });
        if !queued {
            return Hook::Continue;
        }
        connection.rest_on_ring = false;
        let held = lu_format(ctx.state);
        ctx.state.drop_queued_statuses(ctx.ring, 0);
        let idle = ctx.state.tasks.occupied_count() == 0;
        seen = Some((held, lu_format(ctx.state), idle, free_disk_buffers(ctx)));
        Hook::Close
    });
    assert_eq!(
        seen,
        Some((
            super::FormatState::Draining,
            super::FormatState::Idle,
            true,
            Some(2)
        ))
    );
    assert_eq!(std::fs::read(&path).expect("image"), vec![0x77u8; 4096]);
}

/// A GOOD that has started may have reached the initiator, so a Connection
/// that drops it then leaves the format running (ADR-0099).
#[test]
fn a_started_immed_good_that_is_dropped_still_formats() {
    let (_dir, bind, path) = full_disk();
    let mut dropped = false;
    let mut after = None;
    immed_format_session(bind, |ctx, _| {
        let sending = ctx.state.connections[0].as_ref().is_some_and(|connection| {
            connection
                .sending
                .as_ref()
                .is_some_and(|run| matches!(run.after, super::AfterSend::Format(_)))
        });
        if !dropped && sending {
            ctx.state.drop_send_run(ctx.ring, 0);
            // As the turn that drops it does when it ends.
            ctx.state.kick_waiting();
            dropped = true;
        }
        if !dropped || !ctx.state.background.is_empty() {
            return Hook::Continue;
        }
        let idle = ctx.state.tasks.occupied_count() == 0;
        after = Some((lu_format(ctx.state), idle, free_disk_buffers(ctx)));
        Hook::Close
    });
    assert_eq!(after, Some((super::FormatState::Idle, true, Some(2))));
    assert_eq!(std::fs::read(&path).expect("image"), vec![0u8; 4096]);
}

/// GOOD already went out, so a failure is a deferred error on the format's
/// I_T_L, and the LU is format corrupt (ADR-0085, ADR-0099).
#[test]
fn a_failed_immed_format_is_a_deferred_error_and_leaves_the_lu_format_corrupt() {
    let (_dir, bind, _path) = blank_disk();
    let mut seen = None;
    immed_format_session(bind, |ctx, _| {
        let Some(task_index) = background_format(ctx.state) else {
            return Hook::Continue;
        };
        let lun = riscsi_scsi::lun_to_iscsi(lun_1()).expect("lun");
        ctx.state.lu_state_mut(&lun).expect("data LU").format =
            super::FormatState::InProgress { progress: 9 };
        ctx.state.finish_medium_error(ctx.ring, task_index);
        seen = Some((
            ctx.state.deferred_errors.get(1, lun_1()),
            lu_format(ctx.state),
            ctx.state.background.is_empty(),
            (ctx.state.tasks.occupied_count() == 0),
        ));
        Hook::Close
    });
    assert_eq!(
        seen,
        Some((
            Some(riscsi_scsi::SenseData::medium_error().deferred()),
            super::FormatState::Corrupt,
            true,
            true
        ))
    );
}

/// A logical unit reset and CLEAR TASK SET leave a format whose GOOD went
/// out running, as they leave the flush of an `IMMED=1` stop (ADR-0099).
#[test]
fn a_reset_or_clear_task_set_leaves_an_immed_format_running() {
    let (_dir, bind, path) = blank_disk();
    std::fs::write(&path, vec![0x77u8; 4096]).expect("fill");
    let mut phase = 0;
    let mut held = Vec::new();
    let mut after = None;
    let got = immed_format_session(bind, |ctx, got| {
        if phase == 0 {
            push_task(ctx.state, Some(older_sequence(lun_1(), 8)));
            phase = 1;
        }
        if phase == 1 && background_format(ctx.state).is_some() {
            ctx.peer.write_all(&lu_reset(1, 1)).unwrap();
            phase = 2;
        }
        if phase == 2 && tmf_responses(got).len() == 1 {
            held.push(background_format(ctx.state).is_some());
            ctx.peer.write_all(&clear_set(1, 2)).unwrap();
            phase = 3;
        }
        if phase == 3 && tmf_responses(got).len() == 2 {
            held.push(background_format(ctx.state).is_some());
            pop_task(ctx.state);
            ctx.state.kick_ready();
            phase = 4;
        }
        if phase == 4 && ctx.state.background.is_empty() {
            after = Some(lu_format(ctx.state));
            return Hook::Close;
        }
        Hook::Continue
    });
    assert_eq!(status_pdus(&got)[0][3], 0);
    assert_eq!(held, [true, true], "the format still waits");
    assert_eq!(after, Some(super::FormatState::Idle));
    assert_eq!(std::fs::read(&path).expect("image"), vec![0u8; 4096]);
}

/// The Connection and its Session go, and the format runs to its end with
/// no Session to report to (ADR-0099).
#[test]
fn a_closed_connection_leaves_an_immed_format_running() {
    let (_dir, bind, path) = blank_disk();
    std::fs::write(&path, vec![0x77u8; 4096]).expect("fill");
    let mut phase = 0;
    let mut finished = false;
    immed_format_session(bind, |ctx, _| {
        if phase == 0 {
            push_task(ctx.state, Some(older_sequence(lun_1(), 8)));
            phase = 1;
        }
        if phase == 1 && background_format(ctx.state).is_some() {
            ctx.state
                .fault_close(ctx.ring, 0, CloseCause::Internal("test"));
            pop_task(ctx.state);
            ctx.state.kick_ready();
            phase = 2;
        }
        if ctx.state.connections.iter().all(Option::is_none) {
            for format in &ctx.state.background {
                assert_eq!(format.tsih, None, "its Session has ended");
            }
        }
        if phase == 2 && ctx.state.background.is_empty() {
            finished = true;
        }
        Hook::Continue
    });
    assert!(finished, "the format ran to its end");
    assert_eq!(std::fs::read(&path).expect("image"), vec![0u8; 4096]);
}

/// Shutdown catches a format with `IMMED=1` in its GOOD: its buffer of zeros
/// goes back before the Block Device unbinds, and the format never starts.
#[test]
fn shutdown_during_an_immed_good_gives_the_zeros_back_and_erases_nothing() {
    let (_dir, bind, path) = full_disk();
    let (reply_tx, mut reply_rx) = tokio::sync::oneshot::channel();
    let mut reply_tx = Some(reply_tx);
    let mut zeros_held = None;
    let holds_zeros = |after: &super::AfterSend| matches!(after, super::AfterSend::Format(format) if format.zeros.is_some());
    immed_format_session(bind, |ctx, _| {
        let Some(connection) = ctx.state.connections[0].as_ref() else {
            return Hook::Continue;
        };
        let answering = connection
            .sending
            .as_ref()
            .is_some_and(|run| holds_zeros(&run.after))
            || connection.outgoing.iter().any(|outgoing| {
                matches!(outgoing, super::Outgoing::Status { after, .. } if holds_zeros(after))
            });
        if answering && let Some(reply) = reply_tx.take() {
            let _ = ctx.state.begin_shutdown(ctx.ring, reply, false);
            zeros_held = Some(ctx.state.connections.iter().flatten().any(|connection| {
                connection
                    .sending
                    .as_ref()
                    .is_some_and(|run| holds_zeros(&run.after))
                    || connection.outgoing.iter().any(|outgoing| {
                        matches!(outgoing, super::Outgoing::Status { after, .. }
                            if holds_zeros(after))
                    })
            }));
        }
        Hook::Continue
    });
    assert_eq!(zeros_held, Some(false), "the zeros went back at shutdown");
    assert!(
        matches!(reply_rx.try_recv(), Ok(Ok(()))),
        "shutdown finished"
    );
    assert_eq!(std::fs::read(&path).expect("image"), vec![0x77u8; 4096]);
}

/// A command admitted behind a format with `IMMED=1`, before its header
/// arrived, still waits for the erase after GOOD has gone out: the format
/// keeps its claim on the LU until it ends (ADR-0099).
#[test]
fn a_command_behind_an_immed_format_waits_for_the_erase() {
    TASK_SLOTS.set(2);
    let (_dir, bind, path) = blank_disk();
    std::fs::write(&path, vec![0x77u8; 4096]).expect("fill");
    let (local, mut peer) = nonblocking_pair();
    let mut command = command_bhs(0x04, 0xA0, 4, 0, 1);
    command[33] = 0x10;
    peer.write_all(&command).unwrap();
    let mut got = Vec::new();
    let mut phase = 0;
    drive_session(
        Digest::None,
        Digest::None,
        4096,
        local,
        peer,
        0,
        0,
        Some(bind),
        |ctx| {
            drain(ctx.peer, &mut got);
            if phase == 0 && saw_r2t(&got) {
                ctx.peer.write_all(&read10_tagged(1, 1, 0x77)).unwrap();
                phase = 1;
            } else if phase == 1 && ctx.state.tasks.tasks().count() == 2 {
                ctx.peer
                    .write_all(&data_out_pdu(0, 0, &IMMED_HEADER, true))
                    .unwrap();
                phase = 2;
            }
            if status_pdus(&got).len() == 2 {
                Hook::Close
            } else {
                Hook::Continue
            }
        },
    );
    TASK_SLOTS.set(1);
    let statuses = status_pdus(&got);
    assert_eq!((statuses[0][3], statuses[1][3]), (0, 0));
    assert_eq!(
        data_in_payload(&got),
        vec![0u8; 512],
        "the READ ran after the erase"
    );
}

const EJECT: u8 = 0x02;
const LOAD: u8 = 0x03;

#[test]
fn an_ejected_medium_reports_tray_open_until_a_load() {
    let statuses = run_in_order_on(
        true,
        &[
            start_stop_bhs(0, EJECT, 0),
            command_bhs(0x00, 0x80, 0, 1, 1),
            command_bhs(0x25, 0xC0, 8, 2, 1),
            start_stop_bhs(0, 0x01, 3),
            read10(1, 1, 4),
            start_stop_bhs(0, LOAD, 5),
            command_bhs(0x00, 0x80, 0, 6, 1),
        ],
    );
    let tray_open = (0x02, 0x3A, 0x02);
    assert_eq!(statuses.len(), 7);
    assert_eq!(statuses[0][3], 0, "eject");
    assert_eq!(sense_of(&statuses[1]), tray_open, "TEST UNIT READY");
    assert_eq!(sense_of(&statuses[2]), tray_open, "READ CAPACITY");
    assert_eq!(statuses[3][3], 0, "a start");
    assert_eq!(sense_of(&statuses[4]), tray_open, "a start loads nothing");
    assert_eq!(statuses[5][3], 0, "load");
    assert_eq!(statuses[6][3], 0, "TEST UNIT READY after the load");
}

#[test]
fn a_prevention_refuses_an_eject_and_not_a_load() {
    let statuses = run_in_order_on(
        true,
        &[
            prevent_allow_bhs(1, 0),
            start_stop_bhs(0, EJECT, 1),
            command_bhs(0x00, 0x80, 0, 2, 1),
            start_stop_bhs(0, LOAD, 3),
        ],
    );
    assert_eq!(statuses.len(), 4);
    assert_eq!(sense_of(&statuses[1]), (0x05, 0x53, 0x02));
    assert_eq!(statuses[2][3], 0, "the medium stays in");
    assert_eq!(statuses[3][3], 0, "a load is allowed");
}

#[test]
fn a_fixed_medium_refuses_an_eject() {
    let statuses = run_in_order(&[
        start_stop_bhs(0, EJECT, 0),
        command_bhs(0x00, 0x80, 0, 1, 1),
    ]);
    assert_eq!(sense_of(&statuses[0]), (0x05, 0x24, 0x00));
    assert_eq!(statuses[1][3], 0);
}

#[test]
fn a_change_of_medium_is_told_to_the_other_sessions_only() {
    let (_dir, mut bind, _path) = blank_disk();
    bind.removable = true;
    let (local, mut peer) = nonblocking_pair();
    peer.write_all(&command_bhs(0x00, 0x80, 0, 0, 1)).unwrap();
    let mut got = Vec::new();
    let mut seen = Vec::new();
    let pending = |state: &TargetThreadState, tsih: u16| {
        state
            .session(tsih)
            .and_then(|session| session.attentions.oldest(lun_1()))
    };
    drive_session(
        Digest::None,
        Digest::None,
        4096,
        local,
        peer,
        0,
        0,
        Some(bind),
        |ctx| {
            drain(ctx.peer, &mut got);
            let statuses = status_pdus(&got).len();
            if seen.len() < statuses {
                if statuses == 1 {
                    ctx.state.sessions.push(Some(other_session(9)));
                }
                let own = ctx.state.sessions.iter().flatten().find(|s| s.tsih != 9);
                let own = own.expect("own Session").tsih;
                seen.push((pending(ctx.state, own), pending(ctx.state, 9)));
                let next = match statuses {
                    1 => start_stop_bhs(0, EJECT, 1),
                    2 => start_stop_bhs(0, EJECT, 2),
                    3 => start_stop_bhs(0, LOAD, 3),
                    _ => return Hook::Close,
                };
                ctx.peer.write_all(&next).unwrap();
            }
            Hook::Continue
        },
    );
    assert!(status_pdus(&got).iter().all(|status| status[3] == 0));
    assert_eq!(
        seen,
        [
            (None, None),
            (None, Some(UnitAttention::MediumRemoved)),
            (None, Some(UnitAttention::MediumRemoved)),
            (None, Some(UnitAttention::NotReadyToReadyChange)),
        ]
    );
}

/// A load during the flush of an `IMMED=1` eject finds the LU Stopped, not
/// Stopping, so it answers GOOD at once and the flush goes on (ADR-0100).
#[test]
fn a_load_during_the_flush_of_an_immed_eject_answers_at_once() {
    let (_dir, mut bind, _path) = blank_disk();
    bind.removable = true;
    let (local, mut peer) = nonblocking_pair();
    peer.write_all(&start_stop_bhs(0x01, EJECT, 0)).unwrap();
    let lun = riscsi_scsi::lun_to_iscsi(lun_1()).expect("lun");
    let mut got = Vec::new();
    let mut during_flush = None;
    let mut sent_tur = false;
    drive_window(2, 4096, local, peer, Some(bind), |ctx| {
        drain(ctx.peer, &mut got);
        let statuses = status_pdus(&got).len();
        if statuses == 1 && during_flush.is_none() && silent_flush_runs(ctx.state) {
            let power = match ctx.state.presence_of(&lun).0 {
                super::LunPresence::Bound { state, .. } => state.power,
                other => panic!("unexpected presence {other:?}"),
            };
            during_flush = Some(power);
            ctx.peer.write_all(&start_stop_bhs(0, LOAD, 1)).unwrap();
        }
        if statuses == 2 && !sent_tur {
            ctx.peer
                .write_all(&command_bhs(0x00, 0x80, 0, 2, 1))
                .unwrap();
            sent_tur = true;
        }
        if statuses == 3 {
            Hook::Close
        } else {
            Hook::Continue
        }
    });
    assert_eq!(during_flush, Some(super::Power::Stopped), "not Stopping");
    let statuses = status_pdus(&got);
    assert!(
        statuses.iter().all(|status| status[3] == 0),
        "eject, load, TUR"
    );
}

/// A Raw File Block Device of 4 KiB, to bind with `lun insert_medium`.
fn raw_device(
    dir: &tempfile::TempDir,
    name: &str,
) -> (
    riscsi_blockdev::BlockDeviceName,
    std::sync::Arc<dyn riscsi_blockdev::BlockDevice>,
) {
    let path = dir.path().join(name);
    std::fs::write(&path, vec![0u8; 4096]).expect("image");
    let name = riscsi_blockdev::BlockDeviceName::new(name).expect("name");
    let device: std::sync::Arc<dyn riscsi_blockdev::BlockDevice> = std::sync::Arc::new(
        riscsi_blockdev::RawFileBlockDevice::open(
            name.clone(),
            riscsi_blockdev::RawFileBlockDeviceConfig::new(&path),
        )
        .expect("open disk"),
    );
    (name, device)
}

/// Run `lun remove_medium` on `state`, and what it answered at once.
fn remove_medium_now(
    state: &mut TargetThreadState,
    ring: &IORing,
    number: u64,
) -> Option<Result<(), TargetError>> {
    let (reply, mut answer) = tokio::sync::oneshot::channel();
    let _ = state.remove_medium(ring, riscsi_scsi::LunNumber::new(number), reply);
    answer.try_recv().ok()
}

/// `lun insert_medium` and `lun remove_medium` work on removable LUNs only,
/// an insert fills an unbound one, and a removal leaves the LU in its first
/// state (ADR-0100).
#[test]
fn lun_insert_and_remove_medium_on_a_removable_lun() {
    let dir = tempfile::tempdir().expect("tempdir");
    let ring = IORing::new(32, 12).expect("loop");
    let mut state = idle_state();
    let removable = riscsi_scsi::LunNumber::new(1);
    state
        .add_lun(&ring, removable, None, true)
        .expect("add removable");
    let fixed_name = bound_device(&mut state, &ring, &dir, 2, "fixed");
    let refusal = |result: Result<(), TargetError>| result.expect_err("refused").to_string();

    let lun_0 = riscsi_scsi::LunNumber::ADMINISTRATIVE;
    assert!(refusal(state.insert_medium(&ring, lun_0, raw_device(&dir, "a"))).contains("LUN 0"));
    let fixed = riscsi_scsi::LunNumber::new(2);
    assert!(refusal(state.insert_medium(&ring, fixed, raw_device(&dir, "b"))).contains("fixed"));
    assert_eq!(
        state.insert_medium(&ring, riscsi_scsi::LunNumber::new(7), raw_device(&dir, "c")),
        Err(TargetError::LunNotFound(7))
    );
    let no_device = remove_medium_now(&mut state, &ring, 1).expect("answer");
    assert!(refusal(no_device).contains("no Block Device"));
    let fixed_removal = remove_medium_now(&mut state, &ring, 2).expect("answer");
    assert!(refusal(fixed_removal).contains("only lun destroy"));
    assert!(
        state.slot_named(&fixed_name).is_some(),
        "the fixed LUN kept its device"
    );

    let (name, device) = raw_device(&dir, "medium");
    state
        .insert_medium(&ring, removable, (name.clone(), device))
        .expect("bind");
    assert!(state.slot_named(&name).is_some());
    let again = state.insert_medium(&ring, removable, raw_device(&dir, "other"));
    assert!(refusal(again).contains("already has"));

    let lun = riscsi_scsi::lun_to_iscsi(removable).expect("lun");
    let state_of = |state: &mut TargetThreadState| *state.lu_state_mut(&lun).expect("data LU");
    {
        let lu = state.lu_state_mut(&lun).expect("data LU");
        lu.power = super::Power::Stopped;
        lu.format = super::FormatState::Corrupt;
        lu.medium = super::Medium::Ejected;
    }
    assert_eq!(remove_medium_now(&mut state, &ring, 1), Some(Ok(())));
    assert!(state.slot_named(&name).is_none(), "the device unbound");
    assert_eq!(state_of(&mut state), super::LuState::default());
    let status = state.status();
    let entry = status
        .luns
        .iter()
        .find(|lun| lun.number == 1)
        .expect("LUN 1 stays");
    assert_eq!(entry.medium, crate::target::MediumStatus::None);
    assert!(entry.removable);
}

/// An insert and a removal tell every I_T_L of the LU, and a prevention holds
/// off the removal as it holds off `lun destroy`. The change of INQUIRY data
/// that the insert raised is still pending at the removal, so it keeps its
/// place ahead of MEDIUM NOT PRESENT (ADR-0135).
#[test]
fn lun_insert_and_remove_medium_raise_on_every_itl_and_a_prevention_refuses_removal() {
    let dir = tempfile::tempdir().expect("tempdir");
    let ring = IORing::new(32, 12).expect("loop");
    let mut state = idle_state();
    let number = riscsi_scsi::LunNumber::new(1);
    state
        .add_lun(&ring, number, None, true)
        .expect("add removable");
    state.sessions.push(Some(other_session(9)));
    let pending = |state: &TargetThreadState| {
        state
            .session(9)
            .and_then(|session| session.attentions.oldest(number))
    };

    let report = |state: &mut TargetThreadState, kind| {
        assert_eq!(pending(state), Some(kind));
        state.sessions.iter_mut().flatten().for_each(|session| {
            session
                .attentions
                .clear(Clearing::Reported { lun: number, kind })
        });
    };

    state
        .insert_medium(&ring, number, raw_device(&dir, "medium"))
        .expect("bind");
    report(&mut state, UnitAttention::NotReadyToReadyChange);
    assert_eq!(pending(&state), Some(UnitAttention::InquiryDataHasChanged));

    state
        .sessions
        .iter_mut()
        .flatten()
        .for_each(|session| session.prevented.push(number));
    assert_eq!(
        remove_medium_now(&mut state, &ring, 1),
        Some(Err(TargetError::LunInUse {
            lun: 1,
            holder: "an initiator prevents its removal"
        }))
    );
    state.end_preventions(number);
    assert_eq!(remove_medium_now(&mut state, &ring, 1), Some(Ok(())));
    report(&mut state, UnitAttention::InquiryDataHasChanged);
    report(&mut state, UnitAttention::MediumRemoved);
    assert_eq!(pending(&state), None);
}

/// `lun remove_medium` ends the commands on the LU as `lun destroy` does, but
/// with MEDIUM NOT PRESENT, because the LU stays (ADR-0100).
#[test]
fn lun_remove_medium_ends_two_commands_with_medium_not_present() {
    let (_dir, mut bind) = raw_with_pattern(&[0x3Cu8; 4096]);
    bind.removable = true;
    let (local, mut peer) = nonblocking_pair();
    peer.write_all(&write10_at(4, 1, 0, ITT_A)).unwrap();
    peer.write_all(&with_itt(read10(1, 1, 1), ITT_B)).unwrap();
    let mut got = Vec::new();
    let mut receiver = None;
    let mut answer = None;
    let mut left = None;
    drive_window(2, 4096, local, peer, Some(bind), |ctx| {
        drain(ctx.peer, &mut got);
        if receiver.is_none()
            && write_collects_and_read_runs(ctx.state)
            && ttt_of(&got, ITT_A).is_some()
        {
            let (reply, waiting) = tokio::sync::oneshot::channel();
            let _ = ctx
                .state
                .remove_medium(ctx.ring, riscsi_scsi::LunNumber::new(1), reply);
            receiver = Some(waiting);
            let ttt = ttt_of(&got, ITT_A).expect("R2T");
            let data = data_out_of(ITT_A, ttt, 0, 0, &[0xAAu8; 512], true);
            ctx.peer.write_all(&data).unwrap();
            ctx.peer
                .write_all(&with_itt(test_unit_ready(0, 2), ITT_C))
                .unwrap();
        }
        if answer.is_none()
            && let Some(waiting) = receiver.as_mut()
        {
            answer = waiting.try_recv().ok();
        }
        if status_pdus(&got).len() == 3 && answer.is_some() {
            left = Some((
                no_command_left(ctx.state),
                in_flight(ctx.state),
                ctx.state.buffered_ios.iter().all(Option::is_none),
            ));
            Hook::Close
        } else {
            Hook::Continue
        }
    });
    assert!(matches!(answer, Some(Ok(()))), "{answer:?}");
    assert_eq!(left, Some((true, Some(0), true)));
    let mut statuses = status_pdus(&got);
    statuses.sort_by_key(|pdu| read_be_u32(&pdu[16..20]));
    assert_eq!(sense_of(&statuses[0]), (0x02, 0x3A, 0x00), "the WRITE");
    assert_eq!(sense_of(&statuses[1]), (0x02, 0x3A, 0x00), "the READ");
    assert_eq!(statuses[2][3], 0, "LUN 0 goes on");
}

/// The Target thread moves socket transfers and wakeups on every turn. Above
/// 128 bytes those moves become `memmove` calls, which cost a 144-byte
/// `InflightPdu` about 9% more instructions per command.
#[test]
fn what_a_turn_moves_stays_within_128_bytes() {
    assert!(std::mem::size_of::<super::InflightPdu>() <= 128);
    assert!(std::mem::size_of::<super::Wakeup>() <= 128);
}

/// A Raw File whose host storage can go, as a removed disk does: once gone,
/// every transfer fails before its Ring operation, and a probe finds the
/// loss (ADR-0109).
struct GoneDisk {
    inner: riscsi_blockdev::RawFileBlockDevice,
    gone: std::sync::Arc<std::sync::atomic::AtomicBool>,
    lost: std::sync::Arc<riscsi_blockdev::LostFlag>,
}

impl GoneDisk {
    fn gone(&self) -> bool {
        self.gone.load(std::sync::atomic::Ordering::Relaxed)
    }

    fn refuse(scratch: Option<uring::Buffer>) -> riscsi_blockdev::Error {
        drop(scratch);
        riscsi_blockdev::Error::InvalidIo("the disk is gone".into())
    }
}

impl riscsi_blockdev::BlockDevice for GoneDisk {
    fn name(&self) -> &riscsi_blockdev::BlockDeviceName {
        self.inner.name()
    }

    fn logical_block_size(&self) -> riscsi_blockdev::LogicalBlockSize {
        self.inner.logical_block_size()
    }

    fn capacity_bytes(&self) -> u64 {
        self.inner.capacity_bytes()
    }

    fn path(&self) -> &std::path::Path {
        self.inner.path()
    }

    fn layer_fds(&self) -> &[OwnedFd] {
        self.inner.layer_fds()
    }

    fn backend_kind(&self) -> riscsi_blockdev::BlockDeviceBackendKind {
        riscsi_blockdev::BlockDeviceBackendKind::HostBlockDevice
    }

    fn provisioning(&self) -> riscsi_blockdev::Provisioning {
        riscsi_blockdev::Provisioning::Full
    }

    fn lost_flag(&self) -> Option<&std::sync::Arc<riscsi_blockdev::LostFlag>> {
        Some(&self.lost)
    }

    fn probe_lost(&self) -> bool {
        if self.gone() {
            self.lost.set();
        }
        self.is_lost()
    }

    fn begin_read(
        &self,
        ring: &IORing,
        fds: &Rc<[OwnedFd]>,
        offset: u64,
        buf: uring::Buffer,
        len: usize,
        scratch: Option<uring::Buffer>,
    ) -> Result<Box<dyn riscsi_blockdev::MediumTransfer>, riscsi_blockdev::Error> {
        if self.gone() {
            ring.give_back(buf);
            return Err(Self::refuse(scratch));
        }
        self.inner.begin_read(ring, fds, offset, buf, len, scratch)
    }

    fn begin_write(
        &self,
        ring: &IORing,
        fds: &Rc<[OwnedFd]>,
        offset: u64,
        buf: uring::Buffer,
        len: usize,
        scratch: Option<uring::Buffer>,
    ) -> Result<Box<dyn riscsi_blockdev::MediumTransfer>, riscsi_blockdev::Error> {
        if self.gone() {
            ring.give_back(buf);
            return Err(Self::refuse(scratch));
        }
        self.inner.begin_write(ring, fds, offset, buf, len, scratch)
    }

    fn begin_flush(
        &self,
        ring: &IORing,
        fds: &Rc<[OwnedFd]>,
        scratch: Option<uring::Buffer>,
    ) -> Result<Box<dyn riscsi_blockdev::MediumTransfer>, riscsi_blockdev::Error> {
        if self.gone() {
            return Err(Self::refuse(scratch));
        }
        self.inner.begin_flush(ring, fds, scratch)
    }

    fn begin_unmap(
        &self,
        ring: &IORing,
        fds: &Rc<[OwnedFd]>,
        offset: u64,
        len: u64,
        scratch: Option<uring::Buffer>,
    ) -> Result<Box<dyn riscsi_blockdev::MediumTransfer>, riscsi_blockdev::Error> {
        if self.gone() {
            return Err(Self::refuse(scratch));
        }
        self.inner.begin_unmap(ring, fds, offset, len, scratch)
    }
}

/// LUN 1 on a [`GoneDisk`] whose disk is gone already, and the switch that
/// says so.
fn gone_disk(
    removable: bool,
) -> (
    tempfile::TempDir,
    Bind,
    std::sync::Arc<std::sync::atomic::AtomicBool>,
) {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("disk");
    std::fs::write(&path, vec![0u8; 4096]).expect("image");
    let name = riscsi_blockdev::BlockDeviceName::new("disk").expect("name");
    let gone = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
    let device: std::sync::Arc<dyn riscsi_blockdev::BlockDevice> = std::sync::Arc::new(GoneDisk {
        inner: riscsi_blockdev::RawFileBlockDevice::open(
            name.clone(),
            riscsi_blockdev::RawFileBlockDeviceConfig::new(&path),
        )
        .expect("open disk"),
        gone: std::sync::Arc::clone(&gone),
        lost: std::sync::Arc::default(),
    });
    (
        dir,
        Bind {
            number: 1,
            removable,
            device: Some((name, device)),
        },
        gone,
    )
}

/// Run `commands` one after another on a disk that is gone, and the
/// statuses they got.
fn run_on_gone_disk(commands: &[[u8; BHS_LENGTH]]) -> Vec<Vec<u8>> {
    let (_dir, bind, _gone) = gone_disk(false);
    let (local, peer) = nonblocking_pair();
    let mut got = Vec::new();
    let mut queued = 0;
    drive_session(
        Digest::None,
        Digest::None,
        4096,
        local,
        peer,
        0,
        0,
        Some(bind),
        |ctx| {
            drain(ctx.peer, &mut got);
            if push_ready(ctx.peer, &got, commands, &mut queued) {
                Hook::Close
            } else {
                Hook::Continue
            }
        },
    );
    status_pdus(&got)
}

fn read_capacity10(lun: u8, cmd_sn: u32) -> [u8; BHS_LENGTH] {
    command_bhs(0x25, 0xC0, 8, cmd_sn, lun)
}

/// A transfer that fails on a disk that is gone reports MEDIUM NOT PRESENT,
/// not MEDIUM ERROR, and the LU says so once on its I_T_L too (ADR-0109).
#[test]
fn a_read_on_a_disk_that_is_gone_reports_the_lost_medium() {
    let statuses = run_on_gone_disk(&[
        read10(1, 1, 0),
        test_unit_ready(1, 1),
        test_unit_ready(1, 2),
        read_capacity10(1, 3),
        start_stop_bhs(0, 0x01, 4),
        inquiry(1, 5),
    ]);
    assert_eq!(statuses.len(), 6);
    assert_eq!(sense_of(&statuses[0]), (0x02, 0x3A, 0x00), "the READ");
    assert_eq!(
        sense_of(&statuses[1]),
        (0x06, 0x3A, 0x00),
        "the unit attention"
    );
    assert_eq!(
        sense_of(&statuses[2]),
        (0x02, 0x3A, 0x00),
        "TEST UNIT READY"
    );
    assert_eq!(sense_of(&statuses[3]), (0x02, 0x3A, 0x00), "READ CAPACITY");
    assert_eq!(
        sense_of(&statuses[4]),
        (0x02, 0x3A, 0x00),
        "START STOP UNIT"
    );
    assert_eq!(statuses[5][3], 0, "INQUIRY still answers");
}

/// TEST UNIT READY looks for the disk itself, so a loss shows before any
/// transfer fails. The command that finds it reports MEDIUM NOT PRESENT, and
/// the next one on its I_T_L reports the unit attention.
#[test]
fn test_unit_ready_finds_a_disk_that_is_gone() {
    let statuses = run_on_gone_disk(&[
        test_unit_ready(1, 0),
        test_unit_ready(1, 1),
        test_unit_ready(1, 2),
        request_sense(1, 3),
    ]);
    assert_eq!(sense_of(&statuses[0]), (0x02, 0x3A, 0x00));
    assert_eq!(
        sense_of(&statuses[1]),
        (0x06, 0x3A, 0x00),
        "the unit attention"
    );
    assert_eq!(sense_of(&statuses[2]), (0x02, 0x3A, 0x00), "raised once");
    assert_eq!(statuses[3][3], 0, "REQUEST SENSE answers with data");
}

/// REQUEST SENSE reports the lost medium as the state of the LU.
#[test]
fn request_sense_reports_a_lost_medium() {
    let (_dir, bind, _gone) = gone_disk(false);
    let (local, peer) = nonblocking_pair();
    let commands = [
        test_unit_ready(1, 0),
        test_unit_ready(1, 1),
        request_sense(1, 2),
    ];
    let mut got = Vec::new();
    let mut queued = 0;
    drive_session(
        Digest::None,
        Digest::None,
        4096,
        local,
        peer,
        0,
        0,
        Some(bind),
        |ctx| {
            drain(ctx.peer, &mut got);
            if push_ready(ctx.peer, &got, &commands, &mut queued) {
                Hook::Close
            } else {
                Hook::Continue
            }
        },
    );
    let sense = data_in_payload(&got);
    assert_eq!((sense[2], sense[12], sense[13]), (0x02, 0x3A, 0x00));
}

/// A prevention keeps nothing in place once the medium is lost, so the
/// operator can take the LUN down (ADR-0109), and `lun show` says lost.
#[test]
fn a_lost_medium_shows_and_does_not_hold_off_lun_destroy() {
    let (_dir, bind, _gone) = gone_disk(false);
    let (local, peer) = nonblocking_pair();
    let commands = [prevent_allow_bhs(1, 0), test_unit_ready(1, 1)];
    let mut got = Vec::new();
    let mut queued = 0;
    let mut seen = None;
    drive_session(
        Digest::None,
        Digest::None,
        4096,
        local,
        peer,
        0,
        0,
        Some(bind),
        |ctx| {
            drain(ctx.peer, &mut got);
            if !push_ready(ctx.peer, &got, &commands, &mut queued) {
                return Hook::Continue;
            }
            let medium = ctx
                .state
                .status()
                .luns
                .iter()
                .find(|lun| lun.number == 1)
                .map(|lun| lun.medium);
            let prevented = ctx.state.removal_prevented(lun_1());
            seen = Some((medium, prevented, close_lun_refusal(ctx)));
            Hook::Close
        },
    );
    let statuses = status_pdus(&got);
    assert_eq!(statuses[0][3], 0, "the prevention");
    assert_eq!(sense_of(&statuses[1]), (0x02, 0x3A, 0x00));
    assert_eq!(
        seen,
        Some((Some(crate::target::MediumStatus::Lost), true, None))
    );
}

/// An LU that reported its medium lost has said MEDIUM NOT PRESENT, so a
/// `lun remove_medium` after it raises no second one (ADR-0109). Its VPD
/// pages change all the same, so it raises INQUIRY DATA HAS CHANGED
/// (ADR-0135).
#[test]
fn lun_remove_medium_of_a_lost_medium_raises_only_inquiry_data_has_changed() {
    let (_dir, bind, _gone) = gone_disk(true);
    let (local, peer) = nonblocking_pair();
    let first = [test_unit_ready(1, 0), test_unit_ready(1, 1)];
    let after = [test_unit_ready(1, 2), test_unit_ready(1, 3)].concat();
    let mut got = Vec::new();
    let mut queued = 0;
    let mut unbound = None;
    drive_session(
        Digest::None,
        Digest::None,
        4096,
        local,
        peer,
        0,
        0,
        Some(bind),
        |ctx| {
            drain(ctx.peer, &mut got);
            if unbound.is_none() {
                if push_ready(ctx.peer, &got, &first, &mut queued) {
                    let (reply, mut answer) = tokio::sync::oneshot::channel();
                    let _ = ctx.state.remove_medium(ctx.ring, lun_1(), reply);
                    unbound = Some(answer.try_recv().ok());
                    ctx.peer.write_all(&after).unwrap();
                }
                return Hook::Continue;
            }
            if status_pdus(&got).len() == 4 {
                Hook::Close
            } else {
                Hook::Continue
            }
        },
    );
    assert!(matches!(unbound, Some(Some(Ok(())))), "{unbound:?}");
    let statuses = status_pdus(&got);
    assert_eq!(sense_of(&statuses[0]), (0x02, 0x3A, 0x00));
    assert_eq!(sense_of(&statuses[1]), (0x06, 0x3A, 0x00));
    assert_eq!(
        sense_of(&statuses[2]),
        (0x06, 0x3F, 0x03),
        "no second MEDIUM NOT PRESENT"
    );
    assert_eq!(sense_of(&statuses[3]), (0x02, 0x3A, 0x00));
}

/// A disk that fails but is still there keeps MEDIUM ERROR, and is not
/// lost.
#[test]
fn a_disk_that_is_present_keeps_medium_error() {
    let (_dir, mut bind, gone) = gone_disk(false);
    gone.store(false, std::sync::atomic::Ordering::Relaxed);
    let (name, device) = bind.device.take().expect("bound");
    let failing: std::sync::Arc<dyn riscsi_blockdev::BlockDevice> =
        std::sync::Arc::new(FailingDisk(device));
    bind.device = Some((name, std::sync::Arc::clone(&failing)));
    let (local, peer) = nonblocking_pair();
    let commands = [read10(1, 1, 0), test_unit_ready(1, 1)];
    let mut got = Vec::new();
    let mut queued = 0;
    drive_session(
        Digest::None,
        Digest::None,
        4096,
        local,
        peer,
        0,
        0,
        Some(bind),
        |ctx| {
            drain(ctx.peer, &mut got);
            if push_ready(ctx.peer, &got, &commands, &mut queued) {
                Hook::Close
            } else {
                Hook::Continue
            }
        },
    );
    let statuses = status_pdus(&got);
    assert_eq!(sense_of(&statuses[0]), (0x03, 0x11, 0x00));
    assert_eq!(statuses[1][3], 0, "TEST UNIT READY finds the disk there");
    assert!(!failing.is_lost());
}

/// A disk that is there and fails every read.
struct FailingDisk(std::sync::Arc<dyn riscsi_blockdev::BlockDevice>);

impl riscsi_blockdev::BlockDevice for FailingDisk {
    fn name(&self) -> &riscsi_blockdev::BlockDeviceName {
        self.0.name()
    }

    fn logical_block_size(&self) -> riscsi_blockdev::LogicalBlockSize {
        self.0.logical_block_size()
    }

    fn capacity_bytes(&self) -> u64 {
        self.0.capacity_bytes()
    }

    fn path(&self) -> &std::path::Path {
        self.0.path()
    }

    fn layer_fds(&self) -> &[OwnedFd] {
        self.0.layer_fds()
    }

    fn backend_kind(&self) -> riscsi_blockdev::BlockDeviceBackendKind {
        self.0.backend_kind()
    }

    fn provisioning(&self) -> riscsi_blockdev::Provisioning {
        self.0.provisioning()
    }

    fn probe_lost(&self) -> bool {
        self.0.probe_lost()
    }

    fn lost_flag(&self) -> Option<&std::sync::Arc<riscsi_blockdev::LostFlag>> {
        self.0.lost_flag()
    }

    fn begin_read(
        &self,
        ring: &IORing,
        _fds: &Rc<[OwnedFd]>,
        _offset: u64,
        buf: uring::Buffer,
        _len: usize,
        scratch: Option<uring::Buffer>,
    ) -> Result<Box<dyn riscsi_blockdev::MediumTransfer>, riscsi_blockdev::Error> {
        ring.give_back(buf);
        Err(GoneDisk::refuse(scratch))
    }

    fn begin_write(
        &self,
        ring: &IORing,
        fds: &Rc<[OwnedFd]>,
        offset: u64,
        buf: uring::Buffer,
        len: usize,
        scratch: Option<uring::Buffer>,
    ) -> Result<Box<dyn riscsi_blockdev::MediumTransfer>, riscsi_blockdev::Error> {
        self.0.begin_write(ring, fds, offset, buf, len, scratch)
    }

    fn begin_flush(
        &self,
        ring: &IORing,
        fds: &Rc<[OwnedFd]>,
        scratch: Option<uring::Buffer>,
    ) -> Result<Box<dyn riscsi_blockdev::MediumTransfer>, riscsi_blockdev::Error> {
        self.0.begin_flush(ring, fds, scratch)
    }

    fn begin_unmap(
        &self,
        ring: &IORing,
        fds: &Rc<[OwnedFd]>,
        offset: u64,
        len: u64,
        scratch: Option<uring::Buffer>,
    ) -> Result<Box<dyn riscsi_blockdev::MediumTransfer>, riscsi_blockdev::Error> {
        self.0.begin_unmap(ring, fds, offset, len, scratch)
    }
}

/// A Raw File of `image` bound to LUN `number`.
fn copy_disk(
    state: &mut TargetThreadState,
    ring: &IORing,
    dir: &tempfile::TempDir,
    number: u64,
    image: &[u8],
) -> std::path::PathBuf {
    copy_disk_read_only(state, ring, dir, number, image, false)
}

/// As [`copy_disk`], on a read-only Block Device when `read_only`.
fn copy_disk_read_only(
    state: &mut TargetThreadState,
    ring: &IORing,
    dir: &tempfile::TempDir,
    number: u64,
    image: &[u8],
    read_only: bool,
) -> std::path::PathBuf {
    let path = dir.path().join(format!("disk{number}"));
    std::fs::write(&path, image).expect("image");
    let name = riscsi_blockdev::BlockDeviceName::new(format!("disk{number}")).expect("name");
    let device: std::sync::Arc<dyn riscsi_blockdev::BlockDevice> = std::sync::Arc::new(
        riscsi_blockdev::RawFileBlockDevice::open(
            name.clone(),
            riscsi_blockdev::RawFileBlockDeviceConfig::new(&path).with_read_only(read_only),
        )
        .expect("open disk"),
    );
    state
        .add_lun(
            ring,
            riscsi_scsi::LunNumber::new(number),
            Some((name, device)),
            false,
        )
        .expect("add lun");
    path
}

/// An identification target descriptor naming LUN `number` of the test
/// Target by its LU designator (ADR-0112).
fn copy_target(number: u64) -> Vec<u8> {
    let designator = riscsi_scsi::inquiry::logical_unit_designator("iqn.target", number);
    let mut descriptor = vec![0u8; 32];
    descriptor[0] = 0xE4;
    descriptor[4] = 0x01;
    descriptor[7] = designator.len() as u8;
    descriptor[8..8 + designator.len()].copy_from_slice(&designator);
    descriptor[29..32].copy_from_slice(&[0x00, 0x02, 0x00]);
    descriptor
}

fn copy_segment(source: u16, destination: u16, blocks: u16, lbas: (u64, u64)) -> Vec<u8> {
    let mut descriptor = vec![0u8; 28];
    descriptor[0] = 0x02;
    descriptor[3] = 0x18;
    descriptor[4..6].copy_from_slice(&source.to_be_bytes());
    descriptor[6..8].copy_from_slice(&destination.to_be_bytes());
    descriptor[10..12].copy_from_slice(&blocks.to_be_bytes());
    descriptor[12..20].copy_from_slice(&lbas.0.to_be_bytes());
    descriptor[20..28].copy_from_slice(&lbas.1.to_be_bytes());
    descriptor
}

fn copy_list(targets: &[Vec<u8>], segments: &[Vec<u8>]) -> Vec<u8> {
    let target_len: usize = targets.iter().map(Vec::len).sum();
    let segment_len: usize = segments.iter().map(Vec::len).sum();
    let mut list = vec![0u8; 16];
    list[0] = 1;
    list[2..4].copy_from_slice(&(target_len as u16).to_be_bytes());
    list[8..12].copy_from_slice(&(segment_len as u32).to_be_bytes());
    for descriptor in targets.iter().chain(segments) {
        list.extend_from_slice(descriptor);
    }
    list
}

fn extended_copy_bhs(list_len: usize, cmd_sn: u32) -> [u8; BHS_LENGTH] {
    let len = u32::try_from(list_len).expect("list length");
    let mut bhs = command_bhs(0x83, 0xA0, len, cmd_sn, 1);
    bhs[42..46].copy_from_slice(&len.to_be_bytes());
    bhs
}

/// What one EXTENDED COPY received by LUN 1 left: its status PDU and the
/// images of LUN 1 and, when `second` is given, of LUN 2.
fn copy_outcome(
    first: &[u8],
    second: Option<&[u8]>,
    list: &[u8],
) -> (Vec<u8>, Vec<u8>, Option<Vec<u8>>) {
    copy_outcome_read_only(first, second, list, [false, false])
}

/// As [`copy_outcome`], with LUN 1 and LUN 2 on read-only Block Devices as
/// `read_only` says.
fn copy_outcome_read_only(
    first: &[u8],
    second: Option<&[u8]>,
    list: &[u8],
    read_only: [bool; 2],
) -> (Vec<u8>, Vec<u8>, Option<Vec<u8>>) {
    let dir = tempfile::tempdir().expect("tempdir");
    let (local, mut peer) = nonblocking_pair();
    peer.write_all(&extended_copy_bhs(list.len(), 0)).unwrap();
    let mut got = Vec::new();
    let mut paths = None;
    let mut sent_data = false;
    drive_session(
        Digest::None,
        Digest::None,
        4096,
        local,
        peer,
        0,
        0,
        None,
        |ctx| {
            if paths.is_none() {
                let first = copy_disk_read_only(ctx.state, ctx.ring, &dir, 1, first, read_only[0]);
                let second = second.map(|image| {
                    copy_disk_read_only(ctx.state, ctx.ring, &dir, 2, image, read_only[1])
                });
                paths = Some((first, second));
                hear_every_condition(ctx.state);
            }
            drain(ctx.peer, &mut got);
            if !sent_data && saw_r2t(&got) {
                ctx.peer.write_all(&data_out_pdu(0, 0, list, true)).unwrap();
                sent_data = true;
            }
            if status_pdus(&got).is_empty() {
                Hook::Continue
            } else {
                Hook::Close
            }
        },
    );
    let (first, second) = paths.expect("disks");
    let status = status_pdus(&got).remove(0);
    (
        status,
        std::fs::read(first).expect("first image"),
        second.map(|path| std::fs::read(path).expect("second image")),
    )
}

/// Blocks of 512 bytes, each filled with its own LBA's low byte.
fn numbered_blocks(blocks: usize) -> Vec<u8> {
    (0..blocks).flat_map(|lba| [lba as u8; 512]).collect()
}

/// The sense data of a CHECK CONDITION status PDU, after its length.
fn status_sense(status: &[u8]) -> Vec<u8> {
    assert_eq!(status[3], STATUS_CHECK_CONDITION, "CHECK CONDITION");
    let segment = &status[BHS_LENGTH..];
    let len = usize::from(u16::from_be_bytes([segment[0], segment[1]]));
    segment[2..2 + len].to_vec()
}

#[test]
fn a_copy_within_one_lu_moves_the_blocks() {
    let image = numbered_blocks(8);
    let list = copy_list(&[copy_target(1)], &[copy_segment(0, 0, 2, (1, 5))]);
    let (status, after, _) = copy_outcome(&image, None, &list);
    assert_eq!(status[3], 0x00, "GOOD");
    let mut expected = image.clone();
    expected.copy_within(512..1536, 5 * 512);
    assert_eq!(after, expected);
}

#[test]
fn a_copy_between_two_lus_of_the_target_moves_the_blocks() {
    let source = numbered_blocks(8);
    let list = copy_list(
        &[copy_target(1), copy_target(2)],
        &[copy_segment(0, 1, 3, (0, 4)), copy_segment(1, 0, 1, (7, 7))],
    );
    let (status, first, second) = copy_outcome(&source, Some(&[0u8; 4096]), &list);
    assert_eq!(status[3], 0x00, "GOOD");
    let second = second.expect("second image");
    assert_eq!(second[4 * 512..7 * 512], source[..3 * 512]);
    assert_eq!(second[..4 * 512], [0u8; 4 * 512]);
    assert_eq!(
        first[7 * 512..],
        [0u8; 512],
        "the second segment copied back"
    );
}

/// The destination starts inside the source, so the pieces go from the end
/// of the range: each block is read before a piece writes over it. 1536
/// blocks are three pieces of one medium buffer each.
#[test]
fn an_overlapping_copy_reads_each_block_before_it_writes_over_it() {
    let image = numbered_blocks(4096);
    let list = copy_list(&[copy_target(1)], &[copy_segment(0, 0, 1536, (0, 512))]);
    let (status, after, _) = copy_outcome(&image, None, &list);
    assert_eq!(status[3], 0x00, "GOOD");
    let mut expected = image.clone();
    expected.copy_within(..1536 * 512, 512 * 512);
    assert!(
        after == expected,
        "the copy is as if the range were read first"
    );
}

/// libiscsi's `ValidSegDescr`: a destination past the last LBA ends the
/// copy when the segment is reached, with a pointer to the field in error.
#[test]
fn a_range_past_the_medium_is_copy_aborted_with_a_segment_pointer() {
    let image = numbered_blocks(8);
    let list = copy_list(&[copy_target(1)], &[copy_segment(0, 0, 2, (0, 7))]);
    let (status, after, _) = copy_outcome(&image, None, &list);
    let sense = status_sense(&status);
    assert_eq!(sense[2], 0x0A, "COPY ABORTED");
    assert_eq!(sense[12..14], [0x00, 0x00]);
    assert_eq!(sense[8..12], [0, 0, 0, 0], "segment 0, no target status");
    assert_eq!(sense[15..18], [0xA0, 0, 20], "SD=1, DESTINATION LBA");
    assert_eq!(after, image, "nothing is written");
}

/// An index past the target descriptor list, and a designator no LU of the
/// Target has, are unreachable copy targets (SPC-3 6.3.7.1).
#[test]
fn an_unreachable_copy_target_is_copy_aborted() {
    let image = numbered_blocks(8);
    let index = copy_list(&[copy_target(1)], &[copy_segment(0, 1, 1, (0, 1))]);
    let sense = status_sense(&copy_outcome(&image, None, &index).0);
    assert_eq!((sense[2], sense[12], sense[13]), (0x0A, 0x08, 0x04));
    assert_eq!(sense[15..18], [0xA0, 0, 6], "SD=1, DESTINATION INDEX");
    let elsewhere = copy_list(
        &[copy_target(1), copy_target(9)],
        &[copy_segment(0, 1, 1, (0, 1))],
    );
    let sense = status_sense(&copy_outcome(&image, None, &elsewhere).0);
    assert_eq!((sense[2], sense[12], sense[13]), (0x0A, 0x08, 0x04));
    assert_eq!(sense[15..18], [0x80, 0, 48], "target descriptor 1");
}

/// libiscsi's `ValidTgtDescr` on an SPC-3 device: a NUL target descriptor
/// that a segment uses (SPC-3 6.3.6.1).
#[test]
fn a_null_copy_target_is_not_reachable() {
    let mut null = copy_target(1);
    null[1] = 0x20;
    let list = copy_list(&[null], &[copy_segment(0, 0, 1, (0, 1))]);
    let sense = status_sense(&copy_outcome(&numbered_blocks(8), None, &list).0);
    assert_eq!((sense[2], sense[12], sense[13]), (0x0A, 0x0D, 0x02));
}

/// A DISK BLOCK LENGTH that is not the LU's logical block size (ADR-0113).
#[test]
fn a_disk_block_length_other_than_the_lus_is_copy_aborted() {
    let mut target = copy_target(1);
    target[29..32].copy_from_slice(&[0x00, 0x10, 0x00]);
    let list = copy_list(&[target], &[copy_segment(0, 0, 1, (0, 1))]);
    let sense = status_sense(&copy_outcome(&numbered_blocks(8), None, &list).0);
    assert_eq!((sense[2], sense[12], sense[13]), (0x0A, 0x00, 0x00));
    assert_eq!(sense[15..18], [0x80, 0, 16 + 29], "DISK BLOCK LENGTH");
}

/// The copy target is the LU of a data LUN with no medium: the command the
/// copy manager would send it ends with MEDIUM NOT PRESENT, which COPY
/// ABORTED carries after its own bytes.
#[test]
fn a_copy_target_with_no_medium_is_a_third_party_device_failure() {
    let dir = tempfile::tempdir().expect("tempdir");
    let list = copy_list(
        &[copy_target(1), copy_target(2)],
        &[copy_segment(0, 1, 1, (0, 0))],
    );
    let (local, mut peer) = nonblocking_pair();
    peer.write_all(&extended_copy_bhs(list.len(), 0)).unwrap();
    let mut got = Vec::new();
    let mut ready = false;
    let mut sent_data = false;
    drive_session(
        Digest::None,
        Digest::None,
        4096,
        local,
        peer,
        0,
        0,
        None,
        |ctx| {
            if !ready {
                copy_disk(ctx.state, ctx.ring, &dir, 1, &numbered_blocks(8));
                ctx.state
                    .add_lun(ctx.ring, riscsi_scsi::LunNumber::new(2), None, true)
                    .expect("add unbound lun");
                hear_every_condition(ctx.state);
                ready = true;
            }
            drain(ctx.peer, &mut got);
            if !sent_data && saw_r2t(&got) {
                ctx.peer
                    .write_all(&data_out_pdu(0, 0, &list, true))
                    .unwrap();
                sent_data = true;
            }
            if status_pdus(&got).is_empty() {
                Hook::Continue
            } else {
                Hook::Close
            }
        },
    );
    let sense = status_sense(&status_pdus(&got).remove(0));
    assert_eq!((sense[2], sense[12], sense[13]), (0x0A, 0x0D, 0x01));
    assert_eq!(sense[9], 18, "the destination's status follows");
    assert_eq!(sense[18], STATUS_CHECK_CONDITION);
    assert_eq!(
        (sense[19 + 2], sense[19 + 12]),
        (0x02, 0x3A),
        "MEDIUM NOT PRESENT"
    );
    assert_eq!(sense[15..18], [0x80, 0, 48], "target descriptor 1");
}

/// A write-protected destination refuses the write the copy manager would
/// send it, which COPY ABORTED carries after its own bytes, and a
/// write-protected source is only read (ADR-0119).
#[test]
fn a_write_protected_copy_destination_is_a_third_party_device_failure() {
    let source = numbered_blocks(8);
    let list = copy_list(
        &[copy_target(1), copy_target(2)],
        &[copy_segment(0, 1, 2, (0, 4))],
    );
    let (status, _, second) =
        copy_outcome_read_only(&source, Some(&[0u8; 4096]), &list, [false, true]);
    let sense = status_sense(&status);
    assert_eq!((sense[2], sense[12], sense[13]), (0x0A, 0x0D, 0x01));
    assert_eq!(sense[18], STATUS_CHECK_CONDITION);
    assert_eq!(
        (sense[19 + 2], sense[19 + 12], sense[19 + 13]),
        (0x07, 0x27, 0x00),
        "WRITE PROTECTED"
    );
    assert_eq!(sense[15..18], [0x80, 0, 48], "target descriptor 1");
    assert_eq!(
        second.expect("second image"),
        [0u8; 4096],
        "nothing is written"
    );
    let (status, _, second) =
        copy_outcome_read_only(&source, Some(&[0u8; 4096]), &list, [true, false]);
    assert_eq!(status[3], 0x00, "GOOD");
    assert_eq!(
        second.expect("second image")[4 * 512..6 * 512],
        source[..2 * 512]
    );
}

/// Run a copy of 2048 blocks from LUN 1 to LUN 2, four pieces of one medium
/// buffer each, and call `meddle` once while a piece is on `piece_lun`.
/// Returns the copy's status, what `meddle` returned, and all the Target
/// sent once `statuses` status PDUs have come. The Command window holds as
/// many commands.
fn copy_meddled<T>(
    piece_lun: u64,
    statuses: usize,
    mut meddle: impl FnMut(&mut HookCtx<'_, UnixStream>) -> T,
) -> (Vec<u8>, Option<T>, Vec<u8>) {
    TASK_SLOTS.set(statuses);
    let dir = tempfile::tempdir().expect("tempdir");
    let list = copy_list(
        &[copy_target(1), copy_target(2)],
        &[copy_segment(0, 1, 2048, (0, 0))],
    );
    let (local, mut peer) = nonblocking_pair();
    peer.write_all(&extended_copy_bhs(list.len(), 0)).unwrap();
    let mut got = Vec::new();
    let mut ready = false;
    let mut sent_data = false;
    let mut meddled = None;
    drive_session(
        Digest::None,
        Digest::None,
        4096,
        local,
        peer,
        0,
        0,
        None,
        |ctx| {
            if !ready {
                copy_disk(ctx.state, ctx.ring, &dir, 1, &numbered_blocks(4096));
                copy_disk(ctx.state, ctx.ring, &dir, 2, &vec![0u8; 4096 * 512]);
                hear_every_condition(ctx.state);
                ready = true;
            }
            drain(ctx.peer, &mut got);
            if !sent_data && saw_r2t(&got) {
                ctx.peer
                    .write_all(&data_out_pdu(0, 0, &list, true))
                    .unwrap();
                sent_data = true;
            }
            let on_it = ctx.state.copy_piece_lun(0) == Some(riscsi_scsi::LunNumber::new(piece_lun));
            if meddled.is_none() && on_it {
                meddled = Some(meddle(ctx));
            }
            if status_pdus(&got).len() < statuses {
                Hook::Continue
            } else {
                Hook::Close
            }
        },
    );
    TASK_SLOTS.set(1);
    let status = status_pdus(&got)
        .into_iter()
        .find(|pdu| read_be_u32(&pdu[16..20]) == 0x1111_2222)
        .expect("the copy's status");
    (status, meddled, got)
}

/// `lun destroy` of the destination while a piece is written to it: the
/// piece is aborted, the destroy waits for it, and the copy ends with the
/// sense the gone LU gives (ADR-0113).
#[test]
fn destroying_a_copy_target_under_a_piece_ends_the_copy() {
    let (status, answer, _) = copy_meddled(2, 1, |ctx| {
        let (reply, answer) = tokio::sync::oneshot::channel();
        let _ = ctx
            .state
            .close_lun(ctx.ring, riscsi_scsi::LunNumber::new(2), reply);
        answer
    });
    let sense = status_sense(&status);
    assert_eq!((sense[2], sense[12], sense[13]), (0x0A, 0x0D, 0x01));
    assert_eq!(sense[9], 18, "the destination's status follows");
    assert_eq!(sense[18], STATUS_CHECK_CONDITION);
    assert_eq!(sense[19 + 12], 0x25, "LOGICAL UNIT NOT SUPPORTED");
    let mut answer = answer.expect("the destroy ran during a piece");
    assert!(
        matches!(answer.try_recv(), Ok(Ok(()))),
        "the destroy finished once the piece ended"
    );
}

/// A LOGICAL UNIT RESET of the destination aborts what the copy manager
/// sent it, so the copy ends at its next piece with TASK ABORTED for the
/// destination, and the residual of what was not written.
#[test]
fn a_reset_of_a_copy_target_ends_the_copy() {
    let mut reset = lu_reset(1, 0);
    reset[9] = 2;
    let (status, sent, got) = copy_meddled(1, 1, |ctx| ctx.peer.write_all(&reset).is_ok());
    assert_eq!(sent, Some(true));
    assert!(tmf_response(&got).is_some(), "the reset answered");
    let sense = status_sense(&status);
    assert_eq!((sense[2], sense[12], sense[13]), (0x0A, 0x0D, 0x01));
    assert_eq!(sense.len(), 19, "a status byte and no sense");
    assert_eq!(sense[9], 18, "the destination's status follows");
    assert_eq!(sense[18], 0x40, "TASK ABORTED");
    assert_eq!(sense[0], 0xF0, "VALID: the first piece was written");
    assert_eq!(sense[15..18], [0x80, 0, 48], "target descriptor 1");
}

/// What follows a copy in [`copy_then`].
enum CopyThen {
    /// RECEIVE COPY RESULTS on LUN 1.
    Results {
        service_action: u8,
        list_id: u8,
        allocation_length: u32,
    },
    /// LOGICAL UNIT RESET of LUN 1.
    Reset,
}

const COPY_STATUS: u8 = 0x00;
const FAILED_SEGMENT_DETAILS: u8 = 0x04;

fn copy_status_of(list_id: u8) -> CopyThen {
    CopyThen::Results {
        service_action: COPY_STATUS,
        list_id,
        allocation_length: 1024,
    }
}

fn failed_segment_details_of(list_id: u8, allocation_length: u32) -> CopyThen {
    CopyThen::Results {
        service_action: FAILED_SEGMENT_DETAILS,
        list_id,
        allocation_length,
    }
}

fn receive_copy_results(
    (service_action, list_id, allocation_length): (u8, u8, u32),
    cmd_sn: u32,
) -> [u8; BHS_LENGTH] {
    let mut bhs = command_bhs(0x84, 0xC0, allocation_length, cmd_sn, 1);
    bhs[33] = service_action;
    bhs[34] = list_id;
    bhs[42..46].copy_from_slice(&allocation_length.to_be_bytes());
    bhs
}

/// Run one EXTENDED COPY of `list` on LUN 1, a Raw File of eight numbered
/// blocks, then each of `steps` once the one before has answered. Returns
/// the copy's status PDU, and what the Target sent in answer to each step.
fn copy_then(list: &[u8], steps: &[CopyThen]) -> (Vec<u8>, Vec<Vec<u8>>) {
    let dir = tempfile::tempdir().expect("tempdir");
    let (local, mut peer) = nonblocking_pair();
    peer.write_all(&extended_copy_bhs(list.len(), 0)).unwrap();
    let mut got = Vec::new();
    let mut ready = false;
    let mut sent_data = false;
    let mut answers = Vec::new();
    // Where the answer to the step on the wire starts in `got`.
    let mut mark = None;
    let mut cmd_sn = 1;
    drive_session(
        Digest::None,
        Digest::None,
        4096,
        local,
        peer,
        0,
        0,
        None,
        |ctx| {
            if !ready {
                copy_disk(ctx.state, ctx.ring, &dir, 1, &numbered_blocks(8));
                hear_every_condition(ctx.state);
                ready = true;
            }
            drain(ctx.peer, &mut got);
            if !sent_data && saw_r2t(&got) {
                ctx.peer.write_all(&data_out_pdu(0, 0, list, true)).unwrap();
                sent_data = true;
            }
            if status_pdus(&got).is_empty() {
                return Hook::Continue;
            }
            if let Some(start) = mark {
                let answer = &got[start..];
                let step = &steps[answers.len()];
                let answered = match step {
                    CopyThen::Results { .. } => !status_pdus(answer).is_empty(),
                    CopyThen::Reset => tmf_response(answer).is_some(),
                };
                if !answered {
                    return Hook::Continue;
                }
                answers.push(answer.to_vec());
                mark = None;
            }
            let Some(step) = steps.get(answers.len()) else {
                return Hook::Close;
            };
            // Each step acknowledges every status so far, which a reset waits
            // for before the next one goes (RFC 7143 11.6.1).
            let mut exp_stat_sn = 0;
            each_pdu(&got, |pdu| {
                let ends = pdu[0] == PduOpcode::ScsiResponse as u8
                    || pdu[0] == PduOpcode::ScsiTaskManagementResponse as u8
                    || (pdu[0] == PduOpcode::ScsiDataIn as u8 && pdu[1] & 0x01 != 0);
                if ends {
                    exp_stat_sn = read_be_u32(&pdu[24..28]) + 1;
                }
            });
            let pdu = match *step {
                CopyThen::Results {
                    service_action,
                    list_id,
                    allocation_length,
                } => {
                    let bhs =
                        receive_copy_results((service_action, list_id, allocation_length), cmd_sn);
                    cmd_sn += 1;
                    with_exp_stat_sn(bhs, exp_stat_sn)
                }
                CopyThen::Reset => lu_reset(cmd_sn, exp_stat_sn),
            };
            mark = Some(got.len());
            ctx.peer.write_all(&pdu).unwrap();
            Hook::Continue
        },
    );
    assert_eq!(answers.len(), steps.len(), "every step answered");
    (status_pdus(&got).remove(0), answers)
}

/// The Data-In of a GOOD answer.
fn good_data(answer: &[u8]) -> Vec<u8> {
    let status = status_pdus(answer).remove(0);
    assert_eq!(status[3], 0x00, "GOOD");
    data_in_payload(answer)
}

fn is_invalid_field_in_cdb(answer: &[u8]) -> bool {
    sense_of(&status_pdus(answer).remove(0)) == (0x05, 0x24, 0x00)
}

/// SPC-3 6.17.2 and 6.17.5: a copy that ended without an error has no
/// failed segment details, and its COPY STATUS goes once it is read.
#[test]
fn copy_results_report_a_finished_copy_once() {
    let list = copy_list(&[copy_target(1)], &[copy_segment(0, 0, 2, (1, 5))]);
    let (status, answers) = copy_then(
        &list,
        &[
            copy_status_of(9),
            failed_segment_details_of(1, 1024),
            copy_status_of(1),
            copy_status_of(1),
        ],
    );
    assert_eq!(status[3], 0x00, "GOOD");
    assert!(is_invalid_field_in_cdb(&answers[0]), "no copy of list 9");
    assert_eq!(good_data(&answers[1]), [0; 4], "no failed segment details");
    assert_eq!(
        good_data(&answers[2]),
        [0, 0, 0, 8, 0x01, 0, 1, 0x00, 0, 0, 0x04, 0x00],
        "completed, one segment, 1024 bytes"
    );
    assert!(is_invalid_field_in_cdb(&answers[3]), "read once");
}

/// FAILED SEGMENT DETAILS hold the status and sense the copy ended with,
/// until they are read whole.
#[test]
fn copy_results_of_a_failed_copy_carry_its_sense() {
    let list = copy_list(&[copy_target(1)], &[copy_segment(0, 0, 2, (0, 7))]);
    let (status, answers) = copy_then(
        &list,
        &[
            copy_status_of(1),
            failed_segment_details_of(1, 60),
            failed_segment_details_of(1, 1024),
            failed_segment_details_of(1, 1024),
        ],
    );
    let sense = status_sense(&status);
    assert_eq!(
        good_data(&answers[0]),
        [0, 0, 0, 8, 0x02, 0, 1, 0x00, 0, 0, 0, 0],
        "completed with errors in segment 1 of 1, nothing written"
    );
    assert_eq!(
        good_data(&answers[1]).len(),
        60,
        "cut at the allocation length"
    );
    let details = good_data(&answers[2]);
    assert_eq!(details[56], STATUS_CHECK_CONDITION);
    let len = usize::from(u16::from_be_bytes([details[58], details[59]]));
    assert_eq!(details[60..], sense[..], "the copy's own sense");
    assert_eq!(len, sense.len());
    assert!(is_invalid_field_in_cdb(&answers[3]), "taken whole");
}

/// SPC-3 6.17.2 c: a logical unit reset discards the results. The first
/// command after it reports the reset.
#[test]
fn a_logical_unit_reset_discards_copy_results() {
    let list = copy_list(&[copy_target(1)], &[copy_segment(0, 0, 1, (0, 1))]);
    let (status, answers) = copy_then(
        &list,
        &[CopyThen::Reset, copy_status_of(1), copy_status_of(1)],
    );
    assert_eq!(status[3], 0x00, "GOOD");
    assert_eq!(tmf_response(&answers[0]), Some(0));
    assert_eq!(
        sense_of(&status_pdus(&answers[1]).remove(0)).0,
        0x06,
        "UNIT ATTENTION"
    );
    assert!(is_invalid_field_in_cdb(&answers[2]));
}

/// SPC-3 6.17.1: a copy with NRCR=1 is answered as if it had never been
/// received.
#[test]
fn a_copy_with_nrcr_leaves_no_results() {
    let mut list = copy_list(&[copy_target(1)], &[copy_segment(0, 0, 1, (0, 1))]);
    list[1] |= 0x10;
    let (status, answers) = copy_then(&list, &[copy_status_of(1)]);
    assert_eq!(status[3], 0x00, "GOOD");
    assert!(is_invalid_field_in_cdb(&answers[0]));
}

/// A copy of the list identifier of an ended one takes its place, and so
/// does a parameter list with no segment.
#[test]
fn a_copy_with_no_segment_is_kept_too() {
    let list = copy_list(&[copy_target(1)], &[]);
    let (status, answers) = copy_then(&list, &[copy_status_of(1)]);
    assert_eq!(status[3], 0x00, "GOOD");
    assert_eq!(
        good_data(&answers[0]),
        [0, 0, 0, 8, 0x01, 0, 0, 0x00, 0, 0, 0, 0]
    );
}

/// COPY STATUS of a copy that runs reports it in progress, and FAILED
/// SEGMENT DETAILS of it are refused (SPC-3 6.17.5 b).
#[test]
fn copy_status_of_a_running_copy_is_in_progress() {
    const STATUS_ITT: u32 = 0x3333_4444;
    const DETAILS_ITT: u32 = 0x3333_5555;
    let (status, sent, got) = copy_meddled(2, 3, |ctx| {
        let mut status = receive_copy_results((COPY_STATUS, 1, 1024), 1);
        write_u32_be(&mut status[16..20], STATUS_ITT);
        let mut details = receive_copy_results((FAILED_SEGMENT_DETAILS, 1, 1024), 2);
        write_u32_be(&mut details[16..20], DETAILS_ITT);
        ctx.peer.write_all(&status).is_ok() && ctx.peer.write_all(&details).is_ok()
    });
    assert_eq!(sent, Some(true));
    assert_eq!(status[3], 0x00, "the copy ends GOOD");
    let answer = |itt: u32| {
        status_pdus(&got)
            .into_iter()
            .find(|pdu| read_be_u32(&pdu[16..20]) == itt)
            .expect("answered")
    };
    let progress = answer(STATUS_ITT);
    assert_eq!(progress[0], PduOpcode::ScsiDataIn as u8, "GOOD with data");
    let data = &progress[BHS_LENGTH..BHS_LENGTH + 12];
    assert_eq!(data[4], 0x00, "in progress");
    assert_eq!(data[5..7], [0, 1], "the segment being processed");
    let written = u32::from_be_bytes(data[8..12].try_into().unwrap());
    assert!(written < 2048 * 512, "{written} bytes of 1 MiB");
    assert_eq!(sense_of(&answer(DETAILS_ITT)), (0x05, 0x24, 0x00));
}

fn get_lba_status_bhs(lba: u64, allocation_length: u32, report: u8) -> [u8; BHS_LENGTH] {
    let mut bhs = command_bhs(0x9E, 0xC0, allocation_length, 0, 1);
    bhs[33] = 0x12;
    bhs[34..42].copy_from_slice(&lba.to_be_bytes());
    bhs[42..46].copy_from_slice(&allocation_length.to_be_bytes());
    bhs[46] = report;
    bhs
}

/// Run one GET LBA STATUS on `bind`. Returns its status PDU, its Data-In and
/// how many medium buffers were free after it.
fn lba_status_outcome(bind: Bind, bhs: [u8; BHS_LENGTH]) -> (Vec<u8>, Vec<u8>, Option<usize>) {
    let name = bind.device.as_ref().expect("a bound device").0.clone();
    let (local, mut peer) = nonblocking_pair();
    peer.write_all(&bhs).unwrap();
    let mut got = Vec::new();
    let mut free_after = None;
    drive_session(
        Digest::None,
        Digest::None,
        4096,
        local,
        peer,
        0,
        0,
        Some(bind),
        |ctx| {
            drain(ctx.peer, &mut got);
            if status_pdus(&got).is_empty() {
                return Hook::Continue;
            }
            let entry = device_named(ctx.state, &name).expect("device");
            free_after = ctx.ring.free_buffers(entry.io.region()).ok();
            Hook::Close
        },
    );
    (
        status_pdus(&got).remove(0),
        data_in_payload(&got),
        free_after,
    )
}

/// The descriptors of GET LBA STATUS parameter data as LBA, block count and
/// PROVISIONING STATUS.
fn lba_status_descriptors(data: &[u8]) -> Vec<(u64, u32, u8)> {
    data[8..]
        .chunks(16)
        .map(|descriptor| {
            (
                u64::from_be_bytes(descriptor[..8].try_into().unwrap()),
                u32::from_be_bytes(descriptor[8..12].try_into().unwrap()),
                descriptor[12],
            )
        })
        .collect()
}

#[test]
fn get_lba_status_reports_the_holes_of_a_thin_raw_file() {
    use std::os::unix::fs::FileExt;
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("sparse");
    let file = std::fs::File::create(&path).expect("image");
    file.set_len(65_536).expect("size");
    file.write_all_at(&[0x5a; 4096], 16_384).expect("data");
    file.sync_all().expect("sync");
    let name = riscsi_blockdev::BlockDeviceName::new("disk").expect("name");
    let device: std::sync::Arc<dyn riscsi_blockdev::BlockDevice> = std::sync::Arc::new(
        riscsi_blockdev::RawFileBlockDevice::open(
            name.clone(),
            riscsi_blockdev::RawFileBlockDeviceConfig::new(&path),
        )
        .expect("open disk"),
    );
    let bind = Bind {
        number: 1,
        removable: false,
        device: Some((name, device)),
    };
    let (status, data, free_after) = lba_status_outcome(bind, get_lba_status_bhs(0, 8 + 4 * 16, 0));
    assert_eq!(status[3], 0, "GOOD");
    assert_eq!(free_after, Some(2), "the medium buffer came back");
    assert_eq!(read_be_u32(&data[..4]), 4 + 3 * 16);
    assert_eq!(data[7], 0x07, "the capacity is reached, RTP=1");
    assert_eq!(
        lba_status_descriptors(&data),
        vec![(0, 32, 0x1), (32, 8, 0x0), (40, 88, 0x1)]
    );
}

#[test]
fn get_lba_status_reads_the_qcow2_cluster_map() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("disk.qcow2");
    let mut spec = riscsi_qcow2::ImageSpec::empty(16_384);
    spec.cluster_bits = 12;
    spec.data_guest = Some(4096);
    spec.data = vec![0x5a; 4096];
    riscsi_qcow2::write_image(&path, &spec).expect("image");
    let name = riscsi_blockdev::BlockDeviceName::new("qcow0").expect("name");
    let device: std::sync::Arc<dyn riscsi_blockdev::BlockDevice> = std::sync::Arc::new(
        riscsi_blockdev::Qcow2BlockDevice::open(
            name.clone(),
            riscsi_blockdev::Qcow2BlockDeviceConfig::new(&path),
        )
        .expect("open disk"),
    );
    let bind = Bind {
        number: 1,
        removable: false,
        device: Some((name, device)),
    };
    // The L2 table is not cached, so the look reads it through the ring.
    let (status, data, free_after) = lba_status_outcome(bind, get_lba_status_bhs(2, 1024, 0x01));
    assert_eq!(status[3], 0, "GOOD");
    assert_eq!(free_after, Some(2), "the medium buffer came back");
    assert_eq!(data.len(), 8 + 3 * 16);
    assert_eq!(
        lba_status_descriptors(&data),
        vec![(2, 6, 0x1), (8, 8, 0x3), (16, 16, 0x1)]
    );
}

#[test]
fn get_lba_status_stops_at_the_allocation_length() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("disk.qcow2");
    let mut spec = riscsi_qcow2::ImageSpec::empty(16_384);
    spec.cluster_bits = 12;
    spec.data_guest = Some(4096);
    spec.data = vec![0x5a; 4096];
    riscsi_qcow2::write_image(&path, &spec).expect("image");
    let name = riscsi_blockdev::BlockDeviceName::new("qcow0").expect("name");
    let device: std::sync::Arc<dyn riscsi_blockdev::BlockDevice> = std::sync::Arc::new(
        riscsi_blockdev::Qcow2BlockDevice::open(
            name.clone(),
            riscsi_blockdev::Qcow2BlockDeviceConfig::new(&path),
        )
        .expect("open disk"),
    );
    let bind = Bind {
        number: 1,
        removable: false,
        device: Some((name, device)),
    };
    let (status, data, _) = lba_status_outcome(bind, get_lba_status_bhs(0, 8 + 2 * 16, 0));
    assert_eq!(status[3], 0, "GOOD");
    assert_eq!(
        lba_status_descriptors(&data),
        vec![(0, 8, 0x1), (8, 8, 0x0)]
    );
    assert_eq!(data[7], 0x03, "the allocation length ended it, RTP=1");
}

/// PERSISTENT RESERVE OUT on LUN 1, with its basic parameter list as
/// Immediate data. `action` is REGISTER (0) or REGISTER AND IGNORE EXISTING
/// KEY (6), and `flags` is byte 20 of the list.
fn register_pdu(action: u8, keys: (u64, u64), flags: u8, cmd_sn: u32) -> Vec<u8> {
    let mut bhs = command_bhs(0x5F, 0xA0, 24, cmd_sn, 1);
    bhs[33] = action;
    bhs[37..41].copy_from_slice(&24u32.to_be_bytes());
    let mut list = [0u8; 24];
    list[0..8].copy_from_slice(&keys.0.to_be_bytes());
    list[8..16].copy_from_slice(&keys.1.to_be_bytes());
    list[20] = flags;
    with_immediate(bhs, &list)
}

/// PERSISTENT RESERVE IN READ KEYS on LUN 1.
fn read_keys_bhs(cmd_sn: u32) -> [u8; BHS_LENGTH] {
    let mut bhs = command_bhs(0x5E, 0xC0, 64, cmd_sn, 1);
    bhs[39..41].copy_from_slice(&64u16.to_be_bytes());
    bhs
}

/// The READ KEYS data the Target holds for LUN 1: PRGENERATION and keys.
fn held_keys(state: &TargetThreadState) -> (u32, Vec<u64>) {
    let data = state
        .registrations
        .read_keys(riscsi_scsi::LunNumber::new(1));
    let generation = read_be_u32(&data[0..4]);
    let keys = data[8..]
        .chunks(8)
        .map(|key| u64::from_be_bytes(key.try_into().expect("key")))
        .collect();
    (generation, keys)
}

/// Run `commands` on LUN 1 of a bound Raw File, each once the one before
/// has its status, and call `last` once the last has its own. Returns what
/// the Target sent.
fn run_registrations(
    commands: &[Vec<u8>],
    mut last: impl FnMut(&mut HookCtx<'_, UnixStream>),
) -> Vec<u8> {
    let (_dir, bind, _path) = blank_disk();
    let (local, mut peer) = nonblocking_pair();
    peer.write_all(&commands[0]).unwrap();
    let mut got = Vec::new();
    let mut sent = 1;
    drive_session(
        Digest::None,
        Digest::None,
        4096,
        local,
        peer,
        0,
        0,
        Some(bind),
        |ctx| {
            drain(ctx.peer, &mut got);
            let statuses = status_pdus(&got).len();
            if statuses == sent && sent < commands.len() {
                ctx.peer.write_all(&commands[sent]).unwrap();
                sent += 1;
            }
            if statuses == commands.len() {
                last(ctx);
                return Hook::Close;
            }
            Hook::Continue
        },
    );
    got
}

/// SPC-3 5.6.4.1: a Registration is kept apart from the Session that made
/// it, so it survives that Session's end (ADR-0117).
#[test]
fn a_registration_reads_back_and_outlives_its_session() {
    let mut after = None;
    let got = run_registrations(
        &[register_pdu(0, (0, 5), 0, 0), read_keys_bhs(1).to_vec()],
        |ctx| {
            ctx.state.sessions.iter_mut().for_each(|slot| *slot = None);
            after = Some(held_keys(ctx.state));
        },
    );
    let statuses = status_pdus(&got);
    assert!(statuses.iter().all(|status| status[3] == 0), "GOOD");
    let mut expected = vec![0, 0, 0, 1, 0, 0, 0, 8];
    expected.extend_from_slice(&5u64.to_be_bytes());
    assert_eq!(data_in_payload(&got), expected);
    assert_eq!(after, Some((1, vec![5])));
}

/// SPC-3 table 33: a RESERVATION KEY that is not the one held is
/// RESERVATION CONFLICT, which carries no sense data.
#[test]
fn register_with_the_wrong_key_is_a_reservation_conflict() {
    let mut after = None;
    let got = run_registrations(&[register_pdu(0, (7, 5), 0, 0)], |ctx| {
        after = Some(held_keys(ctx.state));
    });
    let statuses = status_pdus(&got);
    assert_eq!(statuses[0][3], riscsi_scsi::STATUS_RESERVATION_CONFLICT);
    assert_eq!(bhs_data_segment_length(&statuses[0][..BHS_LENGTH]), 0);
    assert_eq!(after, Some((0, vec![])));
}

/// SPC-3 6.12.3: APTPL=1, which riscsi does not keep, is INVALID FIELD IN
/// PARAMETER LIST, and registers nothing.
#[test]
fn register_with_aptpl_is_refused() {
    let mut after = None;
    let got = run_registrations(&[register_pdu(6, (0, 5), 0x01, 0)], |ctx| {
        after = Some(held_keys(ctx.state));
    });
    let statuses = status_pdus(&got);
    assert_eq!(statuses[0][3], STATUS_CHECK_CONDITION);
    assert_eq!(sense_key_asc(&statuses[0]), (0x05, 0x26));
    assert_eq!(after, Some((0, vec![])));
}

/// TARGET COLD RESET is a power-on, which keeps no Registration with
/// APTPL=0 (SPC-3 6.12.3, ADR-0117).
#[test]
fn target_cold_reset_drops_every_registration() {
    let (_dir, bind, _path) = blank_disk();
    let (local, mut peer) = nonblocking_pair();
    peer.write_all(&register_pdu(0, (0, 5), 0, 0)).unwrap();
    let mut got = Vec::new();
    let mut seen = Vec::new();
    drive_session(
        Digest::None,
        Digest::None,
        4096,
        local,
        peer,
        0,
        0,
        Some(bind),
        |ctx| {
            drain(ctx.peer, &mut got);
            if seen.is_empty() && !status_pdus(&got).is_empty() {
                seen.push(held_keys(ctx.state));
                ctx.state.on_task_management(ctx.ring, 0, &cold_reset(1));
                seen.push(held_keys(ctx.state));
            }
            Hook::Continue
        },
    );
    assert_eq!(status_pdus(&got)[0][3], 0);
    assert_eq!(tmf_response(&got), Some(TMF_FUNCTION_COMPLETE));
    assert_eq!(seen, [(1, vec![5]), (0, vec![])]);
}

/// `lun destroy` ends the LU, and with it its Registrations: a LUN added
/// later at that number is a new LU (ADR-0117).
#[test]
fn lun_destroy_drops_the_registrations_of_its_lun() {
    let mut reply = None;
    let mut after = None;
    let (_dir, bind, _path) = blank_disk();
    let (local, mut peer) = nonblocking_pair();
    peer.write_all(&register_pdu(0, (0, 5), 0, 0)).unwrap();
    let mut got = Vec::new();
    drive_session(
        Digest::None,
        Digest::None,
        4096,
        local,
        peer,
        0,
        0,
        Some(bind),
        |ctx| {
            drain(ctx.peer, &mut got);
            if status_pdus(&got).is_empty() {
                return Hook::Continue;
            }
            let answer = reply.get_or_insert_with(|| {
                let (sender, answer) = tokio::sync::oneshot::channel();
                let number = riscsi_scsi::LunNumber::new(1);
                let _ = ctx.state.close_lun(ctx.ring, number, sender);
                answer
            });
            match answer.try_recv() {
                Ok(result) => {
                    result.expect("lun destroy");
                    after = Some(held_keys(ctx.state));
                    Hook::Close
                }
                Err(_) => Hook::Continue,
            }
        },
    );
    assert_eq!(status_pdus(&got)[0][3], 0);
    assert_eq!(after, Some((0, vec![])));
}

/// SPC-3 5.6.4.1: LOGICAL UNIT RESET and TARGET WARM RESET, a hard reset,
/// keep every Registration (ADR-0117).
#[test]
fn logical_unit_and_warm_resets_keep_registrations() {
    for function in [LOGICAL_UNIT_RESET, TARGET_WARM_RESET] {
        let (_dir, bind, _path) = blank_disk();
        let (local, mut peer) = nonblocking_pair();
        peer.write_all(&register_pdu(0, (0, 5), 0, 0)).unwrap();
        let mut got = Vec::new();
        let mut reset = false;
        let mut after = None;
        drive_session(
            Digest::None,
            Digest::None,
            4096,
            local,
            peer,
            0,
            0,
            Some(bind),
            |ctx| {
                drain(ctx.peer, &mut got);
                if !reset && !status_pdus(&got).is_empty() {
                    // The Response Fence waits for the register's status to
                    // be acknowledged.
                    let request = with_exp_stat_sn(tmf_bhs(function, RESERVED_TAG, 1), 1);
                    ctx.peer.write_all(&request).unwrap();
                    reset = true;
                }
                if tmf_response(&got).is_some() {
                    after = Some(held_keys(ctx.state));
                    return Hook::Close;
                }
                Hook::Continue
            },
        );
        assert_eq!(
            tmf_response(&got),
            Some(TMF_FUNCTION_COMPLETE),
            "{function}"
        );
        assert_eq!(after, Some((1, vec![5])), "{function}");
    }
}

/// PERSISTENT RESERVE OUT RESERVE (1), RELEASE (2) or CLEAR (3) of type
/// `kind` on LUN 1, with RESERVATION KEY `key` in its list as Immediate data.
fn reservation_pdu(action: u8, kind: u8, key: u64, cmd_sn: u32) -> Vec<u8> {
    let mut bhs = command_bhs(0x5F, 0xA0, 24, cmd_sn, 1);
    bhs[33] = action;
    bhs[34] = kind;
    bhs[37..41].copy_from_slice(&24u32.to_be_bytes());
    let mut list = [0u8; 24];
    list[0..8].copy_from_slice(&key.to_be_bytes());
    with_immediate(bhs, &list)
}

/// PERSISTENT RESERVE IN READ RESERVATION on LUN 1.
fn read_reservation_bhs(cmd_sn: u32) -> [u8; BHS_LENGTH] {
    let mut bhs = command_bhs(0x5E, 0xC0, 64, cmd_sn, 1);
    bhs[33] = 0x01;
    bhs[39..41].copy_from_slice(&64u16.to_be_bytes());
    bhs
}

/// An I_T nexus with no Session on the Target.
const ABSENT_NEXUS: Nexus<'static> = Nexus {
    port: InitiatorPort {
        name: "iqn.2026-11.test:absent",
        isid: [0x80, 0, 0, 0, 0, 9],
    },
    tpgt: riscsi_iscsi::DEFAULT_TARGET_PORTAL_GROUP_TAG,
};

/// The I_T nexus of the one Session `drive_session` logs in.
fn session_nexus(state: &TargetThreadState) -> NexusName {
    let session = state.sessions.iter().flatten().next().expect("a Session");
    session.nexus().to_name()
}

/// SPC-3 5.6.8 and 5.6.10.2: the Session's port reserves with its key, READ
/// RESERVATION reports the key and type, and RELEASE ends it. Neither
/// counts in PRGENERATION (ADR-0118).
#[test]
fn a_session_reserves_reads_and_releases_its_reservation() {
    let mut reserved = None;
    let got = run_registrations(
        &[
            register_pdu(0, (0, 5), 0, 0),
            reservation_pdu(1, 0x03, 5, 1),
            read_reservation_bhs(2).to_vec(),
            reservation_pdu(2, 0x03, 5, 3),
        ],
        |ctx| {
            reserved = Some(
                ctx.state
                    .registrations
                    .is_reserved(riscsi_scsi::LunNumber::new(1)),
            );
        },
    );
    let statuses = status_pdus(&got);
    assert!(statuses.iter().all(|status| status[3] == 0), "GOOD");
    let data = data_in_payload(&got);
    assert_eq!(data[0..8], [0, 0, 0, 1, 0, 0, 0, 16]);
    assert_eq!(data[8..16], 5u64.to_be_bytes());
    assert_eq!(data[21], 0x03, "LU_SCOPE, Exclusive Access");
    assert_eq!(reserved, Some(false), "released");
}

/// SPC-3 5.6.10.6: CLEAR with the wrong key conflicts, and with the key
/// drops the Registration and the reservation, counting in PRGENERATION.
#[test]
fn a_session_clears_its_registration_and_reservation() {
    let mut after = None;
    let got = run_registrations(
        &[
            register_pdu(0, (0, 5), 0, 0),
            reservation_pdu(1, 0x03, 5, 1),
            reservation_pdu(3, 0x00, 6, 2),
            reservation_pdu(3, 0x00, 5, 3),
        ],
        |ctx| {
            let lun = riscsi_scsi::LunNumber::new(1);
            after = Some((
                held_keys(ctx.state),
                ctx.state.registrations.is_reserved(lun),
            ));
        },
    );
    let statuses = status_pdus(&got);
    assert_eq!(statuses[2][3], riscsi_scsi::STATUS_RESERVATION_CONFLICT);
    assert_eq!(statuses[3][3], 0);
    assert_eq!(after, Some(((2, Vec::new()), false)));
}

/// SPC-3 5.6.10.2: a RELEASE from the holder of another type is INVALID
/// RELEASE OF PERSISTENT RESERVATION, and a RESERVE from a port with no
/// Registration is RESERVATION CONFLICT.
#[test]
fn reserve_and_release_refusals_on_the_thread() {
    let got = run_registrations(
        &[
            reservation_pdu(1, 0x01, 0, 0),
            register_pdu(0, (0, 5), 0, 1),
            reservation_pdu(1, 0x01, 5, 2),
            reservation_pdu(2, 0x03, 5, 3),
        ],
        |_| {},
    );
    let statuses = status_pdus(&got);
    assert_eq!(statuses[0][3], riscsi_scsi::STATUS_RESERVATION_CONFLICT);
    assert_eq!(bhs_data_segment_length(&statuses[0][..BHS_LENGTH]), 0);
    assert_eq!(statuses[2][3], 0);
    assert_eq!(statuses[3][3], STATUS_CHECK_CONDITION);
    assert_eq!(sense_key_asc(&statuses[3]), (0x05, 0x26));
}

/// SPC-3 table 31: a reservation another port holds conflicts a WRITE of
/// this Session before its Data-Out, and leaves a READ under Write
/// Exclusive alone (ADR-0118).
#[test]
fn another_ports_reservation_conflicts_a_write() {
    let lun = riscsi_scsi::LunNumber::new(1);
    let (_dir, bind, _path) = blank_disk();
    let (local, peer) = nonblocking_pair();
    let mut got = Vec::new();
    let mut sent = false;
    let mut read_sent = false;
    drive_session(
        Digest::None,
        Digest::None,
        4096,
        local,
        peer,
        0,
        0,
        Some(bind),
        |ctx| {
            drain(ctx.peer, &mut got);
            if !sent {
                let registrations = &mut ctx.state.registrations;
                let list = RegisterList {
                    reservation_key: 0,
                    service_action_key: 9,
                    all_target_ports: false,
                };
                let ports = &[riscsi_iscsi::DEFAULT_TARGET_PORTAL_GROUP_TAG];
                registrations.register(lun, ABSENT_NEXUS, list, false, ports);
                registrations.reserve(lun, ABSENT_NEXUS, 9, ReservationType::WriteExclusive);
                ctx.peer
                    .write_all(&command_bhs(0x2A, 0xA0, 512, 0, 1))
                    .unwrap();
                sent = true;
            }
            if !read_sent && status_pdus(&got).len() == 1 {
                let mut read = command_bhs(0x28, 0xC0, 512, 1, 1);
                read[39..41].copy_from_slice(&1u16.to_be_bytes());
                ctx.peer.write_all(&read).unwrap();
                read_sent = true;
            }
            if status_pdus(&got).len() == 2 {
                return Hook::Close;
            }
            Hook::Continue
        },
    );
    let statuses = status_pdus(&got);
    assert_eq!(statuses[0][3], riscsi_scsi::STATUS_RESERVATION_CONFLICT);
    assert_eq!(statuses[1][3], 0, "READ under Write Exclusive");
}

/// SAM-3 5.3.2 puts POWER ON OCCURRED, a reset condition, before
/// RESERVATION CONFLICT (ADR-0118, ADR-0128).
#[test]
fn power_on_goes_before_a_reservation_conflict() {
    let lun = riscsi_scsi::LunNumber::new(1);
    let (_dir, bind, _path) = blank_disk();
    let (local, peer) = nonblocking_pair();
    let mut got = Vec::new();
    let mut queued = 0;
    let mut reserved = false;
    let writes = [
        command_bhs(0x2A, 0xA0, 512, 0, 1),
        command_bhs(0x2A, 0xA0, 512, 1, 1),
    ];
    KEEP_POWER_ON.set(true);
    drive_session(
        Digest::None,
        Digest::None,
        4096,
        local,
        peer,
        0,
        0,
        Some(bind),
        |ctx| {
            if !reserved {
                let registrations = &mut ctx.state.registrations;
                let list = RegisterList {
                    reservation_key: 0,
                    service_action_key: 9,
                    all_target_ports: false,
                };
                let ports = &[riscsi_iscsi::DEFAULT_TARGET_PORTAL_GROUP_TAG];
                registrations.register(lun, ABSENT_NEXUS, list, false, ports);
                registrations.reserve(lun, ABSENT_NEXUS, 9, ReservationType::WriteExclusive);
                reserved = true;
            }
            drain(ctx.peer, &mut got);
            if push_ready(ctx.peer, &got, &writes, &mut queued) {
                Hook::Close
            } else {
                Hook::Continue
            }
        },
    );
    KEEP_POWER_ON.set(false);
    let statuses = status_pdus(&got);
    assert_eq!(sense_key_asc(&statuses[0]), (0x06, 0x29));
    assert_eq!(statuses[1][3], riscsi_scsi::STATUS_RESERVATION_CONFLICT);
}

/// RESERVATIONS RELEASED goes to the Sessions of the I_T nexuses named, on
/// the LUN of the release, and a nexus with no Session gets none (ADR-0118).
#[test]
fn reservations_released_reaches_the_sessions_of_the_nexuses_named() {
    let lun = riscsi_scsi::LunNumber::new(1);
    let mut pending = Vec::new();
    run_registrations(&[read_keys_bhs(0).to_vec()], |ctx| {
        let absent = ABSENT_NEXUS.to_name();
        ctx.state
            .raise_on_nexuses(lun, &[absent], UnitAttention::ReservationsReleased);
        pending.push(ctx.state.oldest_attention(0, lun));
        let port = session_nexus(ctx.state);
        ctx.state
            .raise_on_nexuses(lun, &[port], UnitAttention::ReservationsReleased);
        pending.push(ctx.state.oldest_attention(0, lun));
    });
    assert_eq!(pending, [None, Some(UnitAttention::ReservationsReleased)]);
}

/// A PREEMPT AND ABORT reaches the Sessions of the I_T nexuses it preempts,
/// and a nexus with no Session has none (ADR-0118).
#[test]
fn the_sessions_of_nexuses_are_their_live_sessions() {
    let mut found = Vec::new();
    run_registrations(&[read_keys_bhs(0).to_vec()], |ctx| {
        let absent = ABSENT_NEXUS.to_name();
        let port = session_nexus(ctx.state);
        let tsih = ctx
            .state
            .sessions
            .iter()
            .flatten()
            .next()
            .expect("a Session")
            .tsih;
        found.push((
            ctx.state.sessions_of_nexuses(std::slice::from_ref(&absent)),
            Vec::new(),
        ));
        found.push((ctx.state.sessions_of_nexuses(&[absent, port]), vec![tsih]));
    });
    for (got, expected) in found {
        assert_eq!(got, expected);
    }
}

/// A PREEMPT AND ABORT waits while its Connection holds the fence of
/// another function, and no other PERSISTENT RESERVE OUT does (ADR-0075,
/// ADR-0118).
#[test]
fn preempt_and_abort_waits_for_the_fence_of_its_connection() {
    let mut seen = Vec::new();
    run_registrations(&[read_keys_bhs(0).to_vec()], |ctx| {
        let purpose = |abort| {
            super::Collected::ParameterList(crate::target::ffp::ParameterListKind::ReserveOut(
                riscsi_scsi::ProutAction::Preempt { kind: None, abort },
            ))
        };
        seen.push(ctx.state.preempt_waits(0, &purpose(true)));
        let fence = crate::target::fence::ResponseFence::new(
            7,
            crate::target::fence::LuSet::Lun([0, 1, 0, 0, 0, 0, 0, 0]),
            Vec::new(),
        );
        let connection = ctx.state.connections[0].as_mut().expect("a Connection");
        connection.fence = Some(fence);
        seen.push(ctx.state.preempt_waits(0, &purpose(true)));
        seen.push(ctx.state.preempt_waits(0, &purpose(false)));
        if let Some(connection) = ctx.state.connections[0].as_mut() {
            connection.fence = None;
        }
    });
    assert_eq!(seen, [false, true, false]);
}

/// PERSISTENT RESERVE OUT PREEMPT AND ABORT of `kind` on LUN 1, with
/// RESERVATION KEY and SERVICE ACTION RESERVATION KEY `keys`, which
/// acknowledges every status before `exp_stat_sn`.
fn preempt_and_abort_pdu(kind: u8, keys: (u64, u64), cmd_sn: u32, exp_stat_sn: u32) -> Vec<u8> {
    let mut bhs = command_bhs(0x5F, 0xA0, 24, cmd_sn, 1);
    bhs[28..32].copy_from_slice(&exp_stat_sn.to_be_bytes());
    bhs[33] = 0x05;
    bhs[34] = kind;
    bhs[37..41].copy_from_slice(&24u32.to_be_bytes());
    let mut list = [0u8; 24];
    list[0..8].copy_from_slice(&keys.0.to_be_bytes());
    list[8..16].copy_from_slice(&keys.1.to_be_bytes());
    with_immediate(bhs, &list)
}

/// A holder that names its own key changes the type and keeps its
/// Registration, hears of nothing, and its GOOD leaves a Response Fence on
/// the LU until it is acknowledged (RFC 7143 4.2.2.3.4 f, ADR-0118).
#[test]
fn preempt_and_abort_of_its_own_key_answers_behind_a_fence() {
    let lun = riscsi_scsi::LunNumber::new(1);
    let mut seen = None;
    let got = run_registrations(
        &[
            register_pdu(0, (0, 5), 0, 0),
            reservation_pdu(1, 0x01, 5, 1),
            preempt_and_abort_pdu(0x03, (5, 5), 2, 2),
        ],
        |ctx| {
            let connection = ctx.state.connections[0].as_ref().expect("a Connection");
            seen = Some((
                connection
                    .fence
                    .as_ref()
                    .map(crate::target::fence::ResponseFence::holds_status),
                connection.fences(&[0, 1, 0, 0, 0, 0, 0, 0]),
                ctx.state.oldest_attention(0, lun),
                held_keys(ctx.state),
                ctx.state.registrations.read_reservation(lun)[21],
            ));
        },
    );
    let statuses = status_pdus(&got);
    assert_eq!(statuses.len(), 3);
    assert!(statuses.iter().all(|status| status[3] == 0), "GOOD");
    assert_eq!(seen, Some((Some(true), true, None, (2, vec![5]), 0x03)));
}

/// The writeback state of the Block Device that `bind` binds.
fn bound_writeback(bind: &Bind) -> Arc<riscsi_blockdev::Writeback> {
    let (_, device) = bind.device.as_ref().expect("a bound device");
    Arc::clone(device.writeback().expect("the backend fsyncs"))
}

/// Whether a medium task has a Ring operation in flight.
fn medium_running(state: &TargetThreadState) -> bool {
    state.tasks.tasks().any(|task| task.inflight.is_some())
}

/// ADR-0124: a flush that arrives while another fsync of its Block Device is in
/// flight waits for it, then runs an fsync of its own, since the one in flight
/// may have started before its writes.
#[test]
fn a_synchronize_cache_waits_while_another_fsync_holds_the_gate() {
    let (_dir, bind, _path) = blank_disk();
    let writeback = bound_writeback(&bind);
    let hold = writeback.hold_gate();
    let (release_tx, release_rx) = mpsc::channel::<()>();
    let releaser = std::thread::spawn(move || {
        release_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("the flush starts waiting");
        std::thread::sleep(Duration::from_millis(20));
        drop(hold);
    });
    let (local, mut peer) = nonblocking_pair();
    peer.write_all(&command_bhs(0x35, 0x80, 0, 0, 1)).unwrap();
    let mut got = Vec::new();
    let mut release_tx = Some(release_tx);
    let mut waited = false;
    drive_session(
        Digest::None,
        Digest::None,
        4096,
        local,
        peer,
        0,
        0,
        Some(bind),
        |ctx| {
            drain(ctx.peer, &mut got);
            if medium_running(ctx.state)
                && let Some(release) = release_tx.take()
            {
                waited = status_pdus(&got).is_empty();
                release.send(()).expect("releasing thread");
            }
            if status_pdus(&got).len() == 1 {
                Hook::Close
            } else {
                Hook::Continue
            }
        },
    );
    releaser.join().expect("releasing thread");
    assert!(waited, "no status while the gate was held");
    assert_eq!(status_pdus(&got)[0][3], 0, "GOOD");
    assert_eq!(writeback.fsyncs_started(), 2, "the held one, then its own");
    assert_eq!(writeback.errors(), 0);
}

/// ADR-0124: a flush still waiting for the gate has done nothing to the
/// medium, so ABORT TASK ends it at once and no fsync runs for it.
#[test]
fn abort_task_of_a_flush_waiting_for_the_gate_runs_no_fsync() {
    let (_dir, bind, _path) = blank_disk();
    let writeback = bound_writeback(&bind);
    let hold = writeback.hold_gate();
    let (local, mut peer) = nonblocking_pair();
    peer.write_all(&command_bhs(0x35, 0x80, 0, 0, 1)).unwrap();
    let mut got = Vec::new();
    let mut aborted = false;
    drive_session(
        Digest::None,
        Digest::None,
        4096,
        local,
        peer,
        0,
        0,
        Some(bind),
        |ctx| {
            drain(ctx.peer, &mut got);
            if !aborted && medium_running(ctx.state) {
                ctx.state
                    .on_task_management(ctx.ring, 0, &tmf_bhs(1, command_itt(), 1));
                aborted = true;
            }
            if tmf_response(&got).is_none() {
                Hook::Continue
            } else {
                Hook::Close
            }
        },
    );
    assert!(aborted, "the flush was waiting");
    assert_eq!(tmf_response(&got), Some(TMF_FUNCTION_COMPLETE));
    assert!(status_pdus(&got).is_empty(), "no status follows the abort");
    assert_eq!(writeback.fsyncs_started(), 1, "only the held one");
    drop(hold);
    drop(writeback.hold_gate());
}

/// ADR-0124: with `IMMED=1` the status goes first, and the flush after it
/// waits for the gate like any other, then runs to its end.
#[test]
fn an_immediate_sync_cache_waits_for_the_gate_after_its_status() {
    let (_dir, bind, _path) = blank_disk();
    let writeback = bound_writeback(&bind);
    let hold = writeback.hold_gate();
    let (release_tx, release_rx) = mpsc::channel::<()>();
    let releaser = std::thread::spawn(move || {
        release_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("the status goes out");
        std::thread::sleep(Duration::from_millis(20));
        drop(hold);
    });
    let (local, mut peer) = nonblocking_pair();
    peer.write_all(&immediate_sync_cache(0x35, 0)).unwrap();
    let mut got = Vec::new();
    let mut release_tx = Some(release_tx);
    let mut ran = false;
    drive_session(
        Digest::None,
        Digest::None,
        4096,
        local,
        peer,
        0,
        0,
        Some(bind),
        |ctx| {
            drain(ctx.peer, &mut got);
            ran |= silent_flush_runs(ctx.state);
            if status_pdus(&got).len() == 1
                && let Some(release) = release_tx.take()
            {
                release.send(()).expect("releasing thread");
            }
            if release_tx.is_none() && ran && !silent_flush_runs(ctx.state) {
                Hook::Close
            } else {
                Hook::Continue
            }
        },
    );
    releaser.join().expect("releasing thread");
    assert!(ran, "the flush ran after the status");
    assert_eq!(status_pdus(&got)[0][3], 0, "GOOD before the flush");
    assert_eq!(writeback.fsyncs_started(), 2, "the held one, then its own");
}

/// Count one failed fsync on `writeback`, as a flush of another I_T_L or of
/// another Target would.
fn fail_an_fsync(writeback: &Arc<riscsi_blockdev::Writeback>) {
    let mut hold = writeback.hold_gate();
    hold.fail();
}

/// Run `commands` in order on LUN 1 of `bind`, each once the one before has
/// its status. Once Session 1 has begun, a Session 2 joins with an I_T_L on
/// LUN 1, then a failed fsync is counted on the disk. Returns the statuses,
/// and whether Session 2 still owes a report at the end.
fn run_after_writeback_error(bind: Bind, commands: &[[u8; BHS_LENGTH]]) -> (Vec<Vec<u8>>, bool) {
    let writeback = bound_writeback(&bind);
    let (local, peer) = nonblocking_pair();
    let mut got = Vec::new();
    let mut queued = 0;
    let mut counted = false;
    let mut second_owes = false;
    drive_session(
        Digest::None,
        Digest::None,
        4096,
        local,
        peer,
        0,
        0,
        Some(bind),
        |ctx| {
            if !counted {
                ctx.state.sessions.push(Some(other_session(2)));
                fail_an_fsync(&writeback);
                counted = true;
            }
            drain(ctx.peer, &mut got);
            if silent_flush_runs(ctx.state) {
                return Hook::Continue;
            }
            if push_ready(ctx.peer, &got, commands, &mut queued) {
                ctx.state.catch_up_writeback(DeviceSlot::new(0));
                second_owes = ctx
                    .state
                    .writeback_mut(DeviceSlot::new(0))
                    .is_some_and(|reports| reports.take(2, lun_1()));
                Hook::Close
            } else {
                Hook::Continue
            }
        },
    );
    assert_eq!(writeback.errors(), 1);
    (status_pdus(&got), second_owes)
}

/// ADR-0124: a flush whose fsync returned 0 still answers MEDIUM ERROR when
/// another flush took a failure counted after its I_T_L began, and only once.
/// Every other I_T_L of the Block Device still owes its own report.
#[test]
fn a_flush_reports_a_writeback_error_that_another_flush_took_once() {
    for opcode in SYNC_CACHE_OPCODES {
        let (_dir, bind, _path) = blank_disk();
        let (statuses, second_owes) = run_after_writeback_error(
            bind,
            &[
                command_bhs(opcode, 0x80, 0, 0, 1),
                command_bhs(opcode, 0x80, 0, 1, 1),
            ],
        );
        assert_eq!(statuses.len(), 2, "{opcode:#04x}");
        assert_eq!(statuses[0][3], STATUS_CHECK_CONDITION, "{opcode:#04x}");
        assert_eq!(sense_key_asc(&statuses[0]), (0x03, 0x11), "{opcode:#04x}");
        assert_eq!(statuses[1][3], 0, "{opcode:#04x}: told once");
        assert!(second_owes, "{opcode:#04x}: Session 2 is told on its own");
    }
}

/// ADR-0124: the flush after the GOOD of an `IMMED=1` SYNCHRONIZE CACHE or
/// stop reports the failure as a deferred error, once.
#[test]
fn a_flush_after_its_status_reports_a_writeback_error_as_a_deferred_error() {
    // The third command finds the LU as the first left it: still started
    // after SYNCHRONIZE CACHE, NOT READY after a stop.
    for (first, stopped) in [
        (immediate_sync_cache(0x35, 0), false),
        (immediate_stop(0), true),
    ] {
        let (_dir, bind, _path) = blank_disk();
        let (statuses, _) = run_after_writeback_error(
            bind,
            &[
                first,
                command_bhs(0x00, 0x80, 0, 1, 1),
                command_bhs(0x00, 0x80, 0, 2, 1),
            ],
        );
        assert_eq!(statuses.len(), 3);
        assert_eq!(statuses[0][3], 0, "GOOD before the flush");
        assert_eq!(deferred_sense(&statuses[1]), (0x03, 0x11, 0x00));
        if stopped {
            assert_eq!(sense_key_asc(&statuses[2]), (0x02, 0x04), "reported once");
        } else {
            assert_eq!(statuses[2][3], 0, "reported once");
        }
    }
}

/// ADR-0124: a FUA write's flush reports the failure as SYNCHRONIZE CACHE
/// does, and the next flush on the I_T_L is GOOD.
#[test]
fn a_fua_write_reports_a_writeback_error_that_another_flush_took() {
    let (_dir, bind, _path) = blank_disk();
    let writeback = bound_writeback(&bind);
    let (local, peer) = nonblocking_pair();
    let mut got = Vec::new();
    let mut step = 0;
    drive_session(
        Digest::None,
        Digest::None,
        4096,
        local,
        peer,
        0,
        0,
        Some(bind),
        |ctx| {
            drain(ctx.peer, &mut got);
            let statuses = status_pdus(&got).len();
            if step == 0 {
                fail_an_fsync(&writeback);
                ctx.peer.write_all(&write10(1, 1, 0, true)).unwrap();
                step = 1;
            } else if step == 1 && saw_r2t(&got) {
                ctx.peer
                    .write_all(&data_out_pdu(0, 0, &[0x5A; 512], true))
                    .unwrap();
                step = 2;
            } else if step == 2 && statuses == 1 {
                ctx.peer
                    .write_all(&command_bhs(0x35, 0x80, 0, 1, 1))
                    .unwrap();
                step = 3;
            } else if step == 3 && statuses == 2 {
                return Hook::Close;
            }
            Hook::Continue
        },
    );
    let statuses = status_pdus(&got);
    assert_eq!(statuses[0][3], STATUS_CHECK_CONDITION);
    assert_eq!(sense_key_asc(&statuses[0]), (0x03, 0x11));
    assert_eq!(statuses[1][3], 0, "told once");
}

/// ADR-0124: a flush that fails on its own reports what its I_T_L owed with
/// it, so its I_T_L owes nothing after it.
#[test]
fn a_flush_that_fails_on_its_own_reports_what_its_itl_owed() {
    let writeback = Arc::new(riscsi_blockdev::Writeback::default());
    let (_dir, bind) = flush_fails_disk_with(
        FlushFailure::BeforeRing,
        false,
        Some(Arc::clone(&writeback)),
    );
    let (statuses, second_owes) =
        run_after_writeback_error(bind, &[command_bhs(0x35, 0x80, 0, 0, 1)]);
    assert_eq!(statuses[0][3], STATUS_CHECK_CONDITION);
    assert!(second_owes, "Session 2 still owes its own report");
}

/// ADR-0124: a Session that begins after a failure was counted owes no report
/// of it, while one that began before it does.
#[test]
fn a_session_that_begins_after_a_writeback_error_owes_nothing() {
    let (_cmd_tx, cmd_rx) = mpsc::channel();
    let ring = IORing::new(32, 6).expect("loop");
    let mut state = TargetThreadState::new(
        TargetThreadConfig {
            task_queue_length: 2,
            max_tcp_connections: 2,
            inquiry: InquiryIdentityDefaults::default(),
            lun0_peripheral_type: riscsi_scsi::DEFAULT_LUN0_PERIPHERAL_TYPE,
            portals: Arc::from([]),
            max_burst_length: riscsi_iscsi::MAX_BURST_LENGTH,
            max_io_workers: test_max_io_workers(),
        },
        cmd_rx,
    );
    let (_dir, bind, _path) = blank_disk();
    let writeback = bound_writeback(&bind);
    state
        .add_lun(&ring, lun_1(), bind.device, false)
        .expect("add lun 1");
    state.sessions[0] = Some(other_session(2));
    fail_an_fsync(&writeback);
    let (local, _peer) = nonblocking_pair();
    let incoming = IncomingConnection::with_defaults(1, "iqn.target", local);
    state.insert_session(&incoming, 1).expect("Session 1");
    let slot = DeviceSlot::new(0);
    state.catch_up_writeback(slot);
    let reports = state.writeback_mut(slot).expect("a counted binding");
    assert!(
        !reports.take(1, lun_1()),
        "Session 1 began after the failure"
    );
    assert!(reports.take(2, lun_1()), "Session 2 began before it");
}

/// ADR-0124: the last flush before a binding unbinds returns GOOD, and the
/// unbind still fails to its control client when a writeback error was
/// counted since the binding began. It unbinds all the same.
#[test]
fn an_unbind_after_a_writeback_error_says_so() {
    for counted in [false, true] {
        let writeback = Arc::new(riscsi_blockdev::Writeback::default());
        let (_dir, bind) =
            flush_fails_disk_with(FlushFailure::Never, true, Some(Arc::clone(&writeback)));
        let (_cmd_tx, cmd_rx) = mpsc::channel();
        let ring = IORing::new(32, 6).expect("loop");
        let mut state = TargetThreadState::new(
            TargetThreadConfig {
                task_queue_length: 2,
                max_tcp_connections: 2,
                inquiry: InquiryIdentityDefaults::default(),
                lun0_peripheral_type: riscsi_scsi::DEFAULT_LUN0_PERIPHERAL_TYPE,
                portals: Arc::from([]),
                max_burst_length: riscsi_iscsi::MAX_BURST_LENGTH,
                max_io_workers: test_max_io_workers(),
            },
            cmd_rx,
        );
        ring.block_on(async {
            state
                .add_lun(&ring, lun_1(), bind.device, false)
                .expect("add lun 1");
            if counted {
                fail_an_fsync(&writeback);
            }
            let (reply, mut receiver) = tokio::sync::oneshot::channel();
            let _ = state.close_lun(&ring, lun_1(), reply);
            let deadline = Instant::now() + Duration::from_secs(10);
            let answer = loop {
                // The flush runs on a Ring task, which a sleep lets run.
                ring.sleep(Duration::from_millis(1))
                    .await
                    .expect("a Ring sleep");
                let _ = state.reap_detaches();
                if let Ok(answer) = receiver.try_recv() {
                    break answer;
                }
                assert!(
                    Instant::now() < deadline,
                    "counted {counted}: the close of LUN 1 did not answer"
                );
            };
            if counted {
                assert!(
                    matches!(answer, Err(TargetError::UnboundWithError(_))),
                    "{answer:?}"
                );
            } else {
                assert!(answer.is_ok(), "{answer:?}");
            }
            assert!(state.buffered_ios.iter().all(Option::is_none));
        });
    }
}

/// Each condition pending for `tsih`, oldest first, on LUNs 1 to 4.
fn capacity_changes(state: &TargetThreadState, tsih: u16) -> Vec<u64> {
    (1..=4)
        .filter(|number| {
            state.session(tsih).is_some_and(|session| {
                session
                    .attentions
                    .oldest(riscsi_scsi::LunNumber::new(*number))
                    .is_some_and(|kind| kind == UnitAttention::CapacityDataHasChanged)
            })
        })
        .collect()
}

/// A rescan tells every I_T_L of each LU that binds the device and has a
/// medium, once, and leaves an ejected or lost medium and another device's
/// LU alone (ADR-0131).
#[test]
fn a_rescan_tells_every_itl_of_each_lu_with_a_medium_once() {
    let dir = tempfile::tempdir().expect("tempdir");
    let ring = IORing::new(32, 12).expect("loop");
    let mut state = idle_state();
    let shared = raw_device(&dir, "shared");
    let lost = raw_device(&dir, "lost");
    let other = raw_device(&dir, "other");
    let lun = riscsi_scsi::LunNumber::new;
    state
        .add_lun(&ring, lun(1), Some(shared.clone()), false)
        .expect("LUN 1");
    state
        .add_lun(&ring, lun(2), Some(shared.clone()), true)
        .expect("LUN 2");
    state
        .add_lun(&ring, lun(3), Some(lost.clone()), false)
        .expect("LUN 3");
    state
        .add_lun(&ring, lun(4), Some(other), false)
        .expect("LUN 4");
    for tsih in [9, 10] {
        let mut session = other_session(tsih);
        session.itl.extend([lun(2), lun(3), lun(4)]);
        state.sessions.push(Some(session));
    }

    assert_eq!(state.rescan_capacity(&shared.0, 8192), Ok(Some(4096)));
    assert_eq!(capacity_changes(&state, 9), vec![1, 2]);
    assert_eq!(capacity_changes(&state, 10), vec![1, 2]);
    assert_eq!(
        state.rescan_capacity(&shared.0, 8192),
        Ok(None),
        "the same size again changes nothing"
    );

    for session in state.sessions.iter_mut().flatten() {
        session.attentions = Default::default();
    }
    let ejected = riscsi_scsi::lun_to_iscsi(lun(2)).expect("LUN 2");
    state.lu_state_mut(&ejected).expect("LUN 2").medium = super::Medium::Ejected;
    lost.1.lost_flag().expect("a Raw File finds a loss").set();
    assert_eq!(state.rescan_capacity(&shared.0, 2048), Ok(Some(8192)));
    assert_eq!(state.rescan_capacity(&lost.0, 8192), Ok(Some(4096)));
    assert_eq!(capacity_changes(&state, 9), vec![1]);
    let slot = state.slot_named(&lost.0).expect("bound");
    assert_eq!(state.device(slot).expect("bound").io.capacity_bytes(), 8192);
}

/// The condition queues beside a POWER ON OCCURRED, which does not absorb
/// it (ADR-0131).
#[test]
fn a_capacity_change_queues_beside_a_power_on() {
    let dir = tempfile::tempdir().expect("tempdir");
    let ring = IORing::new(32, 12).expect("loop");
    let mut state = idle_state();
    let device = raw_device(&dir, "disk");
    let number = riscsi_scsi::LunNumber::new(1);
    state
        .add_lun(&ring, number, Some(device.clone()), false)
        .expect("LUN 1");
    let mut session = other_session(9);
    session
        .attentions
        .raise(number, UnitAttention::PowerOnOccurred);
    state.sessions.push(Some(session));

    assert_eq!(state.rescan_capacity(&device.0, 8192), Ok(Some(4096)));
    let attentions = &mut state
        .sessions
        .iter_mut()
        .flatten()
        .next()
        .expect("session")
        .attentions;
    assert_eq!(
        attentions.oldest(number),
        Some(UnitAttention::PowerOnOccurred)
    );
    attentions.clear(super::Clearing::Reported {
        lun: number,
        kind: UnitAttention::PowerOnOccurred,
    });
    assert_eq!(
        attentions.oldest(number),
        Some(UnitAttention::CapacityDataHasChanged)
    );
}

/// A Target that does not bind the device changes nothing.
#[test]
fn a_rescan_of_a_device_the_target_does_not_bind_changes_nothing() {
    let mut state = idle_state();
    let name = riscsi_blockdev::BlockDeviceName::new("absent").expect("name");
    assert_eq!(state.rescan_capacity(&name, 8192), Ok(None));
}

/// A format holds the capacity it began with, so the rescan is refused and
/// the binding keeps serving the old one (ADR-0131).
#[test]
fn a_rescan_is_refused_while_a_format_runs() {
    let (_dir, bind, _path) = blank_disk();
    let name = bind.device.clone().expect("bound").0;
    let (local, mut peer) = nonblocking_pair();
    peer.write_all(&command_bhs(0x00, 0x80, 0, 0, 1)).unwrap();
    let mut got = Vec::new();
    let lun = riscsi_scsi::lun_to_iscsi(riscsi_scsi::LunNumber::new(1)).expect("lun");
    let mut outcome = None;
    drive_session(
        Digest::None,
        Digest::None,
        4096,
        local,
        peer,
        0,
        0,
        Some(bind),
        |ctx| {
            drain(ctx.peer, &mut got);
            if status_pdus(&got).is_empty() {
                return Hook::Continue;
            }
            let device = ctx.state.bound_device(&lun).expect("bound");
            ctx.state.lu_state_mut(&lun).expect("data LU").format = super::FormatState::Draining;
            ctx.state.install_existing(
                0,
                0,
                1,
                lun,
                0,
                super::LiveStage::Medium(super::MediumKind::FormatDraining {
                    device,
                    capacity_blocks: 8,
                    residual: riscsi_iscsi::Residual::Exact,
                    zeros: None,
                }),
            );
            let refused = ctx.state.rescan_capacity(&name, 8192);
            let served = ctx.state.device(device).expect("bound").io.capacity_bytes();
            outcome = Some((refused, served));
            ctx.state.take_command(0).expect("the format");
            Hook::Close
        },
    );
    let (refused, served) = outcome.expect("the hook ran");
    assert_eq!(
        refused,
        Err(TargetError::LunInUse {
            lun: 1,
            holder: "a format is running"
        })
    );
    assert_eq!(served, 4096);
}

/// Commands and functions on a Missing LUN are noted for the Session's
/// warning, and REPORT LUNS, which answers for the whole Target, is not
/// (ADR-0143).
#[test]
fn a_missing_lun_is_noted_for_its_session() {
    use crate::target::missing_lun::MissingLunNote;

    let (_dir, bind, _path) = blank_disk();
    let (local, mut peer) = nonblocking_pair();
    let field = |lun: u8| [0, lun, 0, 0, 0, 0, 0, 0];
    let mut first = command_bhs(0x00, 0x80, 0, 0, 9);
    write_u32_be(&mut first[16..20], 1);
    let mut again = command_bhs(0x00, 0x80, 0, 1, 9);
    write_u32_be(&mut again[16..20], 2);
    let mut report_luns = command_bhs(0xA0, 0xC0, 16, 2, 8);
    write_u32_be(&mut report_luns[16..20], 3);
    report_luns[41] = 16;
    let mut abort = tmf_bhs(1, 0x1234, 3);
    abort[9] = 7;
    for bhs in [first, again, report_luns, abort] {
        peer.write_all(&bhs).unwrap();
    }
    let mut got = Vec::new();
    let mut notes = None;
    drive_session(
        Digest::None,
        Digest::None,
        4096,
        local,
        peer,
        0,
        0,
        Some(bind),
        |ctx| {
            drain(ctx.peer, &mut got);
            // REPORT LUNS ends in its Data-In, and the function comes last.
            if tmf_response(&got).is_none() {
                return Hook::Continue;
            }
            let session = ctx.state.connections[0]
                .as_ref()
                .expect("connection")
                .session;
            let warnings = &mut ctx.state.missing_luns;
            notes = Some([9, 8, 7].map(|lun| warnings.note(session, field(lun))));
            Hook::Close
        },
    );
    let statuses = status_pdus(&got);
    assert_eq!(sense_key_asc(&statuses[0]), (0x05, 0x25));
    assert_eq!(tmf_response(&got), Some(TMF_LUN_DOES_NOT_EXIST));
    assert_eq!(
        notes,
        Some([
            MissingLunNote::Repeated,
            MissingLunNote::First,
            MissingLunNote::Repeated,
        ])
    );
}

/// Send `first`, then `then` once the Target asks for the first one's data,
/// on a Session with a Block Device, and return the close that follows.
fn close_after_r2t(first: [u8; BHS_LENGTH], then: &[u8]) -> (CloseLevel, String) {
    take_close_lines();
    let (_dir, bind, _path) = blank_disk();
    let (local, mut peer) = nonblocking_pair();
    peer.write_all(&first).unwrap();
    let mut got = Vec::new();
    let mut sent = false;
    drive_session(
        Digest::None,
        Digest::None,
        4096,
        local,
        peer,
        0,
        0,
        Some(bind),
        |ctx| {
            drain(ctx.peer, &mut got);
            if !sent && saw_r2t(&got) {
                ctx.peer.write_all(then).unwrap();
                sent = true;
            }
            if sent && closing(ctx.state) {
                return Hook::Close;
            }
            Hook::Continue
        },
    );
    the_close()
}

#[test]
fn a_data_out_closes_with_the_field_it_breaks() {
    let cases = [
        (
            data_out_pdu(0, 512, &[0u8; 512], true),
            "ending the session: Data-Out for ITT 0x11112222 with Buffer Offset 512 where 0 was expected",
        ),
        (
            data_out_pdu(0, 0, &[0u8; 1024], true),
            "ending the session: Data-Out for ITT 0x11112222 ending at byte 1024, past the end of its Burst at byte 512",
        ),
        (
            [
                data_out_pdu(0, 0, &[0u8; 512], false),
                data_out_pdu(1, 512, &[0u8; 512], true),
            ]
            .concat(),
            "ending the session: Data-Out for ITT 0x11112222 ending at byte 1024, past the end of its Burst at byte 512",
        ),
        (
            data_out_pdu(0, 0, &[], true),
            "ending the session: Data-Out for ITT 0x11112222 with the F bit set before the end of its Burst at byte 512",
        ),
        (
            data_out_pdu(1, 0, &[], false),
            "ending the session: Data-Out for ITT 0x11112222 with DataSN 1 where 0 was expected",
        ),
        (
            data_out_pdu(0, 512, &[], false),
            "ending the session: Data-Out for ITT 0x11112222 with Buffer Offset 512 where 0 was expected",
        ),
    ];
    for (pdu, text) in cases {
        let (level, line) = close_after_r2t(write10(1, 1, 0, false), &pdu);
        assert_eq!(level, CloseLevel::Warn, "{line}");
        assert_eq!(line, text);
    }
}

#[test]
fn a_tag_in_use_closes_the_connection() {
    // A second task slot puts CmdSN 1 in the window.
    TASK_SLOTS.set(2);
    let (level, line) = close_after_r2t(write10(1, 1, 0, false), &write10(1, 1, 1, false));
    TASK_SLOTS.set(1);
    assert_eq!(
        (level, line),
        (
            CloseLevel::Warn,
            "ending the session: ITT 0x11112222 already names a task of the Session".to_owned()
        )
    );
}

/// Send `wire` on an idle Connection and return the close that follows.
fn close_after(wire: &[u8]) -> (CloseLevel, String) {
    take_close_lines();
    let (local, mut peer) = nonblocking_pair();
    peer.write_all(wire).unwrap();
    let mut got = Vec::new();
    drive(Digest::None, Digest::None, 64, local, peer, |ctx| {
        drain(ctx.peer, &mut got);
        if closing(ctx.state) {
            Hook::Close
        } else {
            Hook::Continue
        }
    });
    the_close()
}

#[test]
fn a_nop_out_that_is_no_ping_closes_the_connection() {
    let mut reserved = nop_out_ping();
    reserved[0] = PduOpcode::NopOut as u8;
    write_u32_be(&mut reserved[16..20], RESERVED_TAG);
    let mut tagged = nop_out_ping();
    write_u32_be(&mut tagged[20..24], 5);
    let mut answer = nop_out_ping();
    write_u32_be(&mut answer[16..20], RESERVED_TAG);
    write_u32_be(&mut answer[20..24], 9);
    let cases = [
        (
            reserved,
            "ending the session: NOP-Out with the reserved ITT and the I bit clear",
        ),
        (
            tagged,
            "ending the session: NOP-Out with ITT 0x11112222 and TTT 0x5 where 0xffffffff was expected",
        ),
        (
            answer,
            "ending the session: NOP-Out with TTT 0x9, which answers no ping",
        ),
    ];
    for (bhs, text) in cases {
        assert_eq!(close_after(&bhs), (CloseLevel::Warn, text.to_owned()));
    }
}

/// A ping the initiator leaves unanswered closes the Connection once the
/// response timeout has passed (ADR-0148).
#[test]
fn an_unanswered_ping_closes_the_connection() {
    take_close_lines();
    let (local, peer) = nonblocking_pair();
    let mut got = Vec::new();
    let mut eager = false;
    drive(Digest::None, Digest::None, 64, local, peer, |ctx| {
        drain(ctx.peer, &mut got);
        if !eager && let Some(connection) = ctx.state.connections[0].as_mut() {
            let config = super::super::nop::NopConfig::from_secs(1, 1).expect("settings");
            connection.nop = super::super::nop::NopPing::new(config);
            ctx.peer.write_all(&nop_out_ping()).unwrap();
            eager = true;
        }
        Hook::Continue
    });
    assert_eq!(
        the_close(),
        (
            CloseLevel::Warn,
            "no answer to a ping within 1 s".to_owned()
        )
    );
}

/// Turn pings on with an idle interval and response timeout of 1 s, send
/// `wire`, and return the close that follows. The peer is read only when
/// `read` holds, and the Target's socket takes `sndbuf` bytes when given.
fn quiet_close(
    bind: Option<Bind>,
    wire: &[u8],
    read: bool,
    sndbuf: Option<i32>,
) -> (CloseLevel, String) {
    take_close_lines();
    let (local, peer) = nonblocking_pair();
    if let Some(bytes) = sndbuf {
        set_sndbuf(&local, bytes);
    }
    let mut got = Vec::new();
    let mut sent = false;
    drive_session(
        Digest::None,
        Digest::None,
        4096,
        local,
        peer,
        0,
        0,
        bind,
        |ctx| {
            if read {
                drain(ctx.peer, &mut got);
            }
            if !sent && let Some(connection) = ctx.state.connections[0].as_mut() {
                let config = super::super::nop::NopConfig::from_secs(1, 1).expect("settings");
                connection.nop = super::super::nop::NopPing::new(config);
                ctx.peer.write_all(wire).unwrap();
                sent = true;
            }
            Hook::Continue
        },
    );
    the_close()
}

/// A Connection whose initiator stops partway through a PDU, or after an
/// R2T, is quiet: its ping goes unanswered and closes it, with a line that
/// names what it waited on (ADR-0148).
#[test]
fn a_ping_closes_a_connection_quiet_mid_pdu() {
    let mut header = nop_out_ping();
    header[5..8].copy_from_slice(&[0, 0, 100]);
    let mut segment = header.to_vec();
    segment.extend_from_slice(&[0u8; 10]);
    let (_dir, bind, _path) = blank_disk();
    let cases = [
        (
            None,
            header[..20].to_vec(),
            ", waiting for the rest of a PDU header",
        ),
        (
            None,
            segment,
            ", waiting for the data segment of a PDU with opcode 0x00",
        ),
        (
            Some(bind),
            write10(1, 1, 0, false).to_vec(),
            ", waiting for the Data-Out of ITT 0x11112222",
        ),
    ];
    for (bind, wire, end) in cases {
        assert_eq!(
            quiet_close(bind, &wire, true, None),
            (
                CloseLevel::Warn,
                format!("no answer to a ping within 1 s{end}")
            )
        );
    }
}

/// A command held ahead of a CmdSN gap waits on the Session, not on the
/// Connection, which is idle: its ping goes unanswered and closes it.
#[test]
fn a_ping_closes_a_connection_with_a_command_ahead_of_a_gap() {
    // A second task slot puts CmdSN 1 in the window.
    TASK_SLOTS.set(2);
    let close = quiet_close(None, &command_bhs(0x00, 0x80, 0, 1, 0), true, None);
    TASK_SLOTS.set(1);
    assert_eq!(
        close,
        (
            CloseLevel::Warn,
            "no answer to a ping within 1 s".to_owned()
        )
    );
}

/// An initiator that stops reading leaves the Target's send unfinished. Its
/// ping waits behind that send, goes unanswered, and closes the Connection
/// (ADR-0148).
#[test]
fn a_ping_closes_a_connection_whose_initiator_stops_reading() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("disk");
    std::fs::write(&path, vec![0u8; 256 * 1024]).expect("image");
    let name = riscsi_blockdev::BlockDeviceName::new("disk").expect("name");
    let device: std::sync::Arc<dyn riscsi_blockdev::BlockDevice> = std::sync::Arc::new(
        riscsi_blockdev::RawFileBlockDevice::open(
            name.clone(),
            riscsi_blockdev::RawFileBlockDeviceConfig::new(&path),
        )
        .expect("open disk"),
    );
    let bind = Bind {
        number: 1,
        removable: false,
        device: Some((name, device)),
    };
    assert_eq!(
        quiet_close(Some(bind), &read10(1, 512, 0), false, Some(4096)),
        (
            CloseLevel::Warn,
            "no answer to a ping within 1 s, waiting for the initiator to take a send".to_owned()
        )
    );
}

/// The normal end of a Logout closes the Connection with no line.
#[test]
fn a_logout_closes_the_connection_quietly() {
    take_close_lines();
    let (_got, gone) = idle_logout(1, 1, 0, false);
    assert!(gone);
    assert_eq!(
        take_close_lines(),
        [(CloseLevel::Silent, "the Logout closed it".to_owned())]
    );
}

/// The refusal of `close_idle_lun` on LUN 1, if it refused. A close it
/// accepts answers later.
fn close_idle_lun_refusal(ctx: &mut HookCtx<'_, UnixStream>) -> Option<TargetError> {
    let (reply, mut answer) = tokio::sync::oneshot::channel();
    let number = riscsi_scsi::LunNumber::new(1);
    let _ = ctx.state.close_idle_lun(ctx.ring, number, reply);
    answer.try_recv().ok().and_then(Result::err)
}

/// `export destroy` refuses a LUN with a command on it, and the command goes
/// on as if nothing had been asked (ADR-0149).
#[test]
fn an_idle_close_is_refused_while_a_write_collects_data_out() {
    let (_dir, bind, _path) = blank_disk();
    let (local, mut peer) = nonblocking_pair();
    peer.write_all(&write10(1, 8, 0, false)).unwrap();
    let mut got = Vec::new();
    let mut refused = None;
    drive_session(
        Digest::None,
        Digest::None,
        4096,
        local,
        peer,
        0,
        0,
        Some(bind),
        |ctx| {
            drain(ctx.peer, &mut got);
            if refused.is_none() && collecting(ctx.state) {
                refused = Some(close_idle_lun_refusal(ctx));
                for pdu in write_data_out() {
                    ctx.peer.write_all(&pdu).unwrap();
                }
            }
            if status_pdus(&got).len() == 1 {
                return Hook::Close;
            }
            Hook::Continue
        },
    );
    assert_eq!(
        refused,
        Some(Some(TargetError::LunInUse {
            lun: 1,
            holder: "a command is in flight on it",
        }))
    );
    assert_eq!(status_pdus(&got)[0][3], 0, "the write ended GOOD");
}

/// A Registration keeps an Export's LUN, and an idle LUN closes (ADR-0149).
#[test]
fn an_idle_close_is_refused_while_a_registration_is_held() {
    let mut refused = None;
    run_registrations(&[register_pdu(0, (0, 0x1234), 0, 0)], |ctx| {
        refused = Some(close_idle_lun_refusal(ctx));
    });
    assert_eq!(
        refused,
        Some(Some(TargetError::LunInUse {
            lun: 1,
            holder: "an initiator holds a Registration on it",
        }))
    );
    let mut idle = None;
    run_registrations(&[command_bhs(0x00, 0x80, 0, 0, 1).to_vec()], |ctx| {
        idle = Some(close_idle_lun_refusal(ctx));
    });
    assert_eq!(idle, Some(None));
}

/// A Target thread whose Connections run in Ring tasks of their own, for the
/// script of a [`run_ring_tasks`] test.
struct RingTasks {
    ring: IORing,
    state: Rc<RefCell<TargetThreadState>>,
    commands: mpsc::Sender<TargetCommand>,
}

impl RingTasks {
    fn send(&self, command: TargetCommand) {
        self.commands.send(command).expect("the inbox is open");
        self.ring.wake().signal().expect("wake the inbox");
    }

    async fn until(&self, what: &str, done: impl Fn(&TargetThreadState) -> bool) {
        let deadline = Instant::now() + Duration::from_secs(10);
        while !done(&self.state.borrow()) {
            assert!(Instant::now() < deadline, "{what} not seen within 10 s");
            self.pause().await;
        }
    }

    /// Let the other Ring tasks run, and what they aborted end.
    async fn pause(&self) {
        let _ = self.ring.sleep(Duration::from_millis(2)).await;
    }
}

/// A Target with `task_slots` for up to four Connections, and the sender of
/// its inbox.
fn ring_task_state(task_slots: usize) -> (TargetThreadState, mpsc::Sender<TargetCommand>) {
    let (commands, cmd_rx) = mpsc::channel();
    let config = TargetThreadConfig {
        task_queue_length: task_slots,
        max_tcp_connections: 4,
        inquiry: InquiryIdentityDefaults::default(),
        lun0_peripheral_type: riscsi_scsi::DEFAULT_LUN0_PERIPHERAL_TYPE,
        portals: Arc::from([]),
        max_burst_length: riscsi_iscsi::MAX_BURST_LENGTH,
        max_io_workers: test_max_io_workers(),
    };
    (TargetThreadState::new(config, cmd_rx), commands)
}

/// Run the Target thread as [`super::target_thread`] does, with its inbox as
/// the root and a Ring task for each Connection, until `script` ends. Then
/// close the Target.
///
/// `drive_session` polls the turns itself, so it cannot show what one task
/// does to another that is parked.
fn run_ring_tasks<F>(
    ring: &IORing,
    state: TargetThreadState,
    commands: mpsc::Sender<TargetCommand>,
    script: impl FnOnce(Rc<RingTasks>) -> F,
) where
    F: std::future::Future<Output = ()> + 'static,
{
    let state = Rc::new(RefCell::new(state));
    let background = ring.spawn_local(super::background_turn(Rc::clone(&state), ring.clone()));
    state.borrow_mut().background_turn = Some(background);
    let clock = super::spawn_ping_clock(&state, ring);
    state.borrow_mut().ping_clock_task = Some(clock);
    super::spawn_connections(&state, ring);
    let tasks = Rc::new(RingTasks {
        ring: ring.clone(),
        state: Rc::clone(&state),
        commands,
    });
    let script = script(Rc::clone(&tasks));
    let script = ring.spawn_local(async move {
        script.await;
        let (reply, _closed) = tokio::sync::oneshot::channel();
        tasks.send(TargetCommand::Close { reply });
    });
    let root = async {
        super::inbox(Rc::clone(&state), ring.clone()).await;
        script.await;
    };
    ring.block_on_with(root, || {
        state.borrow_mut().send_batches(ring);
    });
}

/// A reinstatement closes the old Connection from the inbox, while the
/// Connection's own turn is parked. The flush of an `IMMED=1` SYNCHRONIZE
/// CACHE runs to its end all the same (SAM-3 5.5, ADR-0116).
#[test]
fn a_reinstatement_lets_the_flush_of_a_sync_cache_finish() {
    for opcode in SYNC_CACHE_OPCODES {
        let gates = gates(1);
        let (_dir, bind) = gated_disk(&gates);
        let (mut state, commands) = ring_task_state(2);
        let ring = IORing::new(32, 8).expect("loop");
        let mut old_peer = leading_session(&mut state, &ring, 1);
        state
            .add_lun(&ring, lun_1(), bind.device, false)
            .expect("add lun");
        hear_every_condition(&mut state);
        old_peer
            .write_all(&immediate_sync_cache(opcode, 7))
            .unwrap();
        let (incoming, mut peer) = joining(0);
        let ran_on = Rc::new(std::cell::Cell::new(false));
        run_ring_tasks(&ring, state, commands, |tasks| {
            let ran_on = Rc::clone(&ran_on);
            let gate = Arc::clone(&gates[0]);
            async move {
                tasks.until("the flush", silent_flush_runs).await;
                let (reply, joined) = tokio::sync::oneshot::channel();
                tasks.send(TargetCommand::JoinSession {
                    incoming,
                    responses: vec![final_login_response()],
                    reply,
                });
                // A close that cut the flush off may be over by now.
                let taken =
                    |state: &TargetThreadState| state.logins_waiting() || !silent_flush_runs(state);
                tasks.until("the reinstatement", taken).await;
                for _ in 0..5 {
                    tasks.pause().await;
                }
                ran_on.set(silent_flush_runs(&tasks.state.borrow()));
                gate.open();
                await_within(&tasks.ring, Duration::from_secs(10), "the login", joined)
                    .await
                    .expect("answered")
                    .expect("reinstated");
            }
        });
        assert!(ran_on.get(), "{opcode:#04x}: the close left the flush be");
        assert_eq!(ended(&gates), [0], "{opcode:#04x}: it ended by itself");
        assert_eq!(
            login_reply(&mut peer).status_class,
            riscsi_iscsi::STATUS_CLASS_SUCCESS
        );
        let statuses = status_pdus(&read_to_close(&mut old_peer));
        assert_eq!(statuses.len(), 1, "{opcode:#04x}: then the close");
        assert_eq!(statuses[0][3], 0, "{opcode:#04x}: GOOD before the flush");
    }
}

/// The IoBufs that receives of Immediate data hold count for every
/// Connection, those whose turn is parked too, so the last free task slot
/// keeps its medium buffer (ADR-0136).
#[test]
fn an_early_iobuf_of_a_parked_connection_counts_for_the_others() {
    let (_dir, bind, _path) = blank_disk();
    let (mut state, commands) = ring_task_state(1);
    let ring = IORing::new(32, 11).expect("loop");
    let mut first = leading_session(&mut state, &ring, 1);
    let mut second = other_isid_session(&mut state, &ring);
    state
        .add_lun(&ring, lun_1(), bind.device, false)
        .expect("add lun");
    hear_every_condition(&mut state);
    let part = |cmd_sn: u32| {
        let mut wire = with_immediate(write10(1, 8, cmd_sn, false), &[0x5A; 4096]);
        wire.truncate(BHS_LENGTH + 1024);
        wire
    };
    first.write_all(&part(7)).unwrap();
    let free = Rc::new(std::cell::Cell::new((None, None)));
    run_ring_tasks(&ring, state, commands, |tasks| {
        let free = Rc::clone(&free);
        async move {
            let free_now = || {
                let state = tasks.state.borrow();
                let name = riscsi_blockdev::BlockDeviceName::new("disk").expect("name");
                let entry = device_named(&state, &name).expect("device");
                tasks.ring.free_buffers(entry.io.region()).ok()
            };
            let mid_segment = |index: usize| {
                move |state: &TargetThreadState| {
                    state.connections[index]
                        .as_ref()
                        .is_some_and(|connection| connection.parked_header.is_some())
                }
            };
            tasks.until("the first command", mid_segment(0)).await;
            let after_first = free_now();
            second.write_all(&part(3)).unwrap();
            tasks.until("the second command", mid_segment(1)).await;
            free.set((after_first, free_now()));
        }
    });
    assert_eq!(free.get(), (Some(1), Some(1)), "of the region's two");
}

/// How many transfers run at `gates`, and so wait on the Ring.
fn transfers_out(state: &TargetThreadState) -> usize {
    state.transfers.iter().flatten().count()
}

/// SYNCHRONIZE CACHE(10) of LUN 1 with the Initiator Task Tag `itt`.
fn sync_cache(itt: u32, cmd_sn: u32) -> [u8; BHS_LENGTH] {
    let mut bhs = command_bhs(0x35, 0x80, 0, cmd_sn, 1);
    write_u32_be(&mut bhs[16..20], itt);
    bhs
}

fn status_itts(wire: &[u8]) -> Vec<u32> {
    let itt = |pdu: &Vec<u8>| bhs_itt(&pdu[..BHS_LENGTH]);
    status_pdus(wire).iter().map(itt).collect()
}

/// ABORT TASK of one transfer while several are out ends that one alone, and
/// the others end in the order their operations do, not in that of their
/// commands.
#[test]
fn an_abort_takes_one_of_several_transfers_whatever_order_the_others_end_in() {
    let gates = gates(4);
    let (_dir, bind) = gated_disk(&gates);
    let (mut state, commands) = ring_task_state(4);
    let ring = IORing::new(32, 8).expect("loop");
    let mut peer = leading_session(&mut state, &ring, 1);
    state
        .add_lun(&ring, lun_1(), bind.device, false)
        .expect("add lun");
    hear_every_condition(&mut state);
    for (itt, cmd_sn) in (10..14).zip(7..) {
        peer.write_all(&sync_cache(itt, cmd_sn)).unwrap();
    }
    let got = Rc::new(RefCell::new(Vec::new()));
    run_ring_tasks(&ring, state, commands, |tasks| {
        let got = Rc::clone(&got);
        let gates = gates.clone();
        async move {
            let out = |count| move |state: &TargetThreadState| transfers_out(state) == count;
            tasks.until("four transfers", out(4)).await;
            peer.write_all(&tmf_bhs(1, 11, 11)).unwrap();
            tasks.until("the abort", out(3)).await;
            for (gate, left) in [(3, 2), (0, 1), (2, 0)] {
                gates[gate].open();
                tasks.until("a flush", out(left)).await;
            }
            tasks.pause().await;
            drain(&mut peer, &mut got.borrow_mut());
        }
    });
    assert_eq!(ended(&gates), [3, 0, 2]);
    assert_eq!(status_itts(&got.borrow()), [13, 10, 12]);
    assert_eq!(tmf_response(&got.borrow()), Some(TMF_FUNCTION_COMPLETE));
}

/// A Connection that closes with several transfers out gets every buffer
/// back, whether its own turn closes it or the inbox does.
#[test]
fn a_close_with_several_transfers_out_gives_every_buffer_back() {
    for by_itself in [true, false] {
        let gates = gates(4);
        let (_dir, bind) = gated_disk(&gates);
        let (mut state, commands) = ring_task_state(4);
        let ring = IORing::new(32, 11).expect("loop");
        let mut peer = leading_session(&mut state, &ring, 1);
        state
            .add_lun(&ring, lun_1(), bind.device, false)
            .expect("add lun");
        hear_every_condition(&mut state);
        for cmd_sn in 7..11 {
            let mut read = read10(1, 8, cmd_sn);
            write_u32_be(&mut read[16..20], cmd_sn);
            peer.write_all(&read).unwrap();
        }
        let after = Rc::new(std::cell::Cell::new(None));
        run_ring_tasks(&ring, state, commands, |tasks| {
            let after = Rc::clone(&after);
            let gates = gates.clone();
            async move {
                let out = |state: &TargetThreadState| transfers_out(state) == 4;
                tasks.until("four transfers", out).await;
                let mut login = None;
                if by_itself {
                    // One has ended when the turn hears of the close.
                    gates[2].open();
                    peer.shutdown(std::net::Shutdown::Both).expect("shutdown");
                } else {
                    let (incoming, new_peer) = joining(0);
                    let (reply, joined) = tokio::sync::oneshot::channel();
                    tasks.send(TargetCommand::JoinSession {
                        incoming,
                        responses: vec![final_login_response()],
                        reply,
                    });
                    login = Some((joined, new_peer));
                }
                let idle = |state: &TargetThreadState| {
                    transfers_out(state) == 0 && state.closes.is_empty()
                };
                tasks.until("the close", idle).await;
                if let Some((joined, _new_peer)) = login {
                    await_within(&tasks.ring, Duration::from_secs(10), "the login", joined)
                        .await
                        .expect("answered")
                        .expect("reinstated");
                }
                let state = tasks.state.borrow();
                let name = riscsi_blockdev::BlockDeviceName::new("disk").expect("name");
                let entry = device_named(&state, &name).expect("device");
                let free = tasks.ring.free_buffers(entry.io.region()).expect("region");
                after.set(Some((free, state.tasks.occupied_count())));
            }
        });
        assert_eq!(after.get(), Some((5, 0)), "closed by itself: {by_itself}");
    }
}

/// A Connection whose transfers end one after another, each while the turn
/// acts on the one before, does not keep another waiting: the ring harvests
/// what ends meanwhile only after the other's turn (ADR-0153).
#[test]
fn a_connection_whose_transfers_keep_ending_keeps_no_other_waiting() {
    let gates = gates(6);
    let (_dir, bind) = gated_disk(&gates);
    let (mut state, commands) = ring_task_state(6);
    let ring = IORing::new(32, 11).expect("loop");
    let mut first = leading_session(&mut state, &ring, 1);
    let mut second = other_isid_session(&mut state, &ring);
    state
        .add_lun(&ring, lun_1(), bind.device, false)
        .expect("add lun");
    hear_every_condition(&mut state);
    for (gate, next) in [(0, 1), (1, 2), (2, 3), (4, 5)] {
        let _ = gates[gate].next.set(Arc::clone(&gates[next]));
    }
    run_ring_tasks(&ring, state, commands, |tasks| {
        let gates = gates.clone();
        async move {
            // The gates 0 to 3 are the first Connection's.
            for (count, cmd_sn) in (1..5).zip(7..) {
                first.write_all(&sync_cache(cmd_sn, cmd_sn)).unwrap();
                let out = move |state: &TargetThreadState| transfers_out(state) == count;
                tasks.until("a transfer of the first", out).await;
            }
            for (count, cmd_sn) in (5..7).zip(3..) {
                second.write_all(&sync_cache(cmd_sn, cmd_sn)).unwrap();
                let out = move |state: &TargetThreadState| transfers_out(state) == count;
                tasks.until("a transfer of the second", out).await;
            }
            gates[0].open();
            gates[4].open();
            let none = |state: &TargetThreadState| transfers_out(state) == 0;
            tasks.until("every flush", none).await;
        }
    });
    assert_eq!(ended(&gates), [0, 4, 1, 5, 2, 3]);
}

/// A turn that finds a kick when the ring wakes it for a transfer takes the
/// kick first, and then still finds the transfer that ended.
#[test]
fn a_kick_does_not_lose_what_ended_with_it() {
    let gates = gates(2);
    let (_dir, bind) = gated_disk(&gates);
    let (mut state, commands) = ring_task_state(2);
    let ring = IORing::new(32, 8).expect("loop");
    let mut peer = leading_session(&mut state, &ring, 1);
    state
        .add_lun(&ring, lun_1(), bind.device, false)
        .expect("add lun");
    hear_every_condition(&mut state);
    peer.write_all(&sync_cache(10, 7)).unwrap();
    peer.write_all(&sync_cache(11, 8)).unwrap();
    run_ring_tasks(&ring, state, commands, |tasks| {
        let gates = gates.clone();
        async move {
            let out = |count| move |state: &TargetThreadState| transfers_out(state) == count;
            tasks.until("two transfers", out(2)).await;
            // Only the transfer wakes the turn, and it finds the kick too.
            if let Some(connection) = tasks.state.borrow_mut().connections[0].as_mut() {
                connection.kicked = true;
            }
            gates[1].open();
            tasks.until("the second flush", out(1)).await;
            // The kick wakes the turn, and the transfer ends meanwhile.
            tasks.state.borrow_mut().kick(0);
            gates[0].open();
            tasks.until("the first flush", out(0)).await;
        }
    });
    assert_eq!(ended(&gates), [1, 0]);
}

/// The ring refuses a send at the poll that would submit it, so no completion
/// ever tells its end. The turn takes it at that poll, and it closes the
/// Connection.
#[test]
fn a_send_refused_at_submission_closes_the_connection() {
    take_close_lines();
    let (mut state, commands) = ring_task_state(1);
    let ring = IORing::new(32, 8).expect("loop");
    let mut peer = leading_session(&mut state, &ring, 1);
    run_ring_tasks(&ring, state, commands, |tasks| async move {
        {
            let mut state = tasks.state.borrow_mut();
            let connection = state.connections[0].as_mut().expect("connection");
            let fd = connection.fd.as_ref().expect("socket").as_raw_fd();
            connection.rest_on_ring = true;
            connection.transmit = Some(super::InflightPdu {
                token: 0,
                // A send of no ranges fails with EINVAL.
                future: tasks.ring.send(fd, Vec::new()).into_transferred(),
                role: super::BufferRole::Rest,
                offset: 0,
                remaining: 1,
            });
            connection.inflight_sockets += 1;
            state.kick(0);
        }
        let gone = |state: &TargetThreadState| state.connections[0].is_none();
        tasks.until("the close", gone).await;
    });
    let (_level, cause) = the_close();
    assert!(cause.contains("Invalid argument"), "{cause}");
    assert!(at_end(&mut peer), "the Connection closed");
}

/// A TCP connection whose local end takes `held` bytes the peer has not read.
fn tcp_pair_holding(held: usize) -> (OwnedFd, TcpStream) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let peer = TcpStream::connect(listener.local_addr().expect("address")).expect("connect");
    let (local, _) = listener.accept().expect("accept");
    local.set_nonblocking(true).expect("local nonblocking");
    local.set_nodelay(true).expect("no delay");
    peer.set_nonblocking(true).expect("peer nonblocking");
    set_sndbuf(&local, i32::try_from(held).expect("bytes"));
    set_rcvbuf(&peer, 64 * 1024);
    (local.into(), peer)
}

fn read_available(peer: &mut TcpStream, into: &mut Vec<u8>) {
    let mut bytes = vec![0; 256 * 1024];
    loop {
        match peer.read(&mut bytes) {
            Ok(0) => break,
            Ok(count) => into.extend_from_slice(&bytes[..count]),
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => break,
            Err(error) => panic!("peer read: {error}"),
        }
    }
}

const LARGE_READ: usize = 256 * 1024;

/// A medium of `reads` large reads, each of its own bytes.
fn large_reads(reads: usize) -> Vec<u8> {
    let sector = |index: usize| [(index % 251) as u8; 512];
    (0..reads * LARGE_READ / 512).flat_map(sector).collect()
}

/// READ(10) number `index` of a medium of [`large_reads`].
fn large_read(index: usize) -> [u8; BHS_LENGTH] {
    let blocks = LARGE_READ / 512;
    let index = u32::try_from(index).expect("read");
    let mut bhs = with_itt(read10(1, blocks as u16, index), index);
    bhs[34..38].copy_from_slice(&(index * blocks as u32).to_be_bytes());
    bhs
}

/// The Data-In bytes of each read, by its tag.
fn large_read_payloads(answered: &[u8], reads: usize) -> Vec<Vec<u8>> {
    let mut payloads = vec![Vec::new(); reads];
    each_pdu(answered, |pdu| {
        assert_eq!(pdu[0], PduOpcode::ScsiDataIn as u8);
        assert_eq!(pdu[1] & 0x01, 0x01, "one Data-In with the status");
        assert_eq!(pdu[3], 0, "status");
        payloads[bhs_itt(pdu[..BHS_LENGTH].try_into().expect("bhs")) as usize]
            .extend_from_slice(&pdu[BHS_LENGTH..]);
    });
    payloads
}

fn only_binding(state: &TargetThreadState) -> &super::BufferedIoEntry {
    let mut entries = state.buffered_ios.iter().flatten();
    entries.next().expect("bound")
}

/// Drive `reads` large reads sent at once on a socket that takes `held` bytes
/// the peer has not read. `hook` reads for the peer, into what is returned.
fn drive_large_reads(
    reads: usize,
    held: usize,
    mut hook: impl FnMut(&mut HookCtx<'_, TcpStream>, &mut Vec<u8>) -> Hook,
) -> Vec<u8> {
    let (_dir, bind) = raw_with_pattern(&large_reads(reads));
    let (local, mut peer) = tcp_pair_holding(held);
    for index in 0..reads {
        peer.write_all(&large_read(index)).expect("command");
    }
    let mut answered = Vec::new();
    TASK_SLOTS.set(32);
    TICKING.set(true);
    drive_session(
        Digest::None,
        Digest::None,
        LARGE_READ,
        local,
        peer,
        0,
        0,
        Some(bind),
        |ctx| hook(ctx, &mut answered),
    );
    TICKING.set(false);
    TASK_SLOTS.set(1);
    answered
}

fn whole_answer(reads: usize) -> usize {
    reads * (BHS_LENGTH + LARGE_READ)
}

/// The host gave the medium region no huge pages, so nothing here is sent
/// without a copy.
fn refuses_zero_copy(ctx: &HookCtx<'_, TcpStream>) -> bool {
    let refused = only_binding(ctx.state).io.zero_copy(ctx.ring) == ZeroCopy::Refused;
    if refused {
        eprintln!("skipped: no huge pages");
    }
    refused
}

fn zero_copy_out(ctx: &HookCtx<'_, TcpStream>) -> usize {
    let region = only_binding(ctx.state).io.region();
    ctx.ring.zero_copy_buffers(region).expect("region")
}

/// The IoBuf of a large read stays out until the peer has its bytes. The
/// kernel copies them on loopback, and once it has said so, the Connection's
/// later reads go in ordinary sends (ADR-0154).
#[test]
fn a_connection_whose_sends_are_copied_stops_zero_copy_sends() {
    let mut most_out = 0;
    let mut sent_again = false;
    let mut out_again = 0;
    let mut skipped = false;
    let answered = drive_large_reads(1, 4 * LARGE_READ, |ctx, answered| {
        if refuses_zero_copy(ctx) {
            skipped = true;
            return Hook::Close;
        }
        let out = zero_copy_out(ctx);
        most_out = most_out.max(out);
        let connection = ctx.state.connections[0].as_ref().expect("connection");
        if most_out == 0 || connection.transmit.is_some() {
            return Hook::Continue;
        }
        if out > 0 && !sent_again {
            assert!(!connection.copy_report.copied(), "it has not said so yet");
        }
        read_available(ctx.peer, answered);
        if sent_again {
            out_again = out_again.max(out);
        } else if out == 0 {
            assert!(connection.copy_report.copied());
            // The same bytes again, as the next command.
            let mut again = large_read(0);
            write_u32_be(&mut again[24..28], 1);
            ctx.peer.write_all(&again).expect("command");
            sent_again = true;
        }
        if answered.len() < whole_answer(2) {
            Hook::Continue
        } else {
            Hook::Close
        }
    });
    if skipped {
        return;
    }
    assert_eq!((most_out, out_again), (1, 0));
    let mut twice = large_reads(1);
    twice.extend(large_reads(1));
    assert!(large_read_payloads(&answered, 1)[0] == twice);
}

/// A Connection that closes while the kernel still sends from an IoBuf does
/// not wait for that. The IoBuf stays out until the peer has the bytes, and
/// then goes back to its region (ADR-0154).
#[test]
fn a_closed_connection_gets_its_iobuf_back_once_the_kernel_is_done() {
    let mut closed = None;
    let mut out_after_close = None;
    let mut all_back = false;
    let mut skipped = false;
    let answered = drive_large_reads(1, 4 * LARGE_READ, |ctx, answered| {
        if refuses_zero_copy(ctx) {
            skipped = true;
            return Hook::Close;
        }
        let out = zero_copy_out(ctx);
        let Some(receiver) = closed.as_mut() else {
            let connection = ctx.state.connections[0].as_ref().expect("connection");
            if out == 1 && connection.transmit.is_none() {
                let (reply, receiver) = tokio::sync::oneshot::channel();
                ctx.state.close_connection(ctx.ring, address(1), reply);
                closed = Some(receiver);
            }
            return Hook::Continue;
        };
        if out_after_close.is_none() {
            if receiver.try_recv().is_ok() {
                out_after_close = Some(out);
            }
            return Hook::Continue;
        }
        read_available(ctx.peer, answered);
        let io = &only_binding(ctx.state).io;
        all_back = out == 0 && ctx.ring.free_buffers(io.region()).ok() == Some(40);
        if all_back && answered.len() == whole_answer(1) {
            Hook::Close
        } else {
            Hook::Continue
        }
    });
    if skipped {
        return;
    }
    assert_eq!(out_after_close, Some(1), "the close did not wait for it");
    assert!(all_back);
    assert!(large_read_payloads(&answered, 1)[0] == large_reads(1));
}

/// Zero-copy sends that hold every spare IoBuf bring more of them, and what
/// finds none is copied. No command goes without an IoBuf (ADR-0154).
#[test]
fn zero_copy_sends_bring_more_spare_iobufs_and_starve_no_command() {
    const READS: usize = 32;
    let mut most_regions = 0;
    let mut skipped = false;
    let answered = drive_large_reads(READS, 2 * whole_answer(READS), |ctx, answered| {
        if answered.is_empty() && most_regions == 0 && refuses_zero_copy(ctx) {
            skipped = true;
            return Hook::Close;
        }
        most_regions = most_regions.max(only_binding(ctx.state).io.spare_regions());
        if most_regions > 0 {
            read_available(ctx.peer, answered);
        }
        if answered.len() < whole_answer(READS) {
            Hook::Continue
        } else {
            Hook::Close
        }
    });
    if skipped {
        return;
    }
    assert!((1..=3).contains(&most_regions), "{most_regions}");
    let expected = large_reads(READS);
    for (read, payload) in large_read_payloads(&answered, READS).iter().enumerate() {
        let from = read * LARGE_READ;
        assert!(*payload == expected[from..from + LARGE_READ], "read {read}");
    }
}

/// A read with less data than that is copied (ADR-0154).
#[test]
fn a_small_read_is_never_sent_without_a_copy() {
    let blocks = super::batch::ZERO_COPY_BYTES / 512 - 1;
    let (_dir, bind) = raw_with_pattern(&large_reads(1));
    let (local, mut peer) = tcp_pair_holding(4 * LARGE_READ);
    peer.write_all(&read10(1, blocks as u16, 0))
        .expect("command");
    let mut answered = Vec::new();
    let mut most_out = 0;
    TASK_SLOTS.set(32);
    TICKING.set(true);
    drive_session(
        Digest::None,
        Digest::None,
        LARGE_READ,
        local,
        peer,
        0,
        0,
        Some(bind),
        |ctx| {
            most_out = most_out.max(zero_copy_out(ctx));
            read_available(ctx.peer, &mut answered);
            if answered.len() < BHS_LENGTH + blocks * 512 {
                Hook::Continue
            } else {
                Hook::Close
            }
        },
    );
    TICKING.set(false);
    TASK_SLOTS.set(1);
    assert_eq!(most_out, 0);
    assert!(data_in_payload(&answered) == large_reads(1)[..blocks * 512]);
}
