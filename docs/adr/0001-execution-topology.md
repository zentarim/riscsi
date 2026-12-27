# Execution topology

riscsi runs a Tokio Main runtime and one OS thread per Target, and each Connection's protocol path never blocks on Block Device I/O. A Tokio reactor on a Target thread would be a second driver beside the ring, and a callback per completion cannot express a medium transfer as awaits, so the Target thread runs its own futures on an IORing.

## Threads

- **Main runtime**: a Tokio current-thread runtime on the main thread. It owns control accept and handling, the Main multiplex over Running portals, short-lived Login tasks, and Discovery Session tasks. Those paths do no Block Device I/O.
- **Target thread**: one OS thread per Target, with no Tokio runtime. It owns one IORing and drives that Target's Block Device I/O and Normal Session network I/O. This assumes the Linux server (ADR-0036).

## On the Target thread

Inbox, Connection, and SCSI-task work are suspended futures. `Future::poll` never blocks. The thread parks only in `IORing::wait_next`, and only when every task is parked.

Each in-flight operation is one slab record keyed by the kernel `user_data`, which holds the slot index and its generation. The record holds the operation's buffers, one for a read or write (ADR-0050) and the buffer of each range of a send, the waiting task id, and the result once the completion lands. The completion resumes that future, which takes the result out of the record. Abort-on-drop is rejected: dropping an in-flight operation panics, dropping a running task handle panics, and dropping an unpolled operation returns its buffers. Close and task abort await the handle so those buffers come back before the descriptor is closed.

The inbox future drains every queued command on a wake. A command that does not close replies before that turn returns. Drain and close abort in-flight work and send the reply only after those descriptors have finished. A command that arrives after closing has started is refused.

## Login handoff

1. Portal accept on the Main runtime yields a TCP socket.
2. Main spawns a short-lived Login task for that socket.
3. The Login task returns a Login completion. Main converts a Normal success `tokio::net::TcpStream` to an `OwnedFd` and enqueues `AddConnection` on that Target's command channel (ADR-0040, ADR-0044).
4. Discovery Sessions remain on the Main runtime. Main spawns the Discovery Session task from a Discovery completion (ADR-0044).
5. On failure, the Login task closes the socket on the Main runtime and returns Failed.

## Control turn

Only one control transaction mutates configuration at a time. The Control turn is holding the `tokio::sync::Mutex<ControlState>` guard for the duration of one control command apply. Login dispatch holds that guard before it looks up a running Target (ADR-0044).
