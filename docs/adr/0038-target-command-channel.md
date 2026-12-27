# Target mutations via command channel

Main owns a `Target` handle: a command-channel sender, the wake, and the OS thread `JoinHandle`. The Target thread exclusively owns live LUNs, Sessions, Connections, iSCSI tasks, and the `BufferedIO` of each bound Block Device, with its medium buffers and descriptors (ADR-0081). Control apply and login handoff change that state only by enqueueing commands and awaiting replies, never by sharing a mutable LUN table on Main.

Commands travel on a `std::sync::mpsc` queue, and Main signals the inbox wake. Each reply comes back on a `tokio::sync::oneshot`, so Main awaits it without tying up a blocking-pool thread while it holds the Control turn. A oneshot send needs no runtime, so the Target thread still has no Tokio runtime (ADR-0001).

A Main-side Block Device binding index preserves the ADR-0034 remove-while-referenced checks without racing the Target thread. Target capacities are copied at spawn (ADR-0042).
