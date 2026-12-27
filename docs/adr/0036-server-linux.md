# Server runtime is Linux

`riscsi-server` and the Block Device I/O path it drives through `riscsi-blockdev` run on Linux only. The Normal Session data path uses a per-Target IORing (ADR-0001), which is a Linux API, and every backend relies on Linux-oriented calls and flags: `O_DIRECT` with the `statx` direct I/O alignment when the `direct` option is on (ADR-0082), and punch-hole `fallocate` for UNMAP on a Raw File and a Host Block Device. There is no supported non-Linux server or Block Device I/O stub.

Pure protocol libraries may still be built elsewhere for tooling, and `riscsi-cmd` runs wherever Python 3.13 or later has Unix domain sockets.
