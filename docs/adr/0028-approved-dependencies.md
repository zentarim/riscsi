# Approved third-party dependencies

New third-party dependencies need explicit approval, because this project prefers a small dependency tree. These crates are approved, with the baseline version at decision time:

- `serde` `1.0.229` and `serde_json` `1.0.151`: control JSON, from `riscsi-control`, elsewhere only as needed.
- `clap` `4.6.4`: argument parsing in `riscsi-server`.
- `env_logger` `0.11.11`: the logging backend. Libraries use the `log` crate only.
- `thiserror` `2.0.19`: library error enums.
- `anyhow` `1.0.104`: the `riscsi-server` binary only, for glue and error reporting. It is not a public API dependency of libraries.
- `tokio` `1.53.1`: the Main runtime in `riscsi-server` (ADR-0001). Target threads do not use it.
- `io-uring` `0.7.13`, pinned exactly: the ring bindings under `uring` (ADR-0050).
- `slab` `0.4.12`: task storage in `uring`.
- `libc` `0.2.189`: Linux system calls and constants in `uring`, `riscsi-blockdev` and `riscsi-server`.
- `log` `0.4.33`: the logging facade for libraries and the server.
- `tempfile` `3`: test fixtures only, as a dev-dependency.
- `clap_mangen` `0.3.4`: the man page of `riscsi-server`, as a dev-dependency (ADR-0108).

CHAP's MD5 digest and its constant-time compare of responses are written in `riscsi-iscsi`, not taken from a crate. MD5 is frozen, the test suite of RFC 1321 checks it, and CHAP does not rely on its resistance to collisions. RustCrypto's `md-5` was rejected: it brings about eight crates for one digest. A further CHAP algorithm is written there too, unless a crate for it is approved.

Libraries expose concrete error types with a stable mapping to control `error.code` where relevant.

The `riscsi-cmd` Python package (ADR-0079) has no runtime dependencies: it uses the standard library, with its own small TOML writer because `tomllib` only reads. `setuptools` is approved as its build backend, at build time only.
