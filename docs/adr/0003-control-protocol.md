# Control protocol

The control stream is JSON lines with an explicit envelope. `riscsi-control` holds the wire types and sync decode and encode helpers. Async accept and serve live in `riscsi-server` on the Main runtime, with those helpers between awaits. The client, `riscsi-cmd`, implements the same protocol on asyncio (ADR-0079).

Initiation negotiates a protocol schema id (for example `riscsi-control/1`), not crate semver and not a build hash. The client proposes an id; the server accepts one it supports or rejects and closes the stream. The id changes only when control message shape or semantics change incompatibly.

A field that names the object it belongs to is `name`; a field that names another object is that object's kind followed by `_name`, such as `target_name`, `block_device_name`, `initiator_name` and `interface_name`. Config document keys, riscsi-cmd flags and the riscsi-cmd library's records and parameters use the same names (ADR-0008, ADR-0142). Those four fields were once `target`, `block_device`, `initiator` and `interface`, and were renamed under `riscsi-control/1` because no release of riscsi had shipped.

After initiation, each line is a JSON object with `layer`, `op`, a client-generated required correlation `id` echoed on the response, and `params`. This mirrors the CLI layers without adopting JSON-RPC. Pipelining is out of scope: one command in flight per control connection.

Failed responses carry an `error` object with a stable snake_case string `code` and a human-readable `message`. Optional structured `data` may be added without changing the envelope. Numeric or HTTP-style codes and per-layer nested error shapes are rejected.

riscsi-server numbers each control connection in accept order and logs the number with its Control endpoint at debug, since clients reuse command ids across connections. It logs every command at debug once it decodes it, before the command waits for the Control turn, with its connection, `id`, `layer`, `op` and `params`, the value of every `chap_secret` key at any depth masked. A failed Control transaction is logged with its connection, `id`, `layer`, `op`, error `code` and `message`, and without `params`: at error for `failed`, which answers a command riscsi-server tried and could not complete, and at warn for every other code, which answers a request or a state it refused. A line that does not decode as a command, or a refused schema id, ends the connection with a warning that gives the decode or schema error, not the line.
