# A Network Portal address is an IP literal

A Network Portal is keyed by its IP address and listening TCP port, as RFC 7143 2.2 identifies a target Network Portal. `portal add`, `portal destroy` and `portal show` take the address as an IP literal, and an IPv6 address may come in brackets. A host name and a scoped IPv6 address such as `fe80::1%eth0` are refused as `invalid_params`. The key holds the parsed address, so `::0` and `::` name the same Network Portal, and every reply gives the canonical form. `portal list` and SendTargets order the portals by address, then port.

`portal add` binds and listens through tokio, inline on Main during the Control turn. No name lookup runs, and neither bind(2) nor listen(2) waits, so Main never stalls on a portal. A failed bind answers with `failed` and the socket error, and installs no Network Portal.

The old design resolved the address with a blocking name lookup during the Control turn, then bound with `std`, and it went because a slow lookup stalled Main, and an async lookup under the Control turn would still stall it: Main takes that turn to hand a finished login to its Target.

## Considered options

- **Host names, resolved asynchronously.** Rejected: RFC 7143 identifies a target Network Portal by IP address, and a lookup awaited under the Control turn still stalls Main.
- **Bind in `spawn_blocking`.** Rejected: bind(2) and listen(2) do not wait, so a thread hop buys nothing.
- **Scoped IPv6 addresses, keyed by their interface.** Rejected: iSCSI runs on fast local networks, where IPv6 is rarely used.
