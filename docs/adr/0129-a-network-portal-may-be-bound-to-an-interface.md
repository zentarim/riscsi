# A Network Portal may be bound to a network interface

`portal add` takes an optional `interface_name`, the Portal interface. The server sets SO_BINDTODEVICE on the listen socket before bind(2), through tokio's `TcpSocket::bind_device`, so the portal accepts only Connections that arrive on that device. A wildcard portal on `0.0.0.0` or `::` then serves one interface instead of all, and a portal on one address accepts it only from that device, where Linux would otherwise take a local address on any interface. Linux lets an unprivileged process set the option on a socket not yet bound to a device, so the server needs no capability for it.

The interface is an attribute of the Network Portal, not part of its key: RFC 7143 2.2 names a portal by address and port (ADR-0096), so a second `portal add` on the same address and port is `already_exists` whatever interface it names. `portal add`, `portal show` and `portal list` give `interface_name`, `null` for a portal that names none. A device that does not exist fails the setsockopt with ENODEV, answered `failed` like any bind error, and installs no Network Portal. The server does not check that the device holds the portal's address, and does not watch for a later removal or rename of the device: the listen socket stays as the kernel leaves it.

The server refuses a name as `invalid_params` unless the kernel's `dev_valid_name` would take it: 1 to 15 bytes, not `.` or `..`, and no `/`, `:`, NUL or whitespace, where whitespace includes byte 0xA0 as the kernel's `isspace` does. SO_BINDTODEVICE cuts a longer name to 15 bytes, which can bind another device, and takes an empty name as no binding.

SendTargets lists a portal bound to an interface only on a Connection that arrived on that interface, on a Discovery Session and on a Normal Session alike (ADR-0046). An accepted socket inherits the bound device of the listener that accepted it, so the Connection's own SO_BINDTODEVICE names its interface. A Connection accepted by an unbound portal names none, and is shown only the unbound portals, even when it arrived on the device a bound portal serves: listing that portal there could give an address that never accepts, such as this Connection's local IP for a wildcard portal bound to another device.

riscsi-cmd's `portal add` takes `--interface-name`, and a `[[portal]]` takes `interface_name`, sent as written: only the server checks the name. Merge compares it as text with the live portal's, an absent key meaning no interface, and reports a difference as a conflict, since `portal set` changes only a portal's TCP and NOP-In settings (ADR-0008, ADR-0147, ADR-0148). Two `[[portal]]` entries for one portal that name different interfaces conflict too.

## Considered options

- **The interface in the portal key.** Linux lets sockets on one address and port coexist when each is bound to a different device. Rejected: RFC 7143 2.2 names a Network Portal by address and port.
- **Pass the name to the kernel unchecked.** Rejected: a name over 15 bytes is cut without an error and an empty name removes the binding, so the portal would listen somewhere the operator did not name.
- **SendTargets unchanged.** Rejected: a Discovery Session that arrives on one interface would be given an address on a portal bound to another, which never accepts it.
- **Find the interface of every Connection from its local address**, with getifaddrs or netlink, so a Connection through an unbound portal also sees the bound portals of its device. Rejected: a dump of the interface table per SendTargets on Main, for a portal the initiator can learn through a Discovery Session on a bound portal.
- **Refuse a wildcard address with an interface.** Rejected: binding a wildcard portal to one device is the main use.
- **Check that the device holds the address.** Rejected: an address lookup during the Control turn, and the kernel already decides what reaches the socket.
