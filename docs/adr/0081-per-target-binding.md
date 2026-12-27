# Per-Target binding

A Target that binds a Block Device holds one `BufferedIO` for it, shared by every LUN on that Target that binds the device. The `BufferedIO` holds an `Arc<dyn BlockDevice>` shared with the server's registry of opened Block Devices (ADR-0034), the Target's own duplicate of each layer descriptor, the medium region, and the scratch region when the backend needs one (ADR-0048). Layer 0 is the opened file, and a QCOW2 parent is the next layer.

The `BlockDevice` trait is the only backend contract: the registry, the control plane and the Target see a backend only through it. A new backend is one implementation of the trait and one arm in the server code that opens it. The `BufferedIO` is the only check of a range: it refuses an empty or partial-block length, a transfer longer than its buffer, and a range past the capacity, and it hands the backend a byte offset and length that are already valid. The server once also kept an enum of the backends, `OpenedDisk`, which repeated every trait method as a match and wrapped each device in a second `Arc`; it was removed so that adding a backend touches no dispatch code.

The Target keeps its bindings in a table of slots, at most one per Block Device name. A LUN holds the slot of its binding, and so does each command in flight on it, so a command reaches its `BufferedIO` by index, without the device name. The name is kept in the slot and read only by the control plane: a second LUN that binds the same Block Device finds the slot by name and shares it, and the slot is freed when the last LUN that binds it is detached. A detach first ends every command on that LUN, so no command holds a slot that was freed and bound again.

The duplicates are made once, when the Target binds the Block Device. Every transfer shares them through a reference count and keeps them open until it is dropped, so they outlive every Ring operation it scheduled. Unbind drains in-flight operations on that Target, flushes a Block Device whose changes only a flush puts on disk, such as dirty QCOW2 metadata, on a Ring task, retires both regions, each of which goes once no buffer of it is out (ADR-0087), and drops the `BufferedIO`, which closes the duplicates on the Target thread before the reply. A transfer that still shares the duplicates at that point closes them when it is dropped.

Each transfer used to duplicate its descriptor, and later to find it, and its `BufferedIO`, in a per-Target map keyed by Block Device name, which went because the first cost a `dup` and a `close` system call on every command and the second a name clone and a hash lookup on every Ring operation, with entries of its own for closes in flight. Lending raw descriptor numbers without a share of ownership was rejected: a transfer that outlived the close would submit to a number the process may already have reused.

## Consequences

- A read or write makes no system call and no lookup for its descriptor. Dropping the per-transfer `dup` cut user-mode instructions per command by 0.2% to 0.6% on a Raw File. Dropping the cache cut them by a further 1.3% to 4.8% on a Raw File and 4.2% to 8.6% on QCOW2.
- An unbind reply comes after the Target's descriptors for that device are closed.
- Each Target's duplicates are its own. Another Target's unbind does not close them, and the canonical descriptor closes when the last `Arc` drops (ADR-0034).
