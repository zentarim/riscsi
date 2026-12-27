# A Ring task's Waker stays on the thread that owns its IORing

Only the thread that owns an IORing touches its ready queue. A Target thread awaits nothing that another thread wakes through a `Waker`: a signal from another thread is an Inbox wake, or the end of a Ring operation, such as the futex wait of a flush for another Target's fsync (ADR-0124), and the Main runtime holds the receiving end of every reply. The `Mutex` that guarded the queue was therefore never contended, and it could not have delivered a wake from another thread anyway, because that wake did not signal the eventfd and a parked ring slept through it.

So the ready queue is a `RefCell`, and a `Waker`'s data word is the Ring task's id, not a pointer. A wake finds the queue through a thread-local that `block_on` sets. `clone` and `drop` touch nothing, which keeps `Waker` sound as `Send + Sync`: copies may cross threads, and only a wake is refused. A wake with no IORing driving on the calling thread panics. That covers another thread and the owning thread outside `block_on`.

Measured on a Raw File with the 4 KiB fio cells, on loopback, as a share of Target-thread on-CPU time: the old ready path (lock, atomic refcounts, one `Arc` per poll) took about 3% before ABORT TASK and about 4% after it, when a `Waker` clone joined every turn poll. The lock was about 1.5%. The new path takes about 0.3%. The change took one 4 KiB READ(10) from 37 allocations to 32, and one WRITE(10) from 47 to 40.

## Considered options

- A lock-free queue such as crossbeam's `SegQueue`: there is no contention for it to remove. It costs about the same atomic operations as an uncontended `Mutex`, allocates blocks, and leaves the refcounts, which cost more than the lock.
- A local queue plus a foreign queue that signals the eventfd, as Tokio's current-thread runtime does: this makes a foreign wake work, at the cost of an `Arc` per Ring task and a thread check on every wake, for a path with no caller. It is the option to take if a Target thread must ever await a foreign primitive.
- Keeping the `Mutex` and trimming around it: two lock pairs per wakeup instead of four, and an atomic refcount on every poll.

## Consequences

- A Tokio primitive, or anything else that another thread wakes through a `Waker`, cannot be awaited on a Target thread. The panic names the mistake on the waking thread, but the Ring task stays parked until something else wakes it.
- A `Waker` woken on a thread that drives a different IORing is not caught. Its id joins that ring's queue, which at worst polls an unrelated Ring task, and the wake is lost for its own ring. The data word has no room for the ring's identity. Each Target thread owns one IORing and keeps its wakers in `Rc` state, so this needs a `Waker` to be sent there on purpose.
