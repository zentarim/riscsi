# QCOW2 metadata is a bounded cache

Each QCOW2 Block Device caches its metadata up to two caps in bytes, as QEMU does. It used to keep every L2 table it had read, and a refcount for every cluster its refcount table can address, in memory, which went because that memory followed the size of the tables, not what the guest touches: opening a `qemu-img` default image, with 64 KiB clusters, filled about 2 GiB of refcounts. The caps are:

- `l2_cache_size`: L2 tables of every QCOW2 Layer, in one cache for the whole Block Device.
- `refcount_cache_size`: refcount blocks of the Overlay, the only Layer that has refcounts in use.

They are Block Device options, like `provisioning` (ADR-0072) and `direct` (ADR-0082): `l2_cache_size` and `refcount_cache_size` in `[[block_device]]`, `--l2_cache_size` and `--refcount_cache_size` on `block_device add`, and the matching control params. They are fixed from `add` onward. `block_device show` reports the sizes in effect, the defaults included. A Raw File has no metadata, so it refuses both.

The defaults come from QEMU 10.2.1 (`block/qcow2.c` `read_cache_sizes`, Linux build):

- L2: enough tables to map the whole virtual disk in every QCOW2 Layer, each Layer's tables rounded up to whole clusters, and at most 32 MiB (`DEFAULT_L2_CACHE_MAX_SIZE`).
- Refcount: 4 Overlay clusters.

The minimums are QEMU's too: 2 L2 tables (`MIN_L2_CACHE_SIZE`), so a copy-on-write can hold the table it reads and the one it writes, and 4 refcount blocks (`MIN_REFCOUNT_CACHE_SIZE`). When Layers differ in cluster size, an L2 table is counted at the largest one. A default below the minimum is raised to it, but `add` refuses a size the operator asked for that is below the minimum, and answers `invalid_params`.

The L2 cache holds decoded tables of every Layer, keyed by Layer and host offset. A clean table is evicted by the clock algorithm, which approximates least recently used with one reference bit per table, and is read from disk again on its next use. A hit sets the bit and nothing more, so a lookup costs what it did before the cap. A dirty table is never evicted, so eviction writes nothing and never writes metadata out of the flush order of ADR-0058. Neither is a table that maps a guest cluster with an allocation in flight: its link needs the Overlay table, and the fill of a partial write needs the table of every Layer it reads through, which together can outnumber the cap. When no table can be evicted, the cache grows past its cap rather than stall. If dirty tables then keep it past the cap, the transfer that grew it runs the flush sequence before it goes on, and every flush ends by evicting clean tables back down to the cap.

The refcount cache holds Overlay refcount blocks in their on-disk encoding, keyed by their number in the refcount table, which stays whole in memory. Opening an image reads no block; it only sets aside the buffer of the first one, so the first miss allocates nothing on the Target thread. Only allocation and the release of clusters that discards freed read refcounts, so a block is read on a miss, through the transfer's scratch buffer as an L2 table is, and the step that missed starts over. An allocation searches from a free cursor, which the lowest freed cluster moves back, instead of from cluster 0. It evicts the same way as the L2 cache: by the clock, never a dirty block, and never the block that counts a cluster reserved for a write in flight, which a failed write needs to give the cluster back. A release that meets more blocks than the cap holds keeps each one it changed, since a changed block is dirty, and the flush that writes them brings the cache back down.

Writes and discards never read a refcount. The COPIED bit of an L2 entry says the refcount of its cluster is exactly 1, so a write goes in place when the bit is set and fails as shared when it is not (ADR-0058), as in QEMU. Repair of a dirty Overlay at open (ADR-0058) puts nothing in either cache.

## Considered options

QEMU keeps one L2 cache and one refcount cache per image in a backing chain, each with its own `l2-cache-size`. riscsi keeps one L2 cap for the whole Block Device instead. The operator names one Block Device, not its Layers (ADR-0010), so the cap is the memory that one `add` can cost, however long the chain is. A Backing file has no refcount cache, because it is never written.

QEMU also offers `cache-size`, one total that it splits between the two caches. riscsi does not: two explicit caps already say everything, and a third option that overlaps them would need QEMU's rules for when they conflict. `l2-cache-entry-size` lets QEMU cache part of an L2 table, and QEMU uses 4 KiB entries whenever the cache does not cover the disk. riscsi caches whole tables, which is how it reads and writes them. `cache-clean-interval` frees entries left unused for 600 seconds on Linux. riscsi bounds the memory with the caps alone, without a timer on every Block Device.

tgt has no QCOW2 backing store (`usr/bs_*.c` at `f0dc199`), so it has no such cache to compare.

QEMU raises a size below the minimum without saying so. riscsi refuses it, so `show` never reports a size the operator did not choose.

A write could instead read the refcount of the cluster it overwrites. With the default four blocks, which count 8 GiB of a disk with 64 KiB clusters, a random overwrite past that range would read a refcount block before each write. The COPIED bit answers the same question from the L2 entry the write already has. An image whose COPIED bits and refcounts disagree is corrupt, and `qemu-img check` reports it.

## Consequences

- A Block Device's metadata memory is bounded by the two caps, plus its L1 tables and the Overlay's refcount table, which stay whole in memory, and an index of 4 bytes per refcount table entry. A cache passes its cap only while allocations in flight hold every entry it holds, or until the flush that dirty entries start has run.
- A cap smaller than the metadata the guest touches makes misses read metadata from disk again, on the Target thread, through the transfer's scratch buffer. A refcount miss during a copy-up fills the Overlay cluster again, because the block lands in the same scratch buffer.
- The defaults cover the whole disk up to 32 MiB of L2 tables. With 64 KiB clusters that maps 256 GiB of guest data per Layer, and a larger disk misses on a random workload.
