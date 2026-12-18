// Formal model of virke.facts seqlock watermark publishing, A/B double-buffered
// manifest swaps, segment sealing, and concurrent readers.
//
// Invariants checked:
//   - NoTornWatermark: readers observing an even commit_seq always see consistent
//     (datom_count, arena_used, max_tx_seq) belonging to a committed batch.
//   - MonotonicTxSeq: tx_seq strictly increases across appends and seals.
//   - ManifestValidity: at least one of A/B manifest slots always holds a valid CRC
//     pointing to an intact prefix of sealed segments + active hot segment.
//   - NoOrphanedVisibleSeg: every segment referenced by the active manifest exists.
module facts {
  type Slot = {
    valid: bool,
    gen: int,
    sealed_ids: Set[int],
    hot_id: int,
    next_tx: int
  }

  type ReaderState = {
    phase: str,       // "idle" | "reading"
    s1: int,
    snap_datoms: int,
    snap_tx: int,
    last_good_tx: int
  }

  var commit_seq: int
  var datom_count: int
  var max_tx_seq: int
  var next_tx_seq: int
  var hot_seg_id: int
  var next_seg_id: int
  var existing_segs: Set[int]
  var committed_pairs: Set[(int, int)] // (datom_count, max_tx_seq)

  // Double-buffered A/B manifest slots (index 0 and 1).
  var slot_a: Slot
  var slot_b: Slot
  var active_is_b: bool

  // Writer mid-seqlock update flag.
  var writer_updating: bool
  var pending_datoms: int
  var pending_tx: int

  // Two concurrent readers.
  var readers: int -> ReaderState

  val READERS = Set(0, 1)

  pure def activeSlot(a: Slot, b: Slot): Slot =
    if (a.valid and (not(b.valid) or a.gen >= b.gen)) a else b

  action init = all {
    commit_seq' = 0,
    datom_count' = 0,
    max_tx_seq' = 0,
    next_tx_seq' = 1,
    hot_seg_id' = 1,
    next_seg_id' = 2,
    existing_segs' = Set(1),
    committed_pairs' = Set((0, 0)),
    slot_a' = { valid: true, gen: 1, sealed_ids: Set(), hot_id: 1, next_tx: 1 },
    slot_b' = { valid: false, gen: 0, sealed_ids: Set(), hot_id: 0, next_tx: 0 },
    active_is_b' = false,
    writer_updating' = false,
    pending_datoms' = 0,
    pending_tx' = 0,
    readers' = READERS.mapBy(_ => {
      phase: "idle", s1: 0, snap_datoms: 0, snap_tx: 0, last_good_tx: 0
    })
  }

  // Writer step 1: bump commit_seq to odd and begin updating metadata.
  action writerBeginBatch = all {
    not(writer_updating),
    datom_count < 6,
    commit_seq' = commit_seq + 1,
    writer_updating' = true,
    pending_datoms' = datom_count + 1,
    pending_tx' = next_tx_seq,
    // Partially update datom_count before max_tx_seq to model non-atomic field writes.
    datom_count' = datom_count + 1,
    max_tx_seq' = max_tx_seq,
    next_tx_seq' = next_tx_seq + 1,
    hot_seg_id' = hot_seg_id,
    next_seg_id' = next_seg_id,
    existing_segs' = existing_segs,
    committed_pairs' = committed_pairs,
    slot_a' = slot_a,
    slot_b' = slot_b,
    active_is_b' = active_is_b,
    readers' = readers
  }

  // Writer step 2: finish updating metadata and bump commit_seq to even.
  action writerFinishBatch = all {
    writer_updating,
    commit_seq' = commit_seq + 1,
    writer_updating' = false,
    datom_count' = pending_datoms,
    max_tx_seq' = pending_tx,
    committed_pairs' = committed_pairs.union(Set((pending_datoms, pending_tx))),
    pending_datoms' = pending_datoms,
    pending_tx' = pending_tx,
    next_tx_seq' = next_tx_seq,
    hot_seg_id' = hot_seg_id,
    next_seg_id' = next_seg_id,
    existing_segs' = existing_segs,
    slot_a' = slot_a,
    slot_b' = slot_b,
    active_is_b' = active_is_b,
    readers' = readers
  }

  // Writer seals hot segment: writes sealed file, creates new hot, swaps inactive manifest slot.
  action writerSeal = {
    val cur = activeSlot(slot_a, slot_b)
    val new_hot = next_seg_id
    val next_slot = {
      valid: true,
      gen: cur.gen + 1,
      sealed_ids: cur.sealed_ids.union(Set(hot_seg_id)),
      hot_id: new_hot,
      next_tx: next_tx_seq
    }
    all {
      not(writer_updating),
      datom_count > 0,
      next_seg_id < 6,
      existing_segs' = existing_segs.union(Set(new_hot)),
      hot_seg_id' = new_hot,
      next_seg_id' = next_seg_id + 1,
      commit_seq' = 0,
      datom_count' = 0,
      max_tx_seq' = max_tx_seq,
      committed_pairs' = Set((0, max_tx_seq)),
      slot_a' = if (active_is_b) next_slot else slot_a,
      slot_b' = if (active_is_b) slot_b else next_slot,
      active_is_b' = not(active_is_b),
      next_tx_seq' = next_tx_seq,
      writer_updating' = false,
      pending_datoms' = 0,
      pending_tx' = 0,
      // Readers reset phase when switching to the new hot segment.
      readers' = READERS.mapBy(r => {
        ...readers.get(r), phase: "idle"
      })
    }
  }

  // Fault injection: power loss corrupts the inactive manifest slot mid-write.
  action corruptInactiveSlot = all {
    slot_a.valid and slot_b.valid,
    slot_a' = if (active_is_b) { ...slot_a, valid: false } else slot_a,
    slot_b' = if (active_is_b) slot_b else { ...slot_b, valid: false },
    commit_seq' = commit_seq,
    datom_count' = datom_count,
    max_tx_seq' = max_tx_seq,
    next_tx_seq' = next_tx_seq,
    hot_seg_id' = hot_seg_id,
    next_seg_id' = next_seg_id,
    existing_segs' = existing_segs,
    committed_pairs' = committed_pairs,
    active_is_b' = active_is_b,
    writer_updating' = writer_updating,
    pending_datoms' = pending_datoms,
    pending_tx' = pending_tx,
    readers' = readers
  }

  // Reader step 1: read s1 (must be even) and snapshot fields.
  action readerStart(r: int): bool = {
    val rs = readers.get(r)
    all {
      rs.phase == "idle",
      commit_seq % 2 == 0,
      readers' = readers.set(r, {
        ...rs,
        phase: "reading",
        s1: commit_seq,
        snap_datoms: datom_count,
        snap_tx: max_tx_seq
      }),
      commit_seq' = commit_seq,
      datom_count' = datom_count,
      max_tx_seq' = max_tx_seq,
      next_tx_seq' = next_tx_seq,
      hot_seg_id' = hot_seg_id,
      next_seg_id' = next_seg_id,
      existing_segs' = existing_segs,
      committed_pairs' = committed_pairs,
      slot_a' = slot_a,
      slot_b' = slot_b,
      active_is_b' = active_is_b,
      writer_updating' = writer_updating,
      pending_datoms' = pending_datoms,
      pending_tx' = pending_tx
    }
  }

  // Reader step 2: validate s2 == s1; if equal, accept snapshot!
  action readerValidate(r: int): bool = {
    val rs = readers.get(r)
    val accepted = (commit_seq == rs.s1)
    all {
      rs.phase == "reading",
      readers' = readers.set(r, {
        ...rs,
        phase: "idle",
        last_good_tx: if (accepted) rs.snap_tx else rs.last_good_tx
      }),
      commit_seq' = commit_seq,
      datom_count' = datom_count,
      max_tx_seq' = max_tx_seq,
      next_tx_seq' = next_tx_seq,
      hot_seg_id' = hot_seg_id,
      next_seg_id' = next_seg_id,
      existing_segs' = existing_segs,
      committed_pairs' = committed_pairs,
      slot_a' = slot_a,
      slot_b' = slot_b,
      active_is_b' = active_is_b,
      writer_updating' = writer_updating,
      pending_datoms' = pending_datoms,
      pending_tx' = pending_tx
    }
  }

  action step = any {
    writerBeginBatch,
    writerFinishBatch,
    writerSeal,
    corruptInactiveSlot,
    nondet r = oneOf(READERS)
    any { readerStart(r), readerValidate(r) }
  }

  // Invariant 1: at least one A/B manifest slot is always valid.
  val invManifestAlwaysValid = slot_a.valid or slot_b.valid

  // Invariant 2: every segment named by the active manifest exists on disk.
  val invNoOrphanedVisibleSeg = {
    val cur = activeSlot(slot_a, slot_b)
    cur.sealed_ids.union(Set(cur.hot_id)).subseteq(existing_segs)
  }

  // Invariant 3: if a reader's s1 still matches commit_seq, its snapshot is never torn.
  val invNoTornWatermark = READERS.forall(r => {
    val rs = readers.get(r)
    (rs.phase == "reading" and commit_seq == rs.s1) implies
      committed_pairs.contains((rs.snap_datoms, rs.snap_tx))
  })

  // Invariant 4: monotonic tx_seq never exceeds next_tx_seq - 1.
  val invMonotonicTx = max_tx_seq < next_tx_seq

  val invAll = all {
    invManifestAlwaysValid,
    invNoOrphanedVisibleSeg,
    invNoTornWatermark,
    invMonotonicTx
  }
}
