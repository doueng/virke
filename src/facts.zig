//! virke.facts: Unified 16 KB page-aligned mmap'd EAVT immutable fact store.
//!
//! Exports:
//!   format  — binary structs (Datom, SegmentHeader, ManifestSlot, pre-hashed snabb leaves, valKey, Bloom)
//!   privacy — two-layer privacy & secret hygiene filter (attrs, env allowlist, URL scrubbing)
//!   ring    — Tier A lock-free 256 KB per-producer SPSC shared-memory ring (~35 ns, 0 alloc)
//!   store   — single-writer engine (hot segment append, crash recovery, EAVT/AVET sealing, A/B manifest, forgetEntity)
//!   rollup  — (internal to store) which telemetry of segments older than 48 h survives compaction
//!   reader  — zero-copy PROT_READ | MAP_SHARED reader (seqlock watermarks, fence EAVT/AVET, T-log, as-of)
//!   fs      — the file operations the store and reader make, so a simulation can stand in
//!   wire    — Tier B synchronous durable commit & control protocol over Unix socket (factd.sock)
pub const format = @import("facts/format.zig");
pub const privacy = @import("facts/privacy.zig");
pub const ring = @import("facts/ring.zig");
pub const store = @import("facts/store.zig");
pub const reader = @import("facts/reader.zig");
pub const wire = @import("facts/wire.zig");
pub const fs = @import("facts/fs.zig");

pub const PAGE_SIZE = format.PAGE_SIZE;
pub const Datom = format.Datom;
pub const ValKind = format.ValKind;
pub const OpKind = format.OpKind;
pub const Producer = format.Producer;
pub const SegmentHeader = format.SegmentHeader;
pub const ManifestSlot = format.ManifestSlot;
pub const SpscRing = ring.SpscRing;
pub const RingRecord = ring.RingRecord;
pub const StoreWriter = store.StoreWriter;
pub const StoreConfig = store.StoreConfig;
pub const InputDatom = store.InputDatom;
pub const StoreReader = reader.StoreReader;
pub const MappedSegment = reader.MappedSegment;
pub const ResolvedDatom = reader.ResolvedDatom;
pub const entityId = format.entityId;
pub const entityIdInt = format.entityIdInt;
