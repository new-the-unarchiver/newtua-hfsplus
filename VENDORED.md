# Vendored crate: `hfsplus-forensic`

Source: [`SecurityRonin/hfsplus-forensic`](https://github.com/SecurityRonin/hfsplus-forensic)
(package `hfsplus-forensic` 0.2.0). License: Apache-2.0 (see `LICENSE` in this
directory).

Taken as a `newtua` path-member (same house style as `vendor/unrar-0.5.8` and
`crates/apfs-core`) rather than a crates.io dependency, so the
`forensicnomicon` dependency below could be cut and so the crate lives
directly in our tree/CI without an external release cadence. Chosen over the
thinner `hfsplus` (Dil4rd) crate — the previous #21a backend — because it
fully supports transparent `decmpfs` decompression (zlib/LZVN/LZFSE); see
`task_n_reports/task-21a2-hfsplus-decmpfs.md` §1 for the full comparison that
drove this pick.

## Modifications from upstream 0.2.0

1. **`forensicnomicon` dependency removed.** The only use site was
   `src/decmpfs.rs`, importing `forensicnomicon::decmpfs::{self, Algorithm,
   Storage, CHUNK_SIZE, HEADER_LEN, MAGIC}` — one self-contained,
   dependency-free module (`crates/core/src/decmpfs.rs`, 267 lines, zero
   external `use`) from
   [`SecurityRonin/forensicnomicon`](https://github.com/SecurityRonin/forensicnomicon)
   (also Apache-2.0). That file is copied verbatim to `src/decmpfs_types.rs`
   (private module, name chosen so it does not collide with the crate's own
   `src/decmpfs.rs`, which holds the decoder) with an attribution header;
   `decmpfs.rs` now imports from `crate::decmpfs_types` instead (and its two
   intra-doc links updated to point there). No other file references
   `forensicnomicon`.
2. **`src/findings.rs` module removed** (forensic-anomaly audit report, not
   needed by an extractor): dropped `pub mod findings;` from `lib.rs`, deleted
   the file and its test (`tests/findings.rs`). This was the module's only use
   of `forensicnomicon::report::*`. It was also the only caller of
   `locate_extents`/`EXTENTS_FORK_OFFSET` (the extents-overflow B-tree
   locator); removed as dead code rather than left `#[allow(dead_code)]`.
3. **`[lints]` section**: none added. Upstream ships its own
   `[lints.rust] unsafe_code = "forbid"` (kept as-is) rather than `[lints]
   workspace = true` — pulling `newtua`'s workspace lints here would apply a
   different lint profile than the one this `#![forbid(unsafe_code)]` code was
   written against, matching the `vendor/unrar`/`apfs-core` precedent.
4. **`HfsStat` gained a `mode: u16` field** (`lib.rs::record_stat`), read from
   `HFSPlusBSDInfo.fileMode` at `data + 42` (u16 BE) for file records; `0` for
   folders. Upstream's `HfsEntry`/`HfsPathEntry` only distinguish file/folder,
   never symlink — `newtua`'s `format/hfsplus.rs` needs the BSD mode bits to
   restore the `Symlink{target}` classification #21a had via the old `hfsplus`
   (Dil4rd) crate. Offset confirmed empirically against a real symlink created
   with `ln -s` on a `newfs_hfs` volume: `mode & 0xF000 == 0xA000` (`S_IFLNK`),
   vs `0x8000` (`S_IFREG`) for a plain file — see
   `task_n_reports/report-21a2-hfsplus-decmpfs.md` §3.

Everything else (`src/`, `tests/`, `Cargo.toml` package metadata) is
unmodified from upstream 0.2.0. The `vfs`/`forensic-vfs` feature is present
but not enabled by `newtua-core` — `open_hfsplus` walks/stats/reads the crate
directly instead.

Compatibility with `newtua`'s own `LGPL-2.1-or-later` license: this crate
remains under its own Apache-2.0 as a separate workspace member (same
arrangement as `vendor/unrar` and `apfs-core`); the two licenses are
compatible (Apache-2.0 work may be combined into an LGPL-2.1-or-later
project).
