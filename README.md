# newtua-hfsplus

Forensic-grade, from-scratch Apple HFS+/HFSX reader — volume header geometry,
catalog B-tree directory listing, and data-fork file extraction over a byte
buffer. Library import path: `hfsplus_forensic`.


Maintained only as a dependency of
**[New The Unarchiver](https://github.com/new-the-unarchiver)** (`newtua`) — a
cross-platform archive extractor written in Rust, a modern rewrite of the macOS
tool The Unarchiver.

## This is a forced fork

It exists to unblock our own build, not as a product of its own. We do **not
develop it**, do **not accept outside changes**, and make **no maintenance
promises**.

**Upstream:** [`SecurityRonin/hfsplus-forensic`](https://github.com/SecurityRonin/hfsplus-forensic),
version 0.2.0, license Apache-2.0.

**Why the fork exists:** upstream pulls in [`forensicnomicon`](https://github.com/SecurityRonin/forensicnomicon)
as a *mandatory* dependency. `forensicnomicon` is a catalog of DFIR (digital
forensics and incident response) artifacts — UserAssist, Shimcache,
Prefetch, `$MFT`, EVTX, MITRE ATT&CK mappings — none of which have anything
to do with reading an HFS+ volume. Pulling it in adds roughly 5.1 MiB
(`forensicnomicon` 4348 KiB + `forensicnomicon-data` 725 KiB +
`forensicnomicon-core` 57 KiB). We cut this dependency down to the one
self-contained module we actually use (see below).

**Going back is no longer the plan.** The fork began as one removed dependency
and is now nine modifications deep, and three of them — 7, 8 and 9 below —
reshape the reader itself: the catalog is read once instead of per question,
the volume arrives through a trait instead of a slice, and a file body is read
in pieces instead of whole. Each removes a cost that grows with the data rather
than a wart, and together they are most of why this crate is usable on a real
disk image at all. We would still rather this work lived upstream and would
offer any of it; but "drop the fork when upstream catches up" stopped being a
plan we could honestly write down. If you want this code for its own sake, take
the upstream crate, not our fork.

### A note on the version we forked

This fork is pinned to upstream **0.2.0**, the version already vendored and
tested against our own fixtures. Upstream has since moved on to 0.2.3. We
made a deliberate choice to ship the version we've already exercised rather
than chase the latest release under time pressure; catching up to a newer
upstream is tracked as future work, not a promise of any particular
timeline.

## Modifications from upstream 0.2.0

1. **`[package]` in `Cargo.toml`**: `name`, `version`, `repository`, and
   `readme` changed to describe this fork (`newtua-hfsplus`,
   `0.3.0-newtua.1`, this repository); `homepage` and `documentation`
   (previously pointing at the upstream repository and its docs.rs page)
   removed. `edition` stays `2021`, unchanged from upstream — it is **not**
   bumped to `2024` even though that is the default for `newtua`-authored
   crates, because a forced fork carries no toolchain-policy changes of its
   own; bumping edition would trigger a `rustfmt` reformat of most files,
   creating a large, purely cosmetic divergence from upstream that turns
   into merge conflicts on every future sync. Added `[lib] name =
   "hfsplus_forensic"` so the crate keeps its original import path despite
   the package rename — `newtua-core` imports it as `use
   hfsplus_forensic::…`, unchanged. No dependency used workspace-inherited
   versions to begin with (all were already pinned to concrete versions
   upstream), so dependency versions are untouched.
2. **`forensicnomicon` dependency removed.** The only use site was
   `src/decmpfs.rs`, importing `forensicnomicon::decmpfs::{self, Algorithm,
   Storage, CHUNK_SIZE, HEADER_LEN, MAGIC}` — one self-contained,
   dependency-free module (`crates/core/src/decmpfs.rs`, 267 lines, zero
   external `use`) from
   [`SecurityRonin/forensicnomicon`](https://github.com/SecurityRonin/forensicnomicon)
   (also Apache-2.0). That file is copied verbatim to `src/decmpfs_types.rs`
   (private module, name chosen so it does not collide with this crate's own
   `src/decmpfs.rs`, which holds the decoder) with an attribution header;
   `decmpfs.rs` now imports from `crate::decmpfs_types` instead (and its two
   intra-doc links updated to point there). No other file references
   `forensicnomicon`.
3. **`src/findings.rs` module removed** (a forensic-anomaly audit report, not
   needed by an extractor): dropped `pub mod findings;` from `lib.rs`,
   deleted the file and its test (`tests/findings.rs`). This was the
   module's only use of `forensicnomicon::report::*`. It was also the only
   caller of `locate_extents`/`EXTENTS_FORK_OFFSET` (the extents-overflow
   B-tree locator); removed as dead code rather than left
   `#[allow(dead_code)]`.
4. **`[lints]` section**: no `[lints] workspace = true` added. Upstream ships
   its own `[lints.rust] unsafe_code = "forbid"`, kept as-is, rather than
   inheriting a `newtua`-workspace lint profile — this crate was written and
   verified against its own `#![forbid(unsafe_code)]` policy, not ours.
5. **`HfsStat` gained a `mode: u16` field** (`lib.rs::record_stat`), read
   from `HFSPlusBSDInfo.fileMode` at `data + 42` (u16 BE). Upstream's
   `HfsEntry`/`HfsPathEntry` only distinguish file/folder, never symlink —
   the `newtua` consumer needs the BSD mode bits to classify symlinks.
   Offset confirmed empirically against a real symlink created with `ln -s`
   on a `newfs_hfs` volume: `mode & 0xF000 == 0xA000` (`S_IFLNK`), vs
   `0x8000` (`S_IFREG`) for a plain file. Since `0.2.0-newtua.2` folder
   records are read the same way rather than reported as `0`:
   `HFSPlusCatalogFolder` carries `permissions` at the same offset as the
   file record (TN1150), and without it a folder its owner had closed
   (`0700`) is indistinguishable from a public one (`0755`).
6. **Catalog timestamps read from their own fields** (`lib.rs::record_stat`),
   since `0.2.0-newtua.2`. Upstream reads `created`, `modified` and
   `accessed` one 4-byte field too high, so `modified` returns
   `attributeModDate` — for a volume built by `hdiutil`, the moment the
   volume was built rather than the moment the file was last written.
   Nothing fails loudly: every extracted file simply carries a plausible
   wrong date. TN1150 places `createDate` at `+12`, `contentModDate` at
   `+16`, `attributeModDate` at `+20` and `accessDate` at `+24` from the
   record body, identically for file and folder records; `size` (`+88`) and
   `mode` (`+42`) in the same function were already right. Locked down by
   `tests/catalog.rs::stat_reads_the_dates_from_their_own_fields`, which
   poisons each field in a copy of the test volume and asks which value
   moved — on a freshly made volume every stamp is equal, so comparing
   values cannot catch the shift. Worth offering upstream.
7. **The catalog is read once, into a `Catalog` index** (`lib.rs`). Upstream's
   `list_dir`, `walk`, `stat` and `read_file` each walk the whole catalog
   B-tree from its first leaf, so the cost of listing a volume grows with the
   **square** of its entry count: `walk` re-walks per directory and the
   consumer then calls `stat` per entry. Measured on `hdiutil`-built HFS+
   volumes, listing alone —

   | files | upstream shape | `Catalog` | `7zz` |
   |------:|---------------:|----------:|------:|
   |  8 000 |  0.29 s | 0.01 s | 0.03 s |
   | 16 000 |  1.17 s | 0.03 s | 0.05 s |
   | 32 000 |  7.06 s | 0.06 s | 0.11 s |

   — because at 32 000 files a 14 MB catalog was re-read 32 643 times: 459 GB
   of memory traffic, which at this machine's 65 GB/s is exactly the seven
   seconds observed. Extraction had the same shape (`read_file` re-walked the
   catalog *and* the attributes B-tree per file): 19.97 s → 3.26 s at 32 000
   files, against `7zz`'s 6.53 s. `Catalog::open` makes one pass and keeps,
   per CNID, the parsed `HfsStat` plus the *byte offset* of its record — not
   the record's bytes, so an entry costs a few dozen bytes whatever the size
   of its file. The free functions `list_root`/`list_dir`/`walk`/`stat`/
   `read_file` remain, now as one-shot wrappers that build a `Catalog` and
   drop it, so upstream's API still compiles unchanged. Verified by listing
   and extracting five volumes (including a real 218 MB DMG payload) with the
   old and new code and comparing output byte for byte and tree for tree:
   zero differences. Worth offering upstream.
8. **The volume is read through a `VolumeSource`, not a `&[u8]`.** Upstream
   takes the whole volume as one slice of memory, which forces a caller to
   have the whole volume. For a bare file that is a memory map and costs
   nothing; for a **compressed disk image it means decompressing all of it
   before the first name can be listed** — 218.7 MB of a real DMG to reach the
   1.6 MB of catalogue that a listing actually needs, 1.45 s where `7zz` takes
   0.04 s. `VolumeSource` is `volume_len` plus `read_at(off, len)`, with
   `read_into` for bodies so an extracted file is not copied twice; `[u8]` and
   `Vec<u8>` implement it by lending borrowed slices, so an
   in-memory volume is exactly as fast as before, and the free functions keep
   their `&[u8]` signatures. `newtua`'s DMG reader implements it over the
   image's chunk table and decompresses only the chunks a read lands in:
   listing that DMG went 1.45 s → **0.05 s**, extraction unchanged, and the
   1416-entry listing plus all 1294 extracted files matched the old output
   byte for byte, permissions, sizes and timestamps included.

   Two things in the trait carry their reasoning in its own docs. A source that
   cannot produce some bytes must return `None`, **never zeros** — every parser
   here reads what it gets as fact, so invented bytes become an invented
   listing, and a quietly wrong answer is worse than a slow one. And
   `prefetch_all` is how a caller says "the whole volume is about to be read":
   from inside a single request a source cannot tell listing from extracting,
   and guessing that from the access pattern was tried and abandoned — the
   thresholds that worked on one image mis-fired on the next.
   Worth offering upstream.
9. **A file body is read in pieces, not as one `Vec`** (`lib.rs`,
   `decmpfs.rs`, `vfs.rs`). Upstream's `read_file` returns the whole file at
   once, which sets two costs. Extraction held a copy of the largest file it
   passed: a four-gigabyte film inside an image meant four gigabytes of memory,
   and on a smaller machine that is the system killing the process — an ending
   nothing can catch and nothing can explain. And `vfs.rs::read_at` rebuilt the
   entire file on **every** call to copy one buffer out of it, so reading a
   100 MB file the way that contract intends, in 64 KiB buffers, cost 160 GB of
   decompression.

   The fork now has one internal walk over a fork's extents and two accesses on
   top of it: `Catalog::read_file_into(volume, cnid, &mut dyn Write)` writes a
   body out as it is produced, and `Catalog::read_range(volume, cnid, off, buf)`
   answers for one range without touching the rest. `read_file` stays, as a
   wrapper over the first — short things (a symlink target) are still read
   whole. The format allows all of it without a fight: a normal fork is already
   a list of extents, and a transparently compressed file is 64 KiB blocks each
   compressed on its own and addressed by a block table, so the block holding
   an offset is arithmetic. `decmpfs::Blocks` exposes exactly that — count,
   range of a block, decode of one block — and pulls each block's compressed
   bytes out of the resource fork through `decmpfs::ForkBytes` rather than
   materialising the fork.

   Measured with `/usr/bin/time -l` on `hdiutil`-built volumes, peak process
   memory (the *peak memory footprint* line, which excludes the memory-mapped
   volume's own resident pages):

   | volume | before | after |
   |---|---:|---:|
   | one 200 MB file | 204.8 MB | 3.6 MB |
   | one 400 MB file | 405.0 MB | 3.8 MB |
   | one 400 MB `ditto --hfsCompression` file | 408.4 MB | 2.7 MB |

   Flat, where it used to track the file. Speed is unchanged (extracting a real
   218 MB DMG payload: 0.23 s against 0.22 s, medians of five), and the 1416
   extracted entries match the old output byte for byte, with permissions,
   timestamps and symlink targets compared field by field: zero differences.

   `vfs.rs` follows: `read_at` goes through `read_range`, and `extents` finally
   reports where a file lies instead of an empty stream — the same walk yields
   the byte runs. A transparently compressed file reports its **resource**
   fork's runs with `RunFlags::compressed` set, because what lies there is the
   payload and not the contents; a carver told otherwise would produce garbage.
   Worth offering upstream.

Everything else (`src/`, `tests/`) is unmodified from upstream 0.2.0. The
`vfs`/`forensic-vfs` feature is present but not enabled by the `newtua`
consumer — the volume is walked/stat'd/read directly instead. Modifications 6,
7 and 9 reach it anyway: `vfs.rs` maps `born` from `created` and `modified`
from `modified`; `HfsFs` builds one `Catalog` at mount instead of asking
through the one-shot wrappers; and `read_at`/`extents` are the range access
above.

## License

Apache-2.0 (see `LICENSE`), unchanged from upstream.

## Upstream documentation

The following is the upstream project's own README, preserved for the API
documentation it contains (install/quick-start snippets refer to the
upstream package name and version; they describe the underlying code, which
this fork has not changed).

[![Crates.io](https://img.shields.io/crates/v/hfsplus-forensic.svg)](https://crates.io/crates/hfsplus-forensic)
[![docs.rs](https://img.shields.io/docsrs/hfsplus-forensic)](https://docs.rs/hfsplus-forensic)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![CI](https://github.com/SecurityRonin/hfsplus-forensic/actions/workflows/ci.yml/badge.svg)](https://github.com/SecurityRonin/hfsplus-forensic/actions)
[![Sponsor](https://img.shields.io/badge/sponsor-h4x0r-ea4aaa?logo=github-sponsors)](https://github.com/sponsors/h4x0r)

**Pure-Rust forensic Apple HFS+/HFSX reader — volume-header geometry, catalog B-tree directory listing, and data-fork file extraction from a byte buffer.**

Built for parsing the HFS/HFS+ side of Apple hybrid optical discs and HFS+ volumes, with no `unsafe` and no allocations beyond the data it returns.

### Install

```toml
[dependencies]
hfsplus-forensic = "0.1"
```

### Quick start

```rust
// `volume` is the whole HFS+ volume (its header is at offset 1024).
let volume: Vec<u8> = std::fs::read("hfsplus.img")?;

if let Some(v) = hfsplus_forensic::parse(&volume) {
    println!("{:?}  {} blocks x {} bytes", v.kind, v.total_blocks, v.block_size);

    for e in hfsplus_forensic::list_root(&volume).unwrap_or_default() {
        println!("  {}  {}", if e.is_dir { "dir " } else { "file" }, e.name);
        if !e.is_dir {
            let bytes = hfsplus_forensic::read_file(&volume, e.cnid);
            println!("    {} bytes", bytes.map(|b| b.len()).unwrap_or(0));
        }
    }
}
```

### What it parses

| Capability | Notes |
|---|---|
| Volume header | `H+` / `HX` signature, version, allocation block size, block counts |
| Root + directory listing | catalog B-tree leaf walk; `list_dir(parent_cnid)` for any folder |
| File extraction | data-fork extents, truncated to the logical size |

Geometry and listing only; on-disk journal replay and resource-fork specifics are out of scope.

### Validation

Every capability is checked against **real Apple-produced bytes**, not hand-built fixtures. The HFS+ reader (header geometry, catalog listing, data-fork extraction) runs against **real `hdiutil`-created volumes**. The `decmpfs` transparent-compression codecs are validated against **real `ditto --hfsCompression` / `afsctool` forks** — and on a clean **macOS 26.5 (Tahoe)** system, with Apple's own `compression_decode_buffer` as the answer key — so LZVN, zlib, and LZFSE are each decoded and matched against the original pre-compression file.

Full oracle-by-oracle, corpus-by-corpus evidence (and the honest gaps — the HFS+ reader is not yet cross-checked against The Sleuth Kit): [securityronin.github.io/hfsplus-forensic/validation](https://securityronin.github.io/hfsplus-forensic/validation/).

### Related

Part of the [Security Ronin](https://github.com/SecurityRonin) forensic toolkit. Sibling filesystem readers: [`ext4fs-forensic`](https://github.com/SecurityRonin/ext4fs-forensic), [`ntfs-forensic`](https://github.com/SecurityRonin/ntfs-forensic), [`udf-forensic`](https://github.com/SecurityRonin/udf-forensic); partition maps: [`apm-forensic`](https://github.com/SecurityRonin/apm-forensic), [`gpt-forensic`](https://github.com/SecurityRonin/gpt-forensic), [`mbr-forensic`](https://github.com/SecurityRonin/mbr-forensic). Consumed by [`iso9660-forensic`](https://github.com/SecurityRonin/iso9660-forensic) for Apple hybrid discs.

---

[Privacy Policy](https://securityronin.github.io/hfsplus-forensic/privacy/) · [Terms of Service](https://securityronin.github.io/hfsplus-forensic/terms/) · © 2026 Security Ronin Ltd
