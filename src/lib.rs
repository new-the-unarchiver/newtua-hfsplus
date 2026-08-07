//! HFS+ / HFSX volume-header detection (Apple TN1150).
//!
//! Apple optical discs are frequently *hybrids*: an ISO 9660 filesystem and an
//! HFS/HFS+ volume sharing the same disc, so a Mac and a PC each see their own
//! filesystem.  The HFS+ volume header sits at a fixed 1024-byte offset from the
//! volume start (TN1150 §"Volume Header"), with a big-endian `H+` (HFS+) or `HX`
//! (HFSX) signature.
//!
//! This crate reads the volume header (geometry), walks the catalog B-tree to
//! list directories ([`list_root`], [`list_dir`], recursive [`walk`]), and
//! extracts file contents ([`read_file`]) — including HFS+/APFS transparently
//! *compressed* files, which it decodes via the [`decmpfs`] module (zlib / LZVN
//! / LZFSE, inline xattr or resource fork). Journal replay is out of scope.
//! Validated against real `hdiutil`/`ditto`-created HFS+ volumes.

pub mod decmpfs;
mod decmpfs_types;
#[cfg(feature = "vfs")]
pub mod vfs;

/// Byte offset of the HFS+ volume header from the start of the volume.
pub(crate) const VOLUME_HEADER_OFFSET: usize = 1024;
/// HFS+ signature `H+` (TN1150).
pub(crate) const SIG_HFS_PLUS: u16 = 0x482B;
/// HFSX signature `HX` (case-sensitive variant).
pub(crate) const SIG_HFSX: u16 = 0x4858;

/// Which Apple volume signature was found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HfsKind {
    /// `H+` — standard HFS Plus.
    HfsPlus,
    /// `HX` — case-sensitive HFSX.
    Hfsx,
}

/// Parsed HFS+ volume header fields (geometry only).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HfsVolume {
    pub kind: HfsKind,
    /// Volume format version (4 for HFS+, 5 for HFSX).
    pub version: u16,
    /// Number of files in the volume's catalog.
    pub file_count: u32,
    /// Number of folders in the volume's catalog.
    pub folder_count: u32,
    /// Allocation block size in bytes.
    pub block_size: u32,
    /// Total allocation blocks in the volume.
    pub total_blocks: u32,
    /// Free allocation blocks.
    pub free_blocks: u32,
}

impl HfsVolume {
    /// Total volume size in bytes (`block_size * total_blocks`).
    #[must_use]
    pub fn volume_size(&self) -> u64 {
        u64::from(self.block_size) * u64::from(self.total_blocks)
    }
}

/// Parse the HFS+/HFSX volume header from a buffer that begins at the volume
/// start (the header is read at offset 1024).  Returns `None` if the buffer is
/// too short or carries no HFS+ signature.
#[must_use]
pub fn parse(volume: &[u8]) -> Option<HfsVolume> {
    let h = VOLUME_HEADER_OFFSET;
    parse_header(volume.get(h..h + VOLUME_HEADER_FIELDS_LEN)?)
}

/// How far into the Volume Header the fields [`parse`] reports reach.
pub(crate) const VOLUME_HEADER_FIELDS_LEN: usize = 52;

/// Parse a Volume Header that begins at `hdr[0]`, `VOLUME_HEADER_FIELDS_LEN`
/// bytes long.
fn parse_header(hdr: &[u8]) -> Option<HfsVolume> {
    if hdr.len() < VOLUME_HEADER_FIELDS_LEN {
        return None;
    }
    let kind = match be16(&hdr[0..2]) {
        SIG_HFS_PLUS => HfsKind::HfsPlus,
        SIG_HFSX => HfsKind::Hfsx,
        _ => return None,
    };
    Some(HfsVolume {
        kind,
        version: be16(&hdr[2..4]),
        file_count: be32(&hdr[32..36]),
        folder_count: be32(&hdr[36..40]),
        block_size: be32(&hdr[40..44]),
        total_blocks: be32(&hdr[44..48]),
        free_blocks: be32(&hdr[48..52]),
    })
}

/// A volume the catalog reader takes its bytes from.
///
/// The reader needs a few hundred kilobytes out of a volume that may be
/// gigabytes: the B-tree nodes under the catalog and the attributes file, and
/// then the extents of whatever file someone actually asks for. Going through
/// this trait instead of a `&[u8]` of the whole volume is what lets a caller
/// produce those bytes on demand — a DMG can decompress only the chunks that
/// are touched, rather than the entire image before the first name is listed.
///
/// `&[u8]` implements it by handing back borrowed slices, so a volume already
/// in memory (or memory-mapped) costs nothing extra.
pub trait VolumeSource {
    /// Total size of the volume in bytes.
    fn volume_len(&self) -> usize;

    /// The bytes at `off .. off + len`, or `None` when the volume does not
    /// reach that far or those bytes cannot be produced.
    ///
    /// `None` must mean *these bytes do not exist*. A source that cannot
    /// reconstruct part of the volume must never return zeros in their place:
    /// every parser here reads what comes back as fact, so invented bytes
    /// become an invented listing — quietly, with nothing to show for it.
    fn read_at(&self, off: usize, len: usize) -> Option<std::borrow::Cow<'_, [u8]>>;

    /// Append the bytes at `off .. off + len` to `out`, leaving `out` untouched
    /// on failure.
    ///
    /// The default goes through [`read_at`](Self::read_at), which is right for a
    /// source that already holds the bytes and can lend them. A source that has
    /// to *produce* them should override this and write straight into `out`:
    /// otherwise every byte of every extracted file is copied twice — once into
    /// whatever `read_at` returns, once out of it.
    fn read_into(&self, off: usize, len: usize, out: &mut Vec<u8>) -> Option<()> {
        out.extend_from_slice(&self.read_at(off, len)?);
        Some(())
    }

    /// Tell the source that the whole volume is about to be read.
    ///
    /// A source that builds bytes on demand can only see one request at a time,
    /// and from there it cannot tell "list the names" (a fraction of a percent
    /// of the volume) from "extract everything" (all of it). Guessing from the
    /// access pattern is possible and wrong: the two look alike until it is too
    /// late to profit from the difference. So the caller, who knows, says it —
    /// and a source that reconstructs the volume in parallel can do the whole
    /// job in one pass instead of a request at a time.
    ///
    /// Purely an optimisation: the default does nothing, and a source that
    /// ignores it stays correct.
    fn prefetch_all(&self) {}
}

impl VolumeSource for [u8] {
    fn volume_len(&self) -> usize {
        self.len()
    }

    fn read_at(&self, off: usize, len: usize) -> Option<std::borrow::Cow<'_, [u8]>> {
        self.get(off..off.checked_add(len)?)
            .map(std::borrow::Cow::Borrowed)
    }
}

// A generic parameter does not deref-coerce the way `&[u8]` does, so the one
// shape an owned in-memory volume actually arrives in gets its own delegating
// impl. Without it `Catalog::open(&vec)` would not compile while `parse(&vec)`
// still would, which is a papercut with no reason behind it. An array is not
// worth a second one: `&arr[..]` costs four characters at the call site, and
// this is a published API that has to be carried for good.
impl VolumeSource for Vec<u8> {
    fn volume_len(&self) -> usize {
        self.as_slice().volume_len()
    }

    fn read_at(&self, off: usize, len: usize) -> Option<std::borrow::Cow<'_, [u8]>> {
        self.as_slice().read_at(off, len)
    }
}

/// How much of a fork is pulled from the source at a time. A fork extent can be
/// gigabytes; a source that materialises what it hands back would otherwise
/// have to hold a whole extent on top of the file being assembled.
const FORK_READ_CHUNK: usize = 1 << 20;

/// Ceiling on a single `Vec::with_capacity` taken from a length the volume
/// stated. Every such number is under the control of whoever made the image;
/// reserving whatever it claims turns a two-byte edit into an allocation of any
/// size. The buffer still grows to whatever actually arrives, so a legitimate
/// large value costs nothing but one reallocation.
pub(crate) const CAPACITY_CEILING: usize = 1 << 20;

/// Parse the volume header from any [`VolumeSource`]. See [`parse`].
///
/// Exists so a caller reading through the trait does not have to know how much
/// of the volume start `parse` needs and hand it a slice of exactly that size:
/// that number lives here, and a caller repeating it would silently stop
/// recognising volumes the day it changed.
#[must_use]
pub fn parse_source<V: VolumeSource + ?Sized>(volume: &V) -> Option<HfsVolume> {
    let head = volume.read_at(VOLUME_HEADER_OFFSET, VOLUME_HEADER_FIELDS_LEN)?;
    parse_header(&head)
}

/// Catalog node ID of the root folder (TN1150).
const ROOT_FOLDER_CNID: u32 = 2;
/// Catalog record types (TN1150): folder / file leaf records.
const RECORD_FOLDER: i16 = 1;
const RECORD_FILE: i16 = 2;
/// Bound on catalog leaf nodes walked, guarding against a corrupt `fLink` chain.
pub(crate) const MAX_LEAF_NODES: u32 = 65536;

/// An entry in an HFS+ directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HfsEntry {
    /// File or folder name (decoded from UTF-16).
    pub name: String,
    /// True for a folder, false for a file.
    pub is_dir: bool,
    /// Catalog node ID (CNID) of this entry.
    pub cnid: u32,
}

/// Located catalog B-tree geometry within an HFS+ volume.
pub(crate) struct CatalogLoc {
    pub(crate) cat_base: usize,
    pub(crate) node_size: usize,
    pub(crate) first_leaf: u32,
    pub(crate) block_size: usize,
}

/// Volume-header byte offset of the catalogFile `HFSPlusForkData` (TN1150).
pub(crate) const CATALOG_FORK_OFFSET: usize = 272;
/// Volume-header byte offset of the attributesFile `HFSPlusForkData` (the
/// catalogFile's successor, 80 bytes later) — home of extended attributes,
/// including `com.apple.decmpfs`.
pub(crate) const ATTRIBUTES_FORK_OFFSET: usize = 352;

/// Locate the catalog B-tree from the volume header (its first extent).
pub(crate) fn locate_catalog<V: VolumeSource + ?Sized>(volume: &V) -> Option<CatalogLoc> {
    locate_btree(volume, CATALOG_FORK_OFFSET)
}

/// Locate the attributes B-tree, or `None` when the volume has no attributes
/// file (its fork holds zero blocks — i.e. no extended attributes anywhere).
pub(crate) fn locate_attributes<V: VolumeSource + ?Sized>(volume: &V) -> Option<CatalogLoc> {
    locate_btree(volume, ATTRIBUTES_FORK_OFFSET)
}

/// Locate a B-tree whose first-extent `HFSPlusForkData` sits at
/// `fork_offset_in_header` bytes into the volume header. The catalog and
/// attributes files share the identical fork-data + B-tree-header layout.
pub(crate) fn locate_btree<V: VolumeSource + ?Sized>(
    volume: &V,
    fork_offset_in_header: usize,
) -> Option<CatalogLoc> {
    let h = VOLUME_HEADER_OFFSET;
    // Everything read below lies between the signature at +0 and the fork's
    // first extent at `fork_offset_in_header + 20`, so one read covers it —
    // and covers exactly as much as the old `volume.len() < fork + 20` check
    // demanded, no more.
    let head = volume.read_at(h, fork_offset_in_header.checked_add(20)?)?;
    match be16(&head[0..2]) {
        SIG_HFS_PLUS | SIG_HFSX => {}
        _ => return None,
    }
    let block_size = be32(&head[40..44]) as usize;
    if block_size == 0 {
        return None;
    }
    let fork = fork_offset_in_header;
    // HFSPlusForkData: logicalSize(8) clumpSize(4) totalBlocks(4) extents(...).
    // A zero totalBlocks means the file does not exist (no attributes B-tree).
    if be32(&head[fork + 12..fork + 16]) == 0 {
        return None;
    }
    // First extent's startBlock is at fork+16.
    let start_block = be32(&head[fork + 16..fork + 20]) as usize;
    let cat_base = start_block.checked_mul(block_size)?;
    // B-tree header record follows the 14-byte node descriptor of node 0.
    let hdr_off = cat_base.checked_add(14)?;
    let hdr = volume.read_at(hdr_off, 20)?;
    let first_leaf = be32(&hdr[10..14]);
    let node_size = be16(&hdr[18..20]) as usize;
    if node_size < 14 {
        return None;
    }
    Some(CatalogLoc {
        cat_base,
        node_size,
        first_leaf,
        block_size,
    })
}

/// Walk the catalog leaf-node chain, invoking `f` with each record slice and
/// that slice's absolute byte offset within `volume`.
///
/// The offset is what lets a caller remember where a record lived and come back
/// to it later ([`Catalog`]) instead of walking the whole B-tree again for every
/// lookup — the difference between reading a volume once and reading it once per
/// entry.
pub(crate) fn for_each_record<V: VolumeSource + ?Sized>(
    volume: &V,
    loc: &CatalogLoc,
    mut f: impl FnMut(&[u8], usize),
) {
    let mut node = loc.first_leaf;
    let mut walked = 0u32;
    while node != 0 && walked < MAX_LEAF_NODES {
        walked += 1;
        let Some(node_off) = (node as usize)
            .checked_mul(loc.node_size)
            .and_then(|x| x.checked_add(loc.cat_base))
        else {
            break;
        };
        let Some(nd) = volume.read_at(node_off, loc.node_size) else {
            break;
        };
        let f_link = be32(&nd[0..4]);
        let num_records = be16(&nd[10..12]) as usize;
        for i in 0..num_records {
            // Record offsets are stored backwards from the node end.
            let Some(slot) = loc.node_size.checked_sub(2 * (i + 1)) else {
                break;
            };
            let rec = be16(&nd[slot..slot + 2]) as usize;
            if rec + 8 <= loc.node_size {
                f(&nd[rec..], node_off + rec);
            }
        }
        node = f_link;
    }
}

/// Where something lives in the volume: an absolute byte offset and a length.
///
/// The length is **exact** — as much as the thing itself occupies, and no more.
/// It would be easier to store "from here to the end of the B-tree node", since
/// that is the slice the record parsers are handed while the tree is walked; but
/// a node is kilobytes and a record is a few hundred bytes, and that difference
/// is paid on every read of every file. The walk knows the real end, so it
/// records it.
#[derive(Debug, Clone, Copy)]
struct RecLoc {
    off: usize,
    len: usize,
}

/// The catalog of an HFS+ volume, read **once**.
///
/// Every lookup this crate offers — list a directory, stat an entry, read a
/// file — needs the same B-tree. Reading it per lookup makes the cost of
/// listing a volume grow with the *square* of its entry count: a volume of
/// 32 000 files re-read a 14 MB catalog 32 000 times, 459 GB of memory traffic
/// and seven seconds, where reading it once takes a tenth of that. So it is read
/// once here, into a name/parent map plus the byte offset of each record, and
/// every later question is answered from that.
///
/// The index deliberately stores *offsets*, not record bytes: an entry costs a
/// few dozen bytes regardless of how large its file is, and the record itself is
/// re-read from the volume only when something actually asks for it.
pub struct Catalog {
    /// Allocation block size, needed to turn fork extents into byte ranges.
    block_size: usize,
    /// Children per parent CNID, in the order the B-tree yielded them — the
    /// same order the old per-call scan produced, so listings do not shift.
    children: std::collections::HashMap<u32, Vec<HfsEntry>>,
    /// Per CNID: its parsed stat plus where its record lives. First record wins,
    /// matching the old scan, which stopped at the first match.
    by_cnid: std::collections::HashMap<u32, (HfsStat, RecLoc)>,
    /// Where the `com.apple.decmpfs` attribute record lives, per CNID. Empty
    /// when the volume has no attributes file at all — not an error, it just
    /// means no file here is transparently compressed.
    ///
    /// Indexed in the same `open` as the catalog even though only `read_file`
    /// consults it. Deferring it to first use was tried and **measured slower**
    /// (0,07 s against 0,06 s listing a real DMG): building the entry list
    /// reads the target of every symlink, a target is a file body, and reading
    /// a body consults this index — so the tree is walked during listing
    /// regardless, just later and out of order. Only a volume with no symlinks
    /// at all would save anything, and the volumes where this tree is large are
    /// application bundles, which always have them.
    decmpfs: std::collections::HashMap<u32, RecLoc>,
}

impl Catalog {
    /// Read the whole catalog in one pass. Returns `None` if this is not an
    /// HFS+ volume or the catalog cannot be located.
    #[must_use]
    pub fn open<V: VolumeSource + ?Sized>(volume: &V) -> Option<Self> {
        let loc = locate_catalog(volume)?;
        let mut children: std::collections::HashMap<u32, Vec<HfsEntry>> =
            std::collections::HashMap::new();
        let mut by_cnid = std::collections::HashMap::new();
        for_each_record(volume, &loc, |rec, off| {
            if let Some(stat) = record_stat(rec) {
                let at = RecLoc {
                    off,
                    len: catalog_record_len(rec),
                };
                by_cnid.entry(stat.cnid).or_insert((stat, at));
            }
            if let Some((parent, entry)) = record_entry(rec) {
                children.entry(parent).or_default().push(entry);
            }
        });

        let mut decmpfs = std::collections::HashMap::new();
        if let Some(attr_loc) = locate_attributes(volume) {
            for_each_record(volume, &attr_loc, |rec, off| {
                // The *value*, not the record: `attr_inline_range` has just
                // worked out where it lies, and throwing that away would mean
                // rediscovering it on every read — from a record whose length is
                // only known as "to the end of the B-tree node", which is
                // kilobytes for a value of sixteen bytes.
                if let Some((cnid, range)) = attr_inline_range(rec, DECMPFS_XATTR_NAME) {
                    decmpfs.entry(cnid).or_insert(RecLoc {
                        off: off + range.start,
                        len: range.len(),
                    });
                }
            });
        }

        Some(Catalog {
            block_size: loc.block_size,
            children,
            by_cnid,
            decmpfs,
        })
    }

    /// The immediate children of `parent_cnid`, in catalog order, borrowed.
    fn children_of(&self, parent_cnid: u32) -> &[HfsEntry] {
        self.children.get(&parent_cnid).map_or(&[], Vec::as_slice)
    }

    /// List the immediate children of `parent_cnid`, in catalog order.
    ///
    /// Entries include HFS+ private metadata directories (real, not hidden);
    /// thread records are skipped. An unknown or childless folder lists empty.
    #[must_use]
    pub fn list_dir(&self, parent_cnid: u32) -> Vec<HfsEntry> {
        self.children_of(parent_cnid).to_vec()
    }

    /// List the volume's root directory. See [`Catalog::list_dir`].
    #[must_use]
    pub fn list_root(&self) -> Vec<HfsEntry> {
        self.list_dir(ROOT_FOLDER_CNID)
    }

    /// The [`HfsStat`] of `cnid`, or `None` when no file/folder record carries
    /// that ID (thread records have no times and are not indexed).
    #[must_use]
    pub fn stat(&self, cnid: u32) -> Option<HfsStat> {
        self.by_cnid.get(&cnid).map(|&(stat, _)| stat)
    }

    /// Every file and folder in the volume, depth-first from the root, with
    /// `/`-joined paths. A visited-CNID set guards against cycles in a corrupt
    /// catalog.
    #[must_use]
    pub fn walk(&self) -> Vec<HfsPathEntry> {
        let mut out = Vec::new();
        let mut visited = std::collections::HashSet::new();
        visited.insert(ROOT_FOLDER_CNID);
        let mut stack = vec![(ROOT_FOLDER_CNID, String::new())];
        while let Some((parent, prefix)) = stack.pop() {
            // By reference: the only thing kept from each child is its name,
            // spliced into a path. Going through `list_dir` would copy every
            // name of every directory just to drop the copy a line later.
            for e in self.children_of(parent) {
                let path = if prefix.is_empty() {
                    e.name.clone()
                } else {
                    format!("{prefix}/{}", e.name)
                };
                if e.is_dir && visited.insert(e.cnid) {
                    stack.push((e.cnid, path.clone()));
                }
                out.push(HfsPathEntry {
                    path,
                    is_dir: e.is_dir,
                    cnid: e.cnid,
                });
            }
        }
        out
    }

    /// The data and resource forks of the file `cnid` names, or `None` when no
    /// file record carries that ID.
    fn forks_of<V: VolumeSource + ?Sized>(&self, volume: &V, cnid: u32) -> Option<(Fork, Fork)> {
        let &(_, at) = self.by_cnid.get(&cnid)?;
        // No CNID to re-check: the record was found *by* this CNID.
        file_forks(&volume.read_at(at.off, at.len)?)
    }

    /// A cursor over one of this volume's forks.
    fn cursor<'a, V: VolumeSource + ?Sized>(
        &self,
        volume: &'a V,
        fork: &'a Fork,
    ) -> ForkCursor<'a, V> {
        ForkCursor {
            volume,
            block_size: self.block_size,
            fork,
        }
    }

    /// Whether `cnid` is transparently compressed.
    ///
    /// The index is the *only* thing that answers this. Deciding it a second
    /// way — by whether the attribute can be re-read — lets the two answers
    /// disagree, and the disagreement is silent data loss: a file the index
    /// calls compressed whose attribute the volume cannot produce would fall
    /// through to its data fork, which for a compressed file is empty, and be
    /// written out as an empty file. That reads as success.
    fn is_compressed(&self, cnid: u32) -> bool {
        self.decmpfs.contains_key(&cnid)
    }

    /// Read a file's contents by catalog node ID, whole, into memory.
    ///
    /// For a normal file this returns the data fork (concatenated extents,
    /// truncated to the logical size). For an HFS+/APFS **transparently
    /// compressed** file — one carrying a `com.apple.decmpfs` extended
    /// attribute — the data fork is empty and the real bytes are decoded from
    /// the xattr (inline) or the resource fork ([`decmpfs`]). Returns `None` if
    /// `cnid` is not a file, or if a recognised compressed file cannot be
    /// decoded (it never returns a misleading empty or raw data fork).
    ///
    /// Costs as much memory as the file is long, so it suits something known to
    /// be short — a symlink target, a small resource. Extraction goes through
    /// [`read_file_into`](Self::read_file_into) instead.
    #[must_use]
    pub fn read_file<V: VolumeSource + ?Sized>(&self, volume: &V, cnid: u32) -> Option<Vec<u8>> {
        // The data-fork size, which is 0 for a compressed file — so the reserve
        // is a hint, never a promise, and it is capped either way (see
        // `CAPACITY_CEILING`).
        let hint = self.by_cnid.get(&cnid).map_or(0, |&(st, _)| st.size);
        let mut out = Vec::with_capacity(usize::try_from(hint).unwrap_or(0).min(CAPACITY_CEILING));
        self.read_file_into(volume, cnid, &mut out).ok()?;
        Some(out)
    }

    /// Write a file's contents to `out` as they are produced.
    ///
    /// Same bytes as [`read_file`](Self::read_file) — the data fork, or the
    /// decoded body of a transparently compressed file — but the peak memory is
    /// one piece of the file rather than all of it, so extracting a four-gigabyte
    /// file costs megabytes.
    ///
    /// # The half-written body
    ///
    /// A failure can arrive **after** some bytes have already reached `out`:
    /// that is what streaming means, and it is the one thing a caller must plan
    /// for. Whatever `out` writes to has to be discarded on `Err` — a truncated
    /// file is indistinguishable from a whole one once it is on disk, and it is
    /// worse than no file at all, because it reads as success. A caller that
    /// cannot discard should use [`read_file`](Self::read_file) and pay the
    /// memory. (Blocks are all-or-nothing, so the cut always lands on a block
    /// boundary — which does not make the file any less truncated.)
    ///
    /// # Errors
    ///
    /// [`std::io::ErrorKind::InvalidData`] when `cnid` is not a file, or when a
    /// compressed file cannot be decoded — never a misleading empty or raw data
    /// fork. Any other kind came from `out`. That split is deliberate: it is how
    /// a caller tells a broken volume from a full disk.
    pub fn read_file_into<V: VolumeSource + ?Sized>(
        &self,
        volume: &V,
        cnid: u32,
        out: &mut dyn std::io::Write,
    ) -> std::io::Result<()> {
        let (data_fork, resource_fork) = self
            .forks_of(volume, cnid)
            .ok_or_else(|| unreadable(format!("no file record for cnid {cnid}")))?;
        if !self.is_compressed(cnid) {
            return self.cursor(volume, &data_fork).copy_to(out);
        }
        let xattr = self
            .decmpfs_xattr(volume, cnid)
            .ok_or_else(|| unreadable(format!("unreadable decmpfs attribute for cnid {cnid}")))?;
        let resource = self.cursor(volume, &resource_fork);
        let blocks = compressed_blocks(&xattr, &resource).map_err(unreadable)?;
        // One buffer, reused: a block is 64 KiB whatever the file weighs.
        let mut buf = Vec::new();
        for i in 0..blocks.count() {
            buf.clear();
            blocks.decode(i, &mut buf).map_err(unreadable)?;
            out.write_all(&buf)?;
        }
        Ok(())
    }

    /// Where a file's bytes lie in the volume, in file order.
    ///
    /// For a normal file these are the data fork's extents, and reading them end
    /// to end gives the file. For a **transparently compressed** file they are
    /// the resource fork's extents and every one is marked `compressed`, because
    /// what lies there is the payload, not the contents — a consumer that carved
    /// those bytes and called them the file would produce garbage, so the
    /// distinction is stated rather than left to be discovered.
    ///
    /// Empty when a compressed file keeps its payload inline in the attribute
    /// B-tree: those bytes are not in any fork, so there is no run to report.
    /// `None` when `cnid` is not a file.
    #[must_use]
    pub fn file_runs<V: VolumeSource + ?Sized>(
        &self,
        volume: &V,
        cnid: u32,
    ) -> Option<Vec<FileRun>> {
        let (data_fork, resource_fork) = self.forks_of(volume, cnid)?;
        let compressed = self.is_compressed(cnid);
        let fork = if compressed {
            &resource_fork
        } else {
            &data_fork
        };
        let mut runs = Vec::new();
        self.cursor(volume, fork)
            .for_each_run(0, fork.logical, |offset, len| {
                runs.push(FileRun {
                    offset,
                    len: len as u64,
                    compressed,
                });
                Some(())
            })?;
        Some(runs)
    }

    /// Read `buf.len()` bytes of a file starting at byte `off`, returning how
    /// many were read (`0` at or past the end of the file).
    ///
    /// Touches only what the range needs: the extents it falls in for a normal
    /// file, the compressed blocks it falls in for a transparently compressed
    /// one. Reading a whole file through repeated calls therefore costs about
    /// what reading it once costs, instead of once per call.
    ///
    /// `None` when `cnid` is not a file, or when the volume or the decoder could
    /// not produce those bytes.
    #[must_use]
    pub fn read_range<V: VolumeSource + ?Sized>(
        &self,
        volume: &V,
        cnid: u32,
        off: u64,
        buf: &mut [u8],
    ) -> Option<usize> {
        let (data_fork, resource_fork) = self.forks_of(volume, cnid)?;
        if !self.is_compressed(cnid) {
            return self.cursor(volume, &data_fork).copy_into(off, buf);
        }
        let xattr = self.decmpfs_xattr(volume, cnid)?;
        let resource = self.cursor(volume, &resource_fork);
        let blocks = compressed_blocks(&xattr, &resource).ok()?;
        let size = blocks.uncompressed_size();
        if off >= size {
            return Some(0);
        }
        let want = usize::try_from((buf.len() as u64).min(size - off)).ok()?;
        let mut done = 0usize;
        let mut block = blocks.index_at(off);
        let mut decoded = Vec::new();
        while done < want && block < blocks.count() {
            let range = blocks.range_of(block);
            decoded.clear();
            blocks.decode(block, &mut decoded).ok()?;
            let within = usize::try_from(off.checked_add(done as u64)? - range.start).ok()?;
            let take = decoded.len().checked_sub(within)?.min(want - done);
            if take == 0 {
                break;
            }
            buf.get_mut(done..done + take)?
                .copy_from_slice(decoded.get(within..within + take)?);
            done += take;
            block += 1;
        }
        Some(done)
    }

    /// The value of the `com.apple.decmpfs` attribute of `cnid`.
    ///
    /// Only meaningful for a file [`is_compressed`](Self::is_compressed) says
    /// carries one; `None` then means the volume could not hand back bytes it
    /// had already been read once, which is a failure and never a plain file.
    ///
    /// One read of exactly the value: `open` located it while walking the
    /// attribute tree, so nothing here has to find it again.
    fn decmpfs_xattr<V: VolumeSource + ?Sized>(&self, volume: &V, cnid: u32) -> Option<Vec<u8>> {
        let &at = self.decmpfs.get(&cnid)?;
        Some(volume.read_at(at.off, at.len)?.into_owned())
    }
}

/// List the root directory of an HFS+ volume.  See [`list_dir`].
///
/// Convenience for a single lookup: it builds a whole [`Catalog`] and throws it
/// away. Anything asking more than one question of the same volume should build
/// the [`Catalog`] once instead.
#[must_use]
pub fn list_root(volume: &[u8]) -> Option<Vec<HfsEntry>> {
    list_dir(volume, ROOT_FOLDER_CNID)
}

/// List the immediate children of the folder `parent_cnid` by walking the HFS+
/// catalog B-tree.
///
/// `volume` must contain the whole HFS+ volume from its first byte (header at
/// offset 1024).  Entries include HFS+ private metadata directories (real, not
/// hidden); thread records are skipped.  Returns `None` if this is not an HFS+
/// volume or the catalog cannot be located.  Assumes the catalog fits in its
/// first extent (true for typical optical/hybrid volumes).
///
/// Convenience for a single lookup — see [`list_root`].
#[must_use]
pub fn list_dir(volume: &[u8], parent_cnid: u32) -> Option<Vec<HfsEntry>> {
    Some(Catalog::open(volume)?.list_dir(parent_cnid))
}

/// Read a file's data-fork contents by catalog node ID.
///
/// Returns the file's bytes (concatenated from its data-fork extents, truncated
/// to the logical size), or `None` if `cnid` is not a file in this volume.
/// Read a file's contents by catalog node ID.
///
/// For a normal file this returns the data fork (concatenated extents, truncated
/// to the logical size). For an HFS+/APFS **transparently-compressed** file —
/// one carrying a `com.apple.decmpfs` extended attribute — the data fork is
/// empty and the real bytes are decoded from the xattr (inline) or the resource
/// fork ([`decmpfs`]). Returns `None` if `cnid` is not a file, or if a
/// recognised compressed file cannot be decoded (it never returns a misleading
/// empty or raw data fork in that case).
///
/// Convenience for a single lookup — see [`list_root`].
#[must_use]
pub fn read_file(volume: &[u8], cnid: u32) -> Option<Vec<u8>> {
    Catalog::open(volume)?.read_file(volume, cnid)
}

/// Per-CNID metadata for one catalog entry: kind, data-fork size, and the three
/// HFS+ MAC timestamps. Timestamps are raw HFS+ values (`u32` seconds since the
/// HFS+ epoch, 1904-01-01 UTC) — a consumer converts them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HfsStat {
    /// Catalog node ID this stat describes.
    pub cnid: u32,
    /// True for a folder, false for a file.
    pub is_dir: bool,
    /// Data-fork logical size in bytes (0 for a folder).
    pub size: u64,
    /// Creation time (HFS+ epoch seconds).
    pub created: u32,
    /// Content-modification time (HFS+ epoch seconds).
    pub modified: u32,
    /// Access time (HFS+ epoch seconds).
    pub accessed: u32,
    /// `HFSPlusBSDInfo.fileMode` (raw BSD mode bits, e.g. `S_IFLNK` for a
    /// symlink, `S_IFDIR | 0700` for a folder). `0` only when the record is too
    /// short to carry one — both `HFSPlusCatalogFile` and
    /// `HFSPlusCatalogFolder` place `permissions` at the same offset (TN1150).
    pub mode: u16,
}

/// Look up the [`HfsStat`] of a catalog entry by CNID, walking the catalog B-tree
/// to its file/folder record. Returns the entry's kind, data-fork logical size
/// (0 for a folder), and its three HFS+ MAC timestamps (raw, unconverted).
///
/// `volume` must contain the whole HFS+ volume from its first byte (header at
/// offset 1024). Returns `None` if this is not an HFS+ volume or no file/folder
/// record with `cnid` exists (thread records carry no times and are skipped).
///
/// Convenience for a single lookup — see [`list_root`].
#[must_use]
pub fn stat(volume: &[u8], cnid: u32) -> Option<HfsStat> {
    Catalog::open(volume)?.stat(cnid)
}

/// Parse `rec` into its [`HfsStat`] if it is a file or folder record.
///
/// Both HFSPlusCatalogFile and HFSPlusCatalogFolder share the same prefix
/// (TN1150), relative to the record body: ID@+8, createDate@+12,
/// contentModDate@+16, attributeModDate@+20, accessDate@+24, backupDate@+28,
/// `HFSPlusBSDInfo permissions`@+32. The file additionally carries its data-fork
/// `HFSPlusForkData` at +88, whose logicalSize is the first 8 bytes.
///
/// The three date offsets were once one field too high, so `modified` returned
/// `attributeModDate` — the moment the volume was built, not the moment the file
/// was last written. Nothing failed loudly: every extracted file simply carried
/// a plausible wrong date. Verified against `hfsplus_attrs.hfs`, where the two
/// differ by fifteen minutes; see the test below.
fn record_stat(rec: &[u8]) -> Option<HfsStat> {
    if rec.len() < 8 {
        return None;
    }
    let key_len = be16(&rec[0..2]) as usize;
    let data = 2 + key_len;
    // Need through backupDate@+32 at minimum for either record kind; `mode`
    // (+44) and the fork data (+96) are bounds-checked separately below,
    // because a record may legitimately stop short of them.
    if data + 32 > rec.len() {
        return None;
    }
    let is_dir = match i16::from_be_bytes([rec[data], rec[data + 1]]) {
        RECORD_FOLDER => true,
        RECORD_FILE => false,
        _ => return None, // thread records and anything else carry no times
    };
    let cnid = be32(&rec[data + 8..data + 12]);
    let created = be32(&rec[data + 12..data + 16]);
    let modified = be32(&rec[data + 16..data + 20]);
    let accessed = be32(&rec[data + 24..data + 28]);
    // A file record carries its data-fork logicalSize at +88 (8 bytes BE); a
    // folder has no fork, so its size is 0.
    let size = if is_dir {
        0
    } else if data + 96 <= rec.len() {
        u64::from_be_bytes(rec[data + 88..data + 96].try_into().ok()?)
    } else {
        0
    };
    // HFSPlusBSDInfo.fileMode: u16 BE at data+42 (permissions@+32 precedes it
    // by 10 bytes — ownerID(4)@+32, groupID(4)@+36, adminFlags(1)@+40,
    // ownerFlags(1)@+41, fileMode(2)@+42, TN1150). Folders carry the same
    // structure at the same offset and are read the same way: a folder whose
    // owner closed it (0700) is indistinguishable from a public one (0755)
    // without it.
    let mode = if data + 44 <= rec.len() {
        be16(&rec[data + 42..data + 44])
    } else {
        0
    };
    Some(HfsStat {
        cnid,
        is_dir,
        size,
        created,
        modified,
        accessed,
        mode,
    })
}

/// Parse a catalog record into `(parentID, entry)` for file/folder records.
fn record_entry(rec: &[u8]) -> Option<(u32, HfsEntry)> {
    if rec.len() < 8 {
        return None;
    }
    let key_len = be16(&rec[0..2]) as usize;
    let parent_id = be32(&rec[2..6]);
    let name_len = be16(&rec[6..8]) as usize;
    let name_end = 8 + name_len * 2;
    if name_end > rec.len() {
        return None;
    }
    let name = decode_utf16(&rec[8..name_end]);
    let data = 2 + key_len;
    if data + 12 > rec.len() {
        return None;
    }
    let is_dir = match i16::from_be_bytes([rec[data], rec[data + 1]]) {
        RECORD_FOLDER => true,
        RECORD_FILE => false,
        _ => return None, // thread records and anything else
    };
    // folderID / fileID at offset 8 of the folder/file record.
    let cnid = be32(&rec[data + 8..data + 12]);
    Some((parent_id, HfsEntry { name, is_dir, cnid }))
}

/// A file fork: logical size plus its (start_block, block_count) extents.
struct Fork {
    logical: u64,
    extents: Vec<(u32, u32)>,
}

/// `com.apple.decmpfs` extended-attribute name.
const DECMPFS_XATTR_NAME: &str = "com.apple.decmpfs";
/// `kHFSPlusAttrInlineData` — the attribute record type whose value is stored
/// inline (the only form the small decmpfs header ever uses).
const ATTR_INLINE_DATA: u32 = 0x10;

/// If `rec` is a file record, return its `(data_fork, resource_fork)`. The file
/// record holds the data fork's `HFSPlusForkData` at +88 and the resource
/// fork's at +168 (TN1150).
///
/// The record-type check stays — a folder record must not pass for a file — but
/// there is no CNID to match against: the caller reached this record *through*
/// its CNID.
fn file_forks(rec: &[u8]) -> Option<(Fork, Fork)> {
    if rec.len() < 8 {
        return None;
    }
    let key_len = be16(&rec[0..2]) as usize;
    let data = 2 + key_len;
    if data + 168 > rec.len() {
        return None;
    }
    if i16::from_be_bytes([rec[data], rec[data + 1]]) != RECORD_FILE {
        return None;
    }
    let data_fork = parse_fork(&rec[data + 88..])?;
    // The resource fork follows the 80-byte data fork. A record truncated before
    // it means no resource fork (an empty one is harmless for non-compressed files).
    let resource_fork = if data + 248 <= rec.len() {
        parse_fork(&rec[data + 168..])?
    } else {
        Fork {
            logical: 0,
            extents: Vec::new(),
        }
    };
    Some((data_fork, resource_fork))
}

/// How many bytes of a catalog record a reader can consume: the key, then the
/// record body out to the end of the resource fork's `HFSPlusForkData` at +248.
/// Clamped to what the record actually has — a record may legitimately stop
/// short of its resource fork, and a folder record has no fork at all.
fn catalog_record_len(rec: &[u8]) -> usize {
    let key_len = if rec.len() >= 2 {
        be16(&rec[0..2]) as usize
    } else {
        return rec.len();
    };
    (2 + key_len).saturating_add(248).min(rec.len())
}

/// Parse an 80-byte `HFSPlusForkData`: logical size + up to 8 extents.
fn parse_fork(fork: &[u8]) -> Option<Fork> {
    if fork.len() < 80 {
        return None;
    }
    let logical = u64::from_be_bytes(fork[0..8].try_into().ok()?);
    let mut extents = Vec::new();
    for i in 0..8 {
        let e = 16 + i * 8;
        let start = be32(&fork[e..e + 4]);
        let count = be32(&fork[e + 4..e + 8]);
        if count != 0 {
            extents.push((start, count));
        }
    }
    Some(Fork { logical, extents })
}

/// One run of a file's bytes, as they lie in the volume.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileRun {
    /// Byte offset from the start of the volume.
    pub offset: u64,
    /// Length of the run in bytes.
    pub len: u64,
    /// True when these bytes are the *compressed payload* of a transparently
    /// compressed file rather than its contents. Reading them gives the stored
    /// form, which has to be decoded before it is the file.
    pub compressed: bool,
}

/// One fork's bytes, addressed from the fork's own start.
///
/// A fork is a list of extents — runs of allocation blocks — so "byte `n` of
/// this file" is a walk over that list rather than a slice index. Every access
/// to a body goes through here, which is what lets the same code answer "pour
/// the whole file out" and "give me these 512 bytes" without either one holding
/// the file.
struct ForkCursor<'a, V: VolumeSource + ?Sized> {
    volume: &'a V,
    block_size: usize,
    fork: &'a Fork,
}

impl<V: VolumeSource + ?Sized> ForkCursor<'_, V> {
    /// Call `f(volume_offset, len)` for each volume byte run holding
    /// `off .. off + len` of the fork, in fork order, and return how many bytes
    /// the runs came to.
    ///
    /// Short of `len` in two honest cases: the fork ends, or the volume does.
    /// The second means a volume truncated below what its own catalog claims;
    /// the walk stops there rather than carrying on with the next extent, since
    /// splicing later extents onto a hole would build a file that looks whole
    /// and is not.
    fn for_each_run(
        &self,
        off: u64,
        len: u64,
        mut f: impl FnMut(u64, usize) -> Option<()>,
    ) -> Option<u64> {
        let logical = self.fork.logical;
        if off >= logical {
            return Some(0);
        }
        let want = len.min(logical - off);
        let block = self.block_size as u64;
        let volume_len = self.volume.volume_len() as u64;
        // Two counters and no more: how much of the fork is still to be skipped
        // before the range begins, and how much of the range is still owed.
        let mut skip = off;
        let mut owed = want;
        for &(start, count) in &self.fork.extents {
            if owed == 0 {
                break;
            }
            let extent_len = u64::from(count).checked_mul(block)?;
            if skip >= extent_len {
                skip -= extent_len;
                continue;
            }
            let base = u64::from(start).checked_mul(block)?.checked_add(skip)?;
            let full = (extent_len - skip).min(owed);
            skip = 0;
            let take = full.min(volume_len.saturating_sub(base));
            if take == 0 {
                break;
            }
            f(base, usize::try_from(take).ok()?)?;
            owed -= take;
            if take < full {
                break; // the volume stops short of what the fork promised
            }
        }
        Some(want - owed)
    }

    /// Append `off .. off + len` of the fork to `out`, returning how many bytes
    /// arrived.
    fn append(&self, off: u64, len: usize, out: &mut Vec<u8>) -> Option<u64> {
        self.for_each_run(off, len as u64, |base, run| {
            // In pieces of `FORK_READ_CHUNK`, for the reason recorded there: a
            // run can be an entire multi-gigabyte extent when the caller asked
            // for the whole fork.
            let start = usize::try_from(base).ok()?;
            let mut pos = 0usize;
            while pos < run {
                let piece = (run - pos).min(FORK_READ_CHUNK);
                self.volume.read_into(start.checked_add(pos)?, piece, out)?;
                pos += piece;
            }
            Some(())
        })
    }

    /// Fill `buf` from fork offset `off`, returning how many bytes were written
    /// (short only at the end of the fork or of the volume).
    fn copy_into(&self, off: u64, buf: &mut [u8]) -> Option<usize> {
        let mut done = 0usize;
        self.for_each_run(off, buf.len() as u64, |base, run| {
            // `read_at` rather than `read_into`, unlike `append` above: the
            // destination is a caller's slice, and the trait only knows how to
            // append to a `Vec`. A source that lends its bytes (a mapped file)
            // pays nothing; a source that builds them pays one copy. No run can
            // outgrow `buf`, so nothing here is unbounded.
            let start = usize::try_from(base).ok()?;
            let got = self.volume.read_at(start, run)?;
            buf.get_mut(done..done.checked_add(run)?)?
                .copy_from_slice(&got);
            done += run;
            Some(())
        })?;
        Some(done)
    }

    /// Pour the whole fork into `out`, a bounded piece at a time.
    ///
    /// Peak memory is one piece, not one file — which is the entire reason this
    /// exists.
    fn copy_to(&self, out: &mut dyn std::io::Write) -> std::io::Result<()> {
        let logical = self.fork.logical;
        let mut buf = Vec::with_capacity(logical.min(FORK_READ_CHUNK as u64) as usize);
        let mut pos = 0u64;
        while pos < logical {
            buf.clear();
            let n = self
                .append(pos, FORK_READ_CHUNK, &mut buf)
                .ok_or_else(|| unreadable("volume source could not produce a file's bytes"))?;
            if n == 0 {
                break;
            }
            out.write_all(&buf)?;
            pos += n;
        }
        Ok(())
    }
}

impl<V: VolumeSource + ?Sized> decmpfs::ForkBytes for ForkCursor<'_, V> {
    fn read_into(
        &self,
        off: u64,
        len: usize,
        out: &mut Vec<u8>,
    ) -> std::result::Result<(), decmpfs::DecmpfsError> {
        let before = out.len();
        let got = self
            .append(off, len, out)
            .ok_or(decmpfs::DecmpfsError::OutOfBounds)?;
        if got != len as u64 {
            out.truncate(before);
            return Err(decmpfs::DecmpfsError::OutOfBounds);
        }
        Ok(())
    }
}

/// Locate the blocks of a transparently compressed file.
///
/// The resource fork arrives as a cursor, not as bytes: an even (resource-fork)
/// type stores a payload as large as the compressed file, and materialising it
/// to decode one 64 KiB block is exactly the memory this path exists to stop
/// spending. A fork of zero length is *no* fork, as it always was — a
/// resource-fork type then fails with `MissingResourceFork` rather than with a
/// bounds error further in.
fn compressed_blocks<'a, V: VolumeSource + ?Sized>(
    xattr: &'a [u8],
    resource: &'a ForkCursor<'a, V>,
) -> std::result::Result<decmpfs::Blocks<'a>, decmpfs::DecmpfsError> {
    let fork: Option<&'a dyn decmpfs::ForkBytes> = if resource.fork.logical > 0 {
        Some(resource)
    } else {
        None
    };
    decmpfs::Blocks::open(xattr, fork)
}

/// The volume said something a file cannot be built from.
///
/// Kept apart from a write failure by its kind: `InvalidData` is always ours,
/// so a consumer can tell "this archive is broken" from "the disk filled up"
/// without guessing.
fn unreadable(detail: impl std::fmt::Display) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::InvalidData, format!("hfs+: {detail}"))
}

/// If `rec` is an inline-data attribute record named `want_name`, return the
/// CNID it belongs to and the byte range of its value within `rec`.
///
/// `HFSPlusAttrKey`: keyLength(2) pad(2) fileID@4 startBlock@8 attrNameLen@12
/// attrName@14 (UTF-16 BE). `HFSPlusAttrData`: recordType@key_end reserved[2]
/// attrSize@+12 attrData@+16.
fn attr_inline_range(rec: &[u8], want_name: &str) -> Option<(u32, std::ops::Range<usize>)> {
    if rec.len() < 14 {
        return None;
    }
    let key_len = be16(&rec[0..2]) as usize;
    let cnid = be32(&rec[4..8]);
    let name_len = be16(&rec[12..14]) as usize;
    let name_end = 14usize.checked_add(name_len.checked_mul(2)?)?;
    if name_end > rec.len() {
        return None;
    }
    if !utf16_equals_ascii(&rec[14..name_end], want_name) {
        return None;
    }
    let body = 2 + key_len;
    if body + 16 > rec.len() {
        return None;
    }
    if be32(&rec[body..body + 4]) != ATTR_INLINE_DATA {
        return None;
    }
    let attr_size = be32(&rec[body + 12..body + 16]) as usize;
    let start = body.checked_add(16)?;
    let end = start.checked_add(attr_size)?;
    if end > rec.len() {
        return None;
    }
    Some((cnid, start..end))
}

/// True when a big-endian UTF-16 name equals an ASCII string.
///
/// Compares in place rather than decoding: this runs on **every** record of the
/// attributes B-tree, and a volume where most files are transparently
/// compressed has one such record per file. Building a `Vec<u16>` and a
/// `String` for each of them, to compare against a constant and throw both
/// away, is two allocations per file for nothing.
///
/// `want` must be ASCII — the one name asked for here is.
fn utf16_equals_ascii(bytes: &[u8], want: &str) -> bool {
    debug_assert!(want.is_ascii());
    bytes.len() == want.len() * 2
        && bytes
            .chunks_exact(2)
            .zip(want.as_bytes())
            .all(|(unit, &ascii)| unit == [0, ascii])
}

/// Decode a big-endian UTF-16 byte slice to a `String` (lossy).
pub(crate) fn decode_utf16(bytes: &[u8]) -> String {
    let units: Vec<u16> = bytes
        .chunks_exact(2)
        .map(|c| u16::from_be_bytes([c[0], c[1]]))
        .collect();
    String::from_utf16_lossy(&units)
}

pub(crate) fn be16(b: &[u8]) -> u16 {
    u16::from_be_bytes([b[0], b[1]])
}
pub(crate) fn be32(b: &[u8]) -> u32 {
    u32::from_be_bytes([b[0], b[1], b[2], b[3]])
}

/// A path-qualified entry produced by [`walk`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HfsPathEntry {
    /// `/`-joined path from the volume root (e.g. `"SUB/NESTED.TXT"`).
    pub path: String,
    /// True for a folder.
    pub is_dir: bool,
    /// Catalog node ID (CNID).
    pub cnid: u32,
}

/// Recursively list every file and folder in an HFS+ volume, depth-first from
/// the root, returning `/`-joined paths.
///
/// Returns `None` if this is not an HFS+ volume.  A visited-CNID set guards
/// against cycles in a corrupt catalog.
///
/// Convenience for a single lookup — see [`list_root`].
#[must_use]
pub fn walk(volume: &[u8]) -> Option<Vec<HfsPathEntry>> {
    Some(Catalog::open(volume)?.walk())
}
