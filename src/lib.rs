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
    if volume.len() < h + 52 {
        return None;
    }
    let hdr = &volume[h..];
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
pub(crate) fn locate_catalog(volume: &[u8]) -> Option<CatalogLoc> {
    locate_btree(volume, CATALOG_FORK_OFFSET)
}

/// Locate the attributes B-tree, or `None` when the volume has no attributes
/// file (its fork holds zero blocks — i.e. no extended attributes anywhere).
pub(crate) fn locate_attributes(volume: &[u8]) -> Option<CatalogLoc> {
    locate_btree(volume, ATTRIBUTES_FORK_OFFSET)
}

/// Locate a B-tree whose first-extent `HFSPlusForkData` sits at
/// `fork_offset_in_header` bytes into the volume header. The catalog and
/// attributes files share the identical fork-data + B-tree-header layout.
pub(crate) fn locate_btree(volume: &[u8], fork_offset_in_header: usize) -> Option<CatalogLoc> {
    let h = VOLUME_HEADER_OFFSET;
    let fork = h.checked_add(fork_offset_in_header)?;
    if volume.len() < fork + 20 {
        return None;
    }
    match be16(&volume[h..h + 2]) {
        SIG_HFS_PLUS | SIG_HFSX => {}
        _ => return None,
    }
    let block_size = be32(&volume[h + 40..h + 44]) as usize;
    if block_size == 0 {
        return None;
    }
    // HFSPlusForkData: logicalSize(8) clumpSize(4) totalBlocks(4) extents(...).
    // A zero totalBlocks means the file does not exist (no attributes B-tree).
    if be32(&volume[fork + 12..fork + 16]) == 0 {
        return None;
    }
    // First extent's startBlock is at fork+16.
    let start_block = be32(&volume[fork + 16..fork + 20]) as usize;
    let cat_base = start_block.checked_mul(block_size)?;
    // B-tree header record follows the 14-byte node descriptor of node 0.
    let hdr = cat_base.checked_add(14)?;
    if volume.len() < hdr + 20 {
        return None;
    }
    let first_leaf = be32(&volume[hdr + 10..hdr + 14]);
    let node_size = be16(&volume[hdr + 18..hdr + 20]) as usize;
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
pub(crate) fn for_each_record(volume: &[u8], loc: &CatalogLoc, mut f: impl FnMut(&[u8], usize)) {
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
        if volume.len() < node_off + loc.node_size {
            break;
        }
        let nd = &volume[node_off..node_off + loc.node_size];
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

/// Where one record lives in the volume: the absolute byte offset of its first
/// byte, and how many bytes remain from there to the end of its B-tree node
/// (which is the slice every `record_*` parser expects).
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
    /// when the volume has no attributes file at all.
    decmpfs: std::collections::HashMap<u32, RecLoc>,
}

impl Catalog {
    /// Read the whole catalog (and the attributes B-tree, when present) in one
    /// pass. Returns `None` if this is not an HFS+ volume or the catalog cannot
    /// be located.
    #[must_use]
    pub fn open(volume: &[u8]) -> Option<Self> {
        let loc = locate_catalog(volume)?;
        let mut children: std::collections::HashMap<u32, Vec<HfsEntry>> =
            std::collections::HashMap::new();
        let mut by_cnid = std::collections::HashMap::new();
        for_each_record(volume, &loc, |rec, off| {
            let at = RecLoc {
                off,
                len: rec.len(),
            };
            if let Some(stat) = record_stat(rec) {
                by_cnid.entry(stat.cnid).or_insert((stat, at));
            }
            if let Some((parent, entry)) = record_entry(rec) {
                children.entry(parent).or_default().push(entry);
            }
        });

        // The attributes B-tree is absent on a volume with no extended
        // attributes anywhere, which is not an error — it just means no file
        // here is transparently compressed.
        let mut decmpfs = std::collections::HashMap::new();
        if let Some(attr_loc) = locate_attributes(volume) {
            for_each_record(volume, &attr_loc, |rec, off| {
                if let Some(cnid) = attr_inline_cnid(rec, DECMPFS_XATTR_NAME) {
                    decmpfs.entry(cnid).or_insert(RecLoc {
                        off,
                        len: rec.len(),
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

    /// The record slice for `at`, or `None` if the volume is shorter than the
    /// index says — which can only happen on a truncated image.
    fn record<'a>(&self, volume: &'a [u8], at: RecLoc) -> Option<&'a [u8]> {
        volume.get(at.off..at.off.checked_add(at.len)?)
    }

    /// List the immediate children of `parent_cnid`, in catalog order.
    ///
    /// Entries include HFS+ private metadata directories (real, not hidden);
    /// thread records are skipped. An unknown or childless folder lists empty.
    #[must_use]
    pub fn list_dir(&self, parent_cnid: u32) -> Vec<HfsEntry> {
        self.children.get(&parent_cnid).cloned().unwrap_or_default()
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
            for e in self.list_dir(parent) {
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

    /// Read a file's contents by catalog node ID.
    ///
    /// For a normal file this returns the data fork (concatenated extents,
    /// truncated to the logical size). For an HFS+/APFS **transparently
    /// compressed** file — one carrying a `com.apple.decmpfs` extended
    /// attribute — the data fork is empty and the real bytes are decoded from
    /// the xattr (inline) or the resource fork ([`decmpfs`]). Returns `None` if
    /// `cnid` is not a file, or if a recognised compressed file cannot be
    /// decoded (it never returns a misleading empty or raw data fork).
    #[must_use]
    pub fn read_file(&self, volume: &[u8], cnid: u32) -> Option<Vec<u8>> {
        let &(_, at) = self.by_cnid.get(&cnid)?;
        let (data_fork, resource_fork) = file_forks(self.record(volume, at)?, cnid)?;

        if let Some(xattr) = self.decmpfs_xattr(volume, cnid) {
            let resource = if resource_fork.logical > 0 {
                fork_bytes(volume, self.block_size, &resource_fork)
            } else {
                None
            };
            // Fail loud: a decmpfs file we cannot decode returns None, never the
            // empty data fork — silent data loss is the bug this whole path fixes.
            return decmpfs::decompress(&xattr, resource.as_deref()).ok();
        }

        fork_bytes(volume, self.block_size, &data_fork)
    }

    /// The `com.apple.decmpfs` extended attribute of `cnid`, or `None` when the
    /// file carries none (i.e. it is not transparently compressed).
    fn decmpfs_xattr(&self, volume: &[u8], cnid: u32) -> Option<Vec<u8>> {
        let &at = self.decmpfs.get(&cnid)?;
        attr_inline_value(self.record(volume, at)?, cnid, DECMPFS_XATTR_NAME)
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

/// If `rec` is the file record for `cnid`, return its `(data_fork,
/// resource_fork)`. The file record holds the data fork's `HFSPlusForkData` at
/// +88 and the resource fork's at +168 (TN1150).
fn file_forks(rec: &[u8], cnid: u32) -> Option<(Fork, Fork)> {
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
    if be32(&rec[data + 8..data + 12]) != cnid {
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

/// Materialize a fork's bytes from `volume`, truncated to its logical size.
fn fork_bytes(volume: &[u8], block_size: usize, fork: &Fork) -> Option<Vec<u8>> {
    let logical = fork.logical as usize;
    let mut data = Vec::with_capacity(logical.min(1 << 20));
    for &(start, count) in &fork.extents {
        if data.len() >= logical {
            break;
        }
        let begin = (start as usize).checked_mul(block_size)?;
        let len = (count as usize).checked_mul(block_size)?;
        let end = begin.checked_add(len)?.min(volume.len());
        if begin >= volume.len() {
            break;
        }
        data.extend_from_slice(&volume[begin..end]);
    }
    data.truncate(logical);
    Some(data)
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
    if decode_utf16(&rec[14..name_end]) != want_name {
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

/// The CNID of an inline-data attribute record named `want_name`, for indexing.
fn attr_inline_cnid(rec: &[u8], want_name: &str) -> Option<u32> {
    attr_inline_range(rec, want_name).map(|(cnid, _)| cnid)
}

/// If `rec` is the inline-data attribute record for `(cnid, want_name)`, return
/// its value.
fn attr_inline_value(rec: &[u8], cnid: u32, want_name: &str) -> Option<Vec<u8>> {
    let (found, range) = attr_inline_range(rec, want_name)?;
    (found == cnid).then(|| rec[range].to_vec())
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
