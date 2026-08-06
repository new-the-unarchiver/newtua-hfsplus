// HFS+ reader tests, validated against REAL `hdiutil`-created volumes:
//   tests/data/hfs_plus_header.bin  — first 2 KiB of an HFS+ volume (header)
//   tests/data/hfs_plus_volume.bin  — a small layout-NONE HFS+ volume with
//                                     HELLO.TXT, READ.ME, and a SUBDIR folder.

use hfsplus_forensic::{self as hfs, HfsKind};

fn header() -> Vec<u8> {
    std::fs::read(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/data/hfs_plus_header.bin"
    ))
    .unwrap()
}

fn volume() -> Vec<u8> {
    std::fs::read(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/data/hfs_plus_volume.bin"
    ))
    .unwrap()
}

#[test]
fn parses_real_volume_header() {
    let vol = hfs::parse(&header()).expect("parse real HFS+ header");
    assert_eq!(vol.kind, HfsKind::HfsPlus);
    assert_eq!(vol.version, 4);
    assert_eq!(vol.block_size, 4096);
    assert_eq!(vol.total_blocks, 512);
    assert_eq!(vol.volume_size(), 2 * 1024 * 1024);
}

#[test]
fn non_hfs_buffer_is_none() {
    assert!(hfs::parse(&[0u8; 2048]).is_none());
    assert!(hfs::parse(&[0u8; 100]).is_none());
}

#[test]
fn lists_real_root_directory() {
    let entries = hfs::list_root(&volume()).expect("list HFS+ root");
    let names: Vec<&str> = entries.iter().map(|e| e.name.as_str()).collect();
    assert!(names.contains(&"HELLO.TXT"), "entries: {names:?}");
    assert!(names.contains(&"READ.ME"), "entries: {names:?}");
    assert!(names.contains(&"SUBDIR"), "entries: {names:?}");
    assert!(
        !entries
            .iter()
            .find(|e| e.name == "HELLO.TXT")
            .unwrap()
            .is_dir
    );
    assert!(entries.iter().find(|e| e.name == "SUBDIR").unwrap().is_dir);
}

#[test]
fn list_root_none_for_non_hfs() {
    assert!(hfs::list_root(&[0u8; 4096]).is_none());
}

#[test]
fn reads_real_file_contents() {
    let vol = volume();
    let hello = hfs::list_root(&vol)
        .unwrap()
        .into_iter()
        .find(|e| e.name == "HELLO.TXT")
        .unwrap();
    assert_eq!(hfs::read_file(&vol, hello.cnid).unwrap(), b"hello hfs");
}

#[test]
fn list_dir_of_empty_subdir_is_empty() {
    let vol = volume();
    let sub = hfs::list_root(&vol)
        .unwrap()
        .into_iter()
        .find(|e| e.name == "SUBDIR")
        .unwrap();
    assert!(hfs::list_dir(&vol, sub.cnid).unwrap().is_empty());
}

#[test]
fn read_file_unknown_cnid_is_none() {
    assert!(hfs::read_file(&volume(), 999_999).is_none());
}

#[test]
fn stat_returns_size_kind_and_times() {
    let vol = volume();
    // HELLO.TXT (CNID 18) is a 9-byte file.
    let s = hfs::stat(&vol, 18).expect("stat HELLO.TXT");
    assert_eq!(s.cnid, 18);
    assert!(!s.is_dir);
    assert_eq!(s.size, 9);
    // A real hdiutil volume stamps non-zero MAC times.
    assert!(s.created != 0 && s.modified != 0);
    // SUBDIR (CNID 19) is a folder with no data fork.
    let d = hfs::stat(&vol, 19).expect("stat SUBDIR");
    assert!(d.is_dir);
    assert_eq!(d.size, 0);
    // An unknown CNID has no record.
    assert!(hfs::stat(&vol, 999_999).is_none());
}

#[test]
fn stat_reports_folder_permissions() {
    // HFSPlusCatalogFolder carries `HFSPlusBSDInfo permissions` at the same
    // offset as the file record (TN1150). This reader used to return 0 for
    // folders, which made a folder its owner had closed (0700) look exactly
    // like a public one (0755) to anyone extracting the volume.
    let d = hfs::stat(&volume(), 19).expect("stat SUBDIR");
    assert!(d.is_dir);
    assert_eq!(d.mode & 0o7777, 0o755, "mode was 0o{:06o}", d.mode);
    assert_eq!(d.mode & 0o170000, 0o040000, "S_IFDIR expected");
}

/// Offset of the catalog record body for `cnid`, found the same way the reader
/// finds it: a file (2) or folder (1) record type whose ID field at +8 matches.
fn record_body_offset(vol: &[u8], cnid: u32) -> usize {
    (0..vol.len() - 96)
        .find(|&i| {
            matches!(i16::from_be_bytes([vol[i], vol[i + 1]]), 1 | 2)
                && u32::from_be_bytes(vol[i + 8..i + 12].try_into().unwrap()) == cnid
                // Reject coincidences: a real record has a plausible createDate
                // (non-zero, and before ~2033 in HFS+ epoch seconds).
                && (1..4_100_000_000)
                    .contains(&u32::from_be_bytes(vol[i + 12..i + 16].try_into().unwrap()))
        })
        .expect("catalog record for cnid")
}

#[test]
fn stat_reads_the_dates_from_their_own_fields() {
    // The three dates sit at createDate@+12, contentModDate@+16 and
    // accessDate@+24, with attributeModDate@+20 between the last two. Reading
    // one field too high made `modified` report attributeModDate — the moment
    // the volume was built rather than the moment the file was written. On a
    // freshly made volume every stamp is equal, so no assertion about their
    // values can catch that; each field is therefore poisoned in turn and the
    // reader asked which one moved.
    let base = volume();
    let at = record_body_offset(&base, 18);

    let poison = |field_offset: usize, value: u32| -> hfs::HfsStat {
        let mut vol = base.clone();
        vol[at + field_offset..at + field_offset + 4].copy_from_slice(&value.to_be_bytes());
        hfs::stat(&vol, 18).expect("stat HELLO.TXT")
    };

    let clean = hfs::stat(&base, 18).expect("stat HELLO.TXT");

    // attributeModDate is not a date this reader reports at all.
    let s = poison(20, 0x1111_1111);
    assert_eq!(s.created, clean.created);
    assert_eq!(s.modified, clean.modified);
    assert_eq!(s.accessed, clean.accessed);

    // contentModDate is what `modified` means, and nothing else moves with it.
    let s = poison(16, 0x2222_2222);
    assert_eq!(s.modified, 0x2222_2222);
    assert_eq!(s.created, clean.created);
    assert_eq!(s.accessed, clean.accessed);

    let s = poison(12, 0x3333_3333);
    assert_eq!(s.created, 0x3333_3333);
    assert_eq!(s.modified, clean.modified);

    let s = poison(24, 0x4444_4444);
    assert_eq!(s.accessed, 0x4444_4444);
    assert_eq!(s.modified, clean.modified);
}

#[test]
fn catalog_answers_every_question_from_one_read() {
    // `Catalog` is the whole point of the reader: the B-tree is read once and
    // every later question is answered from that one pass. The convenience
    // free functions each build one and throw it away, so testing only through
    // them would leave the reusable object itself unexercised — and it is the
    // object every real caller holds.
    let vol = nested();
    let cat = hfs::Catalog::open(&vol).expect("open catalog");

    // Same answers as the one-shot helpers, from a single index.
    assert_eq!(cat.list_root(), hfs::list_root(&vol).unwrap());
    assert_eq!(cat.walk(), hfs::walk(&vol).unwrap());

    let sub = cat
        .list_root()
        .into_iter()
        .find(|e| e.name == "SUB")
        .expect("SUB in root");
    assert!(sub.is_dir);
    assert_eq!(cat.list_dir(sub.cnid).len(), 1);

    let nested_file = cat
        .walk()
        .into_iter()
        .find(|e| e.path == "SUB/NESTED.TXT")
        .expect("nested file");
    assert_eq!(
        cat.read_file(&vol, nested_file.cnid).unwrap(),
        b"nested data"
    );
    assert_eq!(cat.stat(nested_file.cnid).unwrap().size, 11);

    // A CNID no record carries, and a folder with no children, both answer
    // without pretending: no entry, no empty-looking file.
    assert!(cat.stat(999_999).is_none());
    assert!(cat.read_file(&vol, 999_999).is_none());
    assert!(cat.list_dir(999_999).is_empty());
}

#[test]
fn catalog_of_a_non_hfs_buffer_is_none() {
    assert!(hfs::Catalog::open(&[0u8; 4096][..]).is_none());
}

fn nested() -> Vec<u8> {
    std::fs::read(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/data/hfs_plus_nested.bin"
    ))
    .unwrap()
}

#[test]
fn walk_lists_nested_paths() {
    let vol = nested();
    let entries = hfs::walk(&vol).expect("walk HFS+ volume");
    let paths: Vec<&str> = entries.iter().map(|e| e.path.as_str()).collect();
    assert!(paths.contains(&"TOP.TXT"), "paths: {paths:?}");
    assert!(paths.contains(&"SUB"), "paths: {paths:?}");
    assert!(paths.contains(&"SUB/NESTED.TXT"), "paths: {paths:?}");
    let nested_file = entries.iter().find(|e| e.path == "SUB/NESTED.TXT").unwrap();
    assert!(!nested_file.is_dir);
    assert_eq!(
        hfs::read_file(&vol, nested_file.cnid).unwrap(),
        b"nested data"
    );
}
