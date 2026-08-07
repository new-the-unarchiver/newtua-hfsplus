//! Streaming and range access to a file body.
//!
//! `read_file` hands back the whole file in one `Vec`, which makes the peak
//! memory of an extraction equal to the largest file in the volume and makes a
//! `read_at`-style consumer re-read the whole file on every call. These are the
//! two accesses that replace it: [`Catalog::read_file_into`] pours a body into a
//! `Write` as it is produced, and [`Catalog::read_range`] answers for one range
//! without touching the rest.
//!
//! Both are checked against `read_file` on the same volumes, so a divergence in
//! *content* fails here as loudly as a divergence in cost.

use std::cell::Cell;
use std::io::Write;

use hfsplus_forensic::{self as hfs, Catalog, VolumeSource};

fn plain_volume() -> Vec<u8> {
    std::fs::read(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/data/hfs_plus_volume.bin"
    ))
    .unwrap()
}

fn decmpfs_volume() -> Vec<u8> {
    std::fs::read(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/data/decmpfs/hfs_decmpfs_volume.bin"
    ))
    .unwrap()
}

fn cnid_of(vol: &[u8], name: &str) -> u32 {
    hfs::list_root(vol)
        .expect("list root")
        .into_iter()
        .find(|e| e.name == name)
        .unwrap_or_else(|| panic!("{name} not found on volume"))
        .cnid
}

/// A volume source that keeps the tally of what was actually pulled out of the
/// volume. The cost of an access is not visible any other way: seconds on a
/// quarter-megabyte file are one timer tick, while "how many bytes did you have
/// to touch" is exact and the same on every machine.
struct Counting<'a> {
    inner: &'a [u8],
    bytes: Cell<usize>,
    longest: Cell<usize>,
}

impl<'a> Counting<'a> {
    fn new(inner: &'a [u8]) -> Self {
        Counting {
            inner,
            bytes: Cell::new(0),
            longest: Cell::new(0),
        }
    }

    fn note(&self, len: usize) {
        self.bytes.set(self.bytes.get() + len);
        self.longest.set(self.longest.get().max(len));
    }
}

impl VolumeSource for Counting<'_> {
    fn volume_len(&self) -> usize {
        self.inner.len()
    }

    fn read_at(&self, off: usize, len: usize) -> Option<std::borrow::Cow<'_, [u8]>> {
        let got = self.inner.read_at(off, len)?;
        self.note(got.len());
        Some(got)
    }
}

/// A sink that remembers how the body arrived: how many pieces, and the largest.
#[derive(Default)]
struct PieceWise {
    body: Vec<u8>,
    writes: usize,
    longest: usize,
}

impl Write for PieceWise {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.writes += 1;
        self.longest = self.longest.max(buf.len());
        self.body.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

// ── read_file_into: same bytes as read_file ─────────────────────────────────

#[test]
fn read_file_into_writes_the_same_bytes_as_read_file() {
    let vol = plain_volume();
    let cat = Catalog::open(&vol).expect("open catalog");
    let cnid = cnid_of(&vol, "HELLO.TXT");

    let mut got = Vec::new();
    cat.read_file_into(&vol, cnid, &mut got)
        .expect("stream HELLO.TXT");
    assert_eq!(got, cat.read_file(&vol, cnid).expect("read HELLO.TXT"));
    assert_eq!(got, b"hello hfs");
}

#[test]
fn read_file_into_decodes_decmpfs_like_read_file() {
    let vol = decmpfs_volume();
    let cat = Catalog::open(&vol).expect("open catalog");
    let cnid = cnid_of(&vol, "comp.bin");

    let mut got = Vec::new();
    cat.read_file_into(&vol, cnid, &mut got)
        .expect("stream comp.bin");
    assert_eq!(got, cat.read_file(&vol, cnid).expect("read comp.bin"));
    assert_eq!(got.len(), 8192 * 32);
}

#[test]
fn read_file_into_hands_a_compressed_body_over_in_pieces() {
    // The whole point: a body must reach the sink as it is decoded, not after.
    // comp.bin is 256 KiB in four independently compressed 64 KiB blocks, so a
    // streaming decoder writes at least twice and never the whole file at once.
    let vol = decmpfs_volume();
    let cat = Catalog::open(&vol).expect("open catalog");
    let cnid = cnid_of(&vol, "comp.bin");

    let mut sink = PieceWise::default();
    cat.read_file_into(&vol, cnid, &mut sink)
        .expect("stream comp.bin");

    assert_eq!(sink.body.len(), 8192 * 32);
    assert!(
        sink.writes > 1,
        "a 256 KiB compressed body arrived in {} write(s) — it was buffered whole",
        sink.writes
    );
    assert!(
        sink.longest < sink.body.len(),
        "the largest single write ({}) was the whole file",
        sink.longest
    );
}

#[test]
fn read_file_into_an_unknown_cnid_fails_without_writing() {
    let vol = plain_volume();
    let cat = Catalog::open(&vol).expect("open catalog");

    let mut got = Vec::new();
    assert!(cat.read_file_into(&vol, 999_999, &mut got).is_err());
    assert!(got.is_empty(), "nothing may be written for a missing file");
}

// ── read_range ──────────────────────────────────────────────────────────────

#[test]
fn read_range_of_a_plain_file_matches_the_whole_body() {
    let vol = plain_volume();
    let cat = Catalog::open(&vol).expect("open catalog");
    let cnid = cnid_of(&vol, "HELLO.TXT");
    let whole = cat.read_file(&vol, cnid).expect("read HELLO.TXT");

    for off in 0..whole.len() {
        for len in 1..=(whole.len() - off) {
            let mut buf = vec![0u8; len];
            let n = cat
                .read_range(&vol, cnid, off as u64, &mut buf)
                .expect("range read");
            assert_eq!(n, len, "short read at {off}+{len}");
            assert_eq!(&buf[..n], &whole[off..off + len], "at {off}+{len}");
        }
    }
}

#[test]
fn read_range_stops_at_the_end_of_the_file() {
    let vol = plain_volume();
    let cat = Catalog::open(&vol).expect("open catalog");
    let cnid = cnid_of(&vol, "HELLO.TXT");
    let len = cat.read_file(&vol, cnid).expect("read").len() as u64;

    let mut buf = [0u8; 64];
    let n = cat
        .read_range(&vol, cnid, len - 2, &mut buf)
        .expect("range read at the tail");
    assert_eq!(n, 2, "only the last two bytes exist");

    assert_eq!(
        cat.read_range(&vol, cnid, len, &mut buf),
        Some(0),
        "reading at the end of the file yields nothing, and is not an error"
    );
    assert_eq!(cat.read_range(&vol, cnid, len + 1000, &mut buf), Some(0));
}

#[test]
fn read_range_crosses_a_decmpfs_block_boundary() {
    // Blocks are 64 KiB and each is compressed on its own, so a range that
    // straddles a boundary is the one that catches an off-by-one in the block
    // arithmetic.
    let vol = decmpfs_volume();
    let cat = Catalog::open(&vol).expect("open catalog");
    let cnid = cnid_of(&vol, "comp.bin");
    let whole = cat.read_file(&vol, cnid).expect("read comp.bin");

    for boundary in [65_536u64, 131_072, 196_608] {
        let off = boundary - 100;
        let mut buf = [0u8; 200];
        let n = cat
            .read_range(&vol, cnid, off, &mut buf)
            .expect("range read across a block boundary");
        assert_eq!(n, 200);
        let off = off as usize;
        assert_eq!(&buf[..], &whole[off..off + 200], "across {boundary}");
    }

    // The very first and very last bytes, too.
    let mut head = [0u8; 16];
    assert_eq!(cat.read_range(&vol, cnid, 0, &mut head), Some(16));
    assert_eq!(&head[..], &whole[..16]);

    let mut tail = [0u8; 16];
    let off = whole.len() as u64 - 16;
    assert_eq!(cat.read_range(&vol, cnid, off, &mut tail), Some(16));
    assert_eq!(&tail[..], &whole[whole.len() - 16..]);
}

#[test]
fn read_range_of_an_unknown_cnid_is_none() {
    let vol = plain_volume();
    let cat = Catalog::open(&vol).expect("open catalog");
    let mut buf = [0u8; 16];
    assert_eq!(cat.read_range(&vol, 999_999, 0, &mut buf), None);
}

// ── the cost, which is the whole reason these exist ─────────────────────────

/// Read `cnid` through `read_range` in `chunk`-sized pieces, returning the
/// bytes and the tally of what that cost the volume.
fn piecewise_cost(vol: &[u8], cnid: u32, chunk: usize) -> (Vec<u8>, usize) {
    let counting = Counting::new(vol);
    let cat = Catalog::open(&counting).expect("open catalog");
    counting.bytes.set(0); // the catalog is built once; measure the reads only
    let mut out = Vec::new();
    let mut buf = vec![0u8; chunk];
    loop {
        let n = cat
            .read_range(&counting, cnid, out.len() as u64, &mut buf)
            .expect("range read");
        if n == 0 {
            break;
        }
        out.extend_from_slice(&buf[..n]);
    }
    (out, counting.bytes.get())
}

/// Read `cnid` whole, returning the bytes and the same tally.
fn whole_cost(vol: &[u8], cnid: u32) -> (Vec<u8>, usize) {
    let counting = Counting::new(vol);
    let cat = Catalog::open(&counting).expect("open catalog");
    counting.bytes.set(0);
    let mut out = Vec::new();
    cat.read_file_into(&counting, cnid, &mut out)
        .expect("stream file");
    (out, counting.bytes.get())
}

/// What reading in pieces is allowed to cost over reading whole: each call
/// starts by looking the file's record up again, and that is a few hundred
/// bytes, not a share of the file. Half again over the one-pass cost leaves
/// room for it while staying far below the N× a per-call re-read costs.
fn assert_costs_about_one_pass(piece_bytes: usize, whole_bytes: usize, what: &str) {
    assert!(
        piece_bytes * 2 <= whole_bytes * 3,
        "{what}: reading in pieces touched {piece_bytes} bytes of volume \
         against {whole_bytes} for one pass — the file is being re-read per call"
    );
}

#[test]
fn reading_a_plain_file_in_pieces_costs_what_reading_it_once_costs() {
    // This is the quadratic a `read_at` consumer used to pay: every call
    // rebuilt the whole file and threw all but one buffer away, so N buffers
    // cost N × the file. Four pieces must cost about one file, not four.
    // `plain.bin` is a quarter of a megabyte, large enough that the per-call
    // record lookup cannot be mistaken for the body.
    let vol = decmpfs_volume();
    let cnid = cnid_of(&vol, "plain.bin");
    let (whole, whole_bytes) = whole_cost(&vol, cnid);
    let (pieces, piece_bytes) = piecewise_cost(&vol, cnid, 65_536);

    assert_eq!(pieces, whole, "the pieces must join into the same file");
    assert_eq!(whole.len(), 8192 * 32);
    assert_costs_about_one_pass(piece_bytes, whole_bytes, "plain.bin in four pieces");
}

#[test]
fn reading_a_compressed_file_in_pieces_costs_what_reading_it_once_costs() {
    let vol = decmpfs_volume();
    let cnid = cnid_of(&vol, "comp.bin");
    let (whole, whole_bytes) = whole_cost(&vol, cnid);
    let (pieces, piece_bytes) = piecewise_cost(&vol, cnid, 65_536);

    assert_eq!(pieces, whole, "the pieces must join into the same file");
    assert_costs_about_one_pass(piece_bytes, whole_bytes, "comp.bin in four pieces");
}

#[test]
fn one_range_read_does_not_touch_the_whole_compressed_file() {
    // A hundred bytes out of the last block must not pull the first three
    // through the decoder.
    let vol = decmpfs_volume();
    let cnid = cnid_of(&vol, "comp.bin");
    let (_, whole_bytes) = whole_cost(&vol, cnid);

    let counting = Counting::new(&vol);
    let cat = Catalog::open(&counting).expect("open catalog");
    counting.bytes.set(0);
    let mut buf = [0u8; 100];
    assert_eq!(
        cat.read_range(&counting, cnid, 200_000, &mut buf),
        Some(100)
    );
    assert!(
        counting.bytes.get() * 2 <= whole_bytes,
        "one 100-byte read touched {} bytes against {whole_bytes} for the \
         whole file — the whole body is being decoded for it",
        counting.bytes.get()
    );
}

// ── where a file's bytes lie ────────────────────────────────────────────────

#[test]
fn file_runs_point_at_the_bytes_of_a_plain_file() {
    let vol = decmpfs_volume();
    let cat = Catalog::open(&vol).expect("open catalog");
    let cnid = cnid_of(&vol, "plain.bin");
    let whole = cat.read_file(&vol, cnid).expect("read plain.bin");

    let runs = cat.file_runs(&vol, cnid).expect("runs of plain.bin");
    assert!(
        !runs.is_empty(),
        "a quarter-megabyte file occupies the volume"
    );
    let mut joined = Vec::new();
    for r in &runs {
        assert!(!r.compressed, "a plain file's bytes are its contents");
        let start = usize::try_from(r.offset).unwrap();
        let end = start + usize::try_from(r.len).unwrap();
        joined.extend_from_slice(&vol[start..end]);
    }
    assert_eq!(joined, whole, "the runs must join into the file itself");
}

#[test]
fn file_runs_of_a_compressed_file_point_at_its_payload() {
    let vol = decmpfs_volume();
    let cat = Catalog::open(&vol).expect("open catalog");
    let cnid = cnid_of(&vol, "comp.bin");

    let runs = cat.file_runs(&vol, cnid).expect("runs of comp.bin");
    assert!(!runs.is_empty());
    assert!(
        runs.iter().all(|r| r.compressed),
        "these bytes are the compressed payload, not the file's contents, and \
         saying otherwise would have a carver produce garbage"
    );
    let total: u64 = runs.iter().map(|r| r.len).sum();
    assert!(
        total < 8192 * 32,
        "the payload ({total}) cannot be as long as what it decodes to"
    );
}

#[test]
fn a_directory_occupies_no_runs() {
    let vol = plain_volume();
    let cat = Catalog::open(&vol).expect("open catalog");
    let subdir = hfs::list_root(&vol)
        .expect("list root")
        .into_iter()
        .find(|e| e.name == "SUBDIR")
        .expect("SUBDIR");
    assert_eq!(cat.file_runs(&vol, subdir.cnid), None);
    assert_eq!(cat.file_runs(&vol, 999_999), None);
}

/// A source must never be asked for an unbounded piece of volume in one go: a
/// source that has to *build* the bytes it returns would then hold a whole
/// extent in memory on top of the file being written out.
#[test]
fn a_body_is_pulled_from_the_volume_in_bounded_pieces() {
    let vol = plain_volume();
    let cnid = cnid_of(&vol, "READ.ME");
    let counting = Counting::new(&vol);
    let cat = Catalog::open(&counting).expect("open catalog");
    counting.longest.set(0);
    let mut out = Vec::new();
    cat.read_file_into(&counting, cnid, &mut out)
        .expect("stream file");
    assert!(
        counting.longest.get() <= 1 << 20,
        "one read asked the volume for {} bytes at once",
        counting.longest.get()
    );
}
