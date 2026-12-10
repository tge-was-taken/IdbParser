//! Edits, save, errors and memory use. Skips when IDBPARSER_SAMPLES is unset.
use std::env;
use std::fs;
use std::path::PathBuf;

use idbparser::{Database, ErrorKind, SeekMode, Til, WriteOptions};

fn find_sample(name: &str) -> Option<PathBuf> {
    let path = PathBuf::from(env::var_os("IDBPARSER_SAMPLES")?).join(name);
    if path.exists() {
        Some(path)
    } else {
        eprintln!("skipped: {} not found", path.display());
        None
    }
}

fn create_temp_dir(name: &str) -> PathBuf {
    let dir = env::temp_dir().join(format!("idbparser-rust-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn version() {
    assert!(!idbparser::get_version().is_empty());
}

#[test]
fn open_errors() {
    let error = Database::open("/nonexistent/missing.i64").unwrap_err();
    assert_eq!(error.kind(), ErrorKind::Io);
    assert!(!error.message().is_empty());
    let error = Database::open("bad\0path").unwrap_err();
    assert_eq!(error.kind(), ErrorKind::Argument);
    assert!(Til::open("/nonexistent/missing.til").is_err());
}

#[test]
fn add_decls_round_trip() {
    let Some(sample) = find_sample("ctdata.o.i64") else { return };
    let dir = create_temp_dir("decls");
    let path = dir.join("decls.i64");

    let mut db = Database::open(&sample).unwrap();
    let ordinals = db.add_decls("struct rs_point { int x; int y; };\ntypedef struct rs_point *rs_ppoint;").unwrap();
    assert_eq!(ordinals.len(), 2);
    assert_eq!(db.parse_decl("enum rs_e { RS_A = 1 };").unwrap().name, "rs_e");
    let error = db.parse_decl("struct { int a } x;").unwrap_err();
    assert_eq!(error.kind(), ErrorKind::Format);
    db.write(&path, &WriteOptions::default()).unwrap();
    drop(db);

    let db = Database::open(&path).unwrap();
    assert_eq!(db.find_type("rs_point").unwrap(), Some(ordinals[0]));
    assert_eq!(db.print_type(ordinals[0]).unwrap().as_deref(), Some("struct {int x;int y;} rs_point;"));
    assert_eq!(db.print_type(ordinals[1]).unwrap().as_deref(), Some("struct rs_point *rs_ppoint;"));
    drop(db);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn edit_and_save() {
    let Some(sample) = find_sample("ctdata.o.i64") else { return };
    let dir = create_temp_dir("save");
    let path = dir.join("copy.i64");
    fs::copy(&sample, &path).unwrap();

    let mut db = Database::open(&path).unwrap();
    let first = db.iter_functions().unwrap().next().unwrap().unwrap();
    db.set_name(first.start, "rust_renamed").unwrap();
    db.set_comment(first.start, Some("from rust"), false).unwrap();
    db.set_extra_lines(first.start, &["line one", "line two"], false).unwrap();
    assert_eq!(db.get_address("rust_renamed").unwrap(), Some(first.start));
    assert_eq!(db.get_extra_lines(first.start, false).unwrap(), ["line one", "line two"]);

    let node = db.create_netnode(Some("$ rust test")).unwrap();
    db.set_altval(node, b'A', 3, 0x1234).unwrap();
    db.set_supval(node, b'S', 1, b"sup").unwrap();
    db.set_hashval(node, b'H', b"key", b"value").unwrap();
    assert_eq!(db.find_netnode("$ rust test").unwrap(), Some(node));
    let tags: Vec<u8> = db.iter_netnode_records(node, None).unwrap().map(|r| r.unwrap().tag).filter(|tag| *tag != b'N').collect();
    assert_eq!(tags, [b'A', b'H', b'S']);

    db.save(&WriteOptions::default()).unwrap();
    assert!(db.is_open());
    assert_eq!(db.get_name(first.start).unwrap().as_deref(), Some("rust_renamed"));
    assert_eq!(db.get_comment(first.start, false).unwrap().as_deref(), Some("from rust"));
    assert_eq!(db.get_altval(node, b'A', 3).unwrap(), Some(0x1234));
    assert_eq!(db.get_supval(node, b'S', 1).unwrap().as_deref(), Some(&b"sup"[..]));
    assert_eq!(db.get_hashval(node, b'H', b"key").unwrap().as_deref(), Some(&b"value"[..]));
    db.close().unwrap();

    let db = Database::open(&path).unwrap();
    assert_eq!(db.get_name(first.start).unwrap().as_deref(), Some("rust_renamed"));
    let error = db.write(&path, &WriteOptions::default()).unwrap_err();
    assert_ne!(error.kind(), ErrorKind::NotFound);
    drop(db);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn btree() {
    let Some(sample) = find_sample("ctdata.o.i64") else { return };
    let db = Database::open(sample).unwrap();
    let count = db.get_btree_record_count().unwrap();
    let mut cursor = db.open_btree_cursor().unwrap();
    let mut seen = 0;
    let mut found = cursor.first().unwrap();
    let (first_key, first_value) = cursor.get_record().unwrap();
    while found {
        seen += 1;
        found = cursor.next().unwrap();
    }
    assert_eq!(seen, count);
    assert!(cursor.seek(&first_key, SeekMode::Equal).unwrap());
    assert_eq!(db.get_btree_value(&first_key).unwrap(), Some(first_value));
}

/// Resident set size in KiB, from /proc/self/status.
#[cfg(target_os = "linux")]
fn get_rss_kib() -> u64 {
    let status = fs::read_to_string("/proc/self/status").unwrap();
    let line = status.lines().find(|line| line.starts_with("VmRSS:")).unwrap();
    line.split_whitespace().nth(1).unwrap().parse().unwrap()
}

#[cfg(target_os = "linux")]
#[test]
fn open_close_cycles_keep_memory_flat() {
    let Some(sample) = find_sample("ctdata.o.i64") else { return };
    let cycle = || {
        let db = Database::open(&sample).unwrap();
        db.get_info().unwrap();
        assert!(db.iter_segments().unwrap().count() > 0);
        assert!(db.iter_names().unwrap().take(100).count() > 0);
    };
    for _ in 0..100 {
        cycle();
    }
    let before = get_rss_kib();
    for _ in 0..1000 {
        cycle();
    }
    let growth = get_rss_kib().saturating_sub(before);
    assert!(growth < 8 * 1024, "RSS grew {growth} KiB over 1000 cycles");
}
