//! The Rust API reports what idbdump prints for the same database. Skips when IDBPARSER_SAMPLES
//! is unset; idbdump comes from IDBDUMP, else IDBPARSER_WORK/idbdump/idbdump, else the samples' parent.
use std::env;
use std::path::{Path, PathBuf};
use std::process::Command;

use idbparser::{CommentKind, Database, DatabaseInfo, Result, Til};

const SAMPLES: &[&str] = &[
    "ctdata.o.i64",
    "m507dll.elf_20260914214343.i64",
    "np_z.exe.i64",
    "np_u.exe.i64",
    "k76-dt.idb",
    "Devil4.v910z.i64",
    "default.exe.idb",
];

const TILS: &[&str] = &["3dpinball-ps2.elf.til", "unpacked/Devil4.elf.til"];

struct Setup {
    samples: PathBuf,
    idbdump: PathBuf,
}

fn get_setup() -> Option<Setup> {
    let Some(samples) = env::var_os("IDBPARSER_SAMPLES").map(PathBuf::from) else {
        eprintln!("skipped: IDBPARSER_SAMPLES is unset");
        return None;
    };
    let work = env::var_os("IDBPARSER_WORK").map(PathBuf::from).or_else(|| samples.parent().map(Path::to_path_buf));
    let idbdump = env::var_os("IDBDUMP").map(PathBuf::from).or_else(|| work.map(|w| w.join("idbdump/idbdump")));
    match idbdump {
        Some(idbdump) if idbdump.exists() => Some(Setup { samples, idbdump }),
        _ => {
            eprintln!("skipped: idbdump not found; set IDBDUMP");
            None
        }
    }
}

impl Setup {
    fn find_samples<'a>(&self, names: &[&'a str]) -> Vec<(&'a str, PathBuf)> {
        let found: Vec<_> = names.iter().map(|name| (*name, self.samples.join(name))).filter(|(_, path)| path.exists()).collect();
        if found.len() < names.len() {
            eprintln!("{} of {} samples found", found.len(), names.len());
        }
        found
    }

    fn run_idbdump(&self, path: &Path, option: &str) -> Vec<String> {
        let output = Command::new(&self.idbdump).arg(path).arg(option).output().unwrap();
        assert!(output.status.success(), "idbdump {} {option} failed", path.display());
        String::from_utf8(output.stdout).unwrap().lines().map(String::from).collect()
    }
}

/// Runs `check` on every sample database, with the idbdump output for `option`.
fn check_databases(option: &str, check: impl Fn(&Database, Vec<String>) -> Result<()>) {
    let Some(setup) = get_setup() else { return };
    for (name, path) in setup.find_samples(SAMPLES) {
        let expected = setup.run_idbdump(&path, option);
        let db = Database::open(&path).unwrap();
        check(&db, expected).unwrap_or_else(|error| panic!("{name}: {error}"));
    }
}

fn escape(text: &str) -> String {
    text.replace('\n', "\\n")
}

/// UTC date and time of a Unix timestamp as "YYYY-MM-DD HH:MM:SSZ".
fn format_time(seconds: u64) -> String {
    let days = (seconds / 86400) as i64;
    let time = seconds % 86400;
    // Civil date from days since 1970-01-01 (Howard Hinnant's algorithm).
    let z = days + 719468;
    let era = z.div_euclid(146097);
    let day_of_era = z - era * 146097;
    let year_of_era = (day_of_era - day_of_era / 1460 + day_of_era / 36524 - day_of_era / 146096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let mp = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = year_of_era + era * 400 + i64::from(month <= 2);
    format!("{year:04}-{month:02}-{day:02} {:02}:{:02}:{:02}Z", time / 3600, time / 60 % 60, time % 60)
}

fn format_info(info: &DatabaseInfo) -> Vec<String> {
    let mut lines = vec![
        format!("root node       0x{:X}", info.root_node_id),
        format!("processor       {}", info.processor),
        format!("bitness         {}", info.app_bitness),
        format!("idainfo version {}", info.info_version),
    ];
    let mut add = |label: &str, value: Option<String>| {
        if let Some(value) = value {
            lines.push(format!("{label:<15} {value}"));
        }
    };
    let hex = |value: Option<u64>| value.map(|v| format!("0x{v:X}"));
    add("ida version", info.ida_version.clone());
    add("db version", info.database_version.map(|v| v.to_string()));
    add("created", info.creation_time.map(format_time));
    add("input path", info.input_path.clone());
    add("file format", info.file_format.clone());
    add("input size", info.input_file_size.map(|v| v.to_string()));
    add("input crc32", info.input_crc32.map(|v| format!("0x{v:08X}")));
    add("input md5", info.input_md5.clone());
    add("input sha256", info.input_sha256.clone());
    add("image base", hex(info.image_base));
    add("min ea", hex(info.min_ea));
    add("max ea", hex(info.max_ea));
    add("start ea", hex(info.start_ea));
    add("main ea", hex(info.main_ea));
    add("lflags", hex(info.lflags.map(u64::from)));
    if info.net_delta != 0 {
        lines.push(format!("net delta       0x{:X}", info.net_delta));
    }
    lines
}

#[test]
fn info() {
    check_databases("--info", |db, expected| {
        let expected: Vec<String> = expected.into_iter().filter(|line| !line.starts_with("compiler")).collect();
        assert_eq!(format_info(&db.get_info()?), expected);
        Ok(())
    });
}

#[test]
fn segments() {
    check_databases("--segments", |db, expected| {
        let segments = db.iter_segments()?.collect::<Result<Vec<_>>>()?;
        let actual: Vec<String> = segments
            .iter()
            .map(|s| {
                format!(
                    "{:<16X} {:<16X} {:<16} {:<8} {:<4} {:<4} {:<4} {:<5} {:<4} 0x{:X}",
                    s.start,
                    s.end,
                    s.name.as_deref().unwrap_or(""),
                    s.class_name.as_deref().unwrap_or(""),
                    s.permissions,
                    s.address_bits,
                    s.segment_type,
                    s.align,
                    s.combination,
                    s.selector
                )
            })
            .collect();
        assert_eq!(actual, expected[1..]);
        for segment in &segments {
            assert_eq!(db.find_segment(segment.start)?.as_ref(), Some(segment));
        }
        Ok(())
    });
}

/// Orders each function's tail lines; idbdump lists them in chunk order, the API in owner order.
fn sort_tails(lines: &[String]) -> Vec<String> {
    let mut result = Vec::new();
    let mut tails: Vec<String> = Vec::new();
    for line in lines {
        if line.starts_with("  tail ") {
            tails.push(line.clone());
            continue;
        }
        tails.sort();
        result.append(&mut tails);
        result.push(line.clone());
    }
    tails.sort();
    result.append(&mut tails);
    result
}

#[test]
fn functions() {
    check_databases("--functions", |db, expected| {
        let mut actual = Vec::new();
        for f in db.iter_functions()? {
            let f = f?;
            let line = format!("{:X}-{:X} flags 0x{:X} frame {} regs {} args {}", f.start, f.end, f.flags, f.frame_size, f.saved_regs_size, f.args_size);
            actual.push(match &f.name {
                Some(name) => format!("{line} {name}"),
                None => line,
            });
            if f.tail_count != 0 {
                let tails = db.get_function_tails(f.start)?;
                assert_eq!(tails.len(), usize::from(f.tail_count));
                actual.extend(tails.iter().map(|t| format!("  tail {:X}-{:X}", t.start, t.end)));
            }
            for (label, repeatable) in [("  comment", false), ("  repeatable", true)] {
                if let Some(text) = db.get_function_comment(f.start, repeatable)? {
                    actual.push(format!("{label} {}", escape(&text)));
                }
            }
        }
        assert_eq!(sort_tails(&actual), sort_tails(&expected));
        Ok(())
    });
}

#[test]
fn function_chunks() {
    check_databases("--info", |db, _| {
        let entries: Vec<u64> = db.iter_function_chunks()?.filter_map(|f| f.map(|f| (!f.is_tail).then_some(f.start)).transpose()).collect::<Result<_>>()?;
        let functions: Vec<u64> = db.iter_functions()?.map(|f| f.map(|f| f.start)).collect::<Result<_>>()?;
        assert_eq!(entries, functions);
        for chunk in db.iter_function_chunks()?.take(500) {
            let chunk = chunk?;
            assert_eq!(db.find_function_chunk(chunk.start)?.map(|c| c.start), Some(chunk.start));
        }
        Ok(())
    });
}

#[test]
fn names() {
    check_databases("--nam", |db, expected| {
        let mut actual: Vec<String> = db.iter_names()?.map(|n| n.map(|n| format!("{:X} {}", n.address, n.name))).collect::<Result<_>>()?;
        actual.push(format!("{} names", db.get_name_count()?));
        assert_eq!(actual, expected);
        Ok(())
    });
}

#[test]
fn comments() {
    check_databases("--comments", |db, expected| {
        let mut actual = Vec::new();
        for c in db.iter_comments()? {
            let c = c?;
            let kind = match c.kind {
                CommentKind::Regular => "cmt".to_string(),
                CommentKind::Repeatable => "rpt".to_string(),
                CommentKind::Anterior => format!("pre{}", c.line),
                CommentKind::Posterior => format!("post{}", c.line),
            };
            actual.push(format!("{:X} {kind} {}", c.address, escape(&c.text)));
        }
        assert_eq!(actual, expected);
        Ok(())
    });
}

/// Declarations as idbdump --decls prints them; undecodable types take idbdump's line for them.
fn format_declarations(types: impl Iterator<Item = Result<idbparser::LocalType>>, expected: &[String]) -> Result<Vec<String>> {
    let mut actual = Vec::new();
    for t in types {
        let t = t?;
        match &t.declaration {
            Some(declaration) => actual.extend(declaration.lines().map(String::from)),
            None => {
                let prefix = format!("// {}: ", t.name);
                actual.push(expected.iter().find(|line| line.starts_with(&prefix)).cloned().unwrap_or(prefix));
            }
        }
    }
    Ok(actual)
}

#[test]
fn declarations() {
    check_databases("--decls", |db, expected| {
        if expected == ["no TIL section"] {
            assert_eq!(db.get_type_count()?, 0);
            return Ok(());
        }
        assert_eq!(format_declarations(db.iter_types()?, &expected)?, expected);
        Ok(())
    });
}

#[test]
fn entry_points() {
    check_databases("--entries", |db, expected| {
        let actual: Vec<String> = db
            .iter_entry_points()?
            .map(|e| {
                e.map(|e| {
                    let line = format!("{:X} ordinal 0x{:X} {}", e.address, e.ordinal, e.name);
                    match e.forwarder {
                        Some(forwarder) => format!("{line} -> {forwarder}"),
                        None => line,
                    }
                })
            })
            .collect::<Result<_>>()?;
        assert_eq!(actual, expected);
        Ok(())
    });
}

#[test]
fn imports() {
    check_databases("--imports", |db, expected| {
        let mut actual = Vec::new();
        let mut previous = None;
        let mut modules = expected.iter().filter(|line| !line.starts_with("  "));
        for item in db.iter_imports()? {
            let item = item?;
            if previous != Some(item.module_index) {
                previous = Some(item.module_index);
                let prefix = format!("{} (node ", item.module);
                assert!(modules.any(|line| line.starts_with(&prefix)), "module {} not in idbdump output", item.module);
            }
            actual.push(match (item.ordinal, &item.name) {
                (0, Some(name)) => format!("  {:X} {name}", item.address),
                (ordinal, _) => format!("  {:X} ordinal {ordinal}", item.address),
            });
        }
        let expected_items: Vec<&String> = expected.iter().filter(|line| line.starts_with("  ")).collect();
        assert_eq!(actual.iter().collect::<Vec<_>>(), expected_items);
        Ok(())
    });
}

#[test]
fn til_types() {
    let Some(setup) = get_setup() else { return };
    for (_, path) in setup.find_samples(TILS) {
        let expected = setup.run_idbdump(&path, "--types");
        let header = expected.iter().position(|line| line == "ordinal  size      name").unwrap();
        let rows = &expected[header + 1..];
        let til = Til::open(&path).unwrap();
        let info = til.get_info().unwrap();
        let summary = format!(
            "// {} symbols, {} types, {} macros, next ordinal {}",
            info.symbol_count, info.type_count, info.macro_count, info.next_ordinal
        );
        assert!(expected.contains(&summary));
        assert!(expected[0].contains(&format!("\"{}\"", til.get_description().unwrap())));
        let types = til.iter_types().unwrap().collect::<Result<Vec<_>>>().unwrap();
        assert_eq!(types.len(), rows.len());
        for (t, row) in types.iter().zip(rows) {
            assert!(row.ends_with(&format!("  {}", t.name)), "{row}");
            assert!(row.starts_with(&format!("{:>7}  ", t.ordinal)), "{row}");
        }
        for t in types.iter().take(20) {
            assert!(til.find_type(&t.name).unwrap().is_some());
            assert_eq!(til.print_type(t.ordinal).unwrap().is_none(), t.declaration.is_none());
        }
        let expected = setup.run_idbdump(&path, "--decls");
        assert_eq!(format_declarations(til.iter_types().unwrap(), &expected).unwrap(), expected);
    }
}
