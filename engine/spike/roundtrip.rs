// Gate #2 spike: is full_moon lossless on the real corpus?
// Lossless == print(parse(src)) is byte-identical to src. full_moon is a
// CST (keeps trivia/whitespace), so a clean round-trip should be exact.
// Any file that differs or fails to parse is a day-1 problem for the port.

use std::fs;
use std::path::Path;

fn main() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("corpus");
    let mut total = 0;
    let mut parse_fail = 0;
    let mut lossy = 0;

    let mut entries: Vec<_> = fs::read_dir(&dir)
        .expect("corpus dir")
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .filter(|p| p.extension().map(|x| x == "lua").unwrap_or(false))
        .collect();
    entries.sort();

    for path in entries {
        total += 1;
        let name = path.file_name().unwrap().to_string_lossy().to_string();
        let src = fs::read_to_string(&path).unwrap();
        match full_moon::parse(&src) {
            Err(e) => {
                parse_fail += 1;
                println!("PARSE-FAIL  {name}: {e:?}");
            }
            Ok(ast) => {
                let printed = ast.to_string();
                if printed != src {
                    lossy += 1;
                    let (a, b) = first_diff(&src, &printed);
                    println!("LOSSY       {name}: first diff @ byte {a}: {b}");
                } else {
                    println!("ok          {name}");
                }
            }
        }
    }

    println!(
        "\n=== {total} files | parse-fail {parse_fail} | lossy {lossy} | clean {} ===",
        total - parse_fail - lossy
    );
    if parse_fail == 0 && lossy == 0 {
        println!("GATE #2 PASS: full_moon is lossless on the real corpus.");
    } else {
        println!("GATE #2 ATTENTION: see failures above.");
    }
}

fn first_diff(a: &str, b: &str) -> (usize, String) {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    let n = ab.len().min(bb.len());
    for i in 0..n {
        if ab[i] != bb[i] {
            let s = i.saturating_sub(20);
            let e = (i + 20).min(n);
            return (
                i,
                format!(
                    "src={:?} vs printed={:?}",
                    &a[s..e.min(a.len())],
                    &b[s..e.min(b.len())]
                ),
            );
        }
    }
    (
        n,
        format!("length differs: src={} printed={}", a.len(), b.len()),
    )
}
