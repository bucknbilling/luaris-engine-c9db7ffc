//! Differential harness — the safety net for the whole port.
//!
//! Usage: `cargo run -p luaris-harness --bin diff --release`
//! Runs the engine's Maximum chain over the corpus.
//!
//! For each corpus script: obfuscate it, then verify.
//!  - STRONG (behavioral): if source runs under bare `luau`, run the obfuscated
//!    output too and assert identical stdout + exit. This is the real guarantee.
//!  - WEAK (structural): scripts needing the Roblox API can't run under bare
//!    luau, so we only assert the output re-parses as valid Luau. Logged as weak
//!    — never counted as behavioral proof. Expand the runnable corpus to shrink
//!    this bucket. (For identity, weak == byte-lossless.)
//!
//! Runtime override: set LUARIS_LUAU_BIN (defaults to `luau`).

use std::path::{Path, PathBuf};
use std::process::Command;

use luaris_ast::Transform;

struct RunResult {
    ok: bool,
    stdout: String,
}

fn luau_bin() -> String {
    std::env::var("LUARIS_LUAU_BIN").unwrap_or_else(|_| "luau".to_string())
}

fn run_luau(path: &Path) -> RunResult {
    match Command::new(luau_bin()).arg(path).output() {
        Ok(o) => RunResult {
            ok: o.status.success(),
            stdout: String::from_utf8_lossy(&o.stdout).into_owned(),
        },
        Err(e) => RunResult {
            ok: false,
            stdout: format!("<spawn error: {e}>"),
        },
    }
}

fn trace_first_bad_pass(
    source: &str,
    source_path: &Path,
    passes: &[Box<dyn Transform>],
    temp_dir: &Path,
    name: &str,
) {
    if std::env::var_os("LUARIS_TRACE_PASSES").is_none() {
        return;
    }
    let baseline = run_luau(source_path);
    for index in 0..passes.len() {
        let prefix: Vec<&dyn Transform> =
            passes[..=index].iter().map(|pass| pass.as_ref()).collect();
        let Ok(output) = luaris_ast::run(source, &prefix) else {
            println!(
                "  first bad pass {:02} {}: transform error",
                index + 1,
                passes[index].name()
            );
            return;
        };
        let output_path = temp_dir.join(format!("{name}.stage-{index}.lua"));
        std::fs::write(&output_path, output).expect("write pass trace");
        let protected = run_luau(&output_path);
        if !protected.ok || protected.stdout != baseline.stdout {
            println!(
                "  first bad pass {:02} {}: exit_ok={} stdout={:?}",
                index + 1,
                passes[index].name(),
                protected.ok,
                protected.stdout.trim_end()
            );
            return;
        }
    }
}

fn main() {
    let passes = luaris_passes::maximum_pipeline(luaris_passes::DEFAULT_SEED, false);
    let refs: Vec<&dyn Transform> = passes.iter().map(|b| b.as_ref()).collect();

    let manifest = Path::new(env!("CARGO_MANIFEST_DIR"));
    let corpus = manifest.join("../../spike/corpus");
    let tmp = std::env::temp_dir().join("luaris-harness");
    std::fs::create_dir_all(&tmp).unwrap();

    let mut entries: Vec<PathBuf> = std::fs::read_dir(&corpus)
        .expect("corpus dir")
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .filter(|p| p.extension().map(|x| x == "lua").unwrap_or(false))
        .collect();
    entries.sort();

    let (mut behavioral, mut structural, mut failed) = (0u32, 0u32, 0u32);

    for path in &entries {
        let name = path.file_name().unwrap().to_string_lossy().to_string();
        let src = std::fs::read_to_string(path).unwrap();

        let obf = match luaris_ast::run(&src, &refs) {
            Ok(o) => o,
            Err(e) => {
                failed += 1;
                println!("FAIL  {name}: transform/parse error: {e:?}");
                continue;
            }
        };

        let op = tmp.join(format!("{name}.maximum.lua"));
        std::fs::write(&op, &obf).unwrap();
        let src_run = run_luau(path);
        if src_run.ok {
            let obf_run = run_luau(&op);
            if obf_run.ok && obf_run.stdout == src_run.stdout {
                behavioral += 1;
                println!("ok    {name}  [behavioral]");
            } else {
                failed += 1;
                println!(
                    "FAIL  {name}  [behavioral] exit_ok={} stdout_match={}\n  want: {:?}\n  got:  {:?}",
                    obf_run.ok,
                    obf_run.stdout == src_run.stdout,
                    src_run.stdout.trim_end(),
                    obf_run.stdout.trim_end(),
                );
                trace_first_bad_pass(&src, path, &passes, &tmp, &name);
            }
        } else {
            // Not runnable under bare luau: weak check — output must re-parse.
            match luaris_ast::parse(&obf) {
                Ok(_) => {
                    structural += 1;
                    println!("ok    {name}  [structural: reparses; not runnable under bare luau]");
                }
                Err(e) => {
                    failed += 1;
                    println!("FAIL  {name}  [structural] output does not re-parse: {e:?}");
                }
            }
        }
    }

    let total = entries.len();
    println!("\n=== maximum | {total} files | behavioral {behavioral} | structural {structural} | FAIL {failed} ===");
    if failed == 0 {
        println!("HARNESS GREEN.");
    } else {
        std::process::exit(1);
    }
}
