//! `luaris` — the Rust/full_moon obfuscator process boundary.
//!
//! Production uses `--json-stdio`: one bounded JSON request on stdin and one
//! structured JSON response on stdout. A direct file CLI runs the engine's one
//! owned Maximum chain for the parity harness and local builds.

mod config;
mod engine;
mod host_compile;
mod option_support;

// full_moon CSTs are millions of tiny node allocations; obfuscating a large
// bundle churns several multi-megabyte trees per pass, and the system allocator
// spends most of a build in allocation/deallocation on that pattern. mimalloc is
// far faster for many small short-lived allocations and changes no output.
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

use std::io::{Read, Write};
use std::panic::{catch_unwind, AssertUnwindSafe};

use luaris_ast::Transform;
use serde_json::{json, Value};

const MAX_REQUEST_BYTES: usize = 80 * 1024 * 1024;
const MAX_RESPONSE_BYTES: usize = 192 * 1024 * 1024;

fn version_string() -> String {
    format!(
        "luaris {} (json protocol {})",
        env!("CARGO_PKG_VERSION"),
        config::PROTOCOL_VERSION
    )
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    // Metadata probes never enter the recursive parser and need no worker stack.
    if let [flag] = args.as_slice() {
        if matches!(flag.as_str(), "--version" | "-V" | "--help" | "-h" | "--licenses" | "--list-presets") {
            std::process::exit(run_file_cli(args));
        }
    }
    let json_mode = args.as_slice() == ["--json-stdio"];
    if json_mode {
        // A panic must not print source/config values through Rust's default
        // hook. The JSON response below is the only production error surface.
        std::panic::set_hook(Box::new(|info| {
            // Opt-in profiling may identify the failing generator, but must
            // never print the panic payload (which may contain customer code).
            if std::env::var_os("LUARIS_PROFILE").is_some() {
                if let Some(location) = info.location() {
                    eprintln!(
                        "[profile] generation failure at {}:{}",
                        location.file(),
                        location.line()
                    );
                }
            }
        }));
    }

    // full_moon's parser/printer recurse deeply; a generous stack keeps big or
    // deeply-nested scripts safe even in debug builds.
    let handle = match std::thread::Builder::new()
        .stack_size(256 * 1024 * 1024)
        .spawn(move || {
            if json_mode {
                match catch_unwind(AssertUnwindSafe(run_json_stdio)) {
                    Ok(code) => code,
                    Err(error) if error.is::<luaris_passes::macros::MacroError>() => {
                        write_json_error(
                            2,
                            "invalid_macro",
                            error
                                .downcast_ref::<luaris_passes::macros::MacroError>()
                                .unwrap()
                                .0,
                            Some("source"),
                        )
                    }
                    Err(error) if error.is::<luaris_passes::bytecode_vm::UnsupportedOnyxInput>() => {
                        let location = error.downcast_ref::<luaris_passes::bytecode_vm::UnsupportedOnyxInput>()
                            .unwrap().source_line.map(|line| format!(" at source line {line}")).unwrap_or_default();
                        write_json_error(2, "input_error", &format!("Onyx cannot lower the selected function{location}. Its syntax exceeds the currently supported Onyx grammar; no alternate VM was selected."), Some("source"))
                    }
                    Err(error) if error.is::<luaris_passes::bytecode_vm::UnsupportedVmInput>() => {
                        let unsupported=error.downcast_ref::<luaris_passes::bytecode_vm::UnsupportedVmInput>().unwrap();
                        let location=unsupported.source_line.map(|line|format!(" at source line {line}")).unwrap_or_default();
                        write_json_error(2,"input_error",&format!("{} cannot lower the selected function{location}. Its syntax exceeds the supported grammar; no alternate VM was selected.",unsupported.family),Some("source"))
                    }
                    Err(_) => write_json_error(
                        70,
                        "internal_error",
                        "the Rust engine stopped unexpectedly",
                        None,
                    ),
                }
            } else if args.as_slice() == ["--delivery-runtime"] {
                print!("{}", luaris_passes::delivery_crypto::runtime());
                0
            } else if args.as_slice() == ["--macro-crypto-runtime"] {
                print!("{}", luaris_passes::delivery_crypto::macro_runtime());
                0
            } else {
                run_file_cli(args)
            }
        }) {
        Ok(handle) => handle,
        Err(_) => {
            std::process::exit(if json_mode {
                write_json_error(
                    70,
                    "internal_error",
                    "the Rust engine worker could not start",
                    None,
                )
            } else {
                eprintln!("luaris: the engine worker could not start");
                70
            });
        }
    };

    std::process::exit(handle.join().unwrap_or_else(|_| {
        if json_mode {
            write_json_error(
                70,
                "internal_error",
                "the Rust engine worker stopped unexpectedly",
                None,
            )
        } else {
            70
        }
    }));
}

fn run_json_stdio() -> i32 {
    let request_bytes = match read_bounded(std::io::stdin().lock(), MAX_REQUEST_BYTES) {
        Ok(bytes) => bytes,
        Err(ReadBoundedError::TooLarge) => {
            return write_json_error(
                2,
                "request_too_large",
                "the JSON request exceeds the engine limit",
                None,
            )
        }
        Err(ReadBoundedError::Io) => {
            return write_json_error(74, "input_error", "could not read the JSON request", None)
        }
    };

    let request: config::JsonRequest = match serde_json::from_slice(&request_bytes) {
        Ok(request) => request,
        Err(_) => {
            return write_json_error(
                2,
                "invalid_request",
                "request must match the luaris JSON protocol",
                None,
            )
        }
    };
    drop(request_bytes);

    if request.protocol_version != config::PROTOCOL_VERSION {
        return write_json_error(
            2,
            "protocol_mismatch",
            "unsupported luaris JSON protocol version",
            Some("protocolVersion"),
        );
    }
    if request.source.len() > config::MAX_SOURCE_BYTES {
        return write_json_error(
            2,
            "source_too_large",
            "source exceeds the 12 MiB engine limit",
            Some("source"),
        );
    }

    match engine::run_native_build(&request) {
        Ok(outcome) => {
            let mut response = json!({
                "protocolVersion": config::PROTOCOL_VERSION,
                "ok": true,
                "metrics": outcome.metrics,
                "warnings": outcome.warnings,
            });
            response["output"] = Value::String(outcome.output);
            write_json_value(response, 0)
        }
        Err(error) => write_json_error(
            match error.code {
                "unsupported_config" | "invalid_request" | "protocol_mismatch"
                | "source_too_large" => 2,
                _ => 1,
            },
            error.code,
            &error.message,
            error.path.as_deref(),
        ),
    }
}

fn write_json_error(exit_code: i32, code: &str, message: &str, path: Option<&str>) -> i32 {
    let mut error = json!({ "code": code, "message": message });
    if let (Some(path), Some(object)) = (path, error.as_object_mut()) {
        object.insert("path".to_owned(), Value::String(path.to_owned()));
    }
    write_json_value(
        json!({
            "protocolVersion": config::PROTOCOL_VERSION,
            "ok": false,
            "error": error,
        }),
        exit_code,
    )
}

fn write_json_value(mut value: Value, exit_code: i32) -> i32 {
    // Check the complete encoded size before writing any part of the response.
    if !response_fits(&mut value, MAX_RESPONSE_BYTES) {
        return if exit_code == 0 {
            write_json_error(
                1,
                "output_too_large",
                "encoded native output exceeds the engine response limit",
                None,
            )
        } else {
            74
        };
    }

    let stdout = std::io::stdout();
    let mut lock = stdout.lock();
    let mut bounded = BoundedWriter::new(&mut lock, MAX_RESPONSE_BYTES);
    if serde_json::to_writer(&mut bounded, &value).is_err() || bounded.write_all(b"\n").is_err() {
        return 74;
    }
    exit_code
}

fn response_fits(value: &mut Value, limit: usize) -> bool {
    if let Some(bytes) = value.get("output").and_then(Value::as_str).map(str::len) {
        // Each UTF-8 byte needs at most six JSON bytes. A null placeholder is
        // two bytes longer than the empty quoted output, so this bound is safe.
        if let Some(envelope_limit) = limit.checked_sub(bytes.saturating_mul(6)) {
            let output = value["output"].take();
            let fits = json_value_fits(value, envelope_limit);
            value["output"] = output;
            if fits {
                return true;
            }
        }
    }
    json_value_fits(value, limit)
}

fn json_value_fits(value: &Value, limit: usize) -> bool {
    let mut counter = BoundedWriter::new(std::io::sink(), limit);
    serde_json::to_writer(&mut counter, value).is_ok() && counter.write_all(b"\n").is_ok()
}

struct BoundedWriter<W> {
    inner: W,
    written: usize,
    limit: usize,
}

impl<W> BoundedWriter<W> {
    fn new(inner: W, limit: usize) -> Self {
        Self {
            inner,
            written: 0,
            limit,
        }
    }
}

impl<W: Write> Write for BoundedWriter<W> {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        if bytes.len() > self.limit.saturating_sub(self.written) {
            return Err(std::io::Error::other("bounded response limit exceeded"));
        }
        let written = self.inner.write(bytes)?;
        self.written += written;
        Ok(written)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

#[derive(Debug)]
enum ReadBoundedError {
    TooLarge,
    Io,
}

fn read_bounded(reader: impl Read, max_bytes: usize) -> Result<Vec<u8>, ReadBoundedError> {
    let mut bytes = Vec::new();
    reader
        .take((max_bytes + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| ReadBoundedError::Io)?;
    if bytes.len() > max_bytes {
        return Err(ReadBoundedError::TooLarge);
    }
    Ok(bytes)
}

fn run_file_cli(args: Vec<String>) -> i32 {
    let mut seed: u64 = luaris_passes::DEFAULT_SEED;
    let mut file: Option<String> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--seed" | "-s" => {
                i += 1;
                match args.get(i).and_then(|value| value.parse::<u64>().ok()) {
                    Some(value) => seed = value,
                    None => return usage_err("--seed needs a number"),
                }
            }
            "--version" | "-V" => {
                println!("{}", version_string());
                return 0;
            }
            "--licenses" => {
                print!("{}", include_str!("../../../THIRD_PARTY_NOTICES.md"));
                return 0;
            }
            // Image build probe (Dockerfile.failover, DR composer): there is
            // one pipeline, so it only proves the binary starts.
            "--list-presets" => {
                println!("max");
                return 0;
            }
            "-h" | "--help" => {
                eprintln!("usage: luaris [--seed N] [FILE]");
                eprintln!("       luaris --json-stdio");
                eprintln!("       luaris --licenses");
                eprintln!("  reads FILE or stdin; writes obfuscated Luau to stdout");
                return 0;
            }
            other if other.starts_with('-') => return usage_err(&format!("unknown flag {other}")),
            other => {
                if file.is_some() {
                    return usage_err("only one input file is allowed");
                }
                file = Some(other.to_string());
            }
        }
        i += 1;
    }

    let source = match &file {
        Some(path) => match std::fs::File::open(path)
            .map_err(|_| ReadBoundedError::Io)
            .and_then(|input| read_bounded(input, config::MAX_SOURCE_BYTES))
        {
            Ok(bytes) => bytes,
            Err(ReadBoundedError::TooLarge) => {
                eprintln!("luaris: source exceeds the 12 MiB limit");
                return 2;
            }
            Err(ReadBoundedError::Io) => {
                eprintln!("luaris: cannot read input file");
                return 2;
            }
        },
        None => match read_bounded(std::io::stdin().lock(), config::MAX_SOURCE_BYTES) {
            Ok(bytes) => bytes,
            Err(ReadBoundedError::TooLarge) => {
                eprintln!("luaris: source exceeds the 12 MiB limit");
                return 2;
            }
            Err(ReadBoundedError::Io) => {
                eprintln!("luaris: cannot read stdin");
                return 2;
            }
        },
    };
    let source = match String::from_utf8(source) {
        Ok(source) => source,
        Err(_) => {
            eprintln!("luaris: source must be UTF-8");
            return 2;
        }
    };

    let passes = luaris_passes::maximum_pipeline(seed, false);
    let refs: Vec<&dyn Transform> = passes.iter().map(|pass| pass.as_ref()).collect();

    let source = match luaris_ast::parse(&source) {
        Ok(ast) => match luaris_passes::goto_lowering::lower(ast) {
            Ok(ast) => luaris_ast::print(&ast),
            Err(error) => { eprintln!("luaris: {error}"); return 1; }
        },
        Err(errors) => { eprintln!("luaris: source could not be parsed ({} error(s))", errors.len()); return 1; }
    };

    match luaris_ast::run_bounded(&source, &refs, config::MAX_OUTPUT_BYTES) {
        Ok(None) => {
            eprintln!("luaris: output exceeds the 128 MiB limit");
            1
        }
        Ok(Some(output)) => {
            if std::io::stdout().write_all(output.as_bytes()).is_err() {
                return 74;
            }
            0
        }
        Err(errors) => {
            eprintln!(
                "luaris: source could not be parsed as Luau ({} error(s))",
                errors.len()
            );
            1
        }
    }
}

fn usage_err(message: &str) -> i32 {
    eprintln!("luaris: {message}");
    2
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bounded_reader_accepts_limit_and_rejects_one_more() {
        assert_eq!(read_bounded(&b"abcd"[..], 4).unwrap(), b"abcd");
        assert!(matches!(
            read_bounded(&b"abcde"[..], 4),
            Err(ReadBoundedError::TooLarge)
        ));
    }

    #[test]
    fn version_identifies_binary_and_protocol() {
        assert_eq!(
            version_string(),
            format!(
                "luaris {} (json protocol {})",
                env!("CARGO_PKG_VERSION"),
                config::PROTOCOL_VERSION
            )
        );
    }

    #[test]
    fn bounded_writer_never_crosses_its_limit() {
        let mut output = Vec::new();
        {
            let mut writer = BoundedWriter::new(&mut output, 4);
            writer.write_all(b"abcd").unwrap();
            assert!(writer.write_all(b"e").is_err());
        }
        assert_eq!(output, b"abcd");
    }

    #[test]
    fn response_bound_matches_encoded_bytes_and_preserves_the_payload() {
        let controls: String = (0u8..32).map(char::from).collect();
        for output in ["", "ordinary output", &controls, "é🎮\"\\"] {
            let original = json!({"output": output, "warnings": ["\n"], "ok": true});
            let size = serde_json::to_vec(&original).unwrap().len() + 1;
            for limit in [0, size - 1, size, size + 1, usize::MAX] {
                let mut value = original.clone();
                assert_eq!(response_fits(&mut value, limit), size <= limit);
                assert_eq!(value, original);
            }
        }
    }

    #[test]
    fn json_preflight_accounts_for_escaping_and_newline() {
        let value = json!({ "output": "\\\n" });
        let encoded = serde_json::to_vec(&value).unwrap();
        assert!(json_value_fits(&value, encoded.len() + 1));
        assert!(!json_value_fits(&value, encoded.len()));
    }
}
