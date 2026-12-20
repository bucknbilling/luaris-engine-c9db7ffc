//! Per-build Roblox runtime attestation inserted before core transforms.
//!
//! The block deliberately permits a host where `game` is absent so local Luau
//! and Lua 5.1 validation remain possible. When a Roblox-like global is
//! present, independent native datatype and service invariants must all agree.
//! Identifiers are collision-free against customer source and challenges are
//! deterministic for a seed while varying across seeds.

use std::collections::HashSet;

use luaris_ast::parse;

use crate::rng::Rng;
use crate::scope::all_identifier_texts;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RuntimeTarget {
    Lua51,
    Luau,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AttestationStrength {
    Low,
    Medium,
    High,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RuntimeAttestationOptions {
    pub seed: u64,
    pub target: RuntimeTarget,
    pub strength: AttestationStrength,
}

#[derive(Clone, Copy, Debug)]
enum ProbeKind {
    Enum,
    Vector,
    CFrame,
    UDim,
    Color,
    RunMode,
    Instance,
}

fn base36(mut value: u64) -> String {
    const ALPHABET: &[u8; 36] = b"0123456789abcdefghijklmnopqrstuvwxyz";
    if value == 0 {
        return "0".to_owned();
    }
    let mut bytes = Vec::new();
    while value != 0 {
        bytes.push(ALPHABET[(value % 36) as usize]);
        value /= 36;
    }
    bytes.reverse();
    String::from_utf8(bytes).expect("base36 alphabet is UTF-8")
}

struct ChallengeBuilder {
    rng: Rng,
    reserved: HashSet<String>,
}

impl ChallengeBuilder {
    fn new(seed: u64, reserved: HashSet<String>) -> Self {
        Self {
            rng: Rng::new(seed ^ 0x7275_6e74_696d_655f),
            reserved,
        }
    }

    fn pick(&mut self, exclusive: usize) -> usize {
        (self.rng.next() % exclusive as u64) as usize
    }

    fn number(&mut self, start: usize, width: usize) -> usize {
        start + self.pick(width)
    }

    fn ident(&mut self) -> String {
        const PREFIXES: &[&str] = &["_r0", "_R0", "_rR", "_Rr", "_r0R", "_R0r"];
        loop {
            let prefix = PREFIXES[self.pick(PREFIXES.len())];
            let candidate = format!("{prefix}{}", base36(self.rng.next()));
            if self.reserved.insert(candidate.clone()) {
                return candidate;
            }
        }
    }

    fn token(&mut self, length: usize) -> String {
        const ALPHABET: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";
        let mut value = String::with_capacity(length + 16);
        value.push_str("__");
        for _ in 0..length {
            value.push(ALPHABET[self.pick(ALPHABET.len())] as char);
        }
        value.push('_');
        value.push_str(&base36(self.rng.next()));
        value
    }

    fn unique_weights(&mut self, count: usize) -> Vec<usize> {
        let mut seen = HashSet::new();
        let mut weights = Vec::with_capacity(count);
        while weights.len() < count {
            let weight = self.number(19, 211);
            if seen.insert(weight) {
                weights.push(weight);
            }
        }
        weights
    }
}

struct ProbeContext<'a> {
    score: &'a str,
    kind: &'a str,
    run_service: &'a str,
}

fn build_probe(
    builder: &mut ChallengeBuilder,
    probe: ProbeKind,
    weight: usize,
    context: &ProbeContext<'_>,
) -> String {
    match probe {
        ProbeKind::Enum => {
            let value = builder.ident();
            format!(
                "do local {value}=Enum.KeyCode.Space;if {}({value})==\"EnumItem\" and tostring({value})==\"Enum.KeyCode.Space\" then {}={}+{weight} end end",
                context.kind, context.score, context.score
            )
        }
        ProbeKind::Vector => {
            let vector = builder.ident();
            let round_trip = builder.ident();
            let x = builder.number(3, 13);
            let y = builder.number(17, 19);
            let z = builder.number(41, 23);
            format!(
                "do local {vector}=Vector3.new({x},{y},{z});local {round_trip}={vector}*2-{vector};if {}({vector})==\"Vector3\" and {}({round_trip})==\"Vector3\" and {round_trip}.X=={x} and {round_trip}.Y=={y} and {round_trip}.Z=={z} then {}={}+{weight} end end",
                context.kind, context.kind, context.score, context.score
            )
        }
        ProbeKind::CFrame => {
            let cframe = builder.ident();
            let position = builder.ident();
            let x = builder.number(5, 11);
            let y = builder.number(23, 17);
            let z = builder.number(47, 29);
            format!(
                "do local {cframe}=CFrame.new({x},{y},{z});local {position}={cframe}.Position;if {}({cframe})==\"CFrame\" and {}({position})==\"Vector3\" and {position}.X=={x} and {position}.Y=={y} and {position}.Z=={z} then {}={}+{weight} end end",
                context.kind, context.kind, context.score, context.score
            )
        }
        ProbeKind::UDim => {
            let udim = builder.ident();
            let x = builder.number(31, 101);
            let y = builder.number(53, 101);
            format!(
                "do local {udim}=UDim2.fromOffset({x},{y});if {}({udim})==\"UDim2\" and {udim}.X.Scale==0 and {udim}.X.Offset=={x} and {udim}.Y.Scale==0 and {udim}.Y.Offset=={y} then {}={}+{weight} end end",
                context.kind, context.score, context.score
            )
        }
        ProbeKind::Color => {
            let color = builder.ident();
            let red = builder.number(32, 192);
            let green = builder.number(32, 192);
            let blue = builder.number(32, 192);
            format!(
                "do local {color}=Color3.fromRGB({red},{green},{blue});if {}({color})==\"Color3\" and {color}.R>0 and {color}.R<1 and {color}.G>0 and {color}.G<1 and {color}.B>0 and {color}.B<1 then {}={}+{weight} end end",
                context.kind, context.score, context.score
            )
        }
        ProbeKind::RunMode => {
            let client = builder.ident();
            let server = builder.ident();
            format!(
                "do local {client}={}:IsClient();local {server}={}:IsServer();if type({client})==\"boolean\" and type({server})==\"boolean\" and {client}~={server} then {}={}+{weight} end end",
                context.run_service, context.run_service, context.score, context.score
            )
        }
        ProbeKind::Instance => {
            let instance = builder.ident();
            let instance_name = builder.token(18);
            format!(
                "do local {instance}=Instance.new(\"Folder\");{instance}.Name=\"{instance_name}\";if {}({instance})==\"Instance\" and {instance}:IsA(\"Folder\") and {instance}.Parent==nil and {instance}.Name==\"{instance_name}\"then {}={}+{weight} end;{instance}:Destroy()end",
                context.kind, context.score, context.score
            )
        }
    }
}

/// Prepend the selected runtime challenge. Lua 5.1 targets are returned
/// byte-for-byte unchanged. Customer source is parsed before generation; the
/// native pipeline parses this combined output again on its large-stack worker
/// before any later transform can accept it.
pub fn prepend_runtime_attestation(
    source: &str,
    options: &RuntimeAttestationOptions,
) -> Result<String, Vec<full_moon::Error>> {
    if options.target == RuntimeTarget::Lua51 {
        return Ok(source.to_owned());
    }

    let ast = parse(source)?;
    let mut builder = ChallengeBuilder::new(options.seed, all_identifier_texts(&ast));
    let environment = builder.ident();
    let canary_name = builder.ident();
    let ok = builder.ident();
    let score = builder.ident();
    let kind = builder.ident();
    let game = builder.ident();
    let players = builder.ident();
    let workspace = builder.ident();
    let run_service = builder.ident();
    let canary = builder.token(25);
    let fail_code = builder.number(91_000, 7_000);

    let mut probes = vec![
        ProbeKind::Enum,
        ProbeKind::Vector,
        ProbeKind::CFrame,
        ProbeKind::UDim,
        ProbeKind::Color,
        ProbeKind::RunMode,
        ProbeKind::Instance,
    ];
    builder.rng.shuffle(&mut probes);
    let probe_count = match options.strength {
        AttestationStrength::Low => 4,
        AttestationStrength::Medium => 5,
        AttestationStrength::High => 6,
    };
    probes.truncate(probe_count);
    let weights = builder.unique_weights(probe_count);
    let base_weight = builder.number(37, 41);
    let expected_score = base_weight + weights.iter().sum::<usize>();
    let context = ProbeContext {
        score: &score,
        kind: &kind,
        run_service: &run_service,
    };
    let probe_source = probes
        .into_iter()
        .zip(weights)
        .map(|(probe, weight)| build_probe(&mut builder, probe, weight, &context))
        .collect::<Vec<_>>();

    let mut lines = vec![
        "do".to_owned(),
        format!(
            "local {environment}=(type(getfenv)==\"function\" and getfenv())or _ENV"
        ),
        format!("local {canary_name}=\"{canary}\""),
        format!(
            "if {environment} and {environment}[{canary_name}]~=nil then error({fail_code},0)end"
        ),
        format!(
            "if type(getfenv)==\"function\" and {environment} and ({environment}.getfenv~=getfenv or {environment}.pcall~=pcall or {environment}.type~=type or {environment}.error~=error)then error({},0)end",
            fail_code + 1
        ),
        "if game~=nil then".to_owned(),
        format!("local {ok},{score}=pcall(function()"),
        format!("local {score}=0"),
        format!("local {kind}=typeof"),
        format!("local {game}=game"),
        format!("local {players}={game}:GetService(\"Players\")"),
        format!("local {workspace}={game}:GetService(\"Workspace\")"),
        format!("local {run_service}={game}:GetService(\"RunService\")"),
        format!(
            "if type({kind})==\"function\" and {kind}({game})==\"Instance\" and {game}.ClassName==\"DataModel\" and type({game}.PlaceId)==\"number\" and {kind}({players})==\"Instance\" and {players}.ClassName==\"Players\" and {kind}({workspace})==\"Instance\" and {workspace}.ClassName==\"Workspace\" and {kind}({run_service})==\"Instance\" and {run_service}.ClassName==\"RunService\" and rawequal({workspace},workspace)then {score}={score}+{base_weight} end"
        ),
    ];
    lines.extend(probe_source);
    lines.extend([
        format!("return {score}"),
        "end)".to_owned(),
        format!(
            "if not {ok} or {score}~={expected_score} then error({},0)end",
            fail_code + 2
        ),
        "end".to_owned(),
        "end".to_owned(),
    ]);

    Ok(format!("{}\n{source}", lines.join("\n")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;
    use std::sync::atomic::{AtomicU64, Ordering};

    fn run_luau(source: &str) -> Option<std::process::Output> {
        static ID: AtomicU64 = AtomicU64::new(0);
        let id = ID.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "luaris-runtime-attestation-{}-{id}.luau",
            std::process::id()
        ));
        std::fs::write(&path, source).expect("write Luau fixture");
        let output = Command::new(
            std::env::var("LUARIS_LUAU_BIN").unwrap_or_else(|_| "luau.exe".to_owned()),
        )
        .arg(&path)
        .output();
        let _ = std::fs::remove_file(path);
        match output {
            Ok(output) => Some(output),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
            Err(error) => panic!("failed to run Luau: {error}"),
        }
    }

    fn options(seed: u64) -> RuntimeAttestationOptions {
        RuntimeAttestationOptions {
            seed,
            target: RuntimeTarget::Luau,
            strength: AttestationStrength::High,
        }
    }

    fn parses_on_large_stack(source: String) -> bool {
        std::thread::Builder::new()
            .stack_size(32 * 1024 * 1024)
            .spawn(move || parse(&source).is_ok())
            .expect("spawn parser thread")
            .join()
            .expect("parser thread panicked")
    }

    #[test]
    fn bare_luau_reaches_customer_code() {
        let output = prepend_runtime_attestation("print('customer:73')", &options(41)).unwrap();
        let Some(run) = run_luau(&output) else {
            eprintln!("skipping Luau runtime assertion: executable not found");
            return;
        };
        assert!(
            run.status.success(),
            "{}",
            String::from_utf8_lossy(&run.stderr)
        );
        assert_eq!(
            String::from_utf8_lossy(&run.stdout).replace("\r\n", "\n"),
            "customer:73\n"
        );
    }

    #[test]
    fn disconnected_environment_and_table_emulator_fail_before_customer_code() {
        let protected =
            prepend_runtime_attestation("print('CUSTOMER_RAN')", &options(8_181)).unwrap();
        let disconnected = format!(
            "local original=getfenv\nlocal shadow={{pcall=pcall,type=type,error=error}}\ngetfenv=function()return shadow end\nlocal ok=pcall(function()\n{protected}\nend)\nprint(ok)\n"
        );
        let emulator = format!(
            concat!(
                "local function object(class)return {{__kind='Instance',ClassName=class,PlaceId=1}}end\n",
                "workspace=object('Workspace')\n",
                "local players=object('Players')\n",
                "local runService=object('RunService')\n",
                "game=object('DataModel')\n",
                "game.GetService=function(_,name)if name=='Players'then return players elseif name=='Workspace'then return workspace else return runService end end\n",
                "typeof=function(value)return type(value)=='table'and value.__kind or type(value)end\n",
                "local ok=pcall(function()\n{}\nend)\nprint(ok)\n"
            ),
            protected
        );
        for script in [disconnected, emulator] {
            let Some(run) = run_luau(&script) else {
                eprintln!("skipping Luau runtime assertion: executable not found");
                return;
            };
            assert!(
                run.status.success(),
                "{}",
                String::from_utf8_lossy(&run.stderr)
            );
            assert_eq!(
                String::from_utf8_lossy(&run.stdout).replace("\r\n", "\n"),
                "false\n",
                "{script}"
            );
            assert!(!String::from_utf8_lossy(&run.stdout).contains("CUSTOMER_RAN"));
        }
    }

    #[test]
    fn deterministic_per_seed_diversified_across_seeds_and_collision_free() {
        let source = "local _r0=1;local _R0=2;return _r0+_R0";
        let first = prepend_runtime_attestation(source, &options(123)).unwrap();
        let again = prepend_runtime_attestation(source, &options(123)).unwrap();
        let other = prepend_runtime_attestation(source, &options(124)).unwrap();
        assert_eq!(first, again);
        assert_ne!(first, other);
        assert!(parses_on_large_stack(first));
    }

    #[test]
    fn lua51_target_is_byte_identical() {
        let source = "return 99 -- preserve trivia\n";
        let output = prepend_runtime_attestation(
            source,
            &RuntimeAttestationOptions {
                seed: 5,
                target: RuntimeTarget::Lua51,
                strength: AttestationStrength::High,
            },
        )
        .unwrap();
        assert_eq!(output, source);
    }
}
