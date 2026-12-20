// These invariants apply to both independently lowered physical machines.
fn owned_graph(source: &str) -> crate::onyx_vm::language::Graph {
    let ast = luaris_ast::parse(source).unwrap();
    match language::compile_block(ast.nodes(), false)
        .unwrap()
        .root
        .body
    {
        Body::Graph(g) => g,
        _ => panic!("owned graph required"),
    }
}

#[test]
fn frame_allocation_revocation_cannot_reach_customer_effects() {
    for lua51 in [false, true] {
        for limit in [1, 3, 7] {
            let generated=protected("return customer_effect()",lua51,73).replace("local alive=true","local allocations=0 local alive=true").replace("own=function(t) return t end",&format!("own=function(t) allocations=allocations+1 if allocations=={limit} then alive=false end return t end")).replace("local U={}\n","env.customer_effect=function() error('CUSTOMER_EFFECT',0) end local U={}\n");
            assert_eq!(
                language::tests::execute(&generated, lua51),
                "string\tVM_STOP\nN\t1\n"
            );
        }
    }
}
#[test]
fn configured_lanes_chains_intensity_and_decoys_keep_customer_semantics() {
    use crate::cell_vm::RenderPolicy;
    let source="local n=0 local function add(x) n=n+x return n,nil,false end for k,v in ipairs({2,4,6}) do if k==2 then n=n+1 else add(v) end end return n,add(3)";
    for lanes in 1..=4 {
        for intense in [false, true] {
            for chain in [false, true] {
                let p = RenderPolicy {
                    dispatch_lanes: lanes,
                    intense_structure: intense,
                    state_chaining: chain,
                    decoy_block_count: if intense { 9 } else { 3 },
                    poison_decoys: intense,
                };
                for lua51 in [false, true] {
                    let code = protected_with(source, lua51, 211, &|graph, seed| {
                        render_configured(&lower(graph, seed).unwrap(), seed, &p).unwrap()
                    });
                    assert_eq!(
                        language::tests::execute(&code, lua51),
                        language::tests::execute(source, lua51),
                        "{MACHINE}/{lanes}/{intense}/{chain}/{lua51}"
                    );
                }
            }
        }
    }
}
#[test]
fn family_driver_and_codec_are_shared_while_each_prototype_has_private_records() {
    let source = "local a,b=3,7 return (a+b)*(a-b)";
    let plans = (0..40)
        .map(|seed| lower(owned_graph(source), seed).unwrap())
        .collect::<Vec<_>>();
    let refs = plans
        .iter()
        .enumerate()
        .map(|(i, p)| (p, i as u64))
        .collect::<Vec<_>>();
    let (driver, packets) =
        render_family(&refs, 991, &crate::cell_vm::RenderPolicy::default()).unwrap();
    assert_eq!(packets.len(), 40);
    assert_eq!(driver.matches("local make_reader=").count(), 1);
    assert_eq!(driver.matches("return function(ctx)").count(), 1);
    assert_ne!(packets[0], packets[1]);
    let shared = driver.len() + packets.iter().map(String::len).sum::<usize>();
    let duplicated = plans
        .iter()
        .enumerate()
        .map(|(i, p)| render(p, i as u64).unwrap().len())
        .sum::<usize>();
    assert!(
        shared * 2 < duplicated,
        "{MACHINE}: {shared} vs{duplicated}"
    );
    let mut source = format!("local make={driver}\n");
    for (i, p) in packets.iter().enumerate() {
        source.push_str(&format!(
            "local f{}=make({p}) assert(type(f{})=='function')\n",
            i + 1,
            i + 1
        ));
    }
    source.push_str("return true");
    for lua51 in [false, true] {
        assert_eq!(
            language::tests::execute(&source, lua51),
            language::tests::execute("return true", lua51)
        );
    }
}
#[test]
fn instruction_cipher_faults_and_transition_challenge_faults_fail_before_effects() {
    for lua51 in [false, true] {
        let source = "local effect=customer_effect() return effect";
        let corrupted = protected_with(source, lua51, 91, &|graph, seed| {
            let plan = lower(graph, seed).unwrap();
            let (driver, mut packets) = render_family(
                &[(&plan, seed)],
                seed,
                &crate::cell_vm::RenderPolicy::default(),
            )
            .unwrap();
            let p = &mut packets[0];
            let mut bytes = p.as_bytes().to_vec();
            let mut index = p.find('"').unwrap() + 1;
            if bytes[index] == b'\\' {
                index += 2;
            }
            bytes[index] = if bytes[index] == b'!' { b'#' } else { b'!' };
            *p = String::from_utf8(bytes).unwrap();
            format!("({driver})({p})")
        })
        .replace(
            "local U={}\n",
            "env.customer_effect=function() error('CUSTOMER_EFFECT',0) end local U={}\n",
        );
        let caught=format!("local function run(...) {corrupted} end local ok,reason=pcall(run) return ok,tostring(reason)");
        let result = language::tests::execute(&caught, lua51);
        assert!(result.contains("LUARIS_VM_RECORD"), "{MACHINE}:{result}");
        assert!(!result.contains("CUSTOMER_EFFECT"));
        for enabled in [false, true] {
            let p = crate::cell_vm::RenderPolicy {
                state_chaining: enabled,
                ..Default::default()
            };
            let fixtures: &[&str] = if MACHINE == "GARNET" {
                // Retain the legacy bank gate as well as the new terminal gate.
                &["return 42", "local value=40 return value+2"]
            } else {
                &["return 42"]
            };
            for &fixture in fixtures {
            let generated = protected_with(fixture, lua51, 991, &|graph, seed| {
                render_configured(&lower(graph, seed).unwrap(), seed, &p).unwrap()
            });
            if MACHINE == "GARNET" {
                assert_eq!(generated.contains("GARNET_TERMINAL"), fixture == "return 42",
                    "both the terminal and legacy generic challenge paths must run");
            }
            let terminal=matches!(MACHINE,"GARNET"|"MICA") && generated.contains(&format!("{MACHINE}_TERMINAL"));
            let gate = if terminal {
                // Use the target factory's unique selector binding, not a
                // packet-field sequence also present in the shared decoder.
                "local terminal=packet[10]"
            } else if MACHINE == "GARNET" {
                "expected[1]=initialChallenge"
            } else {
                "banks[1][2].challenge=initialChallenge"
            };
            assert_eq!(
                generated.matches(gate).count(),
                1,
                "actual gate injection must run"
            );
            let injected = if terminal {
                // Keep terminal row1 selected and perturb only its expected
                // constructor challenge; the authenticated record is unchanged.
                format!("{gate} initialChallenge=initialChallenge+1")
            } else {
                format!("{gate}+1")
            };
            let generated = generated.replace(gate, &injected);
            let caught=format!("local function run(...) {generated} end local ok,reason=pcall(run) return ok,tostring(reason)");
            let result = language::tests::execute(&caught, lua51);
            if enabled {
                assert!(result.contains(&format!("{MACHINE}_CHAIN")), "{result}")
            } else {
                assert_eq!(result, language::tests::execute("return true,'42'", lua51));
            }
            }
        }
    }
}
