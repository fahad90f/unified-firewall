//! `nft_losses` is what stands between a policy and a firewall that quietly
//! means something else: `ufw-nft apply` loads a policy only if it is empty.
//!
//! So the property checked here is that one. For every probe on every policy
//! (the verifier's own corpus: both sides of each boundary the policy draws, on
//! every axis), either the ruleset nftables gets decides like the reference
//! evaluator, or one of the reported rules is a reason why it does not. The
//! policies are the shipped ones and over a thousand generated ones, because the
//! shipped ones were written by people who avoid odd combinations.

mod common;

use std::path::{Path, PathBuf};

use ufw_policy_lang::compiler::default_scenarios;
use ufw_policy_lang::compiler::linux::{nft_losses, nft_ruleset, LossEffect, NftMode, NftModel};
use ufw_policy_lang::{compile_file, compile_str, CompileOptions};
use ufw_shared::policy_types::{CompiledPolicy, Decision};
use ufw_shared::Platform;

fn options() -> CompileOptions {
    CompileOptions {
        platforms: vec![Platform::Linux],
        verify_equivalence: false,
        ..Default::default()
    }
}

/// Every difference between the loaded ruleset and the policy must involve a
/// rule the operator was told about. Returns how many classes differed.
#[track_caller]
fn every_difference_is_reported(name: &str, policy: &CompiledPolicy) -> usize {
    let losses = nft_losses(policy);
    let models = [NftMode::Exact, NftMode::PacketOnly].map(|m| (m, NftModel::new(policy, m)));
    let mut differed = 0;
    for scenario in default_scenarios(policy) {
        let ctx = scenario.context(&policy.network_profile);
        let want = policy.evaluate(&ctx).decision;
        for (mode, model) in &models {
            let got = model.decide(&ctx).first_packet;
            if got == want {
                continue;
            }
            differed += 1;
            // Packet-only mode loads the ruleset in spite of the losses, so there
            // the stated consequence has to be the one that happened.
            let effect_fits = |e: LossEffect| match (mode, got) {
                (NftMode::Exact, _) => true,
                (NftMode::PacketOnly, Decision::Allow) => e == LossEffect::NotBlocked,
                (NftMode::PacketOnly, Decision::Deny) => e == LossEffect::Blocked,
            };
            let explained = policy.rules.iter().any(|r| {
                r.matches(&ctx)
                    && losses
                        .iter()
                        .any(|l| l.rule == r.name && effect_fits(l.effect))
            });
            assert!(
                explained,
                "{name}: {mode:?} decides {got:?} where the policy says {want:?} for {}, \
                 and no reported loss explains it.\nreported: {losses:#?}\n{}",
                scenario.name,
                nft_ruleset(policy, *mode)
            );
        }
    }
    differed
}

fn policies_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .join("policies")
}

fn shipped() -> Vec<(String, CompiledPolicy)> {
    let mut out = Vec::new();
    let mut dirs = vec![policies_dir()];
    while let Some(dir) = dirs.pop() {
        for e in std::fs::read_dir(dir).unwrap().flatten() {
            let path = e.path();
            if path.is_dir() && !path.ends_with("fragments") {
                dirs.push(path);
            } else if path.extension().is_some_and(|x| x == "yaml") {
                let c = compile_file(&path, &options()).unwrap();
                let name = path
                    .strip_prefix(policies_dir())
                    .unwrap()
                    .display()
                    .to_string();
                out.push((name, c.policy.expect("shipped policies compile")));
            }
        }
    }
    out
}

#[test]
fn shipped_policies_lose_nothing_silently() {
    let all = shipped();
    assert!(all.len() >= 14, "found only {}", all.len());
    for (name, policy) in &all {
        every_difference_is_reported(name, policy);
    }
}

/// Refusing too much would be its own fault: these must stay loadable without
/// the kernel module.
#[test]
fn packet_layer_policies_are_not_refused() {
    let all = shipped();
    for want in [
        "base/default_allow.yaml",
        "base/default_deny.yaml",
        "base/monitor_baseline.yaml",
        "base/honeypot_decoys.yaml",
        "hardening/airgapped.yaml",
        "server/web_server_behind_proxy.yaml",
    ] {
        let (_, policy) = all.iter().find(|(n, _)| n == want).expect(want);
        assert_eq!(nft_losses(policy), [], "{want}");
    }
}

#[test]
fn generated_policies_lose_nothing_silently() {
    const THREADS: u64 = 4;
    let check = |lane: u64| {
        let (mut compiled, mut lossless, mut differed) = (0, 0, 0);
        for seed in (1 + lane..=1500).step_by(THREADS as usize) {
            let text = common::random_policy(seed);
            let c = compile_str("generated", &text, &options());
            let Some(policy) = c.policy.as_ref().filter(|_| c.is_ok()) else {
                continue;
            };
            compiled += 1;
            lossless += usize::from(nft_losses(policy).is_empty());
            let name = format!("seed {seed}\n{text}");
            differed += usize::from(every_difference_is_reported(&name, policy) > 0);
        }
        [compiled, lossless, differed]
    };
    let [compiled, lossless, differed] = std::thread::scope(|s| {
        let lanes: Vec<_> = (0..THREADS).map(|l| s.spawn(move || check(l))).collect();
        lanes.into_iter().fold([0; 3], |sum, lane| {
            let got = lane.join().unwrap_or_else(|e| std::panic::resume_unwind(e));
            [sum[0] + got[0], sum[1] + got[1], sum[2] + got[2]]
        })
    });
    // Guards against the test passing because it checked nothing: most policies
    // must compile, and both outcomes must actually occur.
    assert!(compiled > 1000, "only {compiled} policies compiled");
    assert!(lossless > 100, "only {lossless} were lossless");
    assert!(differed > 100, "only {differed} ever differed");
}

#[test]
fn a_permit_that_is_not_stateful_is_reported_and_not_widened() {
    let text = "version: 1\nmetadata:\n  name: x\ndefaults:\n  action: deny\nrules:\n  \
                - id: one-way\n    layer: packet\n    direction: inbound\n    action: allow\n    \
                protocol: tcp\n    destination:\n      ports: [22]\n    stateful: false\n";
    let policy = compile_str("x", text, &options()).policy.unwrap();
    let losses = nft_losses(&policy);
    assert_eq!(losses.len(), 1);
    assert_eq!(
        (losses[0].rule.as_str(), losses[0].effect),
        ("one-way", LossEffect::RepliesBlocked)
    );
    assert!(!nft_ruleset(&policy, NftMode::Exact).contains("established"));
}

/// Rare enough that random policies seldom hit it. The provisional permit ends
/// its stage, so the plain allow after it is never consulted and the deeper deny
/// wins. Take the permit out and the allow answers first: port 22 opens.
#[test]
fn a_missing_provisional_permit_that_opens_a_port_is_reported_as_such() {
    let policy = |schedule: &str| {
        let text = format!(
            "version: 1\nmetadata:\n  name: x\ndefaults:\n  action: allow\n\
             network_profile:\n  perimeter_crossing_requires_dpi: false\nrules:\n  \
             - id: inspect\n    priority: 10\n    layer: packet\n    action: allow-inspect\n    protocol: tcp\n{schedule}  \
             - id: plain\n    priority: 20\n    layer: packet\n    action: allow\n  \
             - id: deeper\n    priority: 10\n    layer: stream\n    action: deny\n    protocol: tcp\n    \
             destination:\n      ports: [22]\n"
        );
        let c = compile_str("x", &text, &options());
        assert!(c.is_ok(), "{}", c.render());
        c.policy.unwrap()
    };
    let always = policy("");
    assert!(every_difference_is_reported("always", &always) > 0);
    assert_eq!(nft_losses(&always)[0].effect, LossEffect::NotInspected);

    let scheduled = policy(
        "    schedule:\n      days: weekdays\n      start: \"09:00\"\n      end: \"17:00\"\n",
    );
    assert!(every_difference_is_reported("scheduled", &scheduled) > 0);
    assert_eq!(nft_losses(&scheduled)[0].effect, LossEffect::NotBlocked);
}
