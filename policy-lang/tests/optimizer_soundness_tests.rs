//! Optimizing a policy must not change what it decides.
//!
//! The equivalence verifier cannot see a violation of this: it compares three
//! backends generated from the *optimized* policy, so a rule the optimizer
//! dropped by mistake is missing from all of them and they agree perfectly.

mod common;

use ufw_policy_lang::compiler::default_scenarios;
use ufw_policy_lang::optimizer::OptimizerOptions;
use ufw_policy_lang::{compile_str, CompileOptions};
use ufw_shared::policy_types::{CompiledPolicy, Decision};
use ufw_shared::Platform;

fn compile(text: &str, optimize: bool) -> Option<CompiledPolicy> {
    let c = compile_str(
        "optimizer",
        text,
        &CompileOptions {
            platforms: vec![Platform::Linux],
            verify_equivalence: false,
            optimizer: OptimizerOptions {
                eliminate_unreachable: optimize,
                eliminate_duplicates: optimize,
                ..Default::default()
            },
            ..Default::default()
        },
    );
    c.is_ok().then_some(c.policy).flatten()
}

#[test]
fn removing_rules_never_changes_a_verdict() {
    let (mut checked, mut shrank) = (0, 0);
    for seed in 1..=1500 {
        let text = common::random_policy(seed);
        let (Some(whole), Some(small)) = (compile(&text, false), compile(&text, true)) else {
            continue;
        };
        checked += 1;
        shrank += usize::from(small.rules.len() < whole.rules.len());
        for s in default_scenarios(&whole) {
            let ctx = s.context(&whole.network_profile);
            assert_eq!(
                small.evaluate(&ctx).decision,
                whole.evaluate(&ctx).decision,
                "seed {seed}: optimizing changed the verdict for {}\n{text}",
                s.name
            );
        }
    }
    assert!(checked > 1000, "only {checked} policies compiled");
    assert!(
        shrank > 100,
        "the optimizer only acted on {shrank} policies"
    );
}

/// The case that was wrong: `inspect` ends the packet stage for TCP, so `plain`
/// is not what decides it and does not make `deeper` unreachable.
#[test]
fn a_deny_behind_a_provisional_permit_survives_a_wider_allow() {
    let text = "version: 1\nmetadata:\n  name: x\ndefaults:\n  action: allow\n\
         network_profile:\n  perimeter_crossing_requires_dpi: false\nrules:\n  \
         - id: inspect\n    priority: 10\n    layer: packet\n    action: allow-inspect\n    protocol: tcp\n  \
         - id: plain\n    priority: 20\n    layer: packet\n    action: allow\n  \
         - id: deeper\n    priority: 10\n    layer: stream\n    action: deny\n    protocol: tcp\n    \
         destination:\n      ports: [22]\n";
    let policy = compile(text, true).unwrap();
    assert!(policy.rules.iter().any(|r| r.name == "deeper"));
    let denied = default_scenarios(&policy).iter().any(|s| {
        policy
            .evaluate(&s.context(&policy.network_profile))
            .decision
            == Decision::Deny
    });
    assert!(denied);
}

/// A limited allow lets some of the traffic it matches go on to the next rule,
/// so a deny written after it, which is what makes the limit bite under a
/// default-allow policy, is not unreachable.
#[test]
fn a_deny_after_a_rate_limited_allow_survives() {
    let text = "version: 1\nmetadata:\n  name: x\ndefaults:\n  action: allow\nrules:\n  \
         - id: some\n    priority: 10\n    layer: packet\n    direction: inbound\n    action: allow\n    \
         protocol: tcp\n    destination:\n      ports: [22]\n    rate_limit:\n      rate: 10\n      per: minute\n  \
         - id: rest\n    priority: 20\n    layer: packet\n    direction: inbound\n    action: deny\n    \
         protocol: tcp\n    destination:\n      ports: [22]\n";
    let policy = compile(text, true).unwrap();
    assert!(policy.rules.iter().any(|r| r.name == "rest"));
}
