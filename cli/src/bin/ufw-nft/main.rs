//! `ufw-nft` — enforce a Unified Firewall policy on this host with nftables.
//!
//! This is **real enforcement**, not a simulator. It compiles a policy with the
//! project's own compiler, renders the Linux nftables artifact, and loads it
//! into the running kernel with `nft`. From the moment `apply` returns, the
//! kernel's netfilter hooks are deciding this machine's packets against the
//! policy.
//!
//! # Scope, honestly
//!
//! nftables expresses the packet-layer policy — addresses, ports, protocols,
//! directions. It cannot express the identity (which signed program) or DPI
//! (payload) predicates; those are the kernel module's job.
//!
//! So a policy that depends on them cannot be loaded as written, and `apply`
//! refuses it, naming each rule and what its absence would do to traffic. That
//! matters in both directions: a missing deny lets something through, and a
//! missing allow under a default-deny policy takes a web server offline.
//! `--packet-only` is the operator saying "I have read that; load the rest".
//!
//! # Not locking yourself out
//!
//! A default-deny policy blocks everything it does not explicitly allow, which
//! on a live machine can cut your own access. Three guards:
//!
//! * Every live SSH login is checked against the new rules first, and a policy
//!   that would cut one off is not loaded (see [`ssh_guard`]).
//! * Over SSH, a default-deny policy is loaded **on trial**. Unless the operator
//!   runs `confirm` in time, a detached timer puts back what was there before,
//!   even if this process, or the whole terminal, is gone.
//! * `trial <policy> <secs>` asks for the same thing explicitly.
//!
//! Everything lives in one table, `inet ufw`, so `revert` removes exactly what
//! this tool added and touches no other firewall rules on the host.

mod alerts;
mod audit;
mod cloudflare;
mod dashboard;
mod drift;
mod host_report;
mod knock;
mod learn;
mod license;
mod outgoing;
mod ssh_guard;
mod state;
mod web;

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};

use ufw_policy_lang::compiler::linux::{
    nft_losses, nft_ruleset, LossEffect, NftLoss, NftMode, DEFAULT_RULE,
};
use ufw_policy_lang::error::codes;
use ufw_policy_lang::{compile_with_loader, CompileOptions, FsLoader, LocalRules, SourceLoader};
use ufw_shared::cloudflare::NAME as CLOUDFLARE;
use ufw_shared::json::{self, Json, JsonWriter};
use ufw_shared::policy_types::{Cidr, CompiledPolicy, Decision};
use ufw_shared::Platform;

use state::State;

/// How long a default-deny policy applied over SSH waits for `confirm`. Long
/// enough to open a second session and look at the site; short enough to sit
/// out if it went wrong.
const CONFIRM_SECS: u64 = 120;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let cmd = args.first().map(String::as_str);
    let rest = args.get(1..).unwrap_or(&[]);

    let result = match cmd {
        Some("apply") => cmd_apply(rest),
        Some("boot-apply") => cmd_boot_apply(rest),
        Some("trial") => cmd_trial(rest),
        Some("confirm") => cmd_confirm(),
        // Not in the usage text: this is what a trial's timer runs.
        Some("expire-trial") => cmd_expire_trial(rest),
        Some("status") => cmd_status(),
        Some("revert") => cmd_revert(rest),
        Some("check") => cmd_check(rest),
        Some("render") => cmd_render(rest),
        Some("dashboard") => cmd_dashboard(rest),
        Some("knock") => cmd_knock(rest),
        Some("learn") => learn::cmd_learn(rest),
        Some("audit") => match audit::cmd_audit(rest) {
            Ok(true) => Ok(()),
            Ok(false) => return ExitCode::from(2),
            Err(e) => Err(e),
        },
        Some("alerts") => alerts::cmd_alerts(rest),
        Some("cloudflare") => cloudflare::cmd_cloudflare(rest),
        Some("license") => license::cmd_license(rest),
        Some("-h") | Some("--help") | None => {
            print_usage();
            return ExitCode::SUCCESS;
        }
        Some("-V") | Some("--version") => {
            println!("ufw-nft {}", ufw_shared::constants::VERSION);
            return ExitCode::SUCCESS;
        }
        Some(other) => Err(format!("unknown command `{other}` (try --help)")),
    };

    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("ufw-nft: {e}");
            ExitCode::FAILURE
        }
    }
}

fn print_usage() {
    println!(
        "\
ufw-nft — enforce a Unified Firewall policy on this host with nftables

USAGE:
    ufw-nft apply  <policy.yaml>          Compile the policy and load it into the kernel, replacing
                                          the previous one. Refuses a policy with rules nftables
                                          cannot express, and one that would cut a live SSH login.
                   [--packet-only]        Load it without those rules; prints exactly what is lost
                   [--confirm-within S]   Undo it after S seconds unless `confirm` is run. Always on
                                          (120 s) for a default-deny policy applied over SSH.
                   [--git-in DIR]         Also look in DIR for git repositories that fetch over SSH,
                                          and say which of them the policy would cut off. Repeatable.
    ufw-nft trial  <policy.yaml> <secs>   Same as apply --confirm-within <secs>
    ufw-nft confirm                       Keep the policy that is on trial
    ufw-nft boot-apply [fallback.yaml]    Restore the last-applied policy at boot (for systemd)
    ufw-nft status                        Show the loaded ruleset and per-rule counters
    ufw-nft revert                        Remove the ruleset (table inet ufw)
    ufw-nft check  <policy.yaml>          Compile and validate with nft, loading nothing, and show
                                          which ports it opens and closes on this host, and which
                   [--git-in DIR]         connections of this host it would stop
    ufw-nft render <policy.yaml>          Print the exact ruleset `apply` would load
    ufw-nft dashboard [addr:port]         Serve the live web console (default 127.0.0.1:8787)
                      [--tls-cert F --tls-key F --tls-client-ca F]
                                          Serve it over mTLS: a client certificate that chains to
                                          --tls-client-ca is mapped to an RBAC role by its SHA-256
                                          fingerprint (console-auth.json). Needs a --features tls build.
    ufw-nft knock  <port> <k1> <k2>…      Hide a port behind a knock sequence (off | status)
    ufw-nft learn  start|show|propose|stop
                                          Note which user connects where, and propose outbound rules
                                          per user from it. Blocks nothing and loads no rule.
    ufw-nft cloudflare status             Show the list of Cloudflare's addresses, its date, and who uses it
    ufw-nft cloudflare update             Get the current list, check it, and put it into force in the
                                          loaded rules, the WAF and the never-block list. Any doubt
                                          keeps the last good one ({timer} runs this).
    ufw-nft audit [--backups <folder>]    Look for what a firewall cannot fix: SSH logins, programs
                                          and Docker ports open to everyone, missing security
                                          updates, old backups. Changes nothing. Ends with 2 if
                                          there is something to do
    ufw-nft alerts status|test            Show what is reported and where to; send a test message
    ufw-nft alerts set-webhook            Ask for the address to send alerts to (kept for root only)
    ufw-nft alerts check                  Look once: changed rules, stopped services, SSH logins from
                                          new addresses, attacks ({alerts} runs this every minute)
    ufw-nft license activate <KEY>        Activate this machine (node-locked, one key one machine)
    ufw-nft license status [--refresh]    Show the license state (and re-check online with --refresh)
    ufw-nft license check                 Re-validate online. A lapsed key blocks changes; loaded
                                          rules stay in force
    ufw-nft --version | --help

This is real enforcement: after `apply`, the kernel filters this machine's
traffic against the policy. It covers the packet-layer policy (addresses,
ports, protocols); identity and DPI rules need the kernel module. Loading
rules needs root — run these with sudo. Everything is confined to the
`inet ufw` table, so `revert` removes exactly what was added.

The dashboard shows, live: every rule with its packet counters, every denied
or alerted packet with the rule and reason that produced it, attack-pattern
analysis per source, and this host's listening services and connections.

A bare policy name is looked up under {POLICY_DIR} —
`apply default_deny` finds base/default_deny.yaml there.

Rules of this one host (its SSH port, where its deploys fetch from) belong in
{LOCAL_RULES}. They are added to every policy
loaded here, and no upgrade changes that file.",
        timer = cloudflare::TIMER,
        alerts = alerts::TIMER
    );
}

// --- commands --------------------------------------------------------------

/// `<policy> [--packet-only] [--confirm-within SECS] [--git-in DIR]…`.
struct LoadArgs {
    path: PathBuf,
    mode: NftMode,
    confirm_within: Option<u64>,
    /// Folders to look in for git repositories that use SSH.
    git_in: Vec<PathBuf>,
}

impl LoadArgs {
    fn report(&self, compiled: &CompiledRuleset) -> Result<String, String> {
        let git = if self.git_in.is_empty() {
            None
        } else {
            Some(outgoing::git_over_ssh(&self.git_in)?)
        };
        Ok(host_report::report(compiled, git.as_ref()))
    }
}

fn load_args(args: &[String]) -> Result<LoadArgs, String> {
    let mut name = None;
    let mut mode = NftMode::Exact;
    let mut confirm_within = None;
    let mut git_in = Vec::new();
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--packet-only" => mode = NftMode::PacketOnly,
            "--confirm-within" => {
                let v = it
                    .next()
                    .ok_or("--confirm-within needs a number of seconds")?;
                confirm_within = Some(trial_secs(v)?);
            }
            "--git-in" => git_in.push(it.next().ok_or("--git-in needs a folder")?.into()),
            f if f.starts_with("--") => return Err(format!("unknown flag {f}")),
            _ if name.is_none() => name = Some(a),
            _ => return Err(format!("unexpected argument {a}")),
        }
    }
    Ok(LoadArgs {
        path: resolve_policy(name.ok_or("usage: ufw-nft apply <policy.yaml>")?)?,
        mode,
        confirm_within,
        git_in,
    })
}

fn trial_secs(v: &str) -> Result<u64, String> {
    match v.parse() {
        Ok(0) => Err("the trial duration must be at least 1 second".into()),
        Ok(n) => Ok(n),
        Err(_) => Err(format!("`{v}` is not a number of seconds")),
    }
}

fn cmd_apply(args: &[String]) -> Result<(), String> {
    load_policy(&load_args(args)?)
}

fn cmd_trial(args: &[String]) -> Result<(), String> {
    // `trial <policy> <secs>` with any flags after or between.
    let secs = args
        .iter()
        .enumerate()
        .filter(|(i, a)| !a.starts_with("--") && (*i == 0 || args[i - 1] != "--git-in"))
        .nth(1)
        .map(|(i, _)| i)
        .ok_or("usage: ufw-nft trial <policy.yaml> <secs>")?;
    let mut rest = args.to_vec();
    let secs = trial_secs(&rest.remove(secs))?;
    let mut load = load_args(&rest)?;
    load.confirm_within = Some(secs);
    load_policy(&load)
}

/// Every check that can stop a policy, then the load. Nothing touches the
/// running rules until all of them have passed.
fn load_policy(args: &LoadArgs) -> Result<(), String> {
    let compiled = compile_ruleset(&args.path, args.mode)?;
    if !compiled.losses.is_empty() && args.mode == NftMode::Exact {
        return Err(format!(
            "not applied: nftables cannot express {} of this policy's rules, and without \
             them different traffic gets through:\n\n{}\n\
             \n  Those rules need the kernel module. To load the rest anyway:\n    \
             ufw-nft apply {} --packet-only\n  Nothing was changed.",
            compiled.losses.len(),
            describe_losses(&compiled.losses),
            args.path.display(),
        ));
    }
    // Loading what is in force already changes nothing.
    let in_force = state::load().is_some_and(|st| st.ruleset == compiled.nft);
    if !in_force {
        license::permits_changes()?;
    }
    let sessions = ssh_guard::sessions();
    ssh_guard::check(&compiled.policy, args.mode, &sessions)?;
    // The kernel's own parser validates it before we commit anything live.
    nft_pipe(&compiled.nft, true)
        .map_err(|e| format!("the generated ruleset failed nft's own check: {e}"))?;

    println!("{}", args.report(&compiled)?);

    let trial = match args.confirm_within {
        None if compiled.restrictive && !sessions.is_empty() => Some(CONFIRM_SECS),
        asked => asked,
    };
    let mut record = State::new(&args.path, &compiled);
    let _lock = state::Lock::take()?;
    let _tracking = compiled.restrictive.then(Tracking::start).transpose()?;
    match trial {
        Some(secs) => start_trial(&mut record, secs)?,
        None => {
            nft_pipe(&record.ruleset, false)?;
            if let Err(e) = record.save() {
                eprintln!(
                    "  \u{26a0} could not record the policy ({e}): the next boot will not restore it, \
                     and a trial that was running will still end on its timer."
                );
            }
        }
    }

    println!(
        "applied: {} is now enforced by the kernel (table inet ufw)",
        args.path.display()
    );
    if !compiled.losses.is_empty() {
        println!(
            "\n  \u{26a0} PACKET-ONLY: these rules are NOT in force:\n\n{}",
            describe_losses(&compiled.losses)
        );
    }
    if compiled.restrictive {
        println!(
            "\n  \u{26a0} default-drop policy: traffic this policy does not explicitly allow is now BLOCKED."
        );
    }
    if let Some(secs) = trial {
        println!(
            "\n  \u{23f1} ON TRIAL: in {secs}s this is undone and the previous rules come back,\n     \
             even if this terminal closes.\n     \
             1. {}\n     \
             2. keep it:   sudo ufw-nft confirm",
            if sessions.is_empty() {
                "check that everything you need still works"
            } else {
                "open a SECOND SSH session, and check your site; this session proves nothing"
            }
        );
    }
    println!("\n  inspect:  ufw-nft status");
    println!("  watch:    ufw-nft dashboard   (live rules, denials, attacks)");
    println!("  remove:   ufw-nft revert   (or: sudo nft delete table inet ufw)");
    Ok(())
}

/// Connection tracking, switched on shortly before a default-deny policy loads.
///
/// Linux tracks connections only while some rule asks it to. On a host where
/// none did, the kernel meets every open connection in the middle: the next
/// packet the *server* sends looks like a new outbound connection and is
/// dropped, and the operator's terminal freezes until they press a key. Half a
/// second of tracking with nothing blocked lets it see that traffic first.
struct Tracking;

const TRACKING_TABLE: &str = "ufw_tracking";

impl Tracking {
    fn start() -> Result<Tracking, String> {
        let chain = |hook: &str| {
            format!(
                "chain {hook} {{ type filter hook {hook} priority 0; policy accept; \
                 ct state established continue; }}\n"
            )
        };
        nft_pipe(
            &format!(
                "table inet {TRACKING_TABLE} {{\n{}{}}}\n",
                chain("input"),
                chain("output")
            ),
            false,
        )?;
        // Printed after tracking starts, on purpose: over SSH this line is the
        // traffic that makes the operator's own session known.
        println!("checks passed; loading ...");
        let _ = std::io::stdout().flush();
        std::thread::sleep(std::time::Duration::from_millis(500));
        Ok(Tracking)
    }
}

impl Drop for Tracking {
    fn drop(&mut self) {
        // By now the policy's own rules keep tracking on, or nothing was loaded.
        let _ = nft_run(&["delete", "table", "inet", TRACKING_TABLE]);
    }
}

/// The rules a policy loses in nftables, one per line, with the consequence
/// first: that is what the operator has to decide about.
fn describe_losses(losses: &[NftLoss]) -> String {
    let mut out = String::new();
    for l in losses {
        let effect = match l.effect {
            LossEffect::NotInspected => "let through without payload inspection",
            LossEffect::Blocked => "BLOCKED: what this rule permits is dropped",
            LossEffect::NotBlocked => "NOT BLOCKED: what this rule stops gets through",
            LossEffect::RepliesBlocked => "BLOCKED after the first packet: replies are dropped",
        };
        out.push_str(&format!(
            "    {}\n        {effect}\n        because it {}\n",
            l.rule, l.why
        ));
    }
    out.truncate(out.trim_end().len());
    out
}

/// Load `record` for `secs` seconds. The caller holds the lock.
///
/// The order is what makes it safe: the record that says how to go back is on
/// disk, and the timer that will act on it is running, before any rule changes.
fn start_trial(record: &mut State, secs: u64) -> Result<(), String> {
    let on_disk = std::fs::read_to_string(state::STATE_PATH).ok();
    // What to go back to. A trial started during another one goes back past
    // both, to the last policy somebody confirmed.
    let (ruleset, previous) = match state::load() {
        Some(st) if st.is_trial() => (st.previous_ruleset.clone(), st.previous()),
        st => (loaded_ruleset(st.as_ref())?, st),
    };
    record.mode = "trial".into();
    record.trial_secs = secs;
    record.trial_id = format!("trial-{}-{}", state::now_unix(), std::process::id());
    record.previous_ruleset = ruleset;
    record.previous_state = previous.map(|p| p.to_json()).unwrap_or_default();
    record
        .save()
        .map_err(|e| format!("not applied: could not record how to undo the trial: {e}"))?;

    let undo_record = || match &on_disk {
        Some(text) => drop(state::save_text(text)),
        None => state::clear(),
    };
    if !arm_timer(&record.trial_id, secs) {
        undo_record();
        return Err("not applied: could not start the timer that would undo it".into());
    }
    nft_pipe(&record.ruleset, false).map_err(|e| {
        // nft applies a file completely or not at all, so the old rules stand.
        undo_record();
        e
    })
}

/// The rules in force now, as text that loads them again. Empty: there are none.
fn loaded_ruleset(st: Option<&State>) -> Result<String, String> {
    let out = nft_run(&["-s", "list", "table", "inet", "ufw"])?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        return if is_missing_table(&err) {
            Ok(String::new())
        } else {
            Err(with_root_hint(err.trim()))
        };
    }
    Ok(match st {
        Some(st) if !st.ruleset.is_empty() => st.ruleset.clone(),
        // Loaded by a version that kept no text: the kernel's own listing.
        _ => format!(
            "add table inet ufw\ndelete table inet ufw\n{}",
            String::from_utf8_lossy(&out.stdout)
        ),
    })
}

/// Start the detached process that ends trial `id`. It outlives this process,
/// the shell and the terminal, which is the point: a lockout heals itself.
fn arm_timer(id: &str, secs: u64) -> bool {
    let Ok(me) = std::env::current_exe() else {
        return false;
    };
    // If this binary is gone or broken by then (an upgrade in the meantime),
    // removing the table is still better than staying locked out, but only while
    // this same trial is unconfirmed.
    let script = format!(
        "sleep {secs}; '{}' expire-trial {id} || \
         {{ grep -q {id} {state} && nft delete table inet ufw && rm -f {state}; }}",
        me.display().to_string().replace('\'', "'\\''"),
        state = state::STATE_PATH,
    );
    spawn_detached(&script)
}

/// Keep the policy that is on trial.
fn cmd_confirm() -> Result<(), String> {
    let _lock = state::Lock::take()?;
    let mut st = match state::load() {
        Some(st) if st.is_trial() => st,
        _ => {
            return Err(
                "nothing to confirm: no policy is on trial (if one was, its time ran out and \
                 the previous rules are back)"
                    .into(),
            )
        }
    };
    st.mode = "apply".into();
    st.trial_secs = 0;
    st.trial_id.clear();
    st.previous_ruleset.clear();
    st.previous_state.clear();
    st.save()
        .map_err(|e| format!("not confirmed, the trial will still end on its timer: {e}"))?;
    println!(
        "confirmed: {} stays in force, and is restored at boot",
        st.policy_path
    );
    Ok(())
}

/// End trial `id` if it is still running: put back the previous rules and the
/// record that goes with them.
fn cmd_expire_trial(args: &[String]) -> Result<(), String> {
    let id = args.first().ok_or("usage: ufw-nft expire-trial <id>")?;
    let _lock = state::Lock::take()?;
    let st = match state::load() {
        Some(st) if st.is_trial() && st.trial_id == *id => st,
        // Confirmed, replaced or reverted in the meantime: nothing of ours left.
        _ => return Ok(()),
    };
    // No table means someone took the firewall down during the trial. Its record
    // still has to go, but bringing rules back would override them.
    if !loaded_ruleset(None)?.is_empty() {
        let restored =
            !st.previous_ruleset.is_empty() && nft_pipe(&st.previous_ruleset, false).is_ok();
        if !restored {
            nft_run(&["delete", "table", "inet", "ufw"])?;
        }
    }
    match st.previous() {
        Some(previous) => previous.save(),
        None => {
            state::clear();
            Ok(())
        }
    }
}

/// Re-establish the kernel ruleset at boot. nftables does not persist across a
/// reboot, so a systemd oneshot calls this to load the firewall again. It
/// restores whatever policy was last applied and confirmed, as the exact rules
/// that were loaded then; if nothing was recorded it applies the fallback policy
/// named as an argument (the installer points this at the monitor baseline, so a
/// fresh box still comes up protected).
///
/// A trial that the reboot interrupted was never confirmed, so the policy before
/// it is what comes back.
///
/// Unlike `apply`, nothing here refuses: there is no operator to read a refusal,
/// and the alternative would be a host that comes up with no firewall. That goes
/// for a lapsed licence, too. Only a machine that never had one, and so never had
/// rules either, gets none here.
fn cmd_boot_apply(args: &[String]) -> Result<(), String> {
    if let Some(warning) = license::warning() {
        eprintln!("boot: \u{26a0} {warning}");
    }
    let _lock = state::Lock::take()?;
    let recorded = match state::load() {
        Some(st) if st.is_trial() => {
            eprintln!(
                "boot: {} was on trial and never confirmed; going back to the policy before it",
                st.policy_path
            );
            st.previous()
        }
        st => st,
    };
    if let Some(st) = recorded.filter(|st| !st.policy_path.is_empty()) {
        match boot_restore(&st) {
            Ok(()) => {
                println!(
                    "boot: restored last-applied policy {} (table inet ufw){}",
                    st.policy_path,
                    if st.restrictive {
                        " — default-drop"
                    } else {
                        ""
                    }
                );
                return Ok(());
            }
            Err(e) => eprintln!(
                "  \u{26a0} could not restore {}: {e}; using the fallback",
                st.policy_path
            ),
        }
    }

    if license::never_activated() {
        eprintln!("boot: NO RULES ARE LOADED by this firewall.");
        return Ok(());
    }
    let fallback = args.first().ok_or_else(|| {
        "no recorded policy to restore and no fallback policy given \
         (usage: ufw-nft boot-apply <fallback.yaml>)"
            .to_string()
    })?;
    let path = resolve_policy(fallback)?;
    let compiled = boot_load(&path, NftMode::Exact)?;
    println!(
        "boot: applied fallback policy {} (table inet ufw){}",
        path.display(),
        if compiled.restrictive {
            " — default-drop"
        } else {
            ""
        }
    );
    Ok(())
}

/// Bring back `st`: the exact text that was loaded, or, for a record that has
/// none (or none this nft accepts), its policy file compiled again.
fn boot_restore(st: &State) -> Result<(), String> {
    if !st.ruleset.is_empty() {
        match nft_pipe(&st.ruleset, false) {
            Ok(()) => return st.save().or_else(note_unrecorded),
            Err(e) => eprintln!("  note: the recorded rules did not load ({e}); recompiling"),
        }
    }
    let mode = if st.packet_only {
        NftMode::PacketOnly
    } else {
        NftMode::Exact
    };
    boot_load(Path::new(&st.policy_path), mode).map(drop)
}

fn boot_load(path: &Path, mode: NftMode) -> Result<CompiledRuleset, String> {
    // A mistake in the operator's own file must not leave the host without any
    // rules. Nobody is there to correct it.
    let compiled = compile_ruleset(path, mode).or_else(|e| {
        let without = compile_with(path, mode, None)?;
        eprintln!("  \u{26a0} loading without your own rules from {LOCAL_RULES}: {e}");
        Ok::<_, String>(without)
    })?;
    if !compiled.losses.is_empty() {
        eprintln!(
            "  \u{26a0} {} is loaded without these rules:\n{}",
            path.display(),
            describe_losses(&compiled.losses)
        );
    }
    nft_pipe(&compiled.nft, false)?;
    State::new(path, &compiled)
        .save()
        .or_else(note_unrecorded)?;
    Ok(compiled)
}

/// At boot the rules matter more than the note about them.
fn note_unrecorded(e: String) -> Result<(), String> {
    eprintln!("  note: could not record the restored policy: {e}");
    Ok(())
}

/// Compile and validate with `nft -c`, loading nothing. This is the command
/// to run in CI or before a change window: it exercises the exact bytes
/// `apply` would commit, against the kernel's own parser.
///
/// Rules nftables cannot express are listed rather than failed on, so that a
/// policy written for the kernel module can still be checked here.
fn cmd_check(args: &[String]) -> Result<(), String> {
    let args = load_args(args)?;
    let (path, mode) = (&args.path, args.mode);
    let compiled = compile_ruleset(path, mode)?;
    nft_pipe(&compiled.nft, true)
        .map_err(|e| format!("the generated ruleset failed nft's own check: {e}"))?;
    if !compiled.losses.is_empty() {
        println!(
            "note: `apply` {} these rules, which nftables cannot express:\n\n{}\n",
            match mode {
                NftMode::Exact => "will refuse this policy (without --packet-only) because of",
                NftMode::PacketOnly => "--packet-only loads this policy without",
            },
            describe_losses(&compiled.losses)
        );
    }
    println!("{}", args.report(&compiled)?);
    println!(
        "ok: {} compiles to a ruleset nft accepts ({} would be enforced; nothing was loaded)",
        path.display(),
        if compiled.restrictive {
            "default-drop"
        } else {
            "default-accept"
        }
    );
    Ok(())
}

/// Print the exact instrumented ruleset `apply` would feed to nft.
fn cmd_render(args: &[String]) -> Result<(), String> {
    let LoadArgs { path, mode, .. } = load_args(args)?;
    let compiled = compile_ruleset(&path, mode)?;
    print!("{}", compiled.nft);
    Ok(())
}

fn cmd_dashboard(args: &[String]) -> Result<(), String> {
    // The first non-flag argument is the bind address; the rest configure TLS.
    // Each `--tls-*` flag consumes the following argument as a file path.
    let mut bind: Option<String> = None;
    let mut tls = dashboard::TlsOptions::default();
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        let value = |i: usize| -> Result<std::path::PathBuf, String> {
            args.get(i + 1)
                .map(std::path::PathBuf::from)
                .ok_or_else(|| format!("{a} needs a file path"))
        };
        match a {
            "--tls-cert" => {
                tls.cert_path = Some(value(i)?);
                i += 1;
            }
            "--tls-key" => {
                tls.key_path = Some(value(i)?);
                i += 1;
            }
            "--tls-client-ca" => {
                tls.client_ca_path = Some(value(i)?);
                i += 1;
            }
            _ if a.starts_with("--") => return Err(format!("unknown flag {a}")),
            _ if bind.is_none() => bind = Some(a.to_string()),
            _ => return Err(format!("unexpected argument {a}")),
        }
        i += 1;
    }
    let bind = match bind.as_deref() {
        None => "127.0.0.1:8787".to_string(),
        Some(a) if a.contains(':') => a.to_string(),
        Some(port) => format!("127.0.0.1:{port}"),
    };
    dashboard::serve(&bind, &tls)
}

/// Port knocking: `ufw-nft knock <protected> <p1> <p2> [p3 …] [--ttl secs]`,
/// `ufw-nft knock off`, `ufw-nft knock status`.
fn cmd_knock(args: &[String]) -> Result<(), String> {
    match args.first().map(String::as_str) {
        None => Err("usage: ufw-nft knock <protected-port> <knock1> <knock2> [knock3 …] [--ttl secs]\n       ufw-nft knock off | status".into()),
        Some("off") => {
            let out = nft_run(&["delete", "table", "inet", "ufw_knock"])?;
            if out.status.success() {
                println!("port knocking removed (table inet ufw_knock)");
                Ok(())
            } else {
                let err = String::from_utf8_lossy(&out.stderr);
                if is_missing_table(&err) {
                    println!("port knocking was not active");
                    Ok(())
                } else {
                    Err(with_root_hint(err.trim()))
                }
            }
        }
        Some("status") => {
            let out = nft_run(&["list", "table", "inet", "ufw_knock"])?;
            if out.status.success() {
                print!("{}", String::from_utf8_lossy(&out.stdout));
                Ok(())
            } else {
                println!("port knocking is not active (run: ufw-nft knock <port> <k1> <k2>)");
                Ok(())
            }
        }
        Some(_) => {
            // Parse: <protected> <k1> <k2> [k3…] [--ttl secs]
            let mut ttl = 3600u64;
            let mut ports: Vec<u16> = Vec::new();
            let mut it = args.iter();
            while let Some(a) = it.next() {
                if a == "--ttl" {
                    ttl = it
                        .next()
                        .and_then(|s| s.parse().ok())
                        .ok_or("--ttl needs a number of seconds")?;
                } else {
                    ports.push(
                        a.parse::<u16>()
                            .map_err(|_| format!("`{a}` is not a valid port"))?,
                    );
                }
            }
            if ports.len() < 3 {
                return Err(
                    "usage: ufw-nft knock <protected-port> <knock1> <knock2> [knock3 …]".into(),
                );
            }
            let protected = ports[0];
            let knocks = &ports[1..];
            knock::validate(protected, knocks)?;
            let prog = knock::program(protected, knocks, ttl);
            // The kernel's own parser validates it before we load anything.
            nft_pipe(&prog, true)
                .map_err(|e| format!("the generated knock ruleset failed nft's own check: {e}"))?;
            nft_pipe(&prog, false)?;
            let seq = knocks
                .iter()
                .map(|p| p.to_string())
                .collect::<Vec<_>>()
                .join(" ");
            println!(
                "port knocking active: TCP {protected} is now hidden — dropped until the sequence is knocked."
            );
            println!("\n  knock, in order (each a TCP SYN within 10s of the last), then connect:");
            println!("    for p in {seq}; do nmap -Pn --host-timeout 1 -p $p <this-host> >/dev/null; done");
            println!("    # or:  for p in {seq}; do (exec 3<>/dev/tcp/<this-host>/$p) 2>/dev/null; done");
            println!("  an admitted source keeps access for {ttl}s.");
            println!("\n  applies-when: your policy does not itself drop {protected} (default-allow, or leave {protected} unlisted).");
            println!("  inspect: ufw-nft knock status     remove: ufw-nft knock off");
            Ok(())
        }
    }
}

fn cmd_status() -> Result<(), String> {
    if let Some(warning) = license::warning() {
        eprintln!("\u{26a0} {warning}");
    }
    if let Some(warning) = drift::warning() {
        eprintln!("\u{26a0} {warning}");
    }
    let out = nft_run(&["-t", "list", "table", "inet", "ufw"])?;
    if out.status.success() {
        print!("{}", String::from_utf8_lossy(&out.stdout));
        Ok(())
    } else {
        let err = String::from_utf8_lossy(&out.stderr);
        if is_missing_table(&err) {
            println!("no ufw ruleset is loaded (run `ufw-nft apply <policy.yaml>`)");
            Ok(())
        } else {
            Err(with_root_hint(err.trim()))
        }
    }
}

/// Remove the loaded ruleset. By default this also forgets the recorded policy,
/// so a plain `revert` means "turn my firewall off". `--keep-state` removes only
/// the runtime table and leaves the record intact — that is what the boot
/// service's ExecStop uses, so stopping the service (or a normal shutdown, where
/// the rules would vanish anyway) does not erase what the next boot must restore.
fn cmd_revert(args: &[String]) -> Result<(), String> {
    let keep_state = args.iter().any(|a| a == "--keep-state");
    let _lock = state::Lock::take()?;
    let out = nft_run(&["delete", "table", "inet", "ufw"])?;
    if out.status.success() {
        if !keep_state {
            state::clear();
        }
        println!(
            "{}",
            if keep_state {
                "removed table inet ufw (kept the recorded policy so the next boot restores it)"
            } else {
                "reverted: removed table inet ufw; this tool's rules are no longer enforced"
            }
        );
        if !keep_state && license::warning().is_some() {
            println!(
                "  \u{26a0} these rules cannot be loaded again until the licence is in order \
                 (ufw-nft license status)"
            );
        }
        Ok(())
    } else {
        let err = String::from_utf8_lossy(&out.stderr);
        if is_missing_table(&err) {
            if !keep_state {
                state::clear();
            }
            println!("nothing to revert: no `inet ufw` table is loaded");
            Ok(())
        } else {
            Err(with_root_hint(err.trim()))
        }
    }
}

// --- compilation -----------------------------------------------------------

/// Where `make install` / install.sh put the shipped policies.
const POLICY_DIR: &str = "/etc/unified-firewall/policies";

/// The operator's own rules and groups, added to whichever policy is loaded.
pub const LOCAL_RULES: &str = "/etc/unified-firewall/local-rules.yaml";

/// Resolve a policy argument: an existing path wins; a bare name is looked up
/// under the installed policy tree, so `firewall apply default_deny` works
/// from any directory once the project is installed.
fn resolve_policy(arg: &str) -> Result<PathBuf, String> {
    let direct = Path::new(arg);
    if direct.exists() {
        return Ok(direct.to_path_buf());
    }
    // Only bare names get the search treatment; an explicit path that does
    // not exist should say so, not silently match something else.
    if !arg.contains('/') {
        let mut names = vec![arg.to_string()];
        if !arg.ends_with(".yaml") {
            names.push(format!("{arg}.yaml"));
        }
        for sub in ["", "base", "server", "hardening", "applications", "test"] {
            for name in &names {
                let candidate = Path::new(POLICY_DIR).join(sub).join(name);
                if candidate.is_file() {
                    return Ok(candidate);
                }
            }
        }
        return Err(format!(
            "`{arg}` is not a file here and not a policy under {POLICY_DIR}\n\
             (installed policies: try `ls -R {POLICY_DIR}`)"
        ));
    }
    Err(format!("`{arg}` does not exist"))
}

/// Everything `apply` needs to enforce a policy and everything the dashboard
/// later needs to explain it.
pub struct CompiledRuleset {
    /// The instrumented ruleset fed to nft.
    pub nft: String,
    /// The policy it was made from, for questions about what it decides.
    pub policy: CompiledPolicy,
    /// Rules nftables cannot honour, where that changes what gets through.
    pub losses: Vec<NftLoss>,
    /// Loaded in spite of `losses`, on the operator's word.
    pub packet_only: bool,
    /// Whether the policy defaults to drop, and so can lock its operator out.
    pub restrictive: bool,
    pub policy_name: String,
    pub revision: u64,
    /// The compiler's JSON model of the policy (`linux/ufw_policy.json`).
    pub policy_json: String,
    /// Rule name → the YAML `description:`, the human "why" the dashboard
    /// shows next to a denial.
    pub descriptions: Vec<(String, String)>,
    /// How much of it comes from [`LOCAL_RULES`]: rules and groups, counted.
    pub own: usize,
    /// What the operator should know about that file, such as a group that this
    /// policy has no use for.
    pub own_notes: Vec<String>,
    /// What it was made from, if the list of Cloudflare's addresses is part of it
    /// and it has to be made again when that changes.
    pub sources: Option<Sources>,
}

/// Everything a ruleset is compiled from, as text. The files it came from may be
/// edited later, and an edit is not in force until somebody applies it.
#[derive(Clone)]
pub struct Sources {
    /// Decides the rules' ids.
    name: String,
    text: String,
    includes: Vec<(String, String)>,
    local: Option<String>,
    /// What `cloudflare-ips` stood for.
    cloudflare: Vec<Cidr>,
}

impl Sources {
    fn uses_cloudflare(&self) -> bool {
        let texts = [Some(&self.text), self.local.as_ref()];
        let texts = texts.into_iter().flatten();
        texts
            .chain(self.includes.iter().map(|(_, t)| t))
            .any(|t| t.contains(CLOUDFLARE))
    }

    pub fn to_json(&self) -> String {
        let mut w = JsonWriter::with_capacity(8192);
        w.begin_object();
        w.str_field("name", &self.name);
        w.str_field("text", &self.text);
        w.opt_str_field("local", self.local.as_deref());
        w.begin_object_field("includes");
        for (target, text) in &self.includes {
            w.str_field(target, text);
        }
        w.end_object();
        let ranges: Vec<String> = self.cloudflare.iter().map(Cidr::to_string).collect();
        w.str_field("cloudflare", &ranges.join(" "));
        w.end_object();
        w.finish()
    }

    pub fn from_json(text: &str) -> Option<Sources> {
        let v = json::parse(text).ok()?;
        let s = |k: &str| v.get(k).and_then(Json::as_str).map(String::from);
        let Some(Json::Object(pairs)) = v.get("includes") else {
            return None;
        };
        let pairs = pairs.iter();
        Some(Sources {
            name: s("name")?,
            text: s("text")?,
            local: s("local"),
            cloudflare: s("cloudflare")?
                .split(' ')
                .map(Cidr::parse)
                .collect::<Option<_>>()?,
            includes: pairs
                .map(|(k, t)| Some((k.clone(), t.as_str()?.to_string())))
                .collect::<Option<_>>()?,
        })
    }
}

impl SourceLoader for Sources {
    fn load(&self, target: &str) -> Result<String, String> {
        let mut all = self.includes.iter();
        all.find(|(t, _)| t == target)
            .map(|(_, text)| text.clone())
            .ok_or(format!("`{target}` was not part of it"))
    }
}

/// Loads includes from disk and remembers them.
struct Remembering {
    disk: FsLoader,
    seen: std::cell::RefCell<Vec<(String, String)>>,
}

impl SourceLoader for Remembering {
    fn load(&self, target: &str) -> Result<String, String> {
        let text = self.disk.load(target)?;
        let mut seen = self.seen.borrow_mut();
        if !seen.iter().any(|(t, _)| t == target) {
            seen.push((target.to_string(), text.clone()));
        }
        Ok(text)
    }
}

/// Compile `path`, and the operator's own rules with it, to an nftables ruleset
/// with per-rule counters added.
fn compile_ruleset(path: &Path, mode: NftMode) -> Result<CompiledRuleset, String> {
    compile_with(path, mode, local_rules()?)
}

fn local_rules() -> Result<Option<LocalRules>, String> {
    match std::fs::read_to_string(LOCAL_RULES) {
        Ok(text) => Ok(Some(LocalRules {
            name: LOCAL_RULES.into(),
            text,
        })),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        // Left out without a word, they would be missed at the next deploy.
        Err(e) => Err(format!("{LOCAL_RULES}: {e}")),
    }
}

fn compile_with(
    path: &Path,
    mode: NftMode,
    local: Option<LocalRules>,
) -> Result<CompiledRuleset, String> {
    let at = |e: String| format!("{}: {e}", path.display());
    let mut sources = Sources {
        name: path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("policy")
            .to_string(),
        text: std::fs::read_to_string(path).map_err(|e| at(e.to_string()))?,
        includes: Vec::new(),
        local: local.map(|l| l.text),
        cloudflare: cloudflare::current().ranges,
    };
    let disk = Remembering {
        disk: FsLoader {
            base: path.parent().unwrap_or(Path::new(".")).to_path_buf(),
        },
        seen: Default::default(),
    };
    let mut done = compile(&sources, &disk, mode)
        .map_err(|e| format!("{e}{} failed to compile", path.display()))?;
    sources.includes = disk.seen.into_inner();
    done.sources = sources.uses_cloudflare().then_some(sources);
    Ok(done)
}

/// Compile what was applied before once more.
fn compile_sources(s: &Sources, mode: NftMode) -> Result<CompiledRuleset, String> {
    compile(s, s, mode).map_err(|e| format!("{e}the applied policy failed to compile"))
}

fn compile(
    sources: &Sources,
    loader: &dyn SourceLoader,
    mode: NftMode,
) -> Result<CompiledRuleset, String> {
    let mut descriptions = rule_descriptions(&sources.text);
    let mut own = 0;
    let local = sources.local.clone().map(|text| LocalRules {
        name: LOCAL_RULES.into(),
        text,
    });
    if let Some(l) = &local {
        descriptions.extend(rule_descriptions(&l.text));
        let (tokens, _) = ufw_policy_lang::lexer::tokenize(&l.text);
        let (doc, _) = ufw_policy_lang::parser::parse(&tokens);
        own = doc.rules.len() + doc.port_groups.len() + doc.address_groups.len();
    }
    descriptions.push((
        DEFAULT_RULE.into(),
        "No rule names this, and the policy blocks what it does not name.".into(),
    ));
    let opts = CompileOptions {
        local,
        user_id: Some(outgoing::user_id),
        cloudflare: Some(sources.cloudflare.clone()),
        platforms: vec![Platform::Linux],
        // The equivalence verifier compares three backends; enforcing on one
        // host does not need it, and skipping it keeps `apply` snappy.
        verify_equivalence: false,
        ..Default::default()
    };

    let comp = compile_with_loader(&sources.name, &sources.text, &opts, loader);
    let policy = match &comp.policy {
        Some(p) => p,
        None => {
            let rendered = comp.render();
            let sep = if rendered.is_empty() { "" } else { "\n" };
            return Err(format!("{rendered}{sep}"));
        }
    };
    let policy_name = policy.name.clone();
    let revision = policy.revision;

    let artifact = comp
        .artifact(Platform::Linux)
        .ok_or_else(|| "the compiler produced no Linux artifact".to_string())?;
    let policy_json = artifact
        .file("linux/ufw_policy.json")
        .map(|f| f.contents.clone())
        .unwrap_or_else(|| "{}".to_string());

    Ok(CompiledRuleset {
        nft: add_counters(&nft_ruleset(policy, mode)),
        policy: policy.clone(),
        losses: nft_losses(policy),
        packet_only: mode == NftMode::PacketOnly,
        restrictive: policy.default_action == Decision::Deny,
        policy_name,
        revision,
        policy_json,
        descriptions,
        own,
        own_notes: comp
            .diagnostics
            .iter()
            .filter(|d| d.code == codes::UNUSED_DEFINITION && d.message.contains(LOCAL_RULES))
            .map(|d| d.message.clone())
            .collect(),
        sources: None,
    })
}

/// Pull each rule's YAML `description:` back out of the source. Compiled
/// rules do not carry descriptions — the kernel has no use for prose — but
/// the dashboard does: it is the author's own words for *why* the rule
/// exists. Best-effort: a rule from an `include:` file simply has none.
fn rule_descriptions(text: &str) -> Vec<(String, String)> {
    let (tokens, _) = ufw_policy_lang::lexer::tokenize(text);
    let (doc, _) = ufw_policy_lang::parser::parse(&tokens);
    doc.rules
        .iter()
        .filter_map(|r| {
            let id = r.id.as_ref()?.value.clone();
            let desc = r.description.as_ref()?.value.clone();
            Some((id, desc))
        })
        .collect()
}

/// Add a `counter` to every rule so `status` shows real per-rule packet and
/// byte hits — the difference between "loaded" and "actually matching traffic".
/// Chain-policy lines (`type filter hook … policy drop;`) are left untouched.
fn add_counters(nft: &str) -> String {
    let mut out = String::with_capacity(nft.len() + 256);
    for line in nft.lines() {
        out.push_str(&counter_line(line));
        out.push('\n');
    }
    out
}

fn counter_line(line: &str) -> String {
    let trimmed = line.trim_start();
    // Structure, comments, and the chain declaration are never rules.
    if trimmed.is_empty()
        || trimmed.starts_with('#')
        || trimmed.starts_with("table ")
        || trimmed.starts_with("chain ")
        || trimmed.starts_with("type ")
        || trimmed.starts_with('}')
    {
        return line.to_string();
    }

    // A rule is `<matchers> <verdict> [comment "…"]`; the verdict is the token
    // right before `comment` (or the last token). Splitting off the comment
    // first keeps a rule name that contains "drop"/"accept" from being mistaken
    // for the verdict.
    let (head, comment) = match line.find(" comment ") {
        Some(i) => (&line[..i], &line[i..]),
        None => (line, ""),
    };
    let head = head.trim_end();
    for verdict in ["accept", "drop", "reject"] {
        if head.ends_with(verdict) && !head.ends_with(&format!("counter {verdict}")) {
            let base = &head[..head.len() - verdict.len()];
            return format!("{base}counter {verdict}{comment}");
        }
    }
    // Packet-only: a provisional permit hands the packet on to a later chain.
    if let Some(i) = head.rfind("goto ") {
        if !head[..i].ends_with("counter ") {
            return format!("{}counter {}{comment}", &head[..i], &head[i..]);
        }
    }
    // What is left alone: an alert's own line, which is a counter already, and
    // the log lines. Those are rate limited, so a counter there would show a
    // number that looks like the rule's traffic and is only a sample of it.
    line.to_string()
}

// --- nft plumbing ----------------------------------------------------------

/// Feed a ruleset to `nft -f -`. With `check_only`, `nft -c` validates without
/// committing.
fn nft_pipe(ruleset: &str, check_only: bool) -> Result<(), String> {
    let mut cmd = Command::new("nft");
    if check_only {
        cmd.arg("-c");
    }
    cmd.arg("-f")
        .arg("-")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = cmd.spawn().map_err(spawn_err)?;
    {
        let mut stdin = child
            .stdin
            .take()
            .ok_or_else(|| "could not write to nft".to_string())?;
        stdin
            .write_all(ruleset.as_bytes())
            .map_err(|e| format!("could not send the ruleset to nft: {e}"))?;
        // stdin drops here, closing the pipe so nft can finish.
    }
    let out = child
        .wait_with_output()
        .map_err(|e| format!("nft did not run: {e}"))?;
    if out.status.success() {
        Ok(())
    } else {
        Err(with_root_hint(String::from_utf8_lossy(&out.stderr).trim()))
    }
}

fn nft_run(args: &[&str]) -> Result<std::process::Output, String> {
    Command::new("nft").args(args).output().map_err(spawn_err)
}

/// Spawn a fire-and-forget shell command in its own session so it outlives this
/// process and the terminal. Returns whether it was launched.
fn spawn_detached(script: &str) -> bool {
    let quiet = |c: &mut Command| {
        c.stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
    };
    // `setsid` fully detaches; if it is missing, a plain spawn still survives
    // this process exiting, which is enough for the common case.
    let mut with_setsid = Command::new("setsid");
    with_setsid.arg("sh").arg("-c").arg(script);
    quiet(&mut with_setsid);
    if with_setsid.spawn().is_ok() {
        return true;
    }
    let mut plain = Command::new("sh");
    plain.arg("-c").arg(script);
    quiet(&mut plain);
    plain.spawn().is_ok()
}

fn spawn_err(e: std::io::Error) -> String {
    if e.kind() == std::io::ErrorKind::NotFound {
        "`nft` was not found; install nftables (Debian/Parrot: `sudo apt install nftables`)".into()
    } else {
        format!("could not run nft: {e}")
    }
}

fn is_missing_table(stderr: &str) -> bool {
    stderr.contains("No such file or directory") || stderr.contains("does not exist")
}

/// nftables refuses without CAP_NET_ADMIN; say so usefully instead of echoing a
/// bare "Operation not permitted".
fn with_root_hint(stderr: &str) -> String {
    if stderr.contains("permitted") || stderr.contains("Permission denied") {
        format!("{stderr}\n(loading firewall rules needs root — run this with `sudo`)")
    } else if stderr.is_empty() {
        "nft failed with no message".to_string()
    } else {
        stderr.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counters_are_added_to_rules_only() {
        let src = "\
table inet ufw {
    chain input {
        type filter hook input priority 0; policy drop;
        ip daddr { 127.0.0.0/8 } accept comment \"allow-loopback\"
        drop comment \"deny-inbound\"
    }
}";
        let out = add_counters(src);
        // The chain policy line is untouched.
        assert!(out.contains("type filter hook input priority 0; policy drop;"));
        assert!(!out.contains("policy counter drop"));
        // Rules gain a counter before their verdict, comments preserved.
        assert!(out.contains("accept comment \"allow-loopback\""));
        assert!(out.contains("counter accept comment \"allow-loopback\""));
        assert!(out.contains("counter drop comment \"deny-inbound\""));
    }

    #[test]
    fn counter_insertion_is_idempotent() {
        let once = counter_line("        drop comment \"x\"");
        let twice = counter_line(&once);
        assert_eq!(once, twice);
        assert!(once.contains("counter drop"));
    }

    #[test]
    fn alert_rules_are_counted_once_and_not_on_the_sampled_log_line() {
        let policy = "version: 1\nmetadata:\n  name: t\nrules:\n  - id: watch-db\n    \
                      layer: packet\n    action: alert\n    protocol: tcp\n";
        let c = ufw_policy_lang::compile_str("t", policy, &Default::default());
        let nft = add_counters(&nft_ruleset(&c.policy.unwrap(), NftMode::Exact));
        assert!(nft.contains("counter comment \"watch-db\""), "{nft}");
        for line in nft.lines().filter(|l| l.contains("log prefix")) {
            assert!(!line.contains("counter"), "{line}");
        }
        assert_eq!(add_counters(&nft), nft, "must be idempotent");
    }

    #[test]
    fn logged_drops_keep_their_log_statement_and_gain_a_counter() {
        let line = "        tcp dport { 23 } log prefix \"ufw#deny#no-telnet \" drop comment \"no-telnet\"";
        let once = counter_line(line);
        assert!(
            once.contains("log prefix \"ufw#deny#no-telnet \" counter drop"),
            "{once}"
        );
        assert_eq!(counter_line(&once), once, "must be idempotent");
    }

    #[test]
    fn a_hand_over_to_a_later_chain_is_counted_too() {
        let line = "        tcp dport { 443 } goto input_after_packet comment \"web\"";
        let once = counter_line(line);
        assert!(once.contains("counter goto input_after_packet comment"));
        assert_eq!(counter_line(&once), once, "must be idempotent");
    }

    #[test]
    fn structure_lines_are_left_alone() {
        for line in [
            "add table inet ufw",
            "delete table inet ufw",
            "table inet ufw {",
            "    set limit_00000007_v4 {",
            "        type ipv4_addr; size 65535; flags dynamic,timeout; timeout 10m;",
            "    chain output {",
            "    }",
            "}",
            "",
        ] {
            assert_eq!(counter_line(line), line);
        }
    }

    #[test]
    fn a_rule_name_containing_a_verdict_word_is_not_mistaken_for_one() {
        // The comment says "accept-dns" but the verdict is drop; the counter
        // must attach to the real verdict.
        let line = "        tcp dport 53 drop comment \"block-accept-dns\"";
        let out = counter_line(line);
        assert!(out.contains("counter drop comment \"block-accept-dns\""));
        assert!(!out.contains("counter accept"));
    }
}
