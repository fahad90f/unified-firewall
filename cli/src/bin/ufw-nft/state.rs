//! What `apply` remembers — for the dashboard, for the next boot, and so that a
//! trial can put back what it replaced.
//!
//! nftables holds the rules but not the story: which policy file they came
//! from, when it was loaded, and the author's `description:` for each rule —
//! the "why" a denial gets shown with. It also forgets everything at reboot, so
//! the exact ruleset text that was loaded is kept here too: boot restores *what
//! was applied*, not whatever the policy file has been edited into since.
//!
//! A trial carries the whole previous record inside its own. Ending it — by its
//! timer or by a reboot — is then a matter of putting that record back.

use std::path::Path;
use std::time::{Duration, Instant, SystemTime};

use ufw_shared::json::{self, Json, JsonWriter};

use crate::CompiledRuleset;

/// Lives beside the daemon's state, in the directory the project owns.
pub const STATE_PATH: &str = "/var/lib/unified-firewall/ufw-nft-state.json";
const LOCK_PATH: &str = "/var/lib/unified-firewall/ufw-nft.lock";

#[derive(Clone, Default)]
pub struct State {
    pub policy_path: String,
    pub policy_name: String,
    pub revision: u64,
    /// "apply" or "trial".
    pub mode: String,
    /// Unix seconds when the ruleset was loaded.
    pub applied_at: u64,
    /// Trial duration; 0 for a plain apply.
    pub trial_secs: u64,
    /// Identifies one trial, so a timer can only ever end the trial it was
    /// started for.
    pub trial_id: String,
    pub restrictive: bool,
    /// Applied with `--packet-only`.
    pub packet_only: bool,
    /// The exact text that was loaded. Empty in records written by versions
    /// that did not keep it.
    pub ruleset: String,
    /// Trial only: the ruleset it replaced (empty: there was none) and the
    /// record that described it.
    pub previous_ruleset: String,
    pub previous_state: String,
    /// Rule name → YAML description.
    pub descriptions: Vec<(String, String)>,
    /// The compiler's JSON model of the policy.
    pub policy_json: String,
    /// What it was compiled from (see [`crate::Sources`]). Empty: it does not use
    /// Cloudflare's list, or was applied by a version that did not keep this.
    pub sources: String,
}

impl State {
    pub fn new(path: &Path, compiled: &CompiledRuleset) -> State {
        // Absolute, because the next boot does not start in this directory.
        let path = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
        State {
            policy_path: path.display().to_string(),
            policy_name: compiled.policy_name.clone(),
            revision: compiled.revision,
            mode: "apply".into(),
            applied_at: now_unix(),
            restrictive: compiled.restrictive,
            packet_only: compiled.packet_only,
            ruleset: compiled.nft.clone(),
            descriptions: compiled.descriptions.clone(),
            policy_json: compiled.policy_json.clone(),
            sources: compiled
                .sources
                .as_ref()
                .map_or(String::new(), |s| s.to_json()),
            ..Default::default()
        }
    }

    pub fn is_trial(&self) -> bool {
        self.mode == "trial"
    }

    /// The record to restore if this trial does not survive: the last one an
    /// operator confirmed.
    pub fn previous(&self) -> Option<State> {
        parse(&self.previous_state)
    }

    pub fn to_json(&self) -> String {
        let mut w = JsonWriter::with_capacity(8192);
        w.begin_object();
        w.str_field("policy_path", &self.policy_path);
        w.str_field("policy_name", &self.policy_name);
        w.u64_field("revision", self.revision);
        w.str_field("mode", &self.mode);
        w.u64_field("applied_at", self.applied_at);
        w.u64_field("trial_secs", self.trial_secs);
        w.str_field("trial_id", &self.trial_id);
        w.bool_field("restrictive", self.restrictive);
        w.bool_field("packet_only", self.packet_only);
        w.str_field("ruleset", &self.ruleset);
        w.str_field("previous_ruleset", &self.previous_ruleset);
        w.str_field("previous_state", &self.previous_state);
        w.begin_object_field("descriptions");
        for (name, desc) in &self.descriptions {
            w.str_field(name, desc);
        }
        w.end_object();
        // Kept as text: this file is read back here and by people, and the model
        // is only ever passed through.
        w.str_field("policy", &self.policy_json);
        w.str_field("sources", &self.sources);
        w.end_object();
        w.finish()
    }

    /// Write the record in one step, so a crash leaves the old one or the new
    /// one and never half of either.
    pub fn save(&self) -> Result<(), String> {
        save_text(&self.to_json())
    }
}

pub fn save_text(text: &str) -> Result<(), String> {
    let path = Path::new(STATE_PATH);
    let dir = path.parent().expect("constant has a parent");
    std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let tmp = format!("{STATE_PATH}.tmp.{}", std::process::id());
    std::fs::write(&tmp, text)
        .and_then(|()| std::fs::rename(&tmp, path))
        .map_err(|e| {
            let _ = std::fs::remove_file(&tmp);
            format!("{STATE_PATH}: {e}")
        })
}

pub fn load() -> Option<State> {
    parse(&std::fs::read_to_string(STATE_PATH).ok()?)
}

fn parse(text: &str) -> Option<State> {
    let v = json::parse(text).ok()?;
    let s = |k: &str| v.get(k).and_then(Json::as_str).unwrap_or("").to_string();
    let n = |k: &str| v.get(k).and_then(Json::as_u64).unwrap_or(0);
    let b = |k: &str| v.get(k).and_then(Json::as_bool).unwrap_or(false);
    let mut descriptions = Vec::new();
    if let Some(Json::Object(pairs)) = v.get("descriptions") {
        for (k, d) in pairs {
            if let Some(d) = d.as_str() {
                descriptions.push((k.clone(), d.to_string()));
            }
        }
    }
    Some(State {
        policy_path: s("policy_path"),
        policy_name: s("policy_name"),
        revision: n("revision"),
        mode: s("mode"),
        applied_at: n("applied_at"),
        trial_secs: n("trial_secs"),
        trial_id: s("trial_id"),
        restrictive: b("restrictive"),
        packet_only: b("packet_only"),
        ruleset: s("ruleset"),
        previous_ruleset: s("previous_ruleset"),
        previous_state: s("previous_state"),
        descriptions,
        policy_json: s("policy"),
        sources: s("sources"),
    })
}

pub fn clear() {
    let _ = std::fs::remove_file(STATE_PATH);
}

pub fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Held while rules and record change together, so a trial's timer firing at the
/// moment its operator confirms cannot undo the confirmation.
pub struct Lock(());

impl Lock {
    pub fn take() -> Result<Lock, String> {
        let path = Path::new(LOCK_PATH);
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        }
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            match std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(path)
            {
                Ok(_) => return Ok(Lock(())),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                    // A holder that died leaves the file behind. Nothing here
                    // holds it for anywhere near this long.
                    let stale = std::fs::metadata(path)
                        .and_then(|m| m.modified())
                        .is_ok_and(|t| t.elapsed().is_ok_and(|d| d > Duration::from_secs(30)));
                    if stale {
                        let _ = std::fs::remove_file(path);
                    } else if Instant::now() > deadline {
                        return Err(format!(
                            "another ufw-nft command is still running ({LOCK_PATH})"
                        ));
                    } else {
                        std::thread::sleep(Duration::from_millis(50));
                    }
                }
                Err(e) => return Err(with_hint(&format!("{LOCK_PATH}: {e}"))),
            }
        }
    }
}

impl Drop for Lock {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(LOCK_PATH);
    }
}

fn with_hint(e: &str) -> String {
    crate::with_root_hint(e)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_trial_record_carries_the_one_it_replaced() {
        let before = State {
            policy_path: "/etc/a.yaml".into(),
            mode: "apply".into(),
            ruleset: "table inet ufw { chain input { } }\n".into(),
            descriptions: vec![("r".into(), "says \"why\"".into())],
            ..Default::default()
        };
        let trial = State {
            policy_path: "/etc/b.yaml".into(),
            mode: "trial".into(),
            trial_id: "7-1".into(),
            previous_ruleset: before.ruleset.clone(),
            previous_state: before.to_json(),
            ..Default::default()
        };
        let back = parse(&trial.to_json()).unwrap();
        assert!(back.is_trial());
        let prev = back.previous().unwrap();
        assert_eq!(prev.policy_path, "/etc/a.yaml");
        assert_eq!(prev.ruleset, before.ruleset);
        assert_eq!(prev.descriptions, before.descriptions);
    }

    #[test]
    fn a_record_from_an_older_version_still_reads() {
        let old = r#"{"policy_path":"p.yaml","policy_name":"n","revision":3,"mode":"apply",
            "applied_at":5,"trial_secs":0,"restrictive":true,"descriptions":{},"policy":{"a":1}}"#;
        let s = parse(old).unwrap();
        assert_eq!((s.revision, s.restrictive), (3, true));
        assert!(s.ruleset.is_empty() && s.previous().is_none());
    }
}
