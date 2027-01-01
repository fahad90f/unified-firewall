//! `ufw-nft cloudflare`: keeps the list of Cloudflare's address ranges current.
//!
//! The list decides who reaches the web server, and the one who changes it here is
//! usually a timer, with nobody watching. So `update` changes the list and nothing
//! else. It builds the loaded rules again from a copy of what was applied, not from
//! the policy file, which somebody may be editing. If that does not give exactly
//! the rules that are loaded, it leaves everything as it is. The rules, the record
//! for the next boot and the list change together or not at all.

use std::path::Path;

use ufw_shared::cloudflare::{List, NAME, UPDATED, URL};
use ufw_shared::policy_types::Cidr;

use crate::drift::{self, Drift};
use crate::state::{self, State};
use crate::{compile_sources, nft_pipe, ssh_guard, web, NftMode, Sources};

pub const TIMER: &str = "ufw-cloudflare.timer";
const USERS: [&str; 2] = [
    "/etc/unified-firewall/waf.toml",
    "/etc/unified-firewall/never-block.conf",
];

pub fn cmd_cloudflare(args: &[String]) -> Result<(), String> {
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    match args[..] {
        ["update"] => update(false),
        ["update", "--accept-change"] => update(true),
        ["status"] => status(),
        _ => Err("usage: ufw-nft cloudflare status | update [--accept-change]".into()),
    }
}

/// The list to use now. Says so if there is an update that cannot be used.
pub fn current() -> List {
    let (list, problem) = List::current(std::fs::read_to_string(UPDATED).ok().as_deref());
    if let Some(p) = problem {
        eprintln!("  \u{26a0} {p}");
    }
    list
}

fn update(accept_change: bool) -> Result<(), String> {
    let unchanged = |e: String| format!("{e}\n  The list stays as it is; nothing was changed.");
    let old = current();
    let new = web::get(URL)
        .map_err(|e| format!("could not get the list: {e}"))
        .and_then(|body| {
            List::from_api(&body, &crate::license::today())
                .map_err(|e| format!("Cloudflare's answer is not used: {e}"))
        })
        .map_err(unchanged)?;
    if !accept_change {
        old.accepts(&new).map_err(|e| {
            unchanged(format!(
                "the new list differs too much from the last one: {e}.\n  \
                 Compare {URL}\n  with `ufw-nft cloudflare status`. If the change is real:\n    \
                 sudo ufw-nft cloudflare update --accept-change"
            ))
        })?;
    }

    let _lock = state::Lock::take()?;
    let note = put_in_force(&old, &new).map_err(unchanged)?;
    save(&new).map_err(unchanged)?;

    let (added, dropped) = old.changes_to(&new);
    if added.is_empty() && dropped.is_empty() {
        println!(
            "Cloudflare's list has not changed ({} ranges).",
            new.ranges.len()
        );
    } else {
        println!("Cloudflare's list has changed:");
        added.iter().for_each(|r| println!("  new:     {r}"));
        dropped.iter().for_each(|r| println!("  dropped: {r}"));
    }
    if let Some(n) = note {
        println!("{n}");
    }
    Ok(())
}

/// Exchange the list in the loaded rules and in their record. The second value is
/// something the operator should know.
fn put_in_force(old: &List, new: &List) -> Result<Option<String>, String> {
    let Some(mut st) = state::load() else {
        return Ok(None);
    };
    if st.is_trial() {
        return Err("a policy is on trial; confirm it or let it run out first".into());
    }
    let Some(sources) = Sources::from_json(&st.sources) else {
        let copies = (old.ranges.iter()).any(|r| st.ruleset.contains(&r.to_string()));
        return Ok(copies.then(|| {
            format!(
                "  The loaded rules have a copy of the list and do not follow it yet. For that,\n  \
                 apply the policy again:  sudo ufw-nft apply {}",
                st.policy_path
            )
        }));
    };
    let mode = if st.packet_only {
        NftMode::PacketOnly
    } else {
        NftMode::Exact
    };
    let updated = Sources {
        cloudflare: new.ranges.clone(),
        ..sources.clone()
    };
    let next = compile_sources(&updated, mode)?;
    if next.nft == st.ruleset {
        return Ok(None);
    }
    let again = format!(
        "To have it exactly as your policy says: sudo ufw-nft apply {}",
        st.policy_path
    );
    if compile_sources(&sources, mode)?.nft != st.ruleset {
        return Err(format!(
            "the loaded rules cannot be built again exactly, for example because of a new \
             version of this program or a user that has another number now.\n  {again}"
        ));
    }
    let is_loaded = match drift::check(&st)? {
        Drift::None => true,
        // Somebody removed them. To bring them back is not this command's business,
        // but the next boot will, and then with the new list.
        Drift::Gone => false,
        Drift::Changed { .. } => {
            return Err(format!(
                "somebody else has changed the loaded rules, and loading the new list would \
                 undo that.\n  {again}"
            ))
        }
    };
    if is_loaded {
        ssh_guard::check(&next.policy, mode, &ssh_guard::sessions())?;
        nft_pipe(&next.nft, true)?;
        nft_pipe(&next.nft, false)?;
    }
    let before = st.ruleset.clone();
    st.ruleset = next.nft;
    st.policy_json = next.policy_json;
    st.sources = updated.to_json();
    st.save().map_err(|e| {
        // The record and the rules must not disagree.
        if is_loaded {
            let _ = nft_pipe(&before, false);
        }
        e
    })?;
    Ok(None)
}

/// In one step, so that whoever reads it sees the old list or the new one.
fn save(list: &List) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    let path = Path::new(UPDATED);
    let dir = path.parent().expect("constant has a parent");
    let tmp = format!("{UPDATED}.tmp");
    std::fs::create_dir_all(dir)
        .and_then(|()| std::fs::write(&tmp, list.to_text()))
        // It is no secret, and the WAF reads it.
        .and_then(|()| std::fs::set_permissions(&tmp, PermissionsExt::from_mode(0o644)))
        .and_then(|()| std::fs::File::open(&tmp)?.sync_all())
        .and_then(|()| std::fs::rename(&tmp, path))
        .map_err(|e| crate::with_root_hint(&format!("{UPDATED}: {e}")))
}

fn status() -> Result<(), String> {
    let list = current();
    println!(
        "Cloudflare's address ranges: {} ranges, as of {}.",
        list.ranges.len(),
        list.as_of
    );
    println!("  {}\n", update_hint());
    let rules = match state::load() {
        None => "no policy is applied".into(),
        Some(st) => of_rules(&st, &list),
    };
    println!("  the loaded rules  {rules}");
    for path in USERS {
        let who = match std::fs::read_to_string(path) {
            Ok(text) => of_file(&text, &list).to_string(),
            Err(_) => "is not there".into(),
        };
        println!("  {path}  {who}");
    }
    println!();
    list.ranges.iter().for_each(|r| println!("  {r}"));
    Ok(())
}

/// One line on whether anything keeps the list current.
pub fn update_hint() -> String {
    let on = std::process::Command::new("systemctl")
        .args(["is-enabled", "--quiet", TIMER])
        .status()
        .is_ok_and(|s| s.success());
    if on {
        "It is compared with Cloudflare every day.".into()
    } else {
        format!("Nothing keeps it current. To have that:  sudo systemctl enable --now {TIMER}")
    }
}

fn of_rules(st: &State, list: &List) -> String {
    if !st.sources.is_empty() {
        "follows the list".into()
    } else if list
        .ranges
        .iter()
        .any(|r| st.ruleset.contains(&r.to_string()))
    {
        "has a copy of its own; apply the policy again and it follows the list".into()
    } else {
        "does not use it".into()
    }
}

fn of_file(text: &str, list: &List) -> &'static str {
    let used = text
        .lines()
        .map(|l| l.split('#').next().unwrap_or_default());
    let mut words = used
        .flat_map(|l| l.split(|c: char| c.is_whitespace() || "\",[]=".contains(c)))
        .filter(|w| !w.is_empty());
    let mut copy = false;
    if words.any(|w| {
        copy |= Cidr::parse(w).is_some_and(|c| list.ranges.contains(&c));
        w == NAME
    }) {
        "follows the list"
    } else if copy {
        "has a copy of its own, which an update does not reach. Put `cloudflare-ips` there instead"
    } else {
        "does not use it"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_file_follows_the_list_only_if_it_names_it_outside_a_comment() {
        let l = List::shipped();
        for (text, want) in [
            ("trusted_proxies = [\"::1\", \"cloudflare-ips\"]", "follows"),
            ("# cloudflare-ips\ncloudflare-ips # mine", "follows"),
            ("# cloudflare-ips\n10.0.0.1", "does not use"),
            ("trusted_proxies = [\"104.16.0.0/13\"]", "has a copy"),
            ("104.16.0.0/13", "has a copy"),
            ("", "does not use"),
        ] {
            assert!(of_file(text, &l).starts_with(want), "{text}");
        }
    }
}
