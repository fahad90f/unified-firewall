//! Whether the kernel still has the rules that were applied.
//!
//! The kernel lists rules in words of its own, so what it lists cannot be compared
//! with what was loaded. The applied rules are therefore loaded a second time under
//! another name, in a table that is switched off (`flags dormant`) and so decides
//! nothing, listed in the same words, and removed again.

use ufw_shared::hash::{hex, sha256};

use crate::state::State;
use crate::{is_missing_table, nft_pipe, nft_run, with_root_hint};

const TWIN: &str = "ufw_expected";

#[derive(Debug, PartialEq, Eq)]
pub enum Drift {
    None,
    /// There is no table.
    Gone,
    /// The rules that are missing, and the ones that should not be there.
    Changed {
        missing: Vec<String>,
        added: Vec<String>,
    },
}

/// Compare the kernel's rules with those `st` says were applied. Call it while
/// holding the [`crate::state::Lock`].
pub fn check(st: &State) -> Result<Drift, String> {
    check_known(st, &mut String::new())
}

/// The same for somebody who asks every minute. `known` stands for the last listing
/// that was found to be right; if it has not changed, nothing is loaded.
pub fn check_known(st: &State, known: &mut String) -> Result<Drift, String> {
    let Some(have) = listing("ufw")? else {
        return Ok(Drift::Gone);
    };
    let print = hex(&sha256(
        format!("{}\0{}", have.join("\n"), st.ruleset).as_bytes(),
    ));
    if *known == print {
        return Ok(Drift::None);
    }
    let found = compare_with_twin(st, &have)?;
    if found == Drift::None {
        *known = print;
    }
    Ok(found)
}

/// For `status`: one sentence if the loaded rules are not the applied ones.
pub fn warning() -> Option<&'static str> {
    let _lock = crate::state::Lock::take().ok()?;
    let st = crate::state::load().filter(|st| !st.ruleset.is_empty())?;
    match check(&st) {
        Ok(Drift::None) | Err(_) => None,
        Ok(_) => Some(
            "the loaded rules are not the ones that were applied: something else has changed or \
             removed them. To load them again: sudo systemctl restart firewall-policy",
        ),
    }
}

fn compare_with_twin(st: &State, have: &[String]) -> Result<Drift, String> {
    nft_pipe(&twin_of(&st.ruleset), false)?;
    let want = listing(TWIN);
    let _ = nft_run(&["delete", "table", "inet", TWIN]);
    let want = want?.ok_or("the kernel has no rules to compare with")?;
    Ok(compare(&want, have))
}

fn twin_of(ruleset: &str) -> String {
    ruleset
        .replace("table inet ufw\n", &format!("table inet {TWIN}\n"))
        .replace(
            "table inet ufw {",
            &format!("table inet {TWIN} {{\n    flags dormant;"),
        )
}

/// One trimmed line per rule. Without counters, without what the sets collected,
/// and with numbers instead of names that could be renamed.
fn listing(table: &str) -> Result<Option<Vec<String>>, String> {
    let out = nft_run(&["-n", "-s", "-t", "list", "table", "inet", table])?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        return if is_missing_table(&err) {
            Ok(None)
        } else {
            Err(with_root_hint(err.trim()))
        };
    }
    Ok(Some(
        String::from_utf8_lossy(&out.stdout)
            .lines()
            .skip(1) // the table's own name
            .map(|l| l.trim().to_string())
            .filter(|l| !l.is_empty())
            .collect(),
    ))
}

fn compare(want: &[String], have: &[String]) -> Drift {
    let want: Vec<&String> = want.iter().filter(|l| *l != "flags dormant").collect();
    let have: Vec<&String> = have.iter().collect();
    if want == have {
        return Drift::None;
    }
    // A line that is there twice counts twice.
    let left_over = |of: &[&String], other: &[&String]| {
        let mut other = other.to_vec();
        let mut out = Vec::new();
        for l in of {
            match other.iter().position(|o| o == l) {
                Some(i) => drop(other.swap_remove(i)),
                None => out.push(l.to_string()),
            }
        }
        out
    };
    Drift::Changed {
        missing: left_over(&want, &have),
        added: left_over(&have, &want),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lines(s: &str) -> Vec<String> {
        s.lines().map(String::from).collect()
    }

    #[test]
    fn the_twin_has_another_name_and_is_switched_off() {
        let t = twin_of("add table inet ufw\ndelete table inet ufw\ntable inet ufw {\n  x\n}\n");
        assert!(
            !t.contains("inet ufw\n") && !t.contains("inet ufw {"),
            "{t}"
        );
        assert!(t.contains("table inet ufw_expected {\n    flags dormant;\n"));
    }

    #[test]
    fn a_difference_names_the_rules_and_an_order_counts() {
        let want = lines("flags dormant\nchain input {\na\nb\nb\n}");
        assert_eq!(compare(&want, &want[1..]), Drift::None);
        assert_eq!(
            compare(&want, &lines("chain input {\na\nb\nc\n}")),
            Drift::Changed {
                missing: vec!["b".into()],
                added: vec!["c".into()]
            }
        );
        assert_eq!(
            compare(&want, &lines("chain input {\nb\na\nb\n}")),
            Drift::Changed {
                missing: vec![],
                added: vec![]
            }
        );
    }
}
