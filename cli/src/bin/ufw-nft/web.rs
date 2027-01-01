//! HTTPS, with the system's `curl`.
//!
//! The package depends on it, it knows the system's certificates and proxy, and
//! gets its security fixes from the distribution. Building TLS in would mean the
//! first dependency of the default build.

use std::io::Read;
use std::process::{Command, Stdio};

const MAX_ANSWER: u64 = 256 * 1024;

/// The body at `url`. Anything but a complete answer with a good certificate and
/// status 200 is an error.
pub fn get(url: &str) -> Result<String, String> {
    let (status, body) = run(url)?;
    match status {
        200 => Ok(body),
        n => Err(format!("{} answered with status {n}", host(url))),
    }
}

fn run(url: &str) -> Result<(u16, String), String> {
    let mut child = Command::new("curl")
        // First, so that root's own ~/.curlrc cannot switch the checks off.
        .arg("-q")
        .args(["--silent", "--show-error", "--proto", "=https"])
        .args(["--tlsv1.2", "--connect-timeout", "10", "--max-time", "30"])
        .args(["--user-agent", "unified-firewall"])
        .args(["--write-out", "\n%{http_code}"])
        .arg(url)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("could not run curl (is it installed?): {e}"))?;
    let mut out = Vec::new();
    let read = (child.stdout.take().expect("piped"))
        .take(MAX_ANSWER + 1)
        .read_to_end(&mut out);
    if out.len() as u64 > MAX_ANSWER {
        let _ = child.kill();
        let _ = child.wait();
        return Err("the answer is far too long".into());
    }
    let end = child
        .wait_with_output()
        .map_err(|e| format!("curl did not finish: {e}"))?;
    if !end.status.success() || read.is_err() {
        let why = String::from_utf8_lossy(&end.stderr);
        return Err(why.trim().to_string());
    }
    let text = String::from_utf8(out).map_err(|_| "the answer is not text")?;
    let (body, status) = text.rsplit_once('\n').unwrap_or(("", &text));
    Ok((status.trim().parse().unwrap_or(0), body.to_string()))
}

fn host(url: &str) -> &str {
    url.split('/').nth(2).unwrap_or(url)
}
