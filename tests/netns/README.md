# Real-packet enforcement conformance

The rest of the test suite compares policy *models* — the reference evaluator,
the cross-platform equivalence verifier. Nothing else loads the nftables the
compiler actually emits into a kernel and fires a packet at it. This directory
is that missing level.

`../scenarios/enforcement_conformance.rs` drives it. Two helpers live here:

* **`netprobe.c`** — a ~60-line C helper, compiled on demand with the same `cc`
  the kernel module already needs (so no `libc` crate lands in the workspace).
  `netprobe up` brings `lo` up in a fresh namespace via a raw ioctl (no `ip`
  binary required); `netprobe connect PORT` reports, by exit code, whether a
  loopback handshake completes or is dropped.

* **`run.sh`** — re-execs itself under `unshare -n`, brings `lo` up, loads a
  supplied ruleset, and prints one `PORT observed=allow|deny` line per probe.
  The namespace evaporates on exit, so the host firewall is never touched.

The test is capability-gated: without root, `nft`, `unshare` and `cc` it reports
itself unavailable rather than passing vacuously. CI sets `UFW_NFT_REQUIRE=1`
and `UFW_NETNS_REQUIRE=1`, which turn "could not run" into a hard failure — so a
green check means enforcement was proven against a real packet, not skipped.

Run it locally as root:

    UFW_NFT_REQUIRE=1 UFW_NETNS_REQUIRE=1 \
      cargo test -p ufw-e2e --test enforcement_conformance -- --test-threads=1

## A pretend VPS

* **`lab.sh`** — gives a script a disposable server at 192.0.2.10 whose only link
  leads to a second namespace that plays the internet: a Cloudflare edge, a
  direct visitor, the owner's SSH address, a DNS resolver. All of them have an
  IPv6 address as well. /etc, /run and
  /var/lib are private as well, so the real `ufw-nft` binary can be run in it.

`cli/tests/lab/mod.rs` drives it from Rust. The tests need root, `nft`, `ip`,
`unshare`, `cc`, `python3`, and for the SSH ones `ssh` and `sshd`:

    UFW_NETNS_REQUIRE=1 cargo test -p ufw-cli --test server_policy_netns
    UFW_NETNS_REQUIRE=1 cargo test -p ufw-cli --test log_volume_netns
    UFW_NETNS_REQUIRE=1 cargo test -p ufw-cli --test console_access_netns

A test inside `over_both_families!` runs twice: over IPv4 under its own name, and
over IPv6 as `ipv6::<name>`. If the kernel has no IPv6, the second is skipped with a
message, or fails if `UFW_NETNS_REQUIRE=1`, which CI sets. To see only those:

    UFW_NETNS_REQUIRE=1 cargo test -p ufw-cli --test server_policy_netns ipv6

Two tests in `log_volume_netns` and one in `console_access_netns` read real kernel log lines back. They need
`net.netfilter.nf_log_all_netns=1`, which lets every namespace write to the
machine's kernel log: set it on a disposable machine, and set it back.
