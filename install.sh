#!/bin/sh
# Unified Firewall — one-command install of the whole enforcement + telemetry
# stack, for Debian-family hosts (Parrot, Kali, Ubuntu, Debian).
#
#   git clone https://github.com/fahad90fa/Firewall && cd Firewall
#   sudo ./install.sh
#   sudo firewall           # ← the whole project, running, every layer live
#
# What it does:
#   1. builds the CLI (with the `tls` feature: Ed25519 license verification +
#      console mTLS) and the daemon (cargo, release profile). Set UFW_NO_TLS=1
#      for the pure zero-dependency, fully-offline build instead.
#   2. installs ufw-nft, ufwctl, firewall, ufw-daemon and ufw-waf to PREFIX/bin
#   3. installs the policies and the DPI/WAF signatures under /etc/unified-firewall
#   4. writes a monitor-mode daemon config (with the behavioral-detection suite
#      on: egress-anomaly, port-scan/sweep, C2-beaconing, credential brute-force,
#      DNS-tunnel — all alert-only) and installs systemd units for the firewall
#      policy, the daemon and the dashboard, then enables and starts them — so
#      they come back automatically on every boot. The WAF is installed but NOT
#      started: it protects only what your web server sends through it, see
#      docs/deployment/edge_integration.md
#   5. before it starts anything, shows what else filters traffic on this host
#      (ufw, firewalld, fail2ban, other nftables tables: read, never changed) and
#      which ports are reachable now and will be afterwards. In a terminal it asks
#      before it goes on.
#   6. loads a starting policy that allows by default, with a rate cap on SSH. The
#      policy is reloaded at boot by firewall-policy.service (nftables rules do
#      not survive a reboot on their own), and it tracks whatever you last apply.
#
# Off unless you ask for it:
#   UFW_KMOD=1              also build the kernel module (identity and DPI
#                           enforcement) with DKMS. Nothing loads it by itself.
#   UFW_ENABLE_LICENSING=1  installs license.conf and a periodic re-check, so that
#                           applying a policy requires an activated, node-locked
#                           key. A key that lapses never removes loaded rules.
#
# The dashboard carries a "What's new" page (http://127.0.0.1:8787/#features)
# that lists every one of these capabilities and its LIVE status on this host.
#
# What it blocks: the starting policy denies inbound remote desktop (RDP, VNC),
# telnet, FTP and rsh in both directions, and outbound SMB and bogon addresses.
# If you reach this machine over one of those, the port list will show it as
# "nobody": answer n. Everything else passes as before, so on its own this does
# not protect a server. For that, apply a policy written for it; the end of the
# output says how.
#
# Remove everything with:  sudo ./install.sh --uninstall

set -eu

HERE="$(cd "$(dirname "$0")" && pwd)"
VERSION="${VERSION:-$(sh "$HERE/build/linux/version.sh")}"
PREFIX="${PREFIX:-/usr/local}"
BIN="$PREFIX/bin"
ETC="/etc/unified-firewall"
POLICY_DST="$ETC/policies"
SIG_DST="$ETC/sig-rules"
DAEMON_POLICY="$ETC/daemon-policy"
CONFIG="$ETC/daemon.toml"
LICENSE_CONF="$ETC/license.conf"
UNIT_DIR="/etc/systemd/system"
STATE_DIR="/var/lib/unified-firewall"
LOG_DIR="/var/log/unified-firewall"
RUN_DIR="/run/unified-firewall"
KSRC="/usr/src/unified-firewall-$VERSION"
SERVICES="ufw-alerts.timer ufw-alerts.service ufw-cloudflare.timer ufw-cloudflare.service ufw-license-check.timer ufw-license-check.service ufw-nft.service ufw-waf.service ufw-daemon.service firewall-policy.service"
PROGRAMS="firewall ufw-nft ufwctl ufw-daemon ufw-waf"

have_systemd() { [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; }

if [ "${1:-}" = "--uninstall" ]; then
    if [ "$(id -u)" -ne 0 ]; then
        echo "removing services and rules needs root: run it with sudo" >&2
        exit 1
    fi
    for u in $SERVICES; do
        if have_systemd; then systemctl disable --now "$u" >/dev/null 2>&1 || true; fi
        rm -f "$UNIT_DIR/$u" "$UNIT_DIR"/*.wants/"$u"
    done
    rm -f "$UNIT_DIR/ufw-waf.service.d/10-earlier-version.conf"
    rmdir "$UNIT_DIR/ufw-waf.service.d" 2>/dev/null || true
    if have_systemd; then
        systemctl daemon-reload || true
        systemctl reset-failed $SERVICES 2>/dev/null || true
    fi
    # Without systemd, install.sh starts them in the background.
    for p in $PROGRAMS; do
        for pid in /proc/[0-9]*; do
            case "$(readlink "$pid/exe" 2>/dev/null)" in
                "$BIN/$p" | "$BIN/$p (deleted)") kill "${pid#/proc/}" 2>/dev/null || true ;;
            esac
        done
    done
    # The rules, and the record that would bring them back. Only tables of this
    # project: `inet ufw` and `inet ufw_…`.
    if command -v nft >/dev/null 2>&1; then
        nft list tables 2>/dev/null | while read -r _ family name; do
            case "$family $name" in
                "inet ufw" | "inet ufw_"*) nft delete table "$family" "$name" || true ;;
            esac
        done
    fi
    rm -f "$STATE_DIR/ufw-nft-state.json" "$STATE_DIR/ufw-nft.lock" \
          "$STATE_DIR/ufw-daemon-status.json" "$STATE_DIR/ufw-waf-status.json" \
          "$STATE_DIR/cloudflare-ips.conf" "$STATE_DIR/alerts-state.json"
    # The kernel module of any version, unless a .deb owns it.
    for src in /usr/src/unified-firewall-*; do
        [ -d "$src" ] || continue
        if command -v dpkg >/dev/null 2>&1 && dpkg -S "$src" >/dev/null 2>&1; then continue; fi
        if command -v dkms >/dev/null 2>&1; then
            dkms remove -m unified-firewall -v "${src#/usr/src/unified-firewall-}" --all >/dev/null 2>&1 || true
        fi
        rm -rf "$src"
    done
    rm -rf "$RUN_DIR"
    for p in $PROGRAMS; do rm -f "$BIN/$p"; done

    echo "removed: the services, the programs, and every rule this firewall had loaded."
    [ ! -d /sys/module/ufw ] || echo "still loaded until the next reboot: the kernel module (sudo rmmod ufw)"
    left=""
    for d in "$ETC" "$STATE_DIR" "$LOG_DIR"; do [ ! -e "$d" ] || left="$left $d"; done
    if [ -n "$left" ]; then
        echo "left, because they hold your settings, records and logs:$left"
        echo "  to delete them, too:  sudo rm -r$left"
    fi
    for u in $SERVICES; do
        [ ! -d "$UNIT_DIR/$u.d" ] || echo "left, because you made it: $UNIT_DIR/$u.d"
    done
    [ ! -d "$HERE/target" ] || echo "left: the build in $HERE/target"
    echo "other firewalls on this host were not touched."
    exit 0
fi

if [ "$(id -u)" -ne 0 ]; then
    echo "install.sh writes to $BIN and /etc and starts services — run it with sudo" >&2
    exit 1
fi

command -v cargo >/dev/null 2>&1 || {
    echo "cargo was not found. Install Rust first: https://rustup.rs (or apt install cargo)" >&2
    exit 1
}
command -v nft >/dev/null 2>&1 || {
    echo "nft was not found. This firewall is made of nftables rules: sudo apt install nftables" >&2
    exit 1
}

echo "==> building CLI and daemon (cargo build --release; first build takes a minute)"
# The CLI ships with the `tls` feature so the installed firewall VERIFIES the
# Ed25519 license signature (not just the HMAC deterrent) and the console
# supports mTLS. rustls/ring are pinned in Cargo.lock, so once fetched this
# builds offline; on a first build they are pulled from crates.io. Set
# UFW_NO_TLS=1 for the pure zero-dependency, hand-rolled-only offline build
# (Ed25519 verify + console mTLS are then unavailable). Build as the invoking
# user so ~/.cargo stays theirs.
if [ "${UFW_NO_TLS:-0}" = "1" ]; then
    CLI_FEATURES=""
    echo "    (UFW_NO_TLS=1 — zero-dependency build; Ed25519 verify + mTLS disabled)"
else
    CLI_FEATURES="--features tls"
    echo "    (ufw-cli +tls: Ed25519 license verify + console mTLS)"
fi
BUILD="cd '$HERE' && cargo build --release -p ufw-cli $CLI_FEATURES && cargo build --release -p ufw-daemon"
if [ -n "${SUDO_USER:-}" ] && [ "$SUDO_USER" != root ]; then
    su - "$SUDO_USER" -c "$BUILD"
else
    sh -c "$BUILD"
fi

echo "==> installing binaries to $BIN"
install -d "$BIN"
install -m 0755 "$HERE/target/release/ufw-nft"    "$BIN/ufw-nft"
install -m 0755 "$HERE/target/release/ufwctl"     "$BIN/ufwctl"
install -m 0755 "$HERE/target/release/ufwd"       "$BIN/ufw-daemon"
install -m 0755 "$HERE/target/release/ufw-waf"    "$BIN/ufw-waf"
install -m 0755 "$HERE/build/linux/firewall.sh"   "$BIN/firewall"

echo "==> installing policies and signatures under $ETC"
install -d "$POLICY_DST" "$SIG_DST" "$DAEMON_POLICY" "$STATE_DIR"
# A shipped file that you have edited stays as it is, and the new version is put
# next to it, as <name>.new: your SSH port may be in there.
for tree in policies sig-rules; do
    sh "$HERE/build/linux/place-files.sh" "$HERE/$tree" "$ETC/$tree" \
        "$STATE_DIR/shipped-$tree.sha256" "$HERE/build/linux/shipped-before.sha256"
done
# What only this server needs. Yours from the first day on; never written again.
[ -e "$ETC/local-rules.yaml" ] || \
    install -m 0644 "$HERE/build/linux/local-rules.yaml" "$ETC/local-rules.yaml"
# The daemon loads exactly one policy from its own directory (no ambiguity with
# the full policy tree the CLI browses).
install -m 0644 "$HERE/policies/base/monitor_baseline.yaml" "$DAEMON_POLICY/monitor_baseline.yaml"

if [ -e "$CONFIG" ]; then
    echo "==> keeping your daemon settings ($CONFIG)"
else
    echo "==> writing monitor-mode daemon settings to $CONFIG"
    cat > "$CONFIG" <<EOF
# Installed by install.sh. Observe everything, block nothing — graduate to
# enforce only after reading the logs and writing your allow rules.
[daemon]
mode = "monitor"
# The daemon starts in user space regardless of the kernel module: it classifies,
# logs, detects egress anomalies, correlates and publishes telemetry. It blocks
# nothing until you switch mode to "enforce" (and, for identity/DPI enforcement,
# build the module and set require_kernel_module = true).
require_kernel_module = false

[policy]
dir = "$DAEMON_POLICY"
files = ["monitor_baseline.yaml"]
signature_dir = "$SIG_DST"
hot_reload = true

[logging]
stdout = false
level = "info"
# anomaly = true turns on the whole behavioral-detection suite that reads the
# flow stream: the egress baseline (novel-destination / exfil shape), the
# port-scan & network-sweep detector, the C2-beaconing (periodic-callback)
# detector, and the credential brute-force detector. Each emits alert events
# through the same sinks; none of them blocks (they are triage alerts).
anomaly = true
correlation = true

[api]
# Answers questions only. Changing something here would need an auth_token;
# without one that is done over the control socket, which only root can open.
rest_bind = "127.0.0.1:9600"
# Policy from a fleet controller is refused unless you set a secret that both
# sides share, at least 32 characters (openssl rand -hex 32):
# fleet_secret = ""
EOF
fi
chmod 0600 "$CONFIG"

# Who may change the firewall from the web console: whoever can read this file,
# and only root can. An existing token is kept.
if [ ! -s "$ETC/console-token" ]; then
    echo "==> creating the console token ($ETC/console-token, root only)"
    ( umask 077; head -c 32 /dev/urandom | od -An -v -tx1 | tr -d ' \n' > "$ETC/console-token" )
fi
[ -e "$ETC/never-block.conf" ] || \
    install -m 0644 "$HERE/build/linux/never-block.conf" "$ETC/never-block.conf"
[ -e "$ETC/alerts.conf" ] || install -m 0644 "$HERE/build/linux/alerts.conf" "$ETC/alerts.conf"
WAF_NEW=0
[ -e "$ETC/waf.toml" ] || {
    WAF_NEW=1
    install -m 0644 "$HERE/build/linux/waf.toml" "$ETC/waf.toml"
}

# --- Kernel module (identity-aware + DPI ENFORCEMENT) via DKMS -------------
# Off unless you ask for it: it is C code in the kernel that reads untrusted
# packets, and no policy for nftables needs it. Never fails the install.
if [ "${UFW_KMOD:-0}" = "1" ]; then
    echo "==> staging kernel module source to $KSRC (for DKMS)"
    install -d "$KSRC/src" "$KSRC/inc"
    install -m 0644 "$HERE/kernel/linux/Kbuild" "$HERE/kernel/linux/Makefile" "$KSRC/"
    install -m 0644 "$HERE/kernel/linux/src/"*.c "$KSRC/src/"
    install -m 0644 "$HERE/kernel/linux/inc/"*.h "$KSRC/inc/"
    # dkms.conf with PACKAGE_VERSION pinned to this build's version.
    sed "s/^PACKAGE_VERSION=.*/PACKAGE_VERSION=\"$VERSION\"/" \
        "$HERE/kernel/linux/dkms.conf" > "$KSRC/dkms.conf"
    chmod 0644 "$KSRC/dkms.conf"
    if command -v dkms >/dev/null 2>&1; then
        echo "==> building the kernel module with DKMS (best-effort)"
        dkms add -m unified-firewall -v "$VERSION" >/dev/null 2>&1 || true
        if dkms build -m unified-firewall -v "$VERSION" >/dev/null 2>&1 \
           && dkms install --force -m unified-firewall -v "$VERSION" >/dev/null 2>&1; then
            echo "   module built — identity/DPI enforcement is available"
            echo "   (hardened build; its C decoders are CI-gated equal to a memory-safe Rust core)"
            echo "   (to use it: set mode=\"enforce\" + require_kernel_module=true in $CONFIG)"
            if command -v mokutil >/dev/null 2>&1 && mokutil --sb-state 2>/dev/null | grep -qi enabled; then
                echo "   Secure Boot is ON: the module must be MOK-signed + enrolled before it will load"
            fi
        else
            echo "   (module not built — needs linux-headers-\$(uname -r); packet layer works without it)"
            echo "    build it later:  sudo dkms autoinstall"
        fi
    else
        echo "   (dkms not installed — module source staged but not built; the packet layer works)"
        echo "    enable it later:  sudo apt install dkms linux-headers-\$(uname -r) && sudo dkms autoinstall"
    fi
fi

# --- Licensing (opt-in) ----------------------------------------------------
# Installing license.conf turns licensing ON: `firewall apply` then requires an
# activated, node-locked key. Off by default. Enable with UFW_ENABLE_LICENSING=1.
if [ "${UFW_ENABLE_LICENSING:-0}" = "1" ]; then
    echo "==> enabling licensing (installing $LICENSE_CONF)"
    install -m 0644 "$HERE/build/linux/license.conf" "$LICENSE_CONF"
    echo "   licensing is ON. No policy can be applied before this machine is activated:"
    echo "     sudo firewall license activate <YOUR-KEY>"
else
    echo "==> licensing left OFF (UFW_ENABLE_LICENSING=1 would require a key to apply a policy)"
fi

# --- What this will change -------------------------------------------------
echo
echo "==> nothing is running yet. This is what starting it changes:"
echo
recorded="$(sed -n 's/.*"policy_path":"\([^"]*\)".*/\1/p' "$STATE_DIR/ufw-nft-state.json" 2>/dev/null || true)"
if nft list table inet ufw >/dev/null 2>&1; then
    echo "No port: the rules that are loaded stay as they are (sudo firewall status)."
elif [ -f "$LICENSE_CONF" ] && [ ! -f "$STATE_DIR/license.json" ]; then
    echo "No port: without an activated key no rules are loaded."
elif [ -n "$recorded" ] && [ -f "$recorded" ]; then
    echo "The policy you applied last comes back: $recorded"
    "$BIN/ufw-nft" check "$recorded" --packet-only || true
else
    "$BIN/ufw-nft" check "$POLICY_DST/base/monitor_baseline.yaml" --packet-only || true
fi
echo
echo "Also started: the daemon, which watches and logs (127.0.0.1:9600), and the web"
echo "console (http://127.0.0.1:8787). Both can only be reached from this machine."
if [ -t 0 ] && [ -t 1 ]; then
    printf 'Start it now, and at every boot? [Y/n] '
    read -r answer || answer=n
    case "$answer" in
        [nN]*)
            echo "Not started. The programs and settings are installed. To go on: sudo ./install.sh"
            echo "To take it all away again:  sudo ./install.sh --uninstall"
            exit 0
            ;;
    esac
fi

if have_systemd; then
    echo "==> installing systemd services (firewall policy, daemon, dashboard; the WAF stays off)"
    install -m 0644 "$HERE/build/linux/firewall-policy.service" "$UNIT_DIR/firewall-policy.service"
    install -m 0644 "$HERE/build/linux/ufw-daemon.service"      "$UNIT_DIR/ufw-daemon.service"
    install -m 0644 "$HERE/build/linux/ufw-waf.service"         "$UNIT_DIR/ufw-waf.service"
    install -m 0644 "$HERE/build/linux/ufw-nft.service"         "$UNIT_DIR/ufw-nft.service"
    # License re-check unit + timer (inert until licensing is enabled; the timer
    # is only armed below when $LICENSE_CONF exists).
    install -m 0644 "$HERE/build/linux/ufw-license-check.service" "$UNIT_DIR/ufw-license-check.service"
    install -m 0644 "$HERE/build/linux/ufw-license-check.timer"   "$UNIT_DIR/ufw-license-check.timer"
    # Keeps the list of Cloudflare's addresses current. Off until you want it.
    install -m 0644 "$HERE/build/linux/ufw-cloudflare.service" "$UNIT_DIR/ufw-cloudflare.service"
    install -m 0644 "$HERE/build/linux/ufw-cloudflare.timer"   "$UNIT_DIR/ufw-cloudflare.timer"
    # Reports to a webhook. Off until you have set one.
    install -m 0644 "$HERE/build/linux/ufw-alerts.service" "$UNIT_DIR/ufw-alerts.service"
    install -m 0644 "$HERE/build/linux/ufw-alerts.timer"   "$UNIT_DIR/ufw-alerts.timer"
    systemctl daemon-reload || true
    # Order matters: load the ruleset first (records state for the dashboard and
    # for future boots), then the observers, then the console. `enable --now`
    # arms each for boot AND starts it right now, so nothing needs a reboot.
    echo "==> enabling everything on boot and starting it now"
    systemctl enable --now firewall-policy.service || echo "   (firewall-policy did not apply — is nftables installed? journalctl -u firewall-policy)"
    systemctl enable --now ufw-daemon.service      || echo "   (ufw-daemon did not start — check: journalctl -u ufw-daemon)"
    systemctl enable --now ufw-nft.service         || echo "   (dashboard did not start — check: journalctl -u ufw-nft)"
    # The WAF is not enabled here. One that an operator has enabled is restarted,
    # for the new program. Earlier versions started one in front of nothing: that
    # one is turned off, unless a web server here does send requests to it.
    if systemctl is-enabled --quiet ufw-waf.service 2>/dev/null; then
        if [ "$WAF_NEW" = 0 ]; then
            systemctl try-restart ufw-waf.service || true
        elif grep -rqs ':8443' /etc/caddy /etc/nginx /etc/apache2 /etc/haproxy; then
            install -d "$UNIT_DIR/ufw-waf.service.d"
            printf '[Service]\nExecStart=\nExecStart=%s --listen 127.0.0.1:8443 --backend 127.0.0.1:80 --mode block --sig-dir %s\n' \
                "$BIN/ufw-waf" "$SIG_DST" > "$UNIT_DIR/ufw-waf.service.d/10-earlier-version.conf"
            systemctl daemon-reload || true
            systemctl restart ufw-waf.service || true
            echo "   the WAF keeps its earlier settings, because your web server mentions port 8443"
            echo "   (to use $ETC/waf.toml instead: remove $UNIT_DIR/ufw-waf.service.d)"
        else
            systemctl disable --now ufw-waf.service 2>/dev/null || true
            rm -f "$STATE_DIR/ufw-waf-status.json"
            echo "   turned off the WAF that an earlier version had started: no traffic went through it"
        fi
    fi
    # Arm the periodic license re-check only when licensing is enabled.
    if [ -f "$LICENSE_CONF" ]; then
        systemctl enable --now ufw-license-check.timer || echo "   (license-check timer did not start — check: journalctl -u ufw-license-check)"
        echo "   licensing re-check armed (every 6h; a key that lapses blocks changes, never your protection)"
    fi
    echo "   on every boot from now on: the firewall policy reloads and the daemon and dashboard start automatically"
else
    echo "==> no systemd detected — starting the daemon in the background"
    ( "$BIN/ufw-daemon" --config "$CONFIG" >/dev/null 2>&1 & ) || true
    echo "==> loading the rules"
    "$BIN/ufw-nft" boot-apply "$POLICY_DST/base/monitor_baseline.yaml" || \
        echo "   (could not load rules; try: sudo firewall apply monitor_baseline)"
    echo "   note: without systemd these do NOT survive a reboot — re-run this after booting, or add your own init hook"
fi

# Give the services a moment to publish their first telemetry, then report.
sleep 4
echo
echo "installed. Layer status:"
if nft list table inet ufw >/dev/null 2>&1; then echo "  [live]  packet filter (nftables table inet ufw)"; else echo "  [down]  packet filter — check: journalctl -u firewall-policy"; fi
label="daemon (DPI, egress anomaly, port-scan, C2 beaconing, brute-force, DNS-tunnel, correlation, fleet)"
if [ -f "$STATE_DIR/ufw-daemon-status.json" ]; then echo "  [live]  $label"; else echo "  [down]  $label — check its service logs"; fi
if have_systemd && systemctl is-active --quiet ufw-waf.service; then
    echo "  [run]   WAF — protects what your web server sends through it; the console shows whether anything is"
else
    echo "  [off]   WAF — not started: your web server has to send requests through it first"
    echo "          settings: $ETC/waf.toml   how to: docs/deployment/edge_integration.md"
fi
if have_systemd; then
    if systemctl is-active --quiet ufw-nft.service; then echo "  [live]  dashboard — http://127.0.0.1:8787 (already running)"; else echo "  [down]  dashboard — check: journalctl -u ufw-nft"; fi
fi
echo
if have_systemd; then
    echo "  it all starts automatically on every boot — nothing to launch by hand."
    echo "  open the dashboard:  http://127.0.0.1:8787   (on this machine; from another one:"
    echo "                       ssh -L 8787:127.0.0.1:8787 <this server>)"
    echo "  to change something there you need the token:  sudo cat $ETC/console-token"
    echo "  addresses it must never block:                 $ETC/never-block.conf"
else
    echo "  sudo firewall                       open the dashboard — every layer should read ACTIVE"
fi
echo "  what's new / feature status:  http://127.0.0.1:8787/#features"
echo "                                (live status of the module, rate-limiting, licensing, mTLS, …)"
echo "  honeypot / deception traps:   http://127.0.0.1:8787/#traps"
echo "                                (decoy routes + canary; add passive net decoys with:"
echo "                                 sudo firewall apply policies/base/honeypot_decoys.yaml)"
echo "  sudo firewall status                the loaded rules, with live counters"
echo
if [ -f "$LICENSE_CONF" ]; then
    echo "licensing is ON — applying a policy needs an activated key, hardware-bound to this machine:"
    echo "  sudo firewall license activate <YOUR-KEY>       activate (binds to this host's hardware)"
    echo "  firewall license status                         show state + hardware match (--refresh to re-check)"
    echo "  (copying the license to other hardware is refused; to run ungated: sudo rm $LICENSE_CONF)"
    echo
fi
echo "so far almost nothing is blocked. To protect a server, apply a policy written for it:"
echo "  a web server behind Cloudflare (80/443 only from Cloudflare, SSH from anywhere, no other port):"
echo "    sudo firewall check web_server_behind_proxy     shows who can reach which port, now and after"
echo "    sudo firewall apply web_server_behind_proxy     over SSH this is a trial, undone after 2 minutes ..."
echo "    sudo firewall confirm                           ... unless you confirm it"
echo "  anything else: start from a file in $POLICY_DST/server or base."
echo "  default_deny lets nothing in, SSH included, until you add your own rules to it."
echo "  (what you applied last, and confirmed if it was a trial, reloads on the next boot)"
echo
if have_systemd; then
    echo "turn auto-start off for one piece:  sudo systemctl disable --now ufw-nft.service   (the dashboard)"
    echo "                                    sudo systemctl disable --now firewall-policy.service   (the whole packet filter)"
    echo
fi
echo
echo "prefer a cryptographically-verified package instead of a source build?"
echo "  released .debs carry keyless build provenance (SLSA + Rekor transparency log):"
echo "    gh attestation verify <the .deb> --repo fahad90fa/Firewall     (see docs/apt-repo.md)"
echo
echo "security scope (what enforces, what detects, what is NOT yet third-party audited):"
echo "  SECURITY.md  and  docs/security/audit-brief.md"
echo
echo "uninstall everything:  sudo ./install.sh --uninstall"
