#!/bin/sh
# Build a self-contained Debian package of the Unified Firewall's Linux
# user-space stack — the packet-layer enforcement that runs today with no
# kernel module. Uses only `dpkg-deb` (no fpm/ruby), so it works on any
# Debian-family host with dpkg.
#
#   sh build/linux/build-deb.sh            # -> dist/unified-firewall_<ver>_<arch>.deb
#
# What it installs on the target (mirrors install.sh, adapted to /usr):
#   /usr/bin/{ufw-nft,ufwctl,ufw-daemon,ufw-waf,firewall}
#   /lib/systemd/system/{firewall-policy,ufw-daemon,ufw-waf,ufw-nft}.service
#   /lib/systemd/system/ufw-license-check.{service,timer}  (periodic re-check)
#   /lib/systemd/system/ufw-cloudflare.{service,timer}  (off; keeps the list of
#                                                Cloudflare's addresses current)
#   /lib/systemd/system/ufw-alerts.{service,timer}  (off; reports to a webhook)
#   /usr/share/unified-firewall/{policies,sig-rules}      (package-managed refs)
#   /usr/src/unified-firewall-<version>/                  (kernel module source; built only on request)
#   /etc/unified-firewall/daemon.toml                     (monitor-mode conffile)
#   /etc/unified-firewall/license.conf                    (turns licensing on)
# postinst seeds /etc, enables the services and starts them. Without an activated
# key no rules are loaded, so a fresh install changes no port. tests/container
# installs, checks and purges the result on a clean Ubuntu.
set -eu

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
VERSION="${VERSION:-$(sh "$ROOT/build/linux/version.sh")}"
RELEASE_DATE="${RELEASE_DATE:-2027-01-01}"
ARCH="$(dpkg --print-architecture 2>/dev/null || echo amd64)"

# Reproducible builds: the same source must produce a byte-identical .deb.
# The metadata dates are already fixed (RELEASE_DATE, changelog, `gzip -9n`),
# but every file `install`/`cp` stages carries its build-time mtime, and
# dpkg-deb packs those into data.tar — so two builds a second apart differ. Pin
# a single timestamp for the whole package: honor an externally-supplied
# SOURCE_DATE_EPOCH (a CI reproducibility harness sets this from the commit),
# else derive it from the fixed RELEASE_DATE so a plain `build-deb.sh` is
# reproducible on its own. Every staged mtime is normalized to it below, and
# dpkg-deb (>= 1.18.11) additionally clamps to it, so old and new dpkg agree.
if [ -z "${SOURCE_DATE_EPOCH:-}" ]; then
    SOURCE_DATE_EPOCH="$(date -u -d "$RELEASE_DATE" +%s 2>/dev/null || echo 1756425600)"
fi
export SOURCE_DATE_EPOCH
BIN="$ROOT/target/release"
STAGE="$ROOT/build/deb/pkgroot"
OUT_DIR="${OUT_DIR:-$ROOT/dist}"
DEB="$OUT_DIR/unified-firewall_${VERSION}_${ARCH}.deb"

# 1. Binaries ---------------------------------------------------------------
# Always let cargo decide: it is incremental (a no-op when nothing changed) and
# this avoids silently packaging a stale binary that predates a source change.
# Set UFW_DEB_SKIP_BUILD=1 to reuse whatever is already in target/release.
if [ "${UFW_DEB_SKIP_BUILD:-0}" != "1" ]; then
    # Both ufw-cli AND ufw-daemon ship with `tls`. This is the production
    # package, not the zero-dependency source build (`cargo build`, which stays
    # dep-free). With tls the daemon actually enforces the Ed25519 signature on
    # fleet bundles (api.fleet_ed25519_pubkey) and can terminate TLS on the
    # management API — otherwise those controls ship dormant, and a public key an
    # operator configures would be stored but never checked. The cli's tls buys
    # the Ed25519 license verify and console mTLS. rustls/ring are already pinned
    # in Cargo.lock, so this stays offline.
    echo "==> building release binaries (ufw-cli + ufw-daemon, +tls: Ed25519 fleet/license verify, mTLS)"
    # Remap the absolute build path out of the binaries so they do not embed the
    # checkout location (in a panic message or an assertion) — the same source
    # built under /home/a and /build/b then yields identical bytes. Combined with
    # the pinned Cargo.lock and the release profile's `strip`, this is what makes
    # the packaged binaries reproducible, not just the .deb wrapper around them.
    REMAP="--remap-path-prefix=$ROOT=/build/unified-firewall"
    ( cd "$ROOT" && RUSTFLAGS="${RUSTFLAGS:-} $REMAP" cargo build --release -p ufw-cli --features tls )
    ( cd "$ROOT" && RUSTFLAGS="${RUSTFLAGS:-} $REMAP" cargo build --release -p ufw-daemon --features tls )
fi
if [ ! -x "$BIN/ufw-nft" ] || [ ! -x "$BIN/ufwd" ]; then
    echo "error: release binaries missing under $BIN (build failed or was skipped)" >&2
    exit 1
fi

# 2. Stage the file tree -----------------------------------------------------
echo "==> staging under $STAGE"
rm -rf "$ROOT/build/deb"
install -d "$STAGE/usr/bin" "$STAGE/lib/systemd/system" \
    "$STAGE/usr/share/unified-firewall" "$STAGE/etc/unified-firewall" \
    "$STAGE/usr/share/doc/unified-firewall" "$STAGE/usr/share/metainfo" \
    "$STAGE/DEBIAN"

install -m 0755 "$BIN/ufw-nft" "$STAGE/usr/bin/ufw-nft"
install -m 0755 "$BIN/ufwctl"  "$STAGE/usr/bin/ufwctl"
install -m 0755 "$BIN/ufwd"    "$STAGE/usr/bin/ufw-daemon"
install -m 0755 "$BIN/ufw-waf" "$STAGE/usr/bin/ufw-waf"

# The `firewall` wrapper, with its default binary path moved off /usr/local.
sed 's#/usr/local/bin/ufw-nft#/usr/bin/ufw-nft#g' "$ROOT/build/linux/firewall.sh" \
    > "$STAGE/usr/bin/firewall"
chmod 0755 "$STAGE/usr/bin/firewall"

# systemd units, with ExecStart paths moved to /usr/bin.
for u in firewall-policy ufw-daemon ufw-waf ufw-nft ufw-license-check ufw-cloudflare ufw-alerts; do
    sed 's#/usr/local/bin/#/usr/bin/#g' "$ROOT/build/linux/$u.service" \
        > "$STAGE/lib/systemd/system/$u.service"
    chmod 0644 "$STAGE/lib/systemd/system/$u.service"
done
# The timers (no ExecStart to rewrite).
for t in ufw-license-check ufw-cloudflare ufw-alerts; do
    install -m 0644 "$ROOT/build/linux/$t.timer" "$STAGE/lib/systemd/system/$t.timer"
done

# Kernel module source for DKMS, for identity-aware and DPI enforcement. Only the
# source: it is C code in the kernel that reads untrusted packets, no policy for
# nftables needs it, and so the operator decides. README.Debian says how.
KSRC="$STAGE/usr/src/unified-firewall-$VERSION"
install -d "$KSRC/src" "$KSRC/inc"
install -m 0644 "$ROOT/kernel/linux/Kbuild" "$ROOT/kernel/linux/Makefile" "$KSRC/"
install -m 0644 "$ROOT/kernel/linux/src/"*.c "$KSRC/src/"
install -m 0644 "$ROOT/kernel/linux/inc/"*.h "$KSRC/inc/"
# dkms.conf with its PACKAGE_VERSION pinned to this build's version.
sed "s/^PACKAGE_VERSION=.*/PACKAGE_VERSION=\"$VERSION\"/" \
    "$ROOT/kernel/linux/dkms.conf" > "$KSRC/dkms.conf"
chmod 0644 "$KSRC/dkms.conf"

# Reference policies + signatures (package-managed, read-only).
cp -R "$ROOT/policies" "$STAGE/usr/share/unified-firewall/policies"
cp -R "$ROOT/sig-rules" "$STAGE/usr/share/unified-firewall/sig-rules"
install -m 0644 "$ROOT/build/linux/place-files.sh" "$ROOT/build/linux/shipped-before.sha256" \
    "$ROOT/build/linux/local-rules.yaml" "$STAGE/usr/share/unified-firewall/"

# Monitor-mode daemon config as a conffile.
cat > "$STAGE/etc/unified-firewall/daemon.toml" <<'CONF'
# Unified Firewall daemon — installed in MONITOR mode: it classifies, logs,
# detects egress anomalies and publishes telemetry, but does not block until you
# graduate to enforce.
[daemon]
mode = "monitor"
# This package does not build the kernel module, so the daemon runs in user
# space. Policies are enforced through nftables (ufw-nft); identity/DPI blocking
# needs the module (README.Debian).
require_kernel_module = false

[edge]
# Opt-in on-host flood layer. When true, the daemon installs an nftables table
# (inet ufw_edge) ahead of the policy table that drops connection-rate floods in
# the kernel conntrack path: a SYN-flood cap, a per-source concurrent-connection
# cap, and an ICMP echo cap. It never changes what the policy permits.
#
# It does NOT absorb a volumetric DDoS — packets that saturate the link have
# already spent the bandwidth before they reach this host. That needs capacity
# upstream (a scrubbing service, a CDN, the provider's edge). This buys
# resistance to state/connection-rate floods, not immunity to a bandwidth flood.
flood_protection = false
# Defaults (shown commented) are generous; each has a floor of 1 so 0 can't self-DoS.
# syn_rate_per_sec = 200
# syn_burst = 50
# conns_per_source = 100
# icmp_rate_per_sec = 20
# icmp_burst = 10

[policy]
dir = "/etc/unified-firewall/daemon-policy"
files = ["monitor_baseline.yaml"]
signature_dir = "/etc/unified-firewall/sig-rules"
hot_reload = true

[logging]
stdout = false
level = "info"
anomaly = true
correlation = true

[api]
rest_bind = "127.0.0.1:9600"
# Policy from a fleet controller is refused unless you set a secret that both
# sides share, at least 32 characters (openssl rand -hex 32):
# fleet_secret = ""
CONF
# Not world-readable: secrets are meant to be written into it.
chmod 0600 "$STAGE/etc/unified-firewall/daemon.toml"
install -m 0644 "$ROOT/build/linux/never-block.conf" "$STAGE/etc/unified-firewall/never-block.conf"
install -m 0644 "$ROOT/build/linux/waf.toml" "$STAGE/etc/unified-firewall/waf.toml"
install -m 0644 "$ROOT/build/linux/alerts.conf" "$STAGE/etc/unified-firewall/alerts.conf"

# Licensing config as a conffile. Installing it turns licensing ON: `ufw-nft
# apply` then requires an activated key on this machine. The daemon and the
# console run without one; they observe and do not block.
cp "$ROOT/build/linux/license.conf" "$STAGE/etc/unified-firewall/license.conf"
chmod 0644 "$STAGE/etc/unified-firewall/license.conf"

# AppStream metadata, so a software centre (GNOME Software, KDE Discover) shows
# a proper name, the Apache-2.0 license, and release notes instead of "Unknown
# License / No details for this release".
cat > "$STAGE/usr/share/metainfo/dev.unifiedfirewall.UnifiedFirewall.metainfo.xml" <<XML
<?xml version="1.0" encoding="UTF-8"?>
<component type="console-application">
  <id>dev.unifiedfirewall.UnifiedFirewall</id>
  <metadata_license>CC0-1.0</metadata_license>
  <project_license>Apache-2.0</project_license>
  <name>Unified Firewall</name>
  <summary>Kernel-level host firewall that filters by signed application identity</summary>
  <description>
    <p>
      Unified Firewall compiles one policy file into kernel-level packet
      filtering and enforces it on Linux through a single nftables table
      (inet ufw) — no kernel module is required for the packet layer.
    </p>
    <p>It includes:</p>
    <ul>
      <li>Identity-aware policy that filters by signed application, not just port</li>
      <li>An intrusion-prevention signature set (IDS/IPS)</li>
      <li>Egress-anomaly and beaconing (command-and-control) detection</li>
      <li>An adaptive, opt-in auto-response engine</li>
      <li>A live, loopback-only web console</li>
    </ul>
    <p>
      Installs in monitor mode (it observes and logs, it does not block);
      graduate to enforcement with a single command.
    </p>
  </description>
  <categories>
    <category>System</category>
    <category>Security</category>
  </categories>
  <url type="homepage">https://github.com/fahad90fa/Firewall</url>
  <url type="bugtracker">https://github.com/fahad90fa/Firewall/issues</url>
  <developer_name>Unified Firewall</developer_name>
  <provides>
    <binary>ufw-nft</binary>
    <binary>ufwctl</binary>
    <binary>firewall</binary>
  </provides>
  <keywords>
    <keyword>firewall</keyword>
    <keyword>nftables</keyword>
    <keyword>security</keyword>
    <keyword>network</keyword>
    <keyword>ids</keyword>
  </keywords>
  <content_rating type="oars-1.1"/>
  <releases>
    <release version="$VERSION" date="$RELEASE_DATE">
      <description>
        <p>
          For a server behind a proxy such as Cloudflare. Policies, settings and
          local rules are kept on an upgrade. The Identity/DPI kernel module is
          optional and off.
        </p>
      </description>
    </release>
  </releases>
</component>
XML

# Machine-readable DEP-5 copyright declaring Apache-2.0.
cat > "$STAGE/usr/share/doc/unified-firewall/copyright" <<'COPY'
Format: https://www.debian.org/doc/packaging-manuals/copyright-format/1.0/
Upstream-Name: unified-firewall
Upstream-Contact: Unified Firewall <support@unifiedfirewall.dev>
Source: https://github.com/fahad90fa/Firewall

Files: *
Copyright: 2026 Unified Firewall
License: Apache-2.0

Files: daemon/src/unpack/brotli_dictionary.bin
Copyright: 2009, 2010, 2013-2016 by the Brotli Authors
License: MIT
Comment: The word list of the Brotli format. It is part of the program ufw-waf.

License: MIT
 Permission is hereby granted, free of charge, to any person obtaining a copy
 of this software and associated documentation files (the "Software"), to deal
 in the Software without restriction, including without limitation the rights
 to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
 copies of the Software, and to permit persons to whom the Software is
 furnished to do so, subject to the following conditions:
 .
 The above copyright notice and this permission notice shall be included in
 all copies or substantial portions of the Software.
 .
 THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
 AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
 OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
 THE SOFTWARE.

License: Apache-2.0
 Licensed under the Apache License, Version 2.0 (the "License"); you may not use
 this file except in compliance with the License. You may obtain a copy of the
 License at
 .
     https://www.apache.org/licenses/LICENSE-2.0
 .
 Unless required by applicable law or agreed to in writing, software distributed
 under the License is distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR
 CONDITIONS OF ANY KIND, either express or implied.
 .
 On Debian systems, the full text of the Apache License version 2.0 can be found
 in the file /usr/share/common-licenses/Apache-2.0.
COPY

# Debian changelog (compressed), so "No details for this release" is filled.
CHANGELOG_DATE="$(date -uR -d "$RELEASE_DATE" 2>/dev/null || echo 'Sat, 22 Aug 2026 00:00:00 +0000')"
cat > "$STAGE/usr/share/doc/unified-firewall/changelog.Debian" <<CHG
unified-firewall ($VERSION) unstable; urgency=medium

  * The daemon no longer reports every five minutes that the enforced policy
    differs from the one on disk. It compared the two with their revision
    number, which only the enforced one has, so it said so on every host.

 -- Unified Firewall <support@unifiedfirewall.dev>  $CHANGELOG_DATE

unified-firewall (0.2.1) unstable; urgency=medium

  * Alerts are sent while somebody is logged in over SSH. Until now none was,
    because the look that runs every minute waited for that login to end.
  * Blocking an address in the console no longer hangs during such a login.

 -- Unified Firewall <support@unifiedfirewall.dev>  $CHANGELOG_DATE

unified-firewall (0.2.0) unstable; urgency=medium

  * For a server behind a proxy such as Cloudflare. What changed, and what each
    test proves, is in the commits since 0.1.2.
  * Your policies, settings and local-rules.yaml are kept. A shipped policy that
    you edited stays, and the new version is next to it as <name>.new.
  * Loaded rules are replaced the next time you run `firewall apply`.

 -- Unified Firewall <support@unifiedfirewall.dev>  $CHANGELOG_DATE
CHG
gzip -9n "$STAGE/usr/share/doc/unified-firewall/changelog.Debian"

cat > "$STAGE/usr/share/doc/unified-firewall/README.Debian" <<'DOC'
Unified Firewall (Linux packet-layer stack)
===========================================

The daemon is started in MONITOR mode (observes, does not block). Open the live
console at http://127.0.0.1:8787 .

Without an activated key no rules are loaded, and nothing is blocked:
        sudo firewall license activate <YOUR-KEY>
        firewall license status
    The key is node-locked to this machine, and a timer re-checks it. If it
    expires or is suspended, the rules that are loaded stay and come back at
    boot; only changing them is refused until it is renewed. Without licensing:
    remove /etc/unified-firewall/license.conf .

Protect a web server behind Cloudflare (80/443 only from Cloudflare, SSH from
anywhere, no other port):
        sudo firewall check web_server_behind_proxy    what opens and closes here
        sudo firewall apply web_server_behind_proxy    over SSH this is a trial,
                                                       undone after 2 minutes
                                                       unless you run
        sudo firewall confirm
    Rules that only this server needs (SSH on another port, deploys that fetch
    from git over SSH) go in /etc/unified-firewall/local-rules.yaml. An upgrade
    never changes that file.
    Cloudflare's address ranges change now and then. To have them fetched and
    checked every day:  sudo systemctl enable --now ufw-cloudflare.timer
    What a firewall cannot fix on this server: sudo firewall audit
    To be told when rules are changed, a service stops, somebody logs in from a
    new address or attacks pile up: sudo firewall alerts set-webhook
    For anything else start from a file in /etc/unified-firewall/policies.
    default_deny lets nothing in, SSH included, until you add your own rules.

Other firewalls:
    ufw, firewalld, fail2ban and other nftables tables are never changed. A
    connection needs all of them to let it through: allowing a port here cannot
    open a port that another firewall drops.

Kernel module (identity-aware + DPI enforcement), off unless you build it:
        sudo apt install dkms linux-headers-$(uname -r)
        sudo dkms install unified-firewall/@VERSION@
    Then, in /etc/unified-firewall/daemon.toml, set mode = "enforce" and
    require_kernel_module = true, and: sudo systemctl restart ufw-daemon

    Secure Boot: an unsigned out-of-tree module will not load under Secure Boot.
    Sign ufw.ko with a MOK you enrol (mokutil --import). The packet-layer firewall
    does not need the module.

Everything auto-starts on boot. Remove with: apt remove unified-firewall
(stops the services and removes the rules; apt purge also deletes the settings,
records and logs).
DOC
sed -i "s/@VERSION@/$VERSION/" "$STAGE/usr/share/doc/unified-firewall/README.Debian"

# 3. Control metadata --------------------------------------------------------
INSTALLED_KB="$(du -ks "$STAGE" | cut -f1)"
cat > "$STAGE/DEBIAN/control" <<CONTROL
Package: unified-firewall
Version: $VERSION
Architecture: $ARCH
Maintainer: Unified Firewall <support@unifiedfirewall.dev>
Installed-Size: $INSTALLED_KB
Depends: nftables, curl
Recommends: sudo
Suggests: dkms, linux-headers-amd64 | linux-headers-generic
Section: admin
Priority: optional
Homepage: https://github.com/fahad90fa/Firewall
Description: Kernel-level host firewall that filters by signed application identity
 Unified Firewall compiles one policy file into kernel-level packet filtering
 and enforces it on Linux through a single nftables table (inet ufw) — no kernel
 module required for the packet layer. It ships identity-aware policy, an
 intrusion-prevention signature set, egress-anomaly and beaconing detection, an
 adaptive auto-response engine, and a live loopback web console.
 .
 Installs in monitor mode; graduate to enforcement with a single command.
CONTROL

cat > "$STAGE/DEBIAN/conffiles" <<'CONFF'
/etc/unified-firewall/daemon.toml
/etc/unified-firewall/license.conf
/etc/unified-firewall/never-block.conf
/etc/unified-firewall/waf.toml
/etc/unified-firewall/alerts.conf
CONFF

# postinst: seed /etc, say what will change, enable + start services.
cat > "$STAGE/DEBIAN/postinst" <<'POST'
#!/bin/sh
set -e
ETC=/etc/unified-firewall
SHARE=/usr/share/unified-firewall
install -d -m 0755 "$ETC/policies" "$ETC/sig-rules" "$ETC/daemon-policy"
install -d -m 0750 /var/lib/unified-firewall

# Who may change the firewall from the web console: whoever can read this file,
# and only root can. An existing token is kept.
[ -s "$ETC/console-token" ] || \
    ( umask 077; head -c 32 /dev/urandom | od -An -v -tx1 | tr -d ' \n' > "$ETC/console-token" )

# Shipped policies and signatures. One that the operator has edited stays as it
# is, and the new version is put next to it, as <name>.new.
for tree in policies sig-rules; do
    sh "$SHARE/place-files.sh" "$SHARE/$tree" "$ETC/$tree" \
        "/var/lib/unified-firewall/shipped-$tree.sha256" "$SHARE/shipped-before.sha256"
done
# What only this server needs. The operator's from the first day on.
[ -e "$ETC/local-rules.yaml" ] || cp "$SHARE/local-rules.yaml" "$ETC/local-rules.yaml"
[ -f "$ETC/daemon-policy/monitor_baseline.yaml" ] || \
    cp "$SHARE/policies/base/monitor_baseline.yaml" "$ETC/daemon-policy/monitor_baseline.yaml" 2>/dev/null || true

inactive() { [ -f "$ETC/license.conf" ] && [ ! -f /var/lib/unified-firewall/license.json ]; }

if [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then
    if ! inactive && ! nft list table inet ufw >/dev/null 2>&1; then
        policy="$(sed -n 's/.*"policy_path":"\([^"]*\)".*/\1/p' /var/lib/unified-firewall/ufw-nft-state.json 2>/dev/null || true)"
        ufw-nft check "${policy:-$ETC/policies/base/monitor_baseline.yaml}" --packet-only || true
    fi
    systemctl daemon-reload || true
    # Not the WAF: it protects only what a web server sends through it. Your
    # settings are in waf.toml; then `systemctl enable --now ufw-waf`.
    for s in firewall-policy ufw-daemon ufw-nft; do
        systemctl enable --now "$s.service" >/dev/null 2>&1 || \
            echo "note: $s.service did not start — check: journalctl -u $s"
    done
    if [ -n "${2:-}" ]; then
        # An upgrade: whatever is running, runs the new program from now on.
        systemctl try-restart ufw-daemon.service ufw-nft.service ufw-waf.service || true
        # Up to 0.1.2 the WAF was started in front of nothing, and removing that
        # package has turned it off. A web server that does use it needs it back.
        if dpkg --compare-versions "$2" le 0.1.2 && \
           ! systemctl is-enabled --quiet ufw-waf.service 2>/dev/null && \
           grep -rqs ':8443' /etc/caddy /etc/nginx /etc/apache2 /etc/haproxy; then
            install -d /etc/systemd/system/ufw-waf.service.d
            printf '[Service]\nExecStart=\nExecStart=/usr/bin/ufw-waf --listen 127.0.0.1:8443 --backend 127.0.0.1:80 --mode block --sig-dir /etc/unified-firewall/sig-rules\n' \
                > /etc/systemd/system/ufw-waf.service.d/10-earlier-version.conf
            systemctl daemon-reload || true
            systemctl enable --now ufw-waf.service || true
            echo "The WAF keeps its earlier settings, because your web server mentions port 8443."
        fi
    fi
    # Periodic license re-check. A key that lapses never removes loaded rules.
    systemctl enable --now ufw-license-check.timer >/dev/null 2>&1 || \
        echo "note: ufw-license-check.timer did not start — check: journalctl -u ufw-license-check"
    if nft list table inet ufw >/dev/null 2>&1; then
        echo "Unified Firewall is running, and its rules are loaded: sudo firewall status"
    else
        echo "Unified Firewall is running, but it blocks nothing yet: no rules are loaded."
    fi
    echo "Console: http://127.0.0.1:8787"
    echo "To change something there you need the token: sudo cat $ETC/console-token"
else
    echo "Unified Firewall installed (no systemd detected — start services manually)."
fi

# The kernel module is off unless the operator built it (README.Debian). Who did
# so for an earlier version gets this one, too.
PKGVER="@PKGVER@"
if [ -n "${2:-}" ] && [ "$2" != "$PKGVER" ] && command -v dkms >/dev/null 2>&1 && \
   dkms status -m unified-firewall -v "$2" 2>/dev/null | grep -q .; then
    if dkms install --force -m unified-firewall -v "$PKGVER" >/dev/null 2>&1; then
        dkms remove -m unified-firewall -v "$2" --all >/dev/null 2>&1 || true
    else
        echo "note: the kernel module could not be built: sudo dkms install unified-firewall/$PKGVER"
    fi
fi

if inactive; then
    echo "Activate this machine first:  sudo firewall license activate <KEY>"
fi
echo "To protect a server, see what a policy would change, then apply it on trial:"
echo "  sudo firewall check web_server_behind_proxy"
echo "  more: /usr/share/doc/unified-firewall/README.Debian"
exit 0
POST
sed -i "s/@PKGVER@/$VERSION/g" "$STAGE/DEBIAN/postinst"
chmod 0755 "$STAGE/DEBIAN/postinst"

# prerm: stop + disable services before files are removed.
cat > "$STAGE/DEBIAN/prerm" <<'PRE'
#!/bin/sh
set -e
# During an upgrade everything keeps running, the rules above all.
[ "$1" != "upgrade" ] || exit 0
if [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then
    for t in ufw-license-check ufw-cloudflare ufw-alerts; do
        systemctl disable --now "$t.timer" >/dev/null 2>&1 || true
    done
    for s in ufw-nft ufw-waf ufw-daemon firewall-policy; do
        systemctl disable --now "$s.service" >/dev/null 2>&1 || true
    done
    systemctl daemon-reload || true
fi
# The rules, and the record that would bring them back. Only tables of this
# project: `inet ufw` and `inet ufw_...`.
if command -v nft >/dev/null 2>&1; then
    nft list tables 2>/dev/null | while read -r _ family name; do
        case "$family $name" in
            "inet ufw" | "inet ufw_"*) nft delete table "$family" "$name" || true ;;
        esac
    done
fi
rm -f /var/lib/unified-firewall/ufw-nft-state.json /var/lib/unified-firewall/ufw-nft.lock
# Remove the DKMS module for this version (best-effort).
PKGVER="@PKGVER@"
if command -v dkms >/dev/null 2>&1; then
    dkms remove -m unified-firewall -v "$PKGVER" --all >/dev/null 2>&1 || true
fi
exit 0
PRE
sed -i "s/@PKGVER@/$VERSION/g" "$STAGE/DEBIAN/prerm"
chmod 0755 "$STAGE/DEBIAN/prerm"

# postrm: on purge, remove the config and state we seeded.
cat > "$STAGE/DEBIAN/postrm" <<'PRM'
#!/bin/sh
set -e
[ "$1" = "upgrade" ] || rm -rf /run/unified-firewall
if [ "$1" = "purge" ]; then
    rm -rf /etc/unified-firewall /var/lib/unified-firewall /var/log/unified-firewall
    rm -f /etc/systemd/system/ufw-waf.service.d/10-earlier-version.conf
    rmdir /etc/systemd/system/ufw-waf.service.d 2>/dev/null || true
fi
if [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then
    systemctl daemon-reload || true
fi
exit 0
PRM
chmod 0755 "$STAGE/DEBIAN/postrm"

# 4. Build -------------------------------------------------------------------
install -d "$OUT_DIR"

# Normalize every staged file's mtime (and symlinks, with -h) to the pinned
# epoch so data.tar is byte-identical across builds. Done last, after the
# changelog gzip and every generated file, so nothing re-stamps them afterward.
find "$STAGE" -exec touch -h -d "@$SOURCE_DATE_EPOCH" {} + 2>/dev/null \
    || find "$STAGE" -exec touch -h -t "$(date -u -d "@$SOURCE_DATE_EPOCH" +%Y%m%d%H%M.%S)" {} +

echo "==> building $DEB (reproducible; SOURCE_DATE_EPOCH=$SOURCE_DATE_EPOCH)"
dpkg-deb --root-owner-group --build "$STAGE" "$DEB" >/dev/null
echo "==> done"
dpkg-deb --info "$DEB" | sed 's/^/    /'
echo
echo "size: $(du -h "$DEB" | cut -f1)   path: $DEB"
