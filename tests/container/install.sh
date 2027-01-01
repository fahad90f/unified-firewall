#!/bin/sh
# Install, reboot, reinstall, uninstall: on a clean Ubuntu server with systemd,
# next to a real ufw and a real fail2ban.
#
#   cargo build --release -p ufw-cli -p ufw-daemon
#   tests/container/install.sh                  (needs docker; a minute or two)
#   tests/container/install.sh upgrade [REV]    the same server with an earlier
#                                               version on it, built from git, whose
#                                               owner has changed settings and rules
#
# The container has no network and its own everything, so no rule can reach the
# machine this runs on. The programs are the ones built before; compiling them
# is not what is tested here. What happens inside is in inside.sh.
set -eu
here="$(cd "$(dirname "$0")" && pwd)"
repo="$(cd "$here/../.." && pwd)"
image=ufw-install-test
name="ufw-install-test-$$"
work="$(mktemp -d)"
trap 'docker rm -f "$name" >/dev/null 2>&1; rm -rf "$work"' EXIT INT TERM

for p in ufw-nft ufwctl ufwd ufw-waf; do
    [ -x "$repo/target/release/$p" ] || { echo "build first: target/release/$p is missing" >&2; exit 1; }
done
if [ "${1:-}" = upgrade ]; then
    # The last one before 0.2.0. It called itself 0.1.2, like the one before it.
    old="$work/old"; mkdir "$old"
    git -C "$repo" archive "${2:-2dff309}" | tar xf - -C "$old"
    export CARGO_TARGET_DIR="$repo/target/old"
    cargo build -q --release --manifest-path "$old/Cargo.toml" -p ufw-cli -p ufw-daemon
    unset CARGO_TARGET_DIR
    mkdir -p "$old/target/release"
    for p in ufw-nft ufwctl ufwd ufw-waf; do cp "$repo/target/old/release/$p" "$old/target/release/"; done
    OUT_DIR="$work" UFW_DEB_SKIP_BUILD=1 sh "$old/build/linux/build-deb.sh" >"$work/deb.log" 2>&1 ||
        { cat "$work/deb.log"; exit 1; }
    mv "$work"/*.deb "$old/unified-firewall.deb"
fi
docker image inspect "$image" >/dev/null 2>&1 || docker build -q --network host \
    --build-arg HTTP_PROXY --build-arg HTTPS_PROXY --build-arg http_proxy --build-arg https_proxy \
    -t "$image" "$here"

cc -O2 -static -o "$work/netprobe" "$repo/tests/netns/netprobe.c" 2>/dev/null ||
    cc -O2 -o "$work/netprobe" "$repo/tests/netns/netprobe.c"
OUT_DIR="$work" UFW_DEB_SKIP_BUILD=1 sh "$repo/build/linux/build-deb.sh" >"$work/deb.log" 2>&1 ||
    { cat "$work/deb.log"; exit 1; }
mv "$work"/*.deb "$work/unified-firewall.deb"

docker run -d --name "$name" --network none --cgroupns=private \
    --cap-add SYS_ADMIN --cap-add NET_ADMIN --cap-add SYS_PTRACE \
    --security-opt apparmor=unconfined --security-opt seccomp=unconfined \
    --tmpfs /run --tmpfs /run/lock "$image" >/dev/null
booted() {
    for _ in $(seq 60); do
        case "$(docker exec "$name" systemctl is-system-running 2>/dev/null)" in
            running | degraded) return ;;
        esac
        sleep 0.5
    done
    echo "the container did not boot" >&2
    docker logs "$name" | tail -20 >&2
    exit 1
}
booted
( cd "$repo" && git ls-files -co --exclude-standard | grep -v '^website/' |
    tar cf - -T - target/release/ufw-nft target/release/ufwctl target/release/ufwd target/release/ufw-waf ) |
    docker exec -i "$name" sh -c 'mkdir -p /src && tar xf - -C /src'
docker cp -q "$work/netprobe" "$name:/src/netprobe"
docker cp -q "$work/unified-firewall.deb" "$name:/src/unified-firewall.deb"

step() { docker exec "$name" sh /src/tests/container/inside.sh "$1" || { echo "FAILED in step: $1" >&2; exit 1; }; }
reboot() { docker restart -t 20 "$name" >/dev/null; booted; }

if [ "${1:-}" = upgrade ]; then
    docker exec "$name" mkdir /old
    tar cf - -C "$old" --exclude=./website . | docker exec -i "$name" tar xf - -C /old
    for how in source deb; do
        step "before_upgrade_$how"
        step "upgrade_$how"
        reboot
        step after_upgrade
        step clean
    done
    echo "the upgrade has kept everything"
    exit
fi
step install
reboot
step after_reboot
reboot
step policy_after_reboot
reboot
step cloudflare
reboot
step after_update
reboot
step alerts
step audit
step reinstall
step uninstall
step deb
echo "all steps passed"
