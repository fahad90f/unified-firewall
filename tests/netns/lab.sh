#!/bin/sh
# lab.sh — a disposable "VPS on the internet" for tests that load real rules.
#
# Usage:
#   lab.sh <netprobe-binary> <script>
#
# Runs <script> as root on a pretend server (192.0.2.10) whose only link leads to
# a second namespace that plays the internet. Mount, PID and network namespaces
# are all private and disappear with the last process: no rule, file or process
# can reach the machine running the tests. /var/lib, /run and /etc are private
# too, so the firewall's own state and configuration are the lab's alone.
#
# The internet side holds one address per role:
#   173.245.48.10   a Cloudflare edge        203.0.113.50  a direct visitor
#   198.51.100.7    the owner, over SSH      10.20.0.5     a management network
#   1.1.1.1         a DNS resolver           9.9.9.9       an HTTPS/NTP upstream
#
# The script can use:
#   $NETPROBE               the compiled probe helper
#   inet <cmd…>             run a command on the internet side
#   can <proto> <src> <dst> <port> [sport]    prints yes/no (from the server)
#   reach <proto> <src> <dst> <port> [sport]  prints yes/no (from the internet)
set -eu
if [ "${UFW_LAB_INNER:-}" != 1 ]; then
    exec unshare --mount --net --pid --fork --kill-child --mount-proc \
        env UFW_LAB_INNER=1 "$0" "$@"
fi
export NETPROBE=$1
script=$2

fail() { echo "LAB error: $1"; exit 70; }

mount --make-rprivate /
mount -t tmpfs lab /run && mkdir -p /run/netns /run/etc/up /run/etc/work
mount -t tmpfs lab /var/lib
mount -t overlay lab -o lowerdir=/etc,upperdir=/run/etc/up,workdir=/run/etc/work /etc \
    || fail "could not make /etc private"

ip link set lo up || fail "no loopback"
ip netns add internet || fail "ip netns add"
ip link add srv0 type veth peer name net0 netns internet || fail "veth"
ip addr add 192.0.2.10/32 dev srv0 && ip link set srv0 up
ip route add default dev srv0 src 192.0.2.10
ip -n internet link set lo up && ip -n internet link set net0 up
for a in 173.245.48.10 203.0.113.50 198.51.100.7 10.20.0.5 1.1.1.1 9.9.9.9; do
    ip -n internet addr add "$a/32" dev net0
done
ip -n internet route add 192.0.2.10/32 dev net0

inet() { ip netns exec internet "$@"; }
can() { if "$NETPROBE" talk "$@"; then echo yes; else echo no; fi; }
reach() { if inet "$NETPROBE" talk "$@"; then echo yes; else echo no; fi; }
serve() { "$NETPROBE" serve "$@" & }

# From here on a failing command is something the script reports, not an error.
set +e
. "$script"
