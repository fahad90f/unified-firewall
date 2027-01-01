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
# and the same again over IPv6, if the kernel has it (UFW_LAB_V6=1: it must):
#   2400:cb00::10   2001:db8:50::50   2001:db8:7::7   2606:4700:4700::1111
#   2620:fe::9      and 2001:db8::10 for the server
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

# Two machines that find each other by neighbour discovery, as on a real link. Only
# the check whether an address is taken is left out (nodad): it takes a second.
if [ -e /proc/net/if_inet6 ]; then
    on='echo 0 > /proc/sys/net/ipv6/conf/all/disable_ipv6'
    sh -c "$on" && ip netns exec internet sh -c "$on"
    ip addr add 2001:db8::10/128 dev srv0 nodad || fail "no IPv6 address"
    ip -6 route add default dev srv0 src 2001:db8::10 || fail "no IPv6 route"
    for a in 2400:cb00::10 2001:db8:50::50 2001:db8:7::7 2606:4700:4700::1111 2620:fe::9; do
        ip -n internet addr add "$a/128" dev net0 nodad
    done
    ip -n internet -6 route add 2001:db8::10/128 dev net0
elif [ "${UFW_LAB_V6:-}" = 1 ]; then
    fail "this kernel has no IPv6"
fi

inet() { ip netns exec internet "$@"; }
can() { if "$NETPROBE" talk "$@"; then echo yes; else echo no; fi; }
reach() { if inet "$NETPROBE" talk "$@"; then echo yes; else echo no; fi; }
serve() { "$NETPROBE" serve "$@" & }

# From here on a failing command is something the script reports, not an error.
set +e
. "$script"
