# A clean Ubuntu server with systemd: what `install.sh` and the .deb meet on a
# VPS, together with the firewalls that are usually there first. Nothing of this
# project is in the image. See install.sh next to this file.
FROM ubuntu:24.04
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update -q \
 && apt-get install -qy --no-install-recommends \
      systemd systemd-sysv dbus nftables curl iproute2 \
      ufw iptables fail2ban openssh-server libpam-systemd python3-minimal openssl \
 && rm -rf /var/lib/apt/lists/* \
 # Left to the host, or pointless in a container.
 && systemctl mask systemd-udevd systemd-modules-load systemd-sysctl \
      systemd-binfmt systemd-resolved systemd-networkd systemd-timesyncd \
      getty.target console-getty e2scrub_reap apt-daily.timer apt-daily-upgrade.timer
CMD ["sh", "-c", "mount -o remount,rw /sys/fs/cgroup 2>/dev/null; exec /sbin/init"]
