//! `ufw-nft audit`: what a firewall cannot fix, one plain sentence and one command
//! for each, and nothing changed.
//!
//! sshd, the listening programs, the files and the rules are real, on the pretend
//! server of `tests/netns/lab.sh`. Docker and apt are stand-ins that print what the
//! real ones printed; `tests/container/install.sh` has the real apt and systemd.

mod lab;
use lab::{lab, Seen};

/// A server as people set it up, and short names for the questions.
const SERVER: &str = r#"
mkdir -p /run/sshd /run/bin /run/home/alice/.ssh /run/home/root/.ssh /run/backups /run/out
ssh-keygen -A >/dev/null
printf '%s\n' 'root:x:0:0::/run/home/root:/bin/bash' 'sshd:x:110:65534::/run/sshd:/usr/sbin/nologin' \
  'nobody:x:65534:65534::/:/usr/sbin/nologin' 'alice:x:1000:1000::/run/home/alice:/bin/bash' \
  'bob:x:1001:1001::/run/home/bob:/bin/bash' > /etc/passwd
printf '%s\n' 'root:x:0:' 'sudo:x:27:alice' 'alice:x:1000:' 'bob:x:1001:' 'nogroup:x:65534:' > /etc/group
printf '%s:$6$x:1::::::\n' root alice bob > /etc/shadow
echo 'ssh-ed25519 AAAA me' | tee /run/home/alice/.ssh/authorized_keys > /run/home/root/.ssh/authorized_keys
rm -f /etc/ssh/sshd_config.d/*
sshd_config() { { echo 'Include /etc/ssh/sshd_config.d/*.conf'; cat; } > /etc/ssh/sshd_config; }
fake() { cat > /run/bin/$1; chmod +x /run/bin/$1; }
export PATH=/run/bin:$PATH
printf '#!/bin/sh\nexec "$@"\n' | fake sudo
printf '#!/bin/sh\necho "$@" >> /run/out/systemctl\n' | fake systemctl
: > /run/docker; printf '#!/bin/sh\necho "$@" >> /run/out/docker\ncat /run/docker\n' | fake docker
: > /run/apt; printf '#!/bin/sh\necho "$@" >> /run/out/apt\ncat /run/apt\n' | fake apt-get
mkdir -p /var/lib/apt/lists/partial /var/lib/dpkg; : > /var/lib/apt/lists/a_noble-security_InRelease
cp "$NETPROBE" /run/bin/dockerd; /run/bin/dockerd serve tcp 127.0.0.1 2 &
pkill -f "serve tcp $S 5432"; sleep 0.2
# The answer is in $A; what it ends with in $E.
audit() { $NFT audit "$@" > /run/a 2>&1; E=$?; A=$(cat /run/a); }
has() { if printf '%s' "$A" | grep -qF -- "$1"; then echo yes; else echo no; fi; }
findings() { printf '%s\n' "$A" | grep -c '^[0-9]*\. '; }
# The command under the finding with these words.
fix() { printf '%s\n' "$A" | grep -F -A9 -- "$1" | grep -m1 '^ *\$ ' | sed 's/^ *\$ //'; }
"#;

#[track_caller]
fn server(script: &str) -> Option<Seen> {
    lab(&format!("{SERVER}{script}"))
}

const BAD: &str = r#"
printf 'PasswordAuthentication yes\nPermitRootLogin yes\n' | sshd_config
pkill -f "serve tcp $LO 5432"; sleep 0.2; cp "$NETPROBE" /run/bin/postgres; /run/bin/postgres serve tcp 0.0.0.0 5432 &
serve tcp $S 3000
cat > /run/docker <<'X'
cache|0.0.0.0:6379->6379/tcp, :::6379->6379/tcp|/srv/app/compose.yaml
inside|127.0.0.1:6000->5432/tcp|
site|0.0.0.0:80->80/tcp, 0.0.0.0:443->443/tcp, 0.0.0.0:443->443/udp|
games|0.0.0.0:8000-8002->8000-8002/udp|
none||
X
cat > /run/apt <<'X'
Inst libc6 [2.39-0ubuntu8.13] (2.39-0ubuntu8.14 Ubuntu:24.04/noble-updates, Ubuntu:24.04/noble-security [amd64])
Inst vim [1] (2 Ubuntu:24.04/noble-updates [amd64])
Inst openssl [3.0.11-1~deb12u2] (3.0.14-1~deb12u1 Debian-Security:12/stable-security [amd64]) []
Conf libc6 (2.39-0ubuntu8.14 Ubuntu:24.04/noble-updates, Ubuntu:24.04/noble-security [amd64])
X
: > /run/reboot-required
echo old > /run/backups/db.gz; touch -d '9 days ago' /run/backups/db.gz; : > /run/backups/today.gz
sleep 0.3
"#;

#[test]
fn every_finding_is_one_sentence_with_a_command_and_nothing_is_changed() {
    let Some(s) = server(&format!(
        r#"{BAD}
state() {{ find /etc /var/lib /run/home /run/backups /run/sshd -type f -exec sha256sum {{}} + | sort; find /etc /var/lib /run/home /run/backups -printf '%p %m %u %T@\n' | sort; nft list ruleset; }}
state > /run/out/before
audit --backups /run/backups
state > /run/out/after
echo "changed=$(cmp -s /run/out/before /run/out/after && echo no || echo yes)"
echo "exit=$E"; echo "findings=$(findings)"; echo "fixes=$(printf '%s\n' "$A" | grep -c '^ *\$ ')"
echo "sentences=$(printf '%s\n' "$A" | grep '^[0-9]*\. ' | grep -vc '\.$')"
echo "password=$(has 'SSH lets people log in with a password')"
echo "root=$(has 'root can log in over SSH with a password')"
echo "postgres=$(has '`postgres` listens for connections from everywhere (port 5432/tcp), and anyone can connect.')"
echo "postgres_fix=$(fix '`postgres` listens' | grep -c "listen_addresses = 'localhost'")"
echo "app=$(has '(port 3000/tcp), and anyone')"
echo "docker=$(has 'port 6379/tcp of the container `cache`')"
echo "compose=$(fix 'container `cache`' | grep -c /srv/app/compose.yaml)"
echo "range=$(has 'ports 8000-8002/udp of the container `games`')"
echo "not_these=$(has '`inside`') $(has '`site`') $(has '/tcp 80') $(has 'port 443')"
echo "updates=$(has '2 security updates are waiting: libc6, openssl.')"
echo "backup=$(has 'The newest backup in /run/backups is 9 days old.')"
echo "apt_only_asked=$(grep -vc -- '^-s\|^--simulate' /run/out/apt)"
echo "docker_only_asked=$(grep -vc '^ps ' /run/out/docker)"
$NFT apply $POLICIES/server/web_server_behind_proxy.yaml --confirm-within 60 >/dev/null 2>&1
audit
echo "behind=$(has '`postgres` listens for connections from everywhere (port 5432/tcp), and only the firewall keeps strangers out.')"
echo "past=$(has 'past this firewall')"
echo "no_folder_named=$(has 'backup')"
cat /run/a
"#
    )) else {
        return;
    };
    s.is("changed", "no");
    s.is("exit", "2");
    s.is("findings", "9");
    s.is("fixes", "9");
    s.is("sentences", "0");
    for yes in [
        "password", "root", "postgres", "app", "docker", "range", "updates", "backup", "behind",
        "past",
    ] {
        s.is(yes, "yes");
    }
    s.is("postgres_fix", "1");
    s.is("compose", "1");
    s.is("not_these", "no no no no");
    s.is("apt_only_asked", "0");
    s.is("docker_only_asked", "0");
    // It is asked for, not preached about.
    s.is("no_folder_named", "no");
}

#[test]
fn a_server_that_is_set_up_well_hears_no_false_alarm() {
    let Some(s) = server(
        r#"
printf 'PasswordAuthentication no\nPermitRootLogin no\n' | sshd_config
echo 'inside|127.0.0.1:6000->5432/tcp, [::1]:6000->5432/tcp|' > /run/docker
echo 'Inst vim [1] (2 Ubuntu:24.04/noble-updates [amd64])' > /run/apt
echo new > /run/backups/db.gz
# A question to a DNS server, a database for this machine, one for a private network.
"$NETPROBE" serve udp 0.0.0.0 45000 &
ip addr add 10.9.8.7/32 dev lo; serve tcp 10.9.8.7 6432; sleep 0.3
audit --backups /run/backups
echo "exit=$E"; echo "findings=$(findings)"
echo "says=$(has 'Nothing found')"
echo "modest=$(has 'does not mean')"
# A password that is no use without a key is not a finding.
printf 'PasswordAuthentication yes\nPermitRootLogin no\nAuthenticationMethods publickey,password\n' | sshd_config
audit; echo "both_needed=$(findings)"
printf 'PasswordAuthentication yes\nPermitRootLogin no\nAuthenticationMethods publickey,password password\n' | sshd_config
audit; echo "either=$(findings)"
# SSH on another port is SSH.
printf 'Port 2222\nPasswordAuthentication no\nPermitRootLogin no\n' | sshd_config
pkill -f "serve tcp $S 22"; serve tcp $S 2222; sleep 0.3
audit; echo "other_port=$(findings)"
cat /run/a
"#,
    ) else {
        return;
    };
    s.is("exit", "0");
    s.is("findings", "0");
    s.is("says", "yes");
    s.is("modest", "yes");
    s.is("both_needed", "0");
    s.is("either", "1");
    s.is("other_port", "0");
}

/// The commands are run as they are printed. Nothing is better for losing trust
/// than advice that does not work.
#[test]
fn the_ssh_commands_do_what_they_promise() {
    let Some(s) = server(
        r#"
cure() {
  audit; echo "$1_before=$(has 'with a password, which') $(has 'root can log in')"
  for words in 'log in with a password, which' 'root can log in'; do
    c=$(fix "$words"); if [ -n "$c" ]; then sh -c "$c" > /run/o 2>&1 || { echo "FAILED: $c"; cat /run/o; }; fi
  done
  /usr/sbin/sshd -t || echo "BROKEN $1"
  audit; echo "$1_after=$(has 'password, which') $(has 'root can log in')"
  rm -f /etc/ssh/sshd_config.d/*
}
printf 'PasswordAuthentication yes\nPermitRootLogin yes\nSubsystem sftp internal-sftp\n' | sshd_config
# What cloud images have. The first one wins.
echo 'PasswordAuthentication yes' > /etc/ssh/sshd_config.d/50-cloud-init.conf
cure plain
printf 'PasswordAuthentication no\nPermitRootLogin no\nMatch User bob\n  PasswordAuthentication yes\n' | sshd_config
audit; echo "only_bob=$(has 'SSH lets `bob` log in with a password')"
cure match
printf 'PasswordAuthentication no\nPermitRootLogin no\nMatch User root\n  PermitRootLogin yes\n' | sshd_config
cure match_root
printf 'PermitRootLogin yes\nUsePAM yes\nPasswordAuthentication yes\nKbdInteractiveAuthentication yes\n' > /etc/ssh/sshd_config
cure no_include
printf 'PasswordAuthentication no\nUsePAM yes\nKbdInteractiveAuthentication yes\nPermitRootLogin no\n' | sshd_config
cure keyboard
echo "reloaded=$(grep -c 'ssh' /run/out/systemctl)"
cat /run/a
"#,
    ) else {
        return;
    };
    s.is("plain_before", "yes yes");
    s.is("plain_after", "no no");
    s.is("only_bob", "yes");
    s.is("match_before", "yes no");
    s.is("match_after", "no no");
    s.is("match_root_before", "no yes");
    s.is("match_root_after", "no no");
    s.is("no_include_before", "yes yes");
    s.is("no_include_after", "no no");
    s.is("keyboard_before", "yes no");
    s.is("keyboard_after", "no no");
    s.is("reloaded", "7");
    assert!(!s.all.contains("FAILED"), "{}", s.all);
    assert!(!s.all.contains("BROKEN"), "{}", s.all);
}

/// Turning passwords off on a server where nobody has a key ends like a firewall
/// that blocks SSH.
#[test]
fn nobody_is_told_to_lock_themselves_out() {
    let Some(s) = server(
        r#"
printf 'PasswordAuthentication yes\nPermitRootLogin yes\n' | sshd_config
audit; echo "all_well=$(has ssh-copy-id) $(has adduser)"
# alice, the only one who can become root, has no key any more.
echo '# ssh-ed25519 AAAA' > /run/home/alice/.ssh/authorized_keys
audit; echo "no_admin=$(has 'ssh-copy-id alice@')"; echo "root_stays=$(has PermitRootLogin)"
sed -i 's/^sudo:.*/sudo:x:27:/' /etc/group
audit; echo "how=$(has adduser)"
rm /run/home/root/.ssh/authorized_keys
audit; echo "no_key=$(has 'ssh-copy-id')"; echo "passwords_stay=$(has 'PasswordAuthentication no')"
cat /run/a
"#,
    ) else {
        return;
    };
    s.is("all_well", "no no");
    s.is("no_admin", "yes");
    s.is("root_stays", "no");
    s.is("how", "yes");
    s.is("no_key", "yes");
    s.is("passwords_stay", "no");
}

#[test]
fn what_could_not_be_looked_at_is_not_called_good() {
    let Some(s) = server(
        r#"
echo 'Nonsense yes' | sshd_config
printf '#!/bin/sh\necho "permission denied" >&2; exit 1\n' | fake docker
printf '#!/bin/sh\necho "E: broken" >&2; exit 100\n' | fake apt-get
audit --backups /run/backups
echo "ssh=$(has 'SSH: not checked')"
echo "docker=$(has 'Docker: not checked')"
echo "updates=$(has 'updates: not checked')"
echo "clean=$(has 'Nothing found')"
echo "empty=$(has 'There is no backup in /run/backups.')"
audit --backups "/run/no where"; echo "missing=$(has 'There is no folder /run/no where.')"
printf '#!/bin/sh\necho "the files of $*"\n' | fake tar   # /home can be large
sh -c "$(fix 'There is no folder')" >/dev/null 2>&1
audit --backups "/run/no where"; echo "made=$(has 'Backups: the newest in /run/no where is 0 hours old') $(stat -c %a "/run/no where" "/run/no where/"* | tr '\n' ' ')"
printf '#!/bin/sh\n' | fake apt-get
touch -d '40 days ago' /var/lib/apt/lists/a_noble-security_InRelease /var/lib/apt/lists/partial /var/lib/apt/lists
audit; echo "stale=$(has 'the list of updates is 40 days old')"
rm /var/lib/apt/lists/a_*; audit; echo "never=$(has 'has never been fetched')"
audit --bakups /x; echo "typo=$E"
cp $NFT /run/nft; chmod 755 /run/nft
setpriv --reuid=65534 --clear-groups /run/nft audit > /run/a 2>&1; echo "not_root=$?"; A=$(cat /run/a)
echo "sudo=$(has sudo)"
cat /run/a
"#,
    ) else {
        return;
    };
    for yes in [
        "ssh", "docker", "updates", "empty", "missing", "stale", "never", "sudo",
    ] {
        s.is(yes, "yes");
    }
    s.is("clean", "no");
    s.is("made", "yes 700 600");
    s.is("typo", "1");
    s.is("not_root", "1");
}
