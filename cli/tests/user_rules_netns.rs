//! Outbound rules per user, and the mode that learns what they should be.
//!
//! Every application on the host runs as a user of its own. A hacked one must not
//! be able to send the database to an address of its choice, and the database has
//! no business on the internet at all.

mod lab;
use lab::lab;

const PROXY: &str = "$POLICIES/server/web_server_behind_proxy.yaml";

/// Three users that exist only here, and `as_user <name> <address> <port>`: can a
/// program of that user connect there?
const HOST: &str = r#"
printf 'appdb:x:7001:7001::/:/bin/false\nwebapp:x:7002:7002::/:/bin/false\nchatbot:x:7003:7003::/:/bin/false\n' >> /etc/passwd
cp "$NETPROBE" /run/netprobe; chmod 755 /run/netprobe
uid() { awk -F: -v u=$1 '$1==u {print $3}' /etc/passwd; }
run_as() { u=$1; shift; setpriv --reuid=$(uid $u) --regid=$(uid $u) --clear-groups "$@"; }
as_user() { if run_as $1 /run/netprobe talk ${4:-tcp} ${5:-$S} $2 $3; then echo yes; else echo no; fi; }
for p in 22 80 5222; do inet "$NETPROBE" serve tcp 9.9.9.9 $p & done
serve tcp 127.0.0.1 5432
LOCAL=/etc/unified-firewall/local-rules.yaml
mkdir -p /etc/unified-firewall; rm -f $LOCAL
sleep 0.3
"#;

/// What an operator of such a host writes.
const PER_USER: &str = r#"
cat > $LOCAL <<'P'
version: 1
rules:
  - id: database-talks-to-nobody
    priority: 40
    layer: packet
    direction: outbound
    action: deny
    user: [appdb]
  - id: webapp-https
    priority: 50
    layer: packet
    direction: outbound
    action: allow
    user: [webapp]
    protocol: tcp
    destination:
      ports: [443]
  - id: webapp-nothing-else
    priority: 59
    layer: packet
    direction: outbound
    action: deny
    user: [7002]
P
"#;

#[test]
fn the_database_cannot_connect_out_while_the_web_app_still_can() {
    let Some(s) = lab(&format!(
        r#"{HOST}{PER_USER}
echo "before=$(as_user appdb 9.9.9.9 443) $(as_user webapp 9.9.9.9 80)"
$NFT apply {PROXY} > /run/out; echo "apply=$?"
echo "database=$(as_user appdb 9.9.9.9 443) $(as_user appdb 9.9.9.9 80) $(as_user appdb 1.1.1.1 53 udp)"
echo "webapp=$(as_user webapp 9.9.9.9 443) $(as_user webapp 9.9.9.9 80) $(as_user webapp 1.1.1.1 53 udp)"
echo "others=$(as_user chatbot 9.9.9.9 443) $(as_user chatbot 9.9.9.9 80) $(can tcp $S 9.9.9.9 443)"
echo "on_this_host=$(as_user appdb 127.0.0.1 5432 tcp 127.0.0.1) $(as_user webapp 127.0.0.1 5432 tcp 127.0.0.1)"
# A service of a user that may not connect out still answers whoever calls it.
run_as appdb /run/netprobe serve tcp $S 80 & sleep 0.3
echo "answers=$(reach tcp $CLOUDFLARE $S 80)"
hits() {{ nft list table inet ufw | grep "comment \"$1\"" | sed -n 's/.*counter packets \([0-9]*\) .*/\1/p'; }}
echo "counted=$([ "$(hits database-talks-to-nobody)" -ge 3 ] && echo yes || echo no)"
"#
    )) else {
        return;
    };
    s.is("before", "yes yes");
    s.is("apply", "0");
    s.is("database", "no no no");
    s.is("webapp", "yes no no");
    s.is("others", "yes yes yes");
    s.is("on_this_host", "yes yes");
    s.is("answers", "yes");
    s.is("counted", "yes");
}

/// The saved rules hold numbers. A name that cannot be looked up, which is common
/// early at boot, would otherwise cost the host its whole ruleset.
#[test]
fn the_rules_come_back_at_boot_without_looking_up_a_name() {
    let Some(s) = lab(&format!(
        r#"{HOST}{PER_USER}
$NFT apply {PROXY} >/dev/null; $NFT confirm >/dev/null 2>&1
sed -i '/^appdb:/d;/^webapp:/d' /etc/passwd
nft delete table inet ufw
$NFT boot-apply; echo "boot=$?"
echo "rules=$(nft list table inet ufw | grep -c 'skuid') of $(nft list table inet ufw | grep -c 'skuid 700[12]')"
talk() {{ if setpriv --reuid=$1 --regid=$1 --clear-groups /run/netprobe talk tcp $S 9.9.9.9 443; then echo yes; else echo no; fi; }}
echo "after=$(talk 7001) $(talk 7002)"
"#
    )) else {
        return;
    };
    s.is("boot", "0");
    s.is("rules", "7 of 7");
    s.is("after", "no yes");
}

#[test]
fn a_mistake_in_a_user_rule_is_refused_and_named() {
    let Some(s) = lab(&format!(
        r#"{HOST}
rule() {{ printf 'version: 1\nrules:\n  - id: r\n    priority: 40\n    layer: packet\n    direction: %s\n    action: deny\n    user: %s\n' "$1" "$2" > $LOCAL
  $NFT apply {PROXY} > /run/out 2>&1; echo "$3=$? $(loaded)"; cat /run/out; }}
rule outbound '[appdbb]' typo
rule inbound '[appdb]' inbound
rule outbound '["a; flush ruleset"]' odd
rule outbound '[]' nobody
rule outbound appdb one_name
"#
    )) else {
        return;
    };
    s.is("typo", "1 no");
    s.is("inbound", "1 no");
    s.is("odd", "1 no");
    s.is("nobody", "1 no");
    s.is("one_name", "0 yes");
    s.says("local-rules.yaml`: rule `r`: there is no user `appdbb` on this host");
    s.says("direction: outbound");
}

#[test]
fn an_open_connection_is_judged_by_the_user_it_belongs_to() {
    let Some(s) = lab(&format!(
        r#"{HOST}{PER_USER}
hold() {{ run_as $1 python3 -c '
import socket, sys, time
s = socket.create_connection((sys.argv[1], 443), 5); time.sleep(20)' 9.9.9.9 & }}
hold appdb; hold webapp; sleep 0.6
$NFT check {PROXY} > /run/out; cat /run/out
echo "stopped=$(grep '9.9.9.9 port 443/tcp' /run/out | grep -c appdb) $(grep '9.9.9.9 port 443/tcp' /run/out | grep -c webapp)"
"#
    )) else {
        return;
    };
    s.is("stopped", "1 0");
}

/// Learning writes down who connects where. It proposes rules and blocks nothing,
/// and what it proposes does what it says once the operator has put it in place.
#[test]
fn learning_records_proposes_and_never_blocks() {
    let Some(s) = lab(&format!(
        r#"{HOST}
$NFT learn start; echo "start=$?"
echo "nothing_else_loaded=$(nft list tables | grep -vc ufw_learn)"
echo "passes=$(as_user webapp 9.9.9.9 443) $(as_user chatbot 9.9.9.9 5222) $(as_user webapp 9.9.9.9 80) $(as_user appdb 127.0.0.1 5432 tcp 127.0.0.1)"
run_as appdb sleep 30 & sleep 0.2
$NFT learn show > /run/show; cat /run/show
echo "seen=$(grep -c 'webapp.*443/tcp' /run/show) $(grep -c 'chatbot.*5222/tcp' /run/show) $(grep -c 5432 /run/show)"
$NFT learn propose > /run/proposed.yaml; echo "propose=$?"; cat /run/proposed.yaml
echo "only_proposed=$(loaded) $([ -e $LOCAL ] && echo written || echo untouched)"
cp /run/proposed.yaml $LOCAL
$NFT apply {PROXY} > /run/out 2>&1; echo "apply=$?"; cat /run/out
echo "webapp=$(as_user webapp 9.9.9.9 443) $(as_user webapp 9.9.9.9 80) $(as_user webapp 9.9.9.9 22)"
echo "chatbot=$(as_user chatbot 9.9.9.9 5222) $(as_user chatbot 9.9.9.9 443)"
echo "database=$(as_user appdb 9.9.9.9 443)"
$NFT learn stop; echo "stop=$? $(nft list tables | grep -c ufw_learn) $(loaded)"
$NFT learn show; echo "after_stop=$?"
"#
    )) else {
        return;
    };
    s.is("start", "0");
    s.is("nothing_else_loaded", "0");
    s.is("passes", "yes yes yes yes");
    s.is("seen", "1 1 0");
    s.is("propose", "0");
    s.is("only_proposed", "no untouched");
    s.is("apply", "0");
    s.is("webapp", "yes yes no");
    s.is("chatbot", "yes no");
    s.is("database", "no");
    s.is("stop", "0 0 yes");
    s.is("after_stop", "1");
}

/// The example that operators start from, with its comment signs removed.
#[test]
fn the_documented_example_does_what_it_says() {
    let Some(s) = lab(&format!(
        r#"{HOST}
sed -i '/^postgres:/d' /etc/passwd
printf 'postgres:x:7005:7005::/:/bin/bash\nmysite:x:7006:7006::/:/bin/false\n' >> /etc/passwd
{{ echo 'version: 1'; echo 'rules:'
  sed -n '/BEGIN users/,/END users/p' $POLICIES/../build/linux/local-rules.yaml | grep -v 'users --' | sed 's/^# \{{0,1\}}//'; }} > $LOCAL
$NFT apply {PROXY} > /run/out 2>&1; echo "apply=$?"; cat /run/out
echo "postgres=$(as_user postgres 9.9.9.9 443) $(as_user postgres 127.0.0.1 5432 tcp 127.0.0.1)"
echo "mysite=$(as_user mysite 9.9.9.9 443) $(as_user mysite 9.9.9.9 80)"
echo "chatbot=$(as_user chatbot 9.9.9.9 80)"
"#
    )) else {
        return;
    };
    s.is("apply", "0");
    s.is("postgres", "no yes");
    s.is("mysite", "yes no");
    s.is("chatbot", "yes");
    s.says("with rules of their own: mysite, postgres");
}
