//! The WAF follows the one list of Cloudflare's ranges while it runs.
//!
//! Whoever is on that list is believed when it names a visitor. A range that is no
//! longer Cloudflare's belongs to somebody else the next day.

#[path = "../../cli/tests/lab/mod.rs"]
mod lab;
use lab::lab;

#[test]
fn new_ranges_are_trusted_without_a_restart_and_a_damaged_list_changes_nothing() {
    let Some(s) = lab(r#"
cat > /run/app.py <<'P'
import http.server, sys
class H(http.server.BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'
    def do_GET(self):
        b = (self.headers.get('X-Forwarded-For') or '').encode()
        self.send_response(200); self.send_header('Content-Length', str(len(b))); self.end_headers(); self.wfile.write(b)
    def log_message(self, *a): pass
http.server.ThreadingHTTPServer(('127.0.0.1', 3000), H).serve_forever()
P
python3 /run/app.py &
mkdir -p /etc/unified-firewall; C=/etc/unified-firewall/waf.toml; L=/var/lib/unified-firewall/cloudflare-ips.conf
cp $POLICIES/../build/linux/waf.toml $C
python3 - $C $POLICIES/../sig-rules <<'P'
import re, sys
s = open(sys.argv[1]).read()
s = re.sub(r'(?m)^listen *=.*', 'listen = "0.0.0.0:8443"', s)
s = re.sub(r'(?m)^backend *=.*', 'backend = "127.0.0.1:3000"', s)
s = re.sub(r'(?m)^sig_dir *=.*', 'sig_dir = "%s"' % sys.argv[2], s)
open(sys.argv[1], 'w').write(s)
P
$WAF --config $C 2>/run/log & P=$!; sleep 1
# What the application is told about a visitor whom this address names.
told() { inet curl -qs --interface $1 -H 'X-Forwarded-For: 203.0.113.77' http://$S:8443/; }
echo "old_proxy=$(told $CLOUDFLARE)"; echo "stranger=$(told $VISITOR)"
# The next list has 203.0.113.0/24's stand-in and no longer 173.245.48.0/20.
ip -n internet addr add 185.193.0.9/32 dev net0
echo "not_yet=$(told 185.193.0.9)"
mkdir -p ${L%/*}
grep -v '^173.245' $POLICIES/../shared/src/cloudflare-ips.conf | sed 's/as of .*/as of 2099-01-01/' > $L.tmp
echo 185.193.0.0/20 >> $L.tmp; mv $L.tmp $L; sleep 4
echo "new_proxy=$(told 185.193.0.9)"; echo "dropped=$(told $CLOUDFLARE)"
echo "same_process=$(kill -0 $P && echo yes)"
echo '0.0.0.0/0' >> $L; sleep 4
echo "damaged=$(told 185.193.0.9) $(told $VISITOR)"
cat /run/log
"#)
    else {
        return;
    };
    s.is("old_proxy", "203.0.113.77, 173.245.48.10");
    s.is("stranger", "203.0.113.50");
    s.is("not_yet", "185.193.0.9");
    s.is("new_proxy", "203.0.113.77, 185.193.0.9");
    s.is("dropped", "173.245.48.10");
    s.is("same_process", "yes");
    s.is("damaged", "203.0.113.77, 185.193.0.9 203.0.113.50");
    s.says("The ranges stay as they are");
}
