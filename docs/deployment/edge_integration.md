# Edge integration: the layers in front of and above the host firewall

This firewall is the **host layer**. A production website needs layers this
firewall deliberately does not provide — a WAF for application-layer attacks, a
CDN/DDoS edge for volumetric absorption, and a SIEM/SOC for correlation and
response. Those are **separate products**; this document is not a claim to
replace them. It is the concrete wiring that makes them work *with* the server
policies in [`policies/server/`](../../policies/server/), so an operator has a
worked reference rather than a diagram.

```
Internet
  → CDN + DDoS scrubbing + WAF        edge (Cloudflare / Akamai / AWS)  — Tier 2
  → Load balancer / TLS termination   where HTTPS is decrypted           — Tier 2
  → Web server host  ← policies/server/web_server.yaml + THIS firewall   — host layer
  → App / DB hosts   ← policies/server/database_server.yaml
  → SIEM / SOC        ← this firewall's log export                       — Tier 2/3
```

Two rules of thumb the layering enforces:

- **Nothing below the edge can do the edge's job.** A host firewall on the
  origin cannot absorb a volumetric flood — the packets have already arrived.
  The origin's `rate_limit:` on port 80/443 is *second-line* dampening; the
  edge is the first line.
- **The edge cannot do the host's job.** A CDN never sees a compromised process
  on the origin opening a reverse shell. That is exactly what this firewall's
  egress rules and anomaly detector catch.

## The WAF, in front of the origin

The host IPS carries two layers of web-attack signatures: exploitation
primitives (`sig-rules/exploits/web_attacks.yaml` — Log4Shell, Shellshock,
traversal) and an **OWASP application-attack set**
(`sig-rules/exploits/web_owasp.yaml` — SQL injection, XSS, command/file
injection, SSRF, XXE, insecure deserialization, NoSQL injection). That is real
application-layer detection, and the `web_server.yaml` policy wires it into the
inbound IPS.

It is still **not a full WAF**, and the difference is worth being precise about:
no OWASP Core Rule Set depth, no virtual patching or
bot management — and, the load-bearing limit, **no TLS termination**. The DPI
engine inspects bytes on the wire, so it sees **plaintext HTTP**, not the
encrypted payload of an HTTPS connection.

That limit is exactly why the layering below matters rather than defeating it.
A TLS-terminating load balancer or WAF proxy decrypts the request and forwards
**plaintext HTTP** to the origin — and this firewall, on that origin, inspects
that plaintext. So the OWASP signatures fire as **defense in depth behind the
edge**, and on any plaintext HTTP the host serves directly (internal APIs,
services, HTTP-before-redirect). They complement an edge WAF; they do not
replace one.

### `ufw-waf` behind Caddy

`ufw-waf` is a small reverse proxy that runs those signatures against decrypted
requests. It goes between the web server that terminates TLS and your
application:

```text
visitor → Cloudflare → Caddy :443 → ufw-waf 127.0.0.1:8443 → Node 127.0.0.1:3000
```

**It protects only what is sent through it.** The installers therefore install it
without starting it, and the console shows it as active only while requests from
other machines pass through it.

1. Say where your application is, in `/etc/unified-firewall/waf.toml`:

   ```toml
   backend = "127.0.0.1:3000"
   mode = "log"
   ```

2. `sudo systemctl enable --now ufw-waf`

3. Send requests through it, in `/etc/caddy/Caddyfile`, then
   `sudo systemctl reload caddy`:

   ```caddyfile
   example.com {
       reverse_proxy 127.0.0.1:8443 127.0.0.1:3000 {
           lb_policy first
           lb_try_duration 2s
           fail_duration 10s
       }
   }
   ```

   The first address is the WAF, the second your application. If the WAF is not
   running, Caddy goes to the application directly: the site stays up and is not
   inspected. If you would rather have no site than an uninspected one, leave the
   second address and the three lines out.

4. Look at `journalctl -u ufw-waf` for some days. If your own forms appear there
   as "would block", add an exception for that path and signature. Then set
   `mode = "block"` and restart it.

To take it out again, put the application's address back into the Caddyfile and
reload Caddy before you stop the WAF.

**The visitor's address.** `CF-Connecting-IP` and `X-Forwarded-For` can be written
by anybody, so they are believed only when they come from an address in
`trusted_proxies`. The shipped list has loopback, for Caddy, and `cloudflare-ips`,
which stands for Cloudflare's ranges. When `firewall cloudflare update` has fetched
new ones, the WAF uses them within seconds, without a restart. From anybody else these headers are removed before your application sees
them. Your application gets `X-Forwarded-For` with one more entry than before,
`127.0.0.1`; in Express, `app.set("trust proxy", ["loopback", …Cloudflare's
ranges])` handles that, and a fixed number of hops has to be one higher.

**What it does with a request**

- Requests that two programs could read in two ways are refused, in both modes:
  `Content-Length` together with `Transfer-Encoding`, repeated or malformed
  lengths, folded headers, bare line feeds and the like.
- The headers and the first 64 KB of the body are inspected before the application
  hears of the request. The rest of an upload, and every response, is passed on as
  it arrives. Server-sent events and WebSockets work.
- Everything is read the way the application will read it: JSON strings with their
  escapes resolved, bodies compressed with gzip, deflate or Brotli unpacked, URL
  encoding undone up to five times. Unpacking stops at the limit below, so a small
  request cannot make the WAF unpack gigabytes. The application still gets the
  request exactly as it was sent.
- The fields of an upload form are inspected also when they come after a large
  file. If one is an attack, the connection to the application is cut before the
  request is complete, and the visitor gets a 403.
- A form or JSON longer than `inspect_form_kilobytes` (64 unless you set it) is
  passed on and reported, or refused with 413 if you set
  `uninspected_forms = "refuse"`. The same goes for one that cannot be read, with
  415. File uploads are not affected.
- It can limit how often one visitor may ask for a path, and refuse a visitor for
  some minutes after repeated attacks: `rate_limits` and
  `block_visitor_after_attacks` in `waf.toml`, both off. The visitor is the address
  found as described above, for IPv6 the whole /64. The answer is a 429 or a 403
  from the WAF. Nothing goes into the firewall's rules, because there the address
  would be Cloudflare's or Caddy's. A request that does not say which visitor it is
  from is not counted, since that limit would be one for everybody. Attempts from
  many addresses at once are not recognised as one attack.
- 1024 connections at the same time, 10 seconds for the headers. Both can be
  changed in `waf.toml`.

**What it does not see**

- the contents of uploaded files, and WebSocket messages;
- what comes after the limit in a form or JSON, unless you let it refuse those, and
  after the first 64 KB in any other kind of body;
- encodings it does not know: Base64 inside a value, zstd, UTF-16;
- a command that follows ordinary text (`name; id`). It looks for values that
  *begin* with one, or with a number and then one, because the rest is also what
  administrators write;
- attacks that no signature describes. It is a *signature* WAF without the depth
  of the OWASP Core Rule Set and without bot management: something to have beside
  an edge WAF, not instead of one.

Without a web server in front of it, a build with `--features tls` can terminate
TLS itself: set `tls_cert` and `tls_key`. It speaks HTTP/1.1 only. Do not expose it
in plaintext.

The engine is [`daemon/src/waf.rs`](../../daemon/src/waf.rs), the proxy
[`daemon/src/waf_proxy.rs`](../../daemon/src/waf_proxy.rs). The tests are in
[`daemon/tests/waf_proxy.rs`](../../daemon/tests/waf_proxy.rs) and
[`daemon/tests/waf_disguise.rs`](../../daemon/tests/waf_disguise.rs); they use a small
application of their own. The Caddy configuration above was tried by hand with
Caddy 2.6.2 and Node 22, CI does not repeat that.

### Another WAF

For a full rule set, put a real WAF where it can see decrypted requests — at a
reverse proxy in front of the app. A minimal Coraza/ModSecurity reverse proxy that fronts the web
server the policy protects:

```nginx
# nginx + libmodsecurity (OWASP CRS) in front of the origin web server.
# The origin's policy (web_server.yaml) opens 80/443 to *this* proxy's network
# and rate-limits; this proxy does the L7 inspection the host cannot.
server {
    listen 443 ssl;
    server_name app.example.com;
    ssl_certificate     /etc/tls/app.crt;
    ssl_certificate_key /etc/tls/app.key;

    modsecurity on;
    modsecurity_rules_file /etc/modsecurity/crs-setup.conf;   # OWASP Core Rule Set

    location / {
        proxy_pass https://origin-web;      # the host running web_server.yaml
        proxy_set_header X-Forwarded-For $remote_addr;
    }
}
```

Then tighten the origin policy so the web ports are reachable **only from the
proxy tier**, turning the world-open listener into a scoped one — the same
`saddr` scoping the database server already uses:

```yaml
# In web_server.yaml, replace the world-open web rule's scope:
  - id: allow-web-inbound
    # ...
    source:
      addresses: [proxy_tier]      # only the WAF proxies, not the whole internet
```

The dashboard's **Attack surface** view will then grade those ports `good`
(scoped) rather than flagging them world-open.

## The CDN / DDoS edge

Volumetric DDoS is an upstream-capacity problem; it is solved before traffic
reaches the origin, by anycast and scrubbing at a provider (Cloudflare, Akamai,
AWS Shield/CloudFront). There is nothing to configure in this firewall for it —
the point is the opposite: **do not rely on the origin for volumetric
defense.** The origin's `rate_limit:` protects against what leaks past the edge
and against direct-to-origin attacks that bypass it, which is why the origin's
real IP should not be publicly resolvable when an edge is in use.

## The SIEM seam — already built

The one Tier-2 boundary this firewall is built to cross. Every decision, every
correlation, and every egress anomaly is rendered as a structured event and
shipped off-host. Turn it on:

```toml
# /etc/ufw/ufwd.toml
[logging.siem]
enabled = true
address = "siem-collector.example.com:6514"
format  = "cef"        # json | text | cef  — CEF is the common SIEM denominator
tls     = true
ca_path = "/etc/ufw/siem-ca.pem"

[logging.syslog]       # or plain RFC 5424 syslog, if that is the collector
enabled = true
address = "10.10.20.5:514"
```

What flows, and why it matters to a SOC:

| Event | Source | What the SOC does with it |
| --- | --- | --- |
| Denied flow, with the rule and the author's reason | every backend | Baseline noise; spikes are a probe |
| Correlated pattern (same block across N hosts) | `logging/correlation.rs` | Fleet-wide incident, not one noisy host |
| **Egress anomaly** (identity reached a new external dest) | `logging/anomaly.rs` | The exfiltration signal — highest-value alert |
| Port-scan / lateral-movement IPS hits | `sig-rules/` | Post-compromise activity |
| Policy change / mode change / fault | daemon | Change audit and tamper evidence |

Back-pressure is bounded: a stalled collector drops the oldest events and counts
the drop rather than stalling packet decisions — a logging outage never becomes
a filtering outage. The drop count is itself logged.

## What stays out of this repo

The WAF rules, the CDN account, the SIEM's correlation content, and the people
watching it are all outside this codebase — they are other products and other
teams. This firewall's contribution to that stack is a well-scoped host layer
that emits clean, structured telemetry into it. The
[protection roadmap](../design/protection_roadmap.md) is the full map of who
owns which layer.
