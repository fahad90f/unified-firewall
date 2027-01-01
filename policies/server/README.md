# Server-role policies

The baselines in `policies/base/` and the hardening profiles in
`policies/hardening/` describe a **workstation**: a host that initiates
connections and accepts almost none. A server is the opposite shape — it
exists to be connected to — and that inverts how the policy reads. The
deliberate openings are on the inbound side, and every one of them is a named
service, not a relaxation of the default.

**To protect a real web server today, use
[`web_server_behind_proxy.yaml`](web_server_behind_proxy.yaml).** It needs no
kernel module, and it is the only one here meant to be applied nearly as it is.

The other two are worked examples of that inversion. They are meant to be
read, adapted, and renamed for a real deployment — the addresses, ports, and
application identities are placeholders — not applied as-is. Without the kernel
module `ufw-nft apply` refuses them: their egress is gated on program identity,
which nftables cannot check, so loading them would cut the server off.

| Policy | The host it describes | The idea it demonstrates |
| --- | --- | --- |
| [`web_server_behind_proxy.yaml`](web_server_behind_proxy.yaml) | A VPS whose site is reached through Cloudflare | Closing the way **around** the proxy, with rules nftables can enforce alone |
| [`web_server.yaml`](web_server.yaml) | A public HTTP/HTTPS server | Open service ports that stay **inspectable**, identity-gated egress, and an inbound IPS on the exposed listener |
| [`database_server.yaml`](database_server.yaml) | A data-tier host | **Source-scoped** inbound (only the app tier may connect) and near-zero egress — segmentation as the primary control |

## What only your server needs

Goes in `/etc/unified-firewall/local-rules.yaml`, not in the files here. Its rules
are added to every policy that `firewall apply` loads, a group in it replaces the
policy's group of the same name, and an upgrade never changes it. The example to
start from is a server whose deploys fetch the code with git over SSH, which
`web_server_behind_proxy.yaml` stops:

```yaml
version: 1

port_groups:
  ssh: [2222]          # only if your SSH is not on port 22

rules:
  - id: allow-git-over-ssh
    description: "Deploys fetch the code from here"
    priority: 230
    layer: packet
    direction: outbound
    action: allow
    protocol: tcp
    destination:
      ports: [22]
```

To find out what your server needs, before anything is loaded:

```sh
sudo firewall check web_server_behind_proxy --git-in /srv --git-in /home
```

It lists the connections that are open now and that the policy would stop the next
time, and the git repositories in those folders that fetch over SSH. It cannot know
about a program that is not connected at that moment.

### Ping

The server answers pings and does not send any itself: a ping can carry data, any
program may send one, and it would go around the rules below. If you want to ping
from the server, `local-rules.yaml` has an example that lets only root do it. Of
the other ICMP messages the policy accepts those a server needs, listed by name in
the policy; `cli/tests/server_policy_netns.rs` sends all 256 types of both
protocols and compares what arrives.

### Cloudflare's ranges

`web_server_behind_proxy.yaml`, the WAF (`trusted_proxies`) and the console's
never-block list all say `cloudflare-ips`. That is one list: the one this version
was built with, or a newer one in `/var/lib/unified-firewall/cloudflare-ips.conf`.

```sh
sudo firewall cloudflare status     # the list, its date, and who uses it
sudo firewall cloudflare update     # fetch the current one and put it into force
sudo systemctl enable --now ufw-cloudflare.timer    # the same every day; off until then
```

`update` gets the list from Cloudflare's API over HTTPS. It exchanges the ranges in
the rules that are loaded, in one step, and changes nothing else in them: not what
you are editing in a policy file at that moment, and not rules that somebody else
has changed. Open connections stay. The list that is in use stays if the answer is
incomplete, empty for IPv4 or IPv6, has a private range or one wider than a /12
(IPv6: /28), or if the certificate is not valid. It also stays if a quarter of the
addresses are gone or there are half as many again; if that is what Cloudflare really did,
`update --accept-change` takes it. `cli/tests/cloudflare_list_netns.rs` has a case
for each of these. A failed update shows in `systemctl --failed`.

A list of your own in one of the three places stays as it is, and `status` names
the place. A rule for Cloudflare's addresses proves that a request came through
Cloudflare, not that it came through *your* site's settings there: anybody can have
an account. Cloudflare's "authenticated origin pulls" with a certificate of your
own close that gap.

### Each application only what it needs

The policy lets every program on the server connect to any address on port 443. If
your applications run as users of their own, `user:` in an outbound rule closes
that: nothing for the database, port 443 for the site. `local-rules.yaml` has the
example. The server can tell you what to write:

```sh
sudo firewall learn start       # notes which user connects where; blocks nothing
sudo firewall learn show
sudo firewall learn propose     # prints rules for you to review; loads nothing
sudo firewall learn stop
```

Learning ends with a restart of the server, and it knows only what happened while
it ran.

If you edited one of the files here, an upgrade leaves it as it is and puts the new
version next to it as `<name>.new`.

### What no policy can fix

`sudo firewall audit --backups /srv/backups` looks for it and changes nothing. For
each thing it finds it prints one sentence and the command that puts it right:

- SSH takes a password, or lets root in;
- a program other than SSH and the web server listens on a public address;
- Docker has published a port, which goes past this firewall and past ufw;
- security updates are waiting, or an installed one waits for a restart;
- the newest file in a folder that you name with `--backups` is two days old or more,
  or there is none.

It does not give you a command that would lock you out: as long as nobody who can
become root has an SSH key, it tells you how to get one there first. It ends with 2
if there is something to do, so a timer can use it. What it cannot look at is listed as
"not checked". For a program it does not know, it can only show how that is started:
where the address is set differs from one to the next.

These are six questions, not a security review. That it finds nothing does not mean
that the server is secure. `cli/tests/audit_netns.rs` runs the SSH commands as they
are printed and looks again; `tests/container` does so with the real sshd, systemd
and apt.

### Being told

`sudo firewall alerts set-webhook` and `sudo systemctl enable --now ufw-alerts.timer`:
a message when something else changes the rules, a service stops, somebody logs in
over SSH from a new address, or attacks pile up
([monitoring.md](../../docs/deployment/monitoring.md#alerts-to-your-phone)).

## The two mechanisms worth taking away

**`allow-inspect` is how you open a port without going blind on it.** A plain
`allow` at the packet stage is terminal: the connection is permitted and no
later stage runs, so a stream-layer IPS never sees the traffic. `allow-inspect`
permits the connection *provisionally* and lets evaluation continue, so an
`on_match: deny` at the stream stage can still stop an exploit riding that
permitted connection. `web_server.yaml` opens 80/443 with `allow-inspect`
precisely so the inbound web IPS has something to inspect. This is the one
knob that makes "open to the world but not defenceless" expressible.

**The terminal is `defaults.action: deny`, not a catch-all `deny` rule.**
`hardening/zero_trust.yaml` ends with an explicit `deny-unnamed` at the stream
stage, and it can, because every flow it permits is terminal — nothing legitimate
is still provisional by the time evaluation reaches the stream stage. A server
that uses `allow-inspect` for its inbound service *does* have a legitimate,
still-provisional flow reaching the stream stage: the clean web request. A
blanket stream deny would catch it and deny every page load. So these policies
lean on the default action as the terminal — a provisional allow that no stream
rule overrides stands, and everything unnamed falls to the default. Copying the
`deny-unnamed` idiom from the zero-trust file into a server policy is the most
likely way to break it.

## What these policies are not

They are a **host-layer** control: which ports are open, to whom, and a catch
for the handful of inbound exploitation primitives that are unambiguous on the
wire (see `sig-rules/exploits/web_attacks.yaml`). They are **not** a web
application firewall, DDoS mitigation, or a CDN — those live in front of the
origin and are a different class of system. Where the host layer ends and those
begin is set out in
[`docs/design/protection_roadmap.md`](../../docs/design/protection_roadmap.md).

## Verifying a change

Both policies compile and pass cross-platform equivalence, and CI holds them to
it (`the_example_policies_shipped_with_the_project_all_compile` and
`the_shipped_policies_are_all_verified`). After editing, check locally:

```sh
ufwctl policy validate policies/server/web_server.yaml
ufwctl policy explain  policies/server/web_server.yaml tcp:203.0.113.9:443:in
```

Note the explain limitation: it evaluates a bare 5-tuple with a fixed source
address, so it cannot exercise a *source-scoped* inbound rule (like the
database server's app-tier restriction) or simulate a DPI signature match.
Inspect the generated artifact to confirm those compiled as intended:

```sh
ufwctl policy compile policies/server/database_server.yaml --platform linux --out /tmp/db
grep postgres /tmp/db/linux/ufw.nft   # saddr scoped to the app tier
```
