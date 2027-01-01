//! Shared by the property tests: policies nobody would write by hand.

/// A small deterministic generator, so a failure is reproducible by its seed.
struct Rng(u64);

impl Rng {
    fn pick<'a>(&mut self, from: &[&'a str]) -> &'a str {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        from[(self.0 % from.len() as u64) as usize]
    }
}

/// A small policy with the predicates, stages and actions mixed freely.
pub fn random_policy(seed: u64) -> String {
    let mut g = Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
    let mut y = format!(
        "version: 1\nmetadata:\n  name: generated\ndefaults:\n  action: {}\n\
         network_profile:\n  internal: [10.0.0.0/8]\n  perimeter_crossing_requires_dpi: {}\nrules:\n",
        g.pick(&["allow", "deny", "deny"]),
        g.pick(&["true", "false"]),
    );
    let rules = g.pick(&["2", "3", "4", "5"]).parse::<u32>().unwrap();
    for i in 0..rules {
        let kind = g.pick(&["header", "header", "header", "app", "dpi", "schedule"]);
        let action = g.pick(&["allow", "allow", "deny", "deny", "allow-inspect", "alert"]);
        let protocol = g.pick(&["tcp", "tcp", "udp", "icmp", "any"]);
        let direction = g.pick(&["inbound", "outbound", "any"]);
        y += &format!(
            "  - id: r{i}\n    priority: {}\n    action: {action}\n    protocol: {protocol}\n    direction: {direction}\n",
            g.pick(&["10", "20", "30"]),
        );
        if direction == "outbound" {
            y += g.pick(&[
                "",
                "",
                "    user: [db]\n",
                "    user: [app, db]\n",
                "    user: [app]\n",
            ]);
        }
        match kind {
            "header" => {
                y += &format!("    layer: {}\n", g.pick(&["perimeter", "packet", "packet", "stream"]));
            }
            "app" => y += "    application:\n      trust: [untrusted, unknown]\n",
            "dpi" => {
                y += &format!(
                    "    layer: stream\n    dpi:\n      protocols: [http]\n      on_match: {}\n",
                    g.pick(&["deny", "alert"])
                );
            }
            _ => y += "    layer: packet\n    schedule:\n      days: weekdays\n      start: \"09:00\"\n      end: \"17:00\"\n",
        }
        let zone = g.pick(&[
            "",
            "",
            "addresses: [10.0.0.0/8]",
            "addresses: [203.0.113.0/24]",
            "zone: external",
        ]);
        let ports = if protocol == "icmp" || protocol == "any" {
            ""
        } else {
            g.pick(&["", "ports: [22]", "ports: [22, 443]"])
        };
        if !zone.is_empty() || !ports.is_empty() {
            y += "    destination:\n";
            for line in [zone, ports].iter().filter(|l| !l.is_empty()) {
                y += &format!("      {line}\n");
            }
        }
        if g.pick(&["a", "b", "c", "d"]) == "a" {
            y += "    stateful: false\n";
        }
    }
    y
}
