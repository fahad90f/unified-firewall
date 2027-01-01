//! A userspace WAF engine over the shipped signature set.
//!
//! The DPI layer inspects HTTP on the wire, which means plaintext — an HTTPS
//! payload is opaque to it. This engine closes that gap by running the *same
//! signatures* against a request that has already been decrypted, so the
//! TLS-terminating reverse proxy in [`bin/ufw-waf`](bin/ufw-waf.rs) can
//! inspect HTTPS the DPI layer never could.
//!
//! It is deliberately built on [`SignatureSet`](crate::signatures::SignatureSet)
//! rather than a second rule format: the OWASP set in
//! `sig-rules/exploits/web_owasp.yaml` is authored once and enforced both by the
//! kernel DPI path (on plaintext) and here (on decrypted requests). A signature
//! matches when *every* one of its conditions holds against the request — the
//! same conjunction the kernel evaluates — and the engine reports the
//! highest-severity match so a caller can decide by severity.
//!
//! The kernel can only ask whether some bytes occur in the first few kilobytes of
//! a request. Here the whole head and the first part of the body are at hand, and
//! a wrong answer turns a visitor away, so two things differ from the wire:
//!
//! * **Where a signature looks.** Browsers write every line break of a text field
//!   as `%0D%0A`, so that sequence means header injection in an address and
//!   nothing in a form. File uploads contain every short pattern by chance and
//!   are not searched. See [`scope`] and [`Place::body`].
//! * **A second look** at patterns that ordinary text can contain, such as the
//!   words "union" and "select". See [`confirmed`].
//!
//! An attack does not have to be written in plain text. Every place is read the way
//! the application will read it, with URL encoding and JSON escapes undone: see
//! [`crate::waf_text`].
//!
//! What it is not: a full WAF. There is no OWASP Core Rule Set, no virtual
//! patching or bot management, and it does not look into uploaded files or
//! WebSocket messages. It is signature detection on decrypted traffic — the piece
//! a host firewall can genuinely provide — meant to sit *beside* a dedicated edge
//! WAF, not replace it.

use std::cell::OnceCell;
use std::sync::Arc;

use crate::automaton::{self, Automaton, MatchTable, Pattern};
use crate::http1::{Framing, Request};
use crate::signatures::{CompareOp, Condition, Field, Severity, Signature, SignatureSet};
use crate::waf_text::{
    begins_a_command, find as find_subslice, has_a_prototype_key, json_text, kind, looks_like_json,
    names_a_prototype, pairs, readings, trim_ascii, Fields, Kind, BREAK,
};
use ufw_shared::policy_types::L7Protocol;

/// Facts extracted from an HTTP request, mirroring the fields the decoder
/// publishes to the kernel signature evaluator.
#[derive(Debug, Default, Clone)]
pub struct HttpFacts {
    pub method: u64,
    pub uri_length: u64,
    pub header_count: u64,
    pub body_length: u64,
    pub host_length: u64,
    pub payload_length: u64,
    pub printable_ratio: u64,
}

fn method_code(m: &[u8]) -> u64 {
    match m {
        b"GET" => 1,
        b"POST" => 2,
        b"PUT" => 3,
        b"DELETE" => 4,
        b"HEAD" => 5,
        b"OPTIONS" => 6,
        b"PATCH" => 7,
        b"CONNECT" => 8,
        b"TRACE" => 9,
        _ => 0,
    }
}

/// Parse the request head and body far enough to evaluate the signature fields.
/// Tolerant by design: a malformed request still yields usable facts (and the
/// content conditions run over the raw bytes regardless).
pub fn parse_facts(request: &[u8]) -> HttpFacts {
    let mut facts = HttpFacts {
        payload_length: request.len() as u64,
        ..Default::default()
    };

    let head_end = find_subslice(request, b"\r\n\r\n")
        .map(|i| i + 4)
        .unwrap_or(request.len());
    let head = &request[..head_end];
    let body = &request[head_end..];
    facts.body_length = body.len() as u64;

    let printable = request
        .iter()
        .filter(|b| b.is_ascii_graphic() || **b == b' ')
        .count();
    facts.printable_ratio = if request.is_empty() {
        100
    } else {
        (printable as u64 * 100) / request.len() as u64
    };

    let mut lines = head.split(|&b| b == b'\n');
    if let Some(first) = lines.next() {
        let first = trim_cr(first);
        let mut parts = first.split(|&b| b == b' ');
        if let Some(m) = parts.next() {
            facts.method = method_code(m);
        }
        if let Some(uri) = parts.next() {
            facts.uri_length = uri.len() as u64;
        }
    }
    for line in lines {
        let line = trim_cr(line);
        if line.is_empty() {
            continue;
        }
        facts.header_count += 1;
        if let Some(rest) = strip_prefix_ci(line, b"host:") {
            facts.host_length = trim_ascii(rest).len() as u64;
        }
    }
    facts
}

/// A signature that fired on a request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WafHit {
    pub signature: String,
    pub severity: Severity,
    pub description: String,
    /// The part of the request it was found in: address, headers or body.
    pub place: &'static str,
}

/// Runs the shipped signatures against decrypted HTTP requests.
#[derive(Debug, Clone)]
pub struct WafEngine {
    set: Arc<SignatureSet>,
    /// Severity at or above which `inspect` returns a block. Signatures below
    /// it still match but are advisory (a caller can log them).
    block_at: Severity,
    /// All patterns at once, so that the time does not grow with their number.
    scanner: Arc<Automaton>,
}

impl WafEngine {
    pub fn new(set: Arc<SignatureSet>) -> Self {
        let mut patterns: Vec<Pattern> = Vec::new();
        for c in set.signatures.values().flat_map(|s| &s.conditions) {
            if let Condition::Content {
                pattern, nocase, ..
            } = c
            {
                let p = searched(pattern, *nocase);
                if !pattern.is_empty() && !patterns.contains(&p) {
                    patterns.push(p);
                }
            }
        }
        WafEngine {
            set,
            block_at: Severity::Medium,
            scanner: Arc::new(Automaton::build(&patterns).unwrap_or_else(Automaton::empty)),
        }
    }

    pub fn with_block_threshold(mut self, severity: Severity) -> Self {
        self.block_at = severity;
        self
    }

    /// The highest-severity HTTP signature whose every condition holds against
    /// the request, if any. Only `http` signatures are considered — this is a
    /// web inspector.
    pub fn inspect(&self, request: &[u8]) -> Option<WafHit> {
        let head_end = find_subslice(request, b"\r\n\r\n").map_or(request.len(), |i| i + 4);
        let (head, body) = request.split_at(head_end);
        let content_type = header(head, b"content-type:").unwrap_or(b"");
        let fields = Fields::of(content_type, usize::MAX).map(|mut f| f.feed(body, true));
        let body = fields.as_deref().unwrap_or(body);
        self.look(head, body, parse_facts(request), |_| false)
    }

    /// The same for a request the proxy has parsed, with as much of its body as was
    /// unpacked. Only matches at or above the block threshold count, and none that
    /// `skip` names.
    pub fn judge(
        &self,
        request: &Request,
        body: &[u8],
        skip: impl Fn(&str) -> bool,
    ) -> Option<WafHit> {
        let mut raw = [request.method.as_bytes(), &request.target, b"HTTP/1.1"].join(&b' ');
        for (name, value) in &request.headers {
            raw.extend_from_slice(b"\r\n");
            raw.extend_from_slice(name.as_bytes());
            raw.extend_from_slice(b": ");
            raw.extend_from_slice(value);
        }
        raw.extend_from_slice(b"\r\n\r\n");
        let head_end = raw.len();
        raw.extend_from_slice(body);
        let mut facts = parse_facts(&raw);
        if let Framing::Length(n) = request.framing {
            facts.body_length = n;
        }
        self.look(&raw[..head_end], body, facts, |s| {
            s.severity < self.block_at || skip(&s.name)
        })
    }

    /// The same for fields of a form that arrive later ([`crate::waf_text::Fields`]).
    pub fn judge_fields(&self, text: &[u8], skip: impl Fn(&str) -> bool) -> Option<WafHit> {
        let body = Place::new("body", vec![text.to_vec()], &self.scanner);
        self.best(&[body], &[], None, |s| {
            s.severity < self.block_at || skip(&s.name)
        })
    }

    fn look(
        &self,
        head: &[u8],
        body: &[u8],
        facts: HttpFacts,
        skip: impl Fn(&Signature) -> bool,
    ) -> Option<WafHit> {
        let first = head.split(|b| *b == b'\n').next().unwrap_or(head);
        let first = trim_cr(first);
        let from = first.iter().position(|b| *b == b' ').map_or(0, |i| i + 1);
        let to = first
            .iter()
            .rposition(|b| *b == b' ')
            .unwrap_or(first.len());
        let content_type = header(head, b"content-type:").unwrap_or(b"");
        let places = [
            Place::address(&first[from..to.max(from)], &self.scanner),
            Place::new("headers", readings(head.to_vec()), &self.scanner),
            Place::body(content_type, body, &self.scanner),
        ];
        // A multipart body starts with a boundary, not with a file.
        let file_start = match kind(content_type) {
            Kind::Multipart => &[],
            _ => &body[..body.len().min(START)],
        };
        self.best(&places, file_start, Some(&facts), skip)
    }

    fn best(
        &self,
        places: &[Place],
        file_start: &[u8],
        facts: Option<&HttpFacts>,
        skip: impl Fn(&Signature) -> bool,
    ) -> Option<WafHit> {
        let look = Look {
            places,
            file_start,
            facts,
            patterns: self.scanner.patterns(),
        };
        let mut best: Option<WafHit> = None;
        for sig in self.set.signatures.values() {
            if sig.protocol != L7Protocol::Http
                || best.as_ref().is_some_and(|b| b.severity >= sig.severity)
                || skip(sig)
            {
                continue;
            }
            if let Some(place) = look.match_signature(sig) {
                best = Some(WafHit {
                    signature: sig.name.clone(),
                    severity: sig.severity,
                    description: sig.description.clone(),
                    place,
                });
            }
        }
        best
    }

    /// Whether a request should be blocked (a match at or above the threshold).
    pub fn is_blocked(&self, request: &[u8]) -> Option<WafHit> {
        self.inspect(request)
            .filter(|h| h.severity >= self.block_at)
    }
}

/// Where a signature is meaningful in a request that has been taken apart.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Scope {
    Everywhere,
    /// The name of a file that must not be served. In a text it is just a name.
    Address,
    /// An encoded byte that only matters where it is about to be decoded. In a
    /// form the encoding is how the browser writes a line break.
    AddressAndHeaders,
    /// Not decided here.
    Nowhere,
}

fn scope(signature: &str) -> Scope {
    match signature {
        "web-dotenv-probe" | "web-git-directory-probe" => Scope::Address,
        "web-crlf-header-injection" | "web-null-byte-injection" => Scope::AddressAndHeaders,
        // "A POST large enough to be a data transfer" is about data leaving the
        // machine. Towards a website it is a photo.
        "http-exploit-post" => Scope::Nowhere,
        _ => Scope::Everywhere,
    }
}

/// One reading of a text, and which patterns are in it.
struct Text {
    bytes: Vec<u8>,
    hits: MatchTable,
    flat: OnceCell<Vec<u8>>,
}

impl Text {
    /// See [`flatten`].
    fn flat(&self) -> &[u8] {
        self.flat.get_or_init(|| flatten(&self.bytes))
    }
}

/// A part of the request, as it was sent and as the application will read it.
struct Place {
    name: &'static str,
    texts: Vec<Text>,
    /// A value that begins a shell command, or a name that means the prototype of
    /// all objects. Both are recognised by where they stand.
    command: bool,
    prototype: bool,
}

impl Place {
    fn new(name: &'static str, texts: Vec<Vec<u8>>, scanner: &Automaton) -> Place {
        // For an address and a form these are found in its pairs, below.
        let values = || texts.iter().flat_map(|t| t.split(|b| *b == BREAK));
        Place {
            name,
            command: name == "body" && values().any(begins_a_command),
            prototype: name == "body" && texts.iter().any(|t| has_a_prototype_key(t)),
            texts: texts
                .into_iter()
                .map(|bytes| Text {
                    hits: scanner.scan(&bytes),
                    bytes,
                    flat: OnceCell::new(),
                })
                .collect(),
        }
    }

    fn with_pairs(mut self, text: &[u8]) -> Place {
        let (mut command, mut prototype) = (false, false);
        pairs(
            text,
            |name| prototype |= names_a_prototype(name),
            |value| command |= begins_a_command(value),
        );
        self.command |= command;
        self.prototype |= prototype;
        self
    }

    fn address(address: &[u8], scanner: &Automaton) -> Place {
        let query = address.iter().position(|b| *b == b'?').map(|i| i + 1);
        Place::new("address", readings(address.to_vec()), scanner)
            .with_pairs(&address[query.unwrap_or(address.len())..])
    }

    /// What a body says, according to its type.
    fn body(content_type: &[u8], body: &[u8], scanner: &Automaton) -> Place {
        let new = |texts| Place::new("body", texts, scanner);
        if body.is_empty() {
            return new(Vec::new());
        }
        match kind(content_type) {
            Kind::Form => {
                // How it was sent says nothing: a browser writes every line break
                // as `%0D%0A`.
                let mut texts = readings(body.to_vec());
                if texts.len() > 1 {
                    texts.remove(0);
                }
                new(texts).with_pairs(body)
            }
            // The proxy has taken the files out. In doubt, this is the whole body.
            Kind::Multipart => new(readings(body.to_vec()).into_iter().take(1).collect()),
            // The bytes decide and not the label, which the sender chose.
            Kind::Other if is_binary(body) => new(Vec::new()),
            k => {
                if k == Kind::Json || looks_like_json(body) {
                    new(readings(json_text(body)))
                } else {
                    new(readings(body.to_vec()))
                }
            }
        }
    }
}

/// What a signature is compared with.
struct Look<'a> {
    places: &'a [Place],
    /// The beginning of the body whatever it is, for file-format signatures.
    file_start: &'a [u8],
    /// Not there when only a later part of the body is looked at.
    facts: Option<&'a HttpFacts>,
    patterns: &'a [Pattern],
}

impl Look<'_> {
    /// The place a signature matches in, if it does.
    fn match_signature(&self, sig: &Signature) -> Option<&'static str> {
        let scope = scope(&sig.name);
        if scope == Scope::Nowhere {
            return None;
        }
        let places: Vec<(&'static str, &[Text])> = self
            .places
            .iter()
            .filter_map(|p| match scope {
                Scope::Everywhere => Some((p.name, &p.texts[..])),
                Scope::Address => (p.name == "address").then_some((p.name, &p.texts[..])),
                Scope::AddressAndHeaders => {
                    (p.name != "body").then_some((p.name, &p.texts[..p.texts.len().min(1)]))
                }
                Scope::Nowhere => None,
            })
            .collect();
        let first =
            |is: &dyn Fn(&Place) -> bool| self.places.iter().find(|p| is(p)).map(|p| p.name);
        match sig.name.as_str() {
            // On the wire these are patterns. Here they are recognised by what they
            // mean.
            COMMAND => return first(&|p| p.command),
            PROTOTYPE => return first(&|p| p.prototype),
            TAUTOLOGY => {
                let found = first(&|p| p.texts.iter().any(|t| always_true(t.flat())));
                if found.is_some() {
                    return found;
                }
            }
            _ => {}
        }
        let mut found = None;
        for c in &sig.conditions {
            match c {
                Condition::Content {
                    pattern,
                    offset,
                    depth,
                    nocase,
                } => {
                    let place = places
                        .iter()
                        // An offset counts from the start of the request.
                        .filter(|(place, _)| *offset == 0 || *place == "headers")
                        .find(|(_, texts)| {
                            texts
                                .iter()
                                .any(|t| self.holds(pattern, *offset, *depth, *nocase, t))
                        })
                        .map(|(place, _)| *place)
                        .or_else(|| {
                            let start = scope == Scope::Everywhere
                                && *offset == 0
                                && (1..=START as u32).contains(depth)
                                && automaton::naive_contains(
                                    pattern,
                                    *nocase,
                                    self.file_start,
                                    0,
                                    *depth,
                                );
                            start.then_some("body")
                        })?;
                    found = found.or(Some(place));
                }
                Condition::Field { field, op, value } => {
                    // A field this minimal parser does not extract cannot be
                    // asserted; treat it as unmet rather than risk a false block.
                    if !compare(fact_for(*field, self.facts?)?, *op, *value) {
                        return None;
                    }
                }
                // Entropy conditions do not appear in the web signature set; a WAF
                // that guessed at them would only add false positives.
                Condition::Entropy { .. } => return None,
            }
        }
        let sure = places.iter().any(|(place, texts)| {
            texts
                .iter()
                .any(|t| confirmed(&sig.name, *place == "body", t))
        });
        // Conditions on numbers alone are about the head.
        (found.is_none() || sure).then(|| found.unwrap_or("headers"))
    }

    /// A window of 4 KB or more is there to bound the work of a kernel that sees
    /// single packets. Kept, it would let an attacker hide behind a long cookie.
    fn holds(&self, pattern: &[u8], offset: u32, depth: u32, nocase: bool, text: &Text) -> bool {
        let depth = if depth >= 4096 { 0 } else { depth };
        let p = searched(pattern, nocase);
        match self.patterns.iter().position(|known| *known == p) {
            Some(id) => automaton::content_matches(
                pattern,
                nocase,
                offset,
                depth,
                text.hits.hit(id as u32),
                &text.bytes,
            ),
            None => automaton::naive_contains(pattern, nocase, &text.bytes, offset, depth),
        }
    }
}

/// How a pattern is known to the scanner.
fn searched(pattern: &[u8], nocase: bool) -> Pattern {
    Pattern {
        bytes: if nocase {
            pattern.iter().map(|b| automaton::fold_byte(*b)).collect()
        } else {
            pattern.to_vec()
        },
        nocase,
    }
}

const TAUTOLOGY: &str = "owasp-sqli-tautology";
const COMMAND: &str = "owasp-cmdi-chained-command";
const PROTOTYPE: &str = "owasp-prototype-pollution";
/// How much of a file is its signature.
const START: usize = 256;

fn is_binary(body: &[u8]) -> bool {
    let start = &body[..body.len().min(1024)];
    let control = |b: &&u8| matches!(**b, 0..=8 | 11 | 12 | 14..=31 | 127);
    start.iter().filter(control).count() * 50 > start.len()
}

/// A second look at a match that ordinary text can produce.
fn confirmed(signature: &str, in_body: bool, text: &Text) -> bool {
    let t = &text.bytes;
    match signature {
        "web-sqli-union-select" => selects_a_union(text.flat()),
        "owasp-cmdi-substitution" => is_closed(t, b"$(", b")"),
        "web-expression-injection" => is_closed(t, b"${", b"}"),
        "web-template-injection-braces" => is_closed(t, b"{{", b"}}"),
        // One level up is a link in an article.
        "http-path-traversal" if in_body => find_subslice(t, b"../../../").is_some(),
        "http-path-traversal" => find_subslice(t, b"../").is_some(),
        _ => true,
    }
}

/// Whether something opened is closed again in the same value, with something in
/// it. An opener that never is, is a password.
fn is_closed(text: &[u8], open: &[u8], close: &[u8]) -> bool {
    let mut opened = None; // where the last opener ended
    let mut i = 0;
    while i < text.len() {
        if text[i..].starts_with(open) {
            i += open.len();
            opened = Some(i);
            continue;
        }
        if text[i] == BREAK {
            opened = None;
        } else if text[i..].starts_with(close) {
            if opened.is_some_and(|start| i > start) {
                return true;
            }
            opened = None;
        }
        i += 1;
    }
    false
}

/// `union select` followed by something a query has and a sentence usually does
/// not: a value, a list, a table. Expects [`flatten`]ed text.
fn selects_a_union(mut text: &[u8]) -> bool {
    while let Some(i) = find_subslice(text, b"union") {
        text = &text[i + 5..];
        let mut rest = &text[text.iter().take_while(|b| matches!(b, b' ' | b'(')).count()..];
        for word in [&b"all "[..], b"distinct "] {
            rest = rest.strip_prefix(word).unwrap_or(rest);
        }
        let Some(what) = rest.strip_prefix(b"select") else {
            continue;
        };
        let what = &what[..what.len().min(200)];
        let first = what.iter().find(|b| **b != b' ');
        if first.is_some_and(|b| b.is_ascii_digit() || b"'\"(@*-~+.`".contains(b))
            || [&b" null"[..], b",", b" from ", b"--", b"#", b"("]
                .iter()
                .any(|sign| find_subslice(what, sign).is_some())
        {
            return true;
        }
    }
    false
}

/// Lower case, with comments and runs of white space as one space, the way a
/// database reads it. Backslashes, which JSON puts before quotes, are dropped.
fn flatten(text: &[u8]) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::with_capacity(text.len());
    let last_end = text.windows(2).rposition(|w| w == b"*/").unwrap_or(0);
    let mut i = 0;
    while i < text.len() {
        let rest = &text[i..];
        let blank = if rest.starts_with(b"/*!") {
            // MySQL runs what is inside: `/*!50000union*/`.
            3 + rest[3..].iter().take_while(|b| b.is_ascii_digit()).count()
        } else if rest.starts_with(b"*/") {
            2
        } else if rest.starts_with(b"/*") && i < last_end {
            find_subslice(rest, b"*/").map_or(0, |n| n + 2)
        } else {
            usize::from(rest[0].is_ascii_whitespace() || rest[0] == 0x0b)
        };
        if blank > 0 {
            if out.last() != Some(&b' ') {
                out.push(b' ');
            }
            i += blank;
            continue;
        }
        if rest[0] != b'\\' {
            out.push(rest[0].to_ascii_lowercase());
        }
        i += 1;
    }
    out
}

/// `or '1'='1`, `and 2=2`, `|| "a" = "a`: a condition that compares a literal with
/// itself, which nobody writes except to make a WHERE clause true. Expects
/// [`flatten`]ed text.
fn always_true(text: &[u8]) -> bool {
    let word = |b: Option<&u8>| b.is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_');
    for keyword in [&b"or"[..], b"and", b"xor", b"||", b"&&"] {
        let symbol = !keyword[0].is_ascii_alphabetic();
        let mut from = 0;
        while let Some(n) = find_subslice(&text[from..], keyword) {
            let (start, end) = (from + n, from + n + keyword.len());
            from = start + 1;
            let alone = symbol || (!word(text[..start].last()) && !word(text.get(end)));
            if alone && compares_with_itself(&text[end..]) {
                return true;
            }
        }
    }
    false
}

fn compares_with_itself(text: &[u8]) -> bool {
    let skip = |t: &[u8]| t.iter().take_while(|b| matches!(b, b' ' | b'(')).count();
    let text = &text[skip(text)..];
    if let Some(rest) = text.strip_prefix(b"true") {
        let rest = &rest[skip(rest)..];
        return rest.starts_with(b"--") || rest.starts_with(b"#");
    }
    // The first literal, and how the second one has to begin.
    let (literal, rest) = match text.first() {
        Some(q @ (b'\'' | b'"')) => match text[1..].iter().take(40).position(|b| b == q) {
            Some(n) => (&text[..=n], &text[n + 2..]),
            None => return false,
        },
        Some(b'0'..=b'9') => {
            let n = text.iter().take_while(|b| b.is_ascii_digit()).count();
            text.split_at(n)
        }
        _ => return false,
    };
    let rest = &rest[skip(rest)..];
    let Some(rest) = rest
        .strip_prefix(b"=")
        .or_else(|| rest.strip_prefix(b"like "))
    else {
        return false;
    };
    // The closing quote is often left to the query that is being attacked.
    rest[skip(rest)..]
        .strip_prefix(literal)
        .is_some_and(|after| !after.first().is_some_and(u8::is_ascii_alphanumeric))
}

/// The value of the first header that starts with `name`, colon included.
fn header<'a>(head: &'a [u8], name: &[u8]) -> Option<&'a [u8]> {
    head.split(|b| *b == b'\n')
        .skip(1)
        .find_map(|l| strip_prefix_ci(trim_cr(l), name))
        .map(trim_ascii)
}

fn fact_for(field: Field, f: &HttpFacts) -> Option<u64> {
    Some(match field {
        Field::HttpMethod => f.method,
        Field::HttpUriLength => f.uri_length,
        Field::HttpHeaderCount => f.header_count,
        Field::HttpBodyLength => f.body_length,
        Field::HttpHostLength => f.host_length,
        Field::PayloadLength => f.payload_length,
        Field::PayloadPrintableRatio => f.printable_ratio,
        _ => return None,
    })
}

fn compare(actual: u64, op: CompareOp, value: u64) -> bool {
    match op {
        CompareOp::Eq => actual == value,
        CompareOp::Ne => actual != value,
        CompareOp::Lt => actual < value,
        CompareOp::Le => actual <= value,
        CompareOp::Gt => actual > value,
        CompareOp::Ge => actual >= value,
    }
}

// --- small byte helpers, no allocation --------------------------------------

fn trim_cr(line: &[u8]) -> &[u8] {
    line.strip_suffix(b"\r").unwrap_or(line)
}

fn strip_prefix_ci<'a>(line: &'a [u8], prefix: &[u8]) -> Option<&'a [u8]> {
    if line.len() < prefix.len() {
        return None;
    }
    if line[..prefix.len()]
        .iter()
        .zip(prefix)
        .all(|(a, b)| a.eq_ignore_ascii_case(b))
    {
        Some(&line[prefix.len()..])
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    fn engine() -> WafEngine {
        // The real shipped signatures — the same set the kernel DPI path uses.
        let root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .join("sig-rules");
        let (set, errors) = crate::signatures::load_dir(&root);
        assert!(errors.is_empty(), "{errors:#?}");
        WafEngine::new(Arc::new(set))
    }

    #[test]
    fn a_clean_request_is_not_flagged() {
        let e = engine();
        let req = b"GET /index.html HTTP/1.1\r\nHost: example.com\r\nUser-Agent: curl/8\r\n\r\n";
        assert!(e.inspect(req).is_none(), "a normal GET must not match");
    }

    #[test]
    fn a_sql_injection_is_caught() {
        let e = engine();
        let req = b"GET /items?id=1' or 1=1-- HTTP/1.1\r\nHost: shop.example\r\n\r\n";
        let hit = e.inspect(req).expect("SQLi tautology should fire");
        assert_eq!(hit.signature, "owasp-sqli-tautology");
    }

    #[test]
    fn a_reflected_xss_is_caught() {
        let e = engine();
        let req = b"GET /search?q=<script>alert(1)</script> HTTP/1.1\r\nHost: x\r\n\r\n";
        let hit = e.inspect(req).expect("XSS script tag should fire");
        assert_eq!(hit.signature, "owasp-xss-script-tag");
    }

    #[test]
    fn an_ssrf_metadata_grab_is_critical() {
        let e = engine();
        let req =
            b"GET /fetch?url=http://169.254.169.254/latest/meta-data/ HTTP/1.1\r\nHost: x\r\n\r\n";
        let hit = e.is_blocked(req).expect("SSRF metadata is a block");
        assert_eq!(hit.signature, "owasp-ssrf-cloud-metadata");
        assert_eq!(hit.severity, Severity::Critical);
    }

    #[test]
    fn a_two_condition_signature_needs_both_parts() {
        let e = engine();
        // XXE needs both `<!ENTITY` and `SYSTEM`; one alone must not fire.
        let entity_only = b"POST /x HTTP/1.1\r\nHost: x\r\n\r\n<!ENTITY foo 'bar'>";
        assert!(
            e.inspect(entity_only)
                .map(|h| h.signature != "owasp-xxe-external-entity")
                .unwrap_or(true),
            "a benign entity without SYSTEM must not trip the XXE rule"
        );
        let full = b"POST /x HTTP/1.1\r\nHost: x\r\n\r\n<!ENTITY xxe SYSTEM 'file:///etc/passwd'>";
        let hit = e.inspect(full).expect("a real XXE payload should fire");
        assert_eq!(hit.signature, "owasp-xxe-external-entity");
    }

    #[test]
    fn the_highest_severity_match_wins() {
        let e = engine();
        // Contains both an SSRF metadata grab (critical) and a script tag (high).
        let req = b"GET /?u=http://169.254.169.254/&q=<script> HTTP/1.1\r\nHost: x\r\n\r\n";
        let hit = e.inspect(req).unwrap();
        assert_eq!(hit.severity, Severity::Critical);
    }

    #[test]
    fn a_percent_encoded_sql_injection_is_normalized_and_caught() {
        // The exact evasion an end-to-end run surfaced: `1' or 1=1--`
        // url-encoded to `1%27%20or%201%3D1--` slips a raw-byte match, so the
        // engine must decode before matching.
        let e = engine();
        let req = b"GET /items?id=1%27%20or%201%3D1-- HTTP/1.1\r\nHost: shop\r\n\r\n";
        let hit = e
            .inspect(req)
            .expect("an encoded SQLi must still be caught");
        assert_eq!(hit.signature, "owasp-sqli-tautology");
    }

    #[test]
    fn a_union_is_told_from_a_sentence() {
        for attack in [
            "1 union select 1,2",
            "1/**/UNION/**/ALL/**/SELECT null",
            "1 /*!50000union*/ /*!select*/ password from users",
            "1 union(select(password)from(users))",
            "1 union\tdistinct\nselect 'a'",
            "the union of 1 union select @@version",
        ] {
            assert!(selects_a_union(&flatten(attack.as_bytes())), "{attack}");
        }
        for text in [
            "union select committee",
            "Our credit union lets you select a branch, 24 hours a day (free)",
            "select the union you belong to",
            "reunion selection",
        ] {
            assert!(!selects_a_union(&flatten(text.as_bytes())), "{text}");
        }
    }

    #[test]
    fn always_true_is_told_from_a_sentence() {
        for text in [
            "either 'a' or 'b'",
            "for 1 = 1 pound",
            "2 or 3 = more",
            "it's true or it's not",
            "or 1=10",
            "terms or \"privacy\" = \"terms\"",
            "band 1=1",
            "',' or 'x",
        ] {
            assert!(!always_true(&flatten(text.as_bytes())), "{text}");
        }
        assert!(always_true(&flatten(b"' oR/**/'1'='1")));
        assert!(always_true(&flatten(br#"{"u":"\" or \"a\"=\"a"}"#)));
    }

    #[test]
    fn a_decoy_does_not_hide_what_follows() {
        let e = engine();
        for body in [
            r#"{"x":{"a":"${"},"b":"${7*7}"}"#,
            r#"{"a":"{{","n":{"m":{}},"b":"{{7*7}}"}"#,
            r#"[{"a":"$("},(")"),"$(id)"]"#,
        ] {
            let request = format!(
                "POST /x HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\n\r\n{body}"
            );
            assert!(e.inspect(request.as_bytes()).is_some(), "{body}");
        }
    }

    #[test]
    fn hostile_input_costs_no_more_than_its_length() {
        let e = engine();
        for piece in [
            "/* ", "/*!", "or ", "||", "or(", "or'", "union(", "union ", "${", "$(", "{{", "${\"}",
            "--B", "%", "../", "or 1=", "%25", "&", "&;id", "\\u0025", "\"", "\\", "\\u",
        ] {
            let body = piece.repeat((64 << 10) / piece.len());
            for kind in [
                "application/json",
                "multipart/form-data; boundary=B",
                "application/x-www-form-urlencoded",
            ] {
                let head = format!("POST /x HTTP/1.1\r\nHost: x\r\nContent-Type: {kind}\r\n\r\n");
                let t = std::time::Instant::now();
                e.inspect(format!("{head}{body}").as_bytes());
                // Unoptimised and on a busy machine. Quadratic would be minutes.
                assert!(t.elapsed().as_secs() < 5, "{piece:?}: {:?}", t.elapsed());
            }
        }
    }

    #[test]
    fn the_new_code_survives_any_input() {
        let mut seed = 5u32;
        let words: &[&[u8]] = &[
            b"or",
            b"'",
            b"\"",
            b"=",
            b"1",
            b"/* ",
            b"*/",
            b"/*!",
            b"union",
            b"select",
            b"(",
            b"\\",
            b" ",
            b"--B",
            b"\r\n\r\n",
            b"filename",
            b"\xff",
            b"%",
            b"%2",
            b"&",
            b"true",
        ];
        let e = engine();
        for i in 0..20_000 {
            let mut text = Vec::new();
            for _ in 0..seed % 12 {
                seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                text.extend_from_slice(words[(seed >> 9) as usize % words.len()]);
            }
            seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            always_true(&flatten(&text));
            selects_a_union(&flatten(&text));
            let json = json_text(&text);
            has_a_prototype_key(&json);
            for reading in readings(json) {
                begins_a_command(&reading);
            }
            if i % 40 == 0 {
                e.inspect(&text);
                e.inspect(&[b"POST / HTTP/1.1\r\n\r\n", &text[..]].concat());
            }
        }
    }

    #[test]
    fn parse_facts_reads_method_and_headers() {
        let f = parse_facts(b"POST /a HTTP/1.1\r\nHost: h.example\r\nX: 1\r\n\r\nbody");
        assert_eq!(f.method, 2); // POST
        assert_eq!(f.header_count, 2);
        assert_eq!(f.host_length, "h.example".len() as u64);
        assert_eq!(f.body_length, 4);
    }
}
