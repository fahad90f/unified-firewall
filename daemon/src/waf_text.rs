//! What a request says once its packaging is taken off: URL encoding, JSON
//! escapes, compression, the parts of a form.
//!
//! An application takes the packaging off before it uses a value, so a signature
//! has to look at the text behind it. Where the two sides could disagree about
//! what the text is, the reading that shows more is taken.

use crate::http1::{self, Header};
use crate::unpack::{unpack, End};

/// Between two values that do not belong to each other. Never part of one: a zero
/// byte in a value is written as a space.
pub(crate) const BREAK: u8 = 0;

/// How often a text is decoded again. Applications do it once, careless ones twice.
const ROUNDS: usize = 5;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Kind {
    Form,
    Json,
    Multipart,
    /// XML, GraphQL, plain text.
    Text,
    Other,
}

/// The kind of a body by its media type. What follows that does not count: it
/// could name a second one.
pub(crate) fn kind(content_type: &[u8]) -> Kind {
    let media = content_type.split(|b| *b == b';').next().unwrap_or(b"");
    let media = media.to_ascii_lowercase();
    let has = |what: &[u8]| find(&media, what).is_some();
    if has(b"form-urlencoded") {
        Kind::Form
    } else if has(b"multipart/") {
        Kind::Multipart
    } else if has(b"json") {
        Kind::Json
    } else if [&b"xml"[..], b"text/", b"graphql", b"javascript"]
        .iter()
        .any(|t| has(t))
    {
        Kind::Text
    } else {
        Kind::Other
    }
}

/// Why a form or a JSON body could not be inspected completely.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unseen {
    TooLong,
    Unreadable(&'static str),
}

/// How a body has to be read, from its headers.
pub struct Packaging<'a> {
    content_type: &'a [u8],
    encodings: Vec<String>,
}

impl<'a> Packaging<'a> {
    pub fn of(headers: &'a [Header]) -> Self {
        Packaging {
            content_type: http1::values(headers, "content-type").next().unwrap_or(b""),
            encodings: http1::values(headers, "content-encoding")
                .flat_map(|v| v.split(|b| *b == b','))
                .map(|v| String::from_utf8_lossy(v).trim().to_ascii_lowercase())
                .filter(|v| !v.is_empty() && v != "identity")
                .collect(),
        }
    }

    /// Whether this is a form or JSON, which an application reads as a whole, and
    /// not an upload. An upload whose parts cannot be told from each other counts as
    /// a form, too: no browser sends one.
    pub fn is_form(&self) -> bool {
        match kind(self.content_type) {
            Kind::Form | Kind::Json => true,
            Kind::Multipart => self.fields(0).is_none(),
            _ => false,
        }
    }

    /// The fields of an upload that will go on after its first part.
    pub fn fields(&self, limit: usize) -> Option<Fields> {
        if self.encodings.is_empty() {
            Fields::of(self.content_type, limit)
        } else {
            None
        }
    }

    /// The body as the application will read it, and what is missing from it.
    /// `whole` says whether `start` is all there is.
    pub fn open(&self, start: Vec<u8>, whole: bool, limit: usize) -> (Vec<u8>, Option<Unseen>) {
        let (body, mut unseen) = match &self.encodings[..] {
            [] => (start, (!whole).then_some(Unseen::TooLong)),
            [one] => match unpack(one, &start, limit) {
                None => (
                    start,
                    Some(Unseen::Unreadable("it is compressed in an unknown way")),
                ),
                Some((body, End::Whole)) => (body, (!whole).then_some(Unseen::TooLong)),
                Some((body, End::TooLong)) => (body, Some(Unseen::TooLong)),
                Some((body, End::CutShort)) if !whole => (body, Some(Unseen::TooLong)),
                Some((body, _)) => (body, Some(Unseen::Unreadable("it does not unpack"))),
            },
            _ => (
                start,
                Some(Unseen::Unreadable("it is compressed more than once")),
            ),
        };
        if !self.is_form() {
            return (body, None); // passed on as it arrives, and only its start is read
        }
        if unseen.is_none() && !self.is_ascii_compatible() {
            unseen = Some(Unseen::Unreadable("it is in an unusual character set"));
        }
        if kind(self.content_type) == Kind::Multipart {
            return match Fields::of(self.content_type, limit) {
                Some(mut fields) => (fields.feed(&body, true), unseen),
                None => (body, Some(Unseen::Unreadable("its parts are unclear"))),
            };
        }
        (body, unseen)
    }

    fn is_ascii_compatible(&self) -> bool {
        let t = self.content_type.to_ascii_lowercase();
        let Some(i) = find(&t, b"charset") else {
            return true;
        };
        let rest = &t[i + 7..];
        let value: Vec<u8> = rest
            .iter()
            .copied()
            .skip_while(|b| matches!(b, b' ' | b'=' | b'"' | b'\''))
            .take_while(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
            .collect();
        let plain: [&[u8]; 7] = [
            b"utf-8",
            b"utf8",
            b"us-ascii",
            b"ascii",
            b"iso-8859-1",
            b"latin1",
            b"windows-1252",
        ];
        plain.contains(&&value[..]) && find(rest, b"charset").is_none()
    }
}

/// A text and what it becomes when it is decoded, again and again.
pub(crate) fn readings(text: Vec<u8>) -> Vec<Vec<u8>> {
    let mut out = vec![text];
    for _ in 0..ROUNDS {
        let last = &out[out.len() - 1];
        if !last.iter().any(|b| matches!(b, b'%' | b'+')) {
            break;
        }
        let next = percent_decode(last);
        if next == *last {
            break;
        }
        out.push(next);
    }
    for i in 0..out.len() {
        // JSON inside an address, a field or another JSON string.
        if let Some(next) = unescape(&out[i]) {
            out.push(next);
        }
    }
    out
}

/// Percent-decode a request so an encoded payload matches the same signature
/// its plaintext form would. `+` becomes a space (query-string convention). A
/// malformed `%` escape is left literal rather than dropped, so nothing an
/// attacker sends can shrink the buffer past what a decoder downstream sees.
pub(crate) fn percent_decode(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len());
    let mut i = 0;
    while i < input.len() {
        let hex = |at: usize| input.get(at).and_then(|b| hex_val(*b));
        match input[i] {
            b'%' => match (hex(i + 1), hex(i + 2)) {
                (Some(h), Some(l)) => {
                    out.push((h << 4) | l);
                    i += 2;
                }
                _ => out.push(b'%'),
            },
            b'+' => out.push(b' '),
            b => out.push(b),
        }
        i += 1;
    }
    out
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// The character `\uXXXX` stands for, and how many bytes that took.
fn escaped(text: &[u8]) -> Option<(char, usize)> {
    let unit = |at: usize| -> Option<u32> {
        let t = text.get(at..at + 6)?.strip_prefix(b"\\u")?;
        t.iter()
            .try_fold(0, |n, b| Some(n << 4 | u32::from(hex_val(*b)?)))
    };
    let first = unit(0)?;
    if let (0xd800..=0xdbff, Some(second @ 0xdc00..=0xdfff)) = (first, unit(6)) {
        let c = 0x10000 + ((first - 0xd800) << 10) + (second - 0xdc00);
        return Some((char::from_u32(c)?, 12));
    }
    Some((char::from_u32(first).unwrap_or('\u{fffd}'), 6))
}

fn push_char(out: &mut Vec<u8>, c: char) {
    let c = if c == '\0' { ' ' } else { c };
    out.extend_from_slice(c.encode_utf8(&mut [0; 4]).as_bytes());
}

/// Every `\uXXXX` as the character it stands for. `None` if there are none.
fn unescape(text: &[u8]) -> Option<Vec<u8>> {
    let mut next = find(text, b"\\u")?;
    let mut out = Vec::with_capacity(text.len());
    let (mut at, mut any) = (0, false);
    loop {
        out.extend_from_slice(&text[at..next]);
        at = next;
        match escaped(&text[at..]) {
            Some((c, n)) => {
                push_char(&mut out, c);
                at += n;
                any = true;
            }
            None => {
                out.extend_from_slice(b"\\u");
                at += 2;
            }
        }
        match find(&text[at..], b"\\u") {
            Some(n) => next = at + n,
            None => break,
        }
    }
    out.extend_from_slice(&text[at..]);
    any.then_some(out)
}

/// A JSON text with every string as it reads, a [`BREAK`] in place of its quotes,
/// and everything between the strings as it was sent. So it does not have to be
/// valid for nothing to get lost.
pub(crate) fn json_text(body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(body.len());
    let mut inside = false;
    let mut i = 0;
    while i < body.len() {
        let b = body[i];
        i += 1;
        match b {
            b'"' => {
                inside = !inside;
                out.push(BREAK);
            }
            b'\\' if inside => {
                if let Some((c, n)) = escaped(&body[i - 1..]) {
                    push_char(&mut out, c);
                    i += n - 1;
                    continue;
                }
                let Some(next) = body.get(i) else {
                    out.push(b'\\');
                    break;
                };
                i += 1;
                out.push(match next {
                    b'n' => b'\n',
                    b't' => b'\t',
                    b'r' => b'\r',
                    b'b' | b'f' => b' ',
                    other => *other,
                });
            }
            BREAK => out.push(b' '),
            b => out.push(b),
        }
    }
    out
}

/// Whether a body is JSON whatever it says it is.
pub(crate) fn looks_like_json(body: &[u8]) -> bool {
    let first = body.iter().find(|b| !b.is_ascii_whitespace());
    matches!(first, Some(b'{' | b'['))
}

/// Everything of an address or a form that is a name or a value, as each reads.
/// Calls `name` and `value` with them.
pub(crate) fn pairs(text: &[u8], mut name: impl FnMut(&[u8]), mut value: impl FnMut(&[u8])) {
    for pair in text.split(|b| *b == b'&').filter(|p| !p.is_empty()) {
        let (n, v) = match pair.iter().position(|b| *b == b'=') {
            Some(i) => (&pair[..i], &pair[i + 1..]),
            None => (pair, &b""[..]),
        };
        readings(n.to_vec()).iter().for_each(|n| name(n));
        readings(v.to_vec()).iter().for_each(|v| value(v));
    }
}

/// Whether the name of a field reaches for the prototype of all objects, the way
/// `a[__proto__][admin]` does.
pub(crate) fn names_a_prototype(name: &[u8]) -> bool {
    let mut parts = name.split(|b| matches!(b, b'[' | b']' | b'.'));
    let mut constructor = false;
    parts.any(|p| match p {
        b"__proto__" => true,
        b"prototype" => constructor,
        b"constructor" => {
            constructor = true;
            false
        }
        _ => false,
    })
}

/// The same for the keys of a [`json_text`].
pub(crate) fn has_a_prototype_key(json: &[u8]) -> bool {
    let parts: Vec<&[u8]> = json.split(|b| *b == BREAK).collect();
    let is_key = |i: usize| {
        parts
            .get(i + 1)
            .is_some_and(|after| trim_ascii(after).starts_with(b":"))
    };
    parts.iter().enumerate().any(|(i, p)| match *p {
        b"__proto__" => is_key(i),
        b"constructor" => {
            is_key(i) && parts.get(i + 2) == Some(&&b"prototype"[..]) && is_key(i + 2)
        }
        _ => false,
    })
}

const COMMANDS: &[&str] = &[
    "awk",
    "base64",
    "bash",
    "cat",
    "chmod",
    "chown",
    "cmd",
    "cmd.exe",
    "crontab",
    "curl",
    "dash",
    "dig",
    "dir",
    "echo",
    "env",
    "find",
    "grep",
    "head",
    "hostname",
    "id",
    "ifconfig",
    "ip",
    "ipconfig",
    "kill",
    "ksh",
    "ls",
    "mkfifo",
    "nc",
    "ncat",
    "netcat",
    "netstat",
    "node",
    "nslookup",
    "perl",
    "php",
    "ping",
    "powershell",
    "printenv",
    "printf",
    "ps",
    "pwd",
    "pwsh",
    "python",
    "python2",
    "python3",
    "reboot",
    "rm",
    "ruby",
    "scp",
    "sed",
    "service",
    "sh",
    "shutdown",
    "sleep",
    "ss",
    "ssh",
    "su",
    "sudo",
    "systemctl",
    "systeminfo",
    "tac",
    "tail",
    "tasklist",
    "tee",
    "telnet",
    "touch",
    "uname",
    "wget",
    "whoami",
    "xargs",
    "xxd",
    "zsh",
];

/// Whether a value ends the command it was meant for and begins one of its own:
/// `;id`, `|| wget …`, `127.0.0.1 && cat x`. Before that there may only be a number
/// or an IP address, which is what such a field asks for. Commands after other text
/// are what people write about, and what an administrator types.
pub(crate) fn begins_a_command(value: &[u8]) -> bool {
    let is_sep = |b: &u8| matches!(b, b';' | b'|' | b'&');
    let start = value
        .iter()
        .position(|b| !matches!(b, b'0'..=b'9' | b'.' | b' ' | b'\'' | b'"' | b')'))
        .unwrap_or(value.len());
    let rest = &value[start..];
    let n = rest.iter().take_while(|b| is_sep(b)).count();
    if n == 0 {
        return false;
    }
    let (sign, rest) = rest.split_at(n);
    let rest = trim_ascii(rest);
    // `/usr/bin/id`, too.
    let word = rest
        .iter()
        .take_while(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'.' | b'_' | b'-'))
        .count();
    let name = rest[..word].rsplit(|b| *b == b'/').next().unwrap_or(b"");
    let name = name.to_ascii_lowercase();
    if !COMMANDS.iter().any(|c| c.as_bytes() == name) {
        return false;
    }
    let after = &rest[word..];
    if matches!(after.first(), Some(b'=' | b':' | b',' | 0x80..)) {
        return false; // a name among others, or a longer word
    }
    // The first line of a table in Markdown: `| id | name |`
    let line = after.split(|b| *b == b'\n').next().unwrap_or(b"");
    sign != b"|" || !trim_ascii(line).ends_with(b"|")
}

/// The fields of a multipart form, and of its files only the headers, from a body
/// that arrives in pieces. What is passed on meanwhile does no harm as long as the
/// application has not got all of it.
pub struct Fields {
    delimiter: Vec<u8>,
    /// Bytes that could be the beginning of a delimiter.
    pending: Vec<u8>,
    /// The two bytes before those.
    before: [u8; 2],
    part: Part,
    /// A part that began where an application may not see a beginning. Then it is
    /// not skipped, whatever it says it is.
    doubtful: bool,
    open: Vec<u8>,
    done: Vec<u8>,
    room: usize,
    too_long: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Part {
    Head,
    Field,
    File,
}

/// Nobody reads headers of a part that are longer.
const PART_HEAD: usize = 16 * 1024;

impl Fields {
    /// `None` if it is no such form, or if it is not clear where the parts begin.
    pub(crate) fn of(content_type: &[u8], limit: usize) -> Option<Self> {
        if kind(content_type) != Kind::Multipart {
            return None;
        }
        let lower = content_type.to_ascii_lowercase();
        let at = find(&lower, b"boundary=")? + 9;
        if find(&lower[at..], b"boundary").is_some() {
            return None;
        }
        let value = &content_type[at..];
        let boundary = match value.strip_prefix(b"\"") {
            Some(quoted) => quoted.split(|b| *b == b'"').next()?,
            None => trim_ascii(value.split(|b| *b == b';').next()?),
        };
        if boundary.is_empty() || boundary.contains(&b'\\') {
            return None;
        }
        Some(Fields {
            delimiter: [b"--", boundary].concat(),
            pending: Vec::new(),
            before: *b"\r\n",
            part: Part::Head,
            doubtful: false,
            open: Vec::new(),
            done: Vec::new(),
            room: limit,
            too_long: false,
        })
    }

    /// The next piece of the body; `end` if it is the last. Returns the text of the
    /// parts that are complete now, with a [`BREAK`] after each head and each value.
    pub fn feed(&mut self, piece: &[u8], end: bool) -> Vec<u8> {
        let mut data = std::mem::take(&mut self.pending);
        data.extend_from_slice(piece);
        let mut at = 0;
        while let Some(i) = find(&data[at..], &self.delimiter).map(|n| at + n) {
            let after = i + self.delimiter.len();
            if after + 2 > data.len() && !end {
                break; // what comes next decides what this is
            }
            self.take_in(&data[at..i]);
            let strict = self.before == *b"\r\n"
                && [&b"\r\n"[..], b"--"].contains(&data.get(after..after + 2).unwrap_or(b""));
            if strict || self.part == Part::File {
                self.finish();
                self.doubtful = !strict;
            } else if self.part == Part::Field {
                self.add(&data[i..after]);
            } else {
                self.open.extend_from_slice(&data[i..after]);
            }
            self.before = [0, 0];
            at = after;
        }
        let keep = if end { 0 } else { self.delimiter.len() + 1 };
        let to = at.max(data.len().saturating_sub(keep));
        self.take_in(&data[at..to]);
        self.pending = data.split_off(to);
        if end {
            self.finish();
        }
        std::mem::take(&mut self.done)
    }

    /// Whether the fields were longer than the limit. Says so once.
    pub fn is_too_long(&mut self) -> bool {
        std::mem::take(&mut self.too_long)
    }

    fn take_in(&mut self, data: &[u8]) {
        if let [.., a, b] = data {
            self.before = [*a, *b];
        } else if let [b] = data {
            self.before = [self.before[1], *b];
        }
        match self.part {
            Part::File => {}
            Part::Field => self.add(data),
            Part::Head => {
                let from = self.open.len().saturating_sub(3);
                self.open.extend_from_slice(data);
                if let Some(i) = find(&self.open[from..], b"\r\n\r\n") {
                    let value = self.open.split_off(from + i + 4);
                    let is_file = is_a_file(&self.open) && !self.doubtful;
                    self.close();
                    self.part = if is_file { Part::File } else { Part::Field };
                    if !is_file {
                        self.add(&value);
                    }
                } else if self.open.len() > PART_HEAD {
                    self.part = Part::Field;
                    let text = std::mem::take(&mut self.open);
                    self.add(&text);
                }
            }
        }
    }

    fn add(&mut self, data: &[u8]) {
        let n = data.len().min(self.room);
        self.room -= n;
        self.too_long |= n < data.len();
        self.open.extend_from_slice(&data[..n]);
    }

    fn close(&mut self) {
        let text = self.open.strip_suffix(b"\r\n").unwrap_or(&self.open);
        self.done
            .extend(text.iter().map(|b| if *b == BREAK { b' ' } else { *b }));
        self.done.push(BREAK);
        self.open.clear();
    }

    fn finish(&mut self) {
        if !self.open.is_empty() {
            self.close();
        }
        self.part = Part::Head;
    }
}

/// Whether the headers of a part name a file, read strictly: a field whose *name*
/// is `filename=x` is a field.
fn is_a_file(head: &[u8]) -> bool {
    let mut lines = head
        .split(|b| *b == b'\n')
        .filter(|l| l.to_ascii_lowercase().starts_with(b"content-disposition:"));
    let (Some(line), None) = (lines.next(), lines.next()) else {
        return false;
    };
    if find(line, b"\\\"").is_some() {
        return false; // does the quoted text end there? Opinions differ
    }
    let unquoted: Vec<u8> = line
        .split(|b| *b == b'"')
        .step_by(2)
        .collect::<Vec<_>>()
        .concat();
    unquoted
        .to_ascii_lowercase()
        .split(|b| *b == b';')
        .any(|p| {
            let p = trim_ascii(p);
            p.starts_with(b"filename=") || p.starts_with(b"filename*=")
        })
}

pub(crate) fn trim_ascii(b: &[u8]) -> &[u8] {
    let start = b
        .iter()
        .position(|c| !c.is_ascii_whitespace())
        .unwrap_or(b.len());
    let end = b
        .iter()
        .rposition(|c| !c.is_ascii_whitespace())
        .map(|i| i + 1)
        .unwrap_or(start);
    &b[start..end]
}

pub(crate) fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    let first = *needle.first()?;
    let mut at = 0;
    while let Some(n) = haystack[at..].iter().position(|b| *b == first) {
        at += n;
        if haystack[at..].starts_with(needle) {
            return Some(at);
        }
        at += 1;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn percent_decoding_is_tolerant_of_malformed_escapes() {
        assert_eq!(percent_decode(b"a%20b"), b"a b");
        assert_eq!(percent_decode(b"a+b"), b"a b");
        // A stray `%` with no valid hex must survive, not vanish.
        assert_eq!(percent_decode(b"100%"), b"100%");
        assert_eq!(percent_decode(b"a%zzb"), b"a%zzb");
        // At the very end, too.
        assert_eq!(percent_decode(b"a%27"), b"a'");
    }

    #[test]
    fn json_strings_read_as_they_are_meant() {
        let text = json_text(br#"{"a\u0062": ["\u003cx\ud83d\ude00", "\"\\\n", 1]}"#);
        assert_eq!(text, "{\0ab\0: [\0<x😀\0, \0\"\\\n\0, 1]}".as_bytes());
        // Nothing gets lost in what is not JSON at all.
        assert_eq!(json_text(b"{'a\\u0062"), b"{'a\\u0062");
        assert_eq!(json_text(b"\"a\\"), b"\0a\\");
        assert_eq!(json_text(b"\"\\u00"), b"\0u00");
        assert_eq!(json_text(b"\"\\ud83d\""), "\0\u{fffd}\0".as_bytes());
    }

    #[test]
    fn a_command_is_told_from_a_sentence_and_a_table() {
        for v in [
            ";id",
            "; id",
            "|id",
            "||whoami",
            "&& cat x",
            "1;id",
            "127.0.0.1 | ls -la",
            "';id;'",
            ";/usr/bin/id",
            "&sh",
            ";ID",
            ";curl http://x",
            "1.1.1.1;sleep 5",
        ] {
            assert!(begins_a_command(v.as_bytes()), "{v}");
        }
        for v in [
            "",
            ";",
            "id",
            "1",
            "a;id",
            "1;2",
            ";-)",
            ";identity",
            "1;id=5",
            "| id | name |\n|--|",
            "|id|name|",
            "& friends",
            "&&||<>",
            "a | cat",
            ";ideal",
            ";id\u{e9}e",
            "1,2;name",
        ] {
            assert!(!begins_a_command(v.as_bytes()), "{v}");
        }
    }

    #[test]
    fn a_prototype_is_a_name_and_not_a_word() {
        for name in [
            "__proto__",
            "a[__proto__][b]",
            "a.__proto__.b",
            "constructor[prototype][x]",
        ] {
            assert!(names_a_prototype(name.as_bytes()), "{name}");
        }
        for name in [
            "proto",
            "my__proto__x",
            "prototype",
            "constructor",
            "prototype[constructor]",
        ] {
            assert!(!names_a_prototype(name.as_bytes()), "{name}");
        }
        let has = |s: &str| has_a_prototype_key(&json_text(s.as_bytes()));
        assert!(has(r#"{"a":{"__proto__" : {}}}"#));
        assert!(has(r#"{"constructor":{"prototype":{}}}"#));
        assert!(!has(
            r#"{"a":"__proto__","b":["__proto__"],"constructor":"prototype"}"#
        ));
    }

    /// However the body is cut into pieces, the text is the same.
    #[test]
    fn fields_are_found_across_any_cut() {
        let kind = b"multipart/form-data; boundary=\"Bnd\"";
        let body = b"--Bnd\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\none --Bnd two\r\n\
            --Bnd\r\nContent-Disposition: form-data; name=\"f\"; filename=\"x\"\r\n\r\n\
            secret\r\n--Bn\r\n--B\r\n--Bnd\r\ncontent-disposition: form-data; name=\"filename=q\"\r\n\r\n\
            three\r\n--Bnd--\r\n";
        let text = |cuts: &[usize], limit: usize| {
            let mut f = Fields::of(kind, limit).unwrap();
            let (mut out, mut from) = (Vec::new(), 0);
            for to in cuts {
                out.extend(f.feed(&body[from..*to], false));
                from = *to;
            }
            out.extend(f.feed(&body[from..], true));
            (String::from_utf8(out).unwrap(), f.is_too_long())
        };
        let (whole, too_long) = text(&[], 1000);
        assert!(whole.contains("\0one --Bnd two\0"), "{whole:?}");
        assert!(whole.contains("filename=\"x\"") && !whole.contains("secret"));
        assert!(whole.contains("\0three\0") && !too_long, "{whole:?}");
        for a in 0..body.len() {
            assert_eq!(text(&[a], 1000).0, whole, "cut at {a}");
            assert_eq!(text(&[a, (a + 3).min(body.len())], 1000).0, whole);
        }
        let all: Vec<usize> = (1..body.len()).collect();
        assert_eq!(text(&all, 1000).0, whole);
        assert!(text(&[], 10).1);
    }

    #[test]
    fn an_unclear_boundary_is_not_guessed() {
        for kind in [
            &b"multipart/form-data"[..],
            b"multipart/form-data; boundary=a; boundary=b",
            b"multipart/form-data; boundary=\"a\\\"b\"",
            b"multipart/form-data; boundary=",
        ] {
            assert!(Fields::of(kind, 10).is_none());
        }
    }

    #[test]
    fn the_media_type_decides_and_not_what_follows_it() {
        assert_eq!(kind(b"Application/JSON; a=form-urlencoded"), Kind::Json);
        assert_eq!(kind(b"multipart/form-data; x=json"), Kind::Multipart);
        assert_eq!(kind(b"application/x-www-form-urlencoded"), Kind::Form);
        assert_eq!(kind(b""), Kind::Other);
    }
}
