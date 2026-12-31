//! HTTP/1.1 message framing: where a message starts, where it ends, and a
//! refusal whenever two programs could disagree about that.
//!
//! A proxy and the application behind it both decide where one request stops and
//! the next begins. If an attacker can make them decide differently, the rest of
//! one request becomes a second one that the proxy never looked at. So this
//! parser accepts one way of writing things and refuses the others instead of
//! repairing them (RFC 9112, sections 2.2, 5.1, 6.1 and 6.3).

use std::io::{self, Read, Write};

/// The most bytes a message head may take.
pub const MAX_HEAD: usize = 64 * 1024;
const MAX_CHUNK_LINE: usize = 1024;
const MAX_TRAILERS: usize = 8 * 1024;

/// Why a request is not accepted: the status to answer with, and the reason.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Refusal {
    pub status: u16,
    pub why: &'static str,
}

const fn bad(why: &'static str) -> Refusal {
    Refusal { status: 400, why }
}

/// How the end of a body is found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Framing {
    None,
    Length(u64),
    Chunked,
    /// Only for responses: the body ends when the connection does.
    UntilClose,
}

pub type Header = (String, Vec<u8>);

/// All values of the header `name`, in order.
pub fn values<'a>(headers: &'a [Header], name: &'a str) -> impl Iterator<Item = &'a [u8]> + 'a {
    headers
        .iter()
        .filter(move |(n, _)| n.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_slice())
}

/// Whether the comma-separated header `name` contains `token`.
pub fn has_token(headers: &[Header], name: &str, token: &str) -> bool {
    values(headers, name)
        .flat_map(|v| v.split(|b| *b == b','))
        .any(|t| t.trim_ascii_().eq_ignore_ascii_case(token.as_bytes()))
}

trait TrimAscii {
    fn trim_ascii_(&self) -> &[u8];
}

impl TrimAscii for [u8] {
    /// Without optional whitespace (space and tab) at either end.
    fn trim_ascii_(&self) -> &[u8] {
        let blank = |b: &u8| matches!(b, b' ' | b'\t');
        let start = self.iter().take_while(|b| blank(b)).count();
        let end = self[start..].iter().rev().take_while(|b| blank(b)).count();
        &self[start..self.len() - end]
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    pub method: String,
    /// Always starts with `/`, or is `*` for OPTIONS.
    pub target: Vec<u8>,
    /// 1.0 or 1.1.
    pub minor: u8,
    pub headers: Vec<Header>,
    pub framing: Framing,
}

impl Request {
    /// Whether the client expects the connection to stay open.
    pub fn keep_alive(&self) -> bool {
        if self.minor == 0 {
            has_token(&self.headers, "connection", "keep-alive")
        } else {
            !has_token(&self.headers, "connection", "close")
        }
    }

    /// Whether this asks to turn the connection into a WebSocket.
    pub fn wants_websocket(&self) -> bool {
        self.minor == 1
            && self.method == "GET"
            && self.framing == Framing::None
            && has_token(&self.headers, "connection", "upgrade")
            && values(&self.headers, "upgrade").any(|v| v.eq_ignore_ascii_case(b"websocket"))
    }

    /// Parse a head that ends with the empty line.
    pub fn parse(head: &[u8]) -> Result<Request, Refusal> {
        let mut lines = lines(head)?;
        let first = lines.next().ok_or(bad("empty request"))?;
        let mut parts = first.split(|b| *b == b' ');
        let (Some(method), Some(target), Some(version), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(bad("the request line is not `METHOD address HTTP/1.1`"));
        };
        if method.is_empty() || !method.iter().all(|b| is_token(*b)) {
            return Err(bad("invalid method"));
        }
        let minor = match version {
            b"HTTP/1.1" => 1,
            b"HTTP/1.0" => 0,
            v if v.starts_with(b"HTTP/") => {
                return Err(Refusal {
                    status: 505,
                    why: "only HTTP/1.0 and HTTP/1.1 are spoken here",
                })
            }
            _ => return Err(bad("the request line does not end with a version")),
        };
        if method == b"CONNECT" {
            return Err(Refusal {
                status: 405,
                why: "CONNECT is not available here",
            });
        }
        if !(target.starts_with(b"/") || (target == b"*" && method == b"OPTIONS")) {
            return Err(bad("the address is not a path"));
        }
        let headers = headers(lines)?;
        match values(&headers, "host").count() {
            1 => {}
            0 if minor == 0 => {}
            0 => return Err(bad("no Host header")),
            _ => return Err(bad("more than one Host header")),
        }
        let framing = request_framing(&headers, minor)?;
        Ok(Request {
            // Tokens are ASCII.
            method: String::from_utf8_lossy(method).into_owned(),
            target: target.to_vec(),
            minor,
            headers,
            framing,
        })
    }
}

fn request_framing(headers: &[Header], minor: u8) -> Result<Framing, Refusal> {
    let mut lengths = values(headers, "content-length");
    let mut codings = values(headers, "transfer-encoding");
    match (lengths.next(), codings.next()) {
        (None, None) => Ok(Framing::None),
        (Some(_), Some(_)) => Err(bad("both Content-Length and Transfer-Encoding")),
        (Some(v), None) => {
            if lengths.next().is_some() {
                return Err(bad("more than one Content-Length"));
            }
            length(v)
                .map(Framing::Length)
                .ok_or(bad("Content-Length is not a number"))
        }
        (None, Some(v)) => {
            if codings.next().is_some() {
                return Err(bad("more than one Transfer-Encoding"));
            }
            if minor == 0 {
                return Err(bad("Transfer-Encoding in an HTTP/1.0 request"));
            }
            if !v.eq_ignore_ascii_case(b"chunked") {
                return Err(Refusal {
                    status: 501,
                    why: "a Transfer-Encoding other than `chunked`",
                });
            }
            Ok(Framing::Chunked)
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Response {
    pub status: u16,
    pub reason: Vec<u8>,
    pub headers: Vec<Header>,
}

impl Response {
    pub fn parse(head: &[u8]) -> Result<Response, &'static str> {
        let mut lines = lines(head).map_err(|r| r.why)?;
        let first = lines.next().ok_or("empty response")?;
        let rest = first
            .strip_prefix(b"HTTP/1.1 ")
            .or_else(|| first.strip_prefix(b"HTTP/1.0 "))
            .ok_or("not an HTTP/1 response")?;
        let digits = rest.get(..3).ok_or("no status")?;
        if !digits.iter().all(u8::is_ascii_digit) || !matches!(rest.get(3), None | Some(b' ')) {
            return Err("no status");
        }
        let status = digits.iter().fold(0, |n, d| n * 10 + u16::from(d - b'0'));
        if status < 100 {
            return Err("no status");
        }
        Ok(Response {
            status,
            reason: rest.get(4..).unwrap_or_default().to_vec(),
            headers: headers(lines).map_err(|r| r.why)?,
        })
    }

    /// How the body of this answer to a `method` request ends.
    pub fn framing(&self, method: &str) -> Result<Framing, &'static str> {
        if method == "HEAD" || self.status < 200 || matches!(self.status, 204 | 304) {
            return Ok(Framing::None);
        }
        let mut codings = values(&self.headers, "transfer-encoding");
        if let Some(v) = codings.next() {
            // With both present the coding counts; the length is dropped.
            return if v.eq_ignore_ascii_case(b"chunked") && codings.next().is_none() {
                Ok(Framing::Chunked)
            } else {
                Err("a Transfer-Encoding other than `chunked`")
            };
        }
        let mut lengths = values(&self.headers, "content-length");
        let Some(first) = lengths.next() else {
            return Ok(Framing::UntilClose);
        };
        if lengths.any(|v| v != first) {
            return Err("contradicting Content-Length headers");
        }
        length(first)
            .map(Framing::Length)
            .ok_or("Content-Length is not a number")
    }
}

/// Digits only: no sign, no list, no `0x`, and it has to fit.
fn length(v: &[u8]) -> Option<u64> {
    if v.is_empty() || !v.iter().all(u8::is_ascii_digit) {
        return None;
    }
    std::str::from_utf8(v).ok()?.parse().ok()
}

fn is_token(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b)
}

/// The lines of a head, each ended by CRLF and by nothing else.
fn lines(head: &[u8]) -> Result<impl Iterator<Item = &[u8]>, Refusal> {
    let body = head
        .strip_suffix(b"\r\n\r\n")
        .ok_or(bad("the head has no end"))?;
    let mut previous = 0;
    for (i, b) in head.iter().enumerate() {
        match b {
            b'\n' if previous != b'\r' => return Err(bad("a line feed without carriage return")),
            b'\r' if head.get(i + 1) != Some(&b'\n') => {
                return Err(bad("a carriage return without line feed"))
            }
            b'\r' | b'\n' | b'\t' => {}
            0..=31 | 127 => return Err(bad("a control character in the head")),
            _ => {}
        }
        previous = *b;
    }
    Ok(body.split(|b| *b == b'\n').map(|l| {
        // Only the last line has no CR left, because the suffix is cut off.
        l.strip_suffix(b"\r").unwrap_or(l)
    }))
}

fn headers<'a>(lines: impl Iterator<Item = &'a [u8]>) -> Result<Vec<Header>, Refusal> {
    let mut out = Vec::new();
    for line in lines {
        if matches!(line.first(), Some(b' ' | b'\t')) {
            return Err(bad("a header continued on the next line"));
        }
        let colon = line
            .iter()
            .position(|b| *b == b':')
            .ok_or(bad("a header without a colon"))?;
        let name = &line[..colon];
        if name.is_empty() || !name.iter().all(|b| is_token(*b)) {
            return Err(bad("an invalid header name"));
        }
        if out.len() >= 200 {
            return Err(Refusal {
                status: 431,
                why: "too many headers",
            });
        }
        out.push((
            String::from_utf8_lossy(name).into_owned(),
            line[colon + 1..].trim_ascii_().to_vec(),
        ));
    }
    Ok(out)
}

/// A reader that keeps what it has read too much for whoever reads next.
pub struct Buffered<R> {
    pub inner: R,
    buf: Vec<u8>,
    start: usize,
}

impl<R: Read> Buffered<R> {
    pub fn new(inner: R) -> Self {
        Buffered {
            inner,
            buf: Vec::new(),
            start: 0,
        }
    }

    pub fn data(&self) -> &[u8] {
        &self.buf[self.start..]
    }

    fn consume(&mut self, n: usize) {
        self.start += n;
        if self.start == self.buf.len() {
            self.buf.clear();
            self.start = 0;
        }
    }

    /// Read once more. `Ok(0)` is the end of the connection.
    pub fn fill(&mut self) -> io::Result<usize> {
        if self.start > 0 {
            self.buf.drain(..self.start);
            self.start = 0;
        }
        let have = self.buf.len();
        self.buf.resize(have + 16 * 1024, 0);
        let read = loop {
            match self.inner.read(&mut self.buf[have..]) {
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                r => break r,
            }
        };
        self.buf.truncate(have + *read.as_ref().unwrap_or(&0));
        read
    }

    /// Take a complete head out of the buffer, if there is one. Empty lines in
    /// front of a request are skipped: some old clients send one after a body.
    pub fn take_head(&mut self) -> Option<Vec<u8>> {
        while self.data().starts_with(b"\r\n") {
            self.consume(2);
        }
        let end = self.data().windows(4).position(|w| w == b"\r\n\r\n")? + 4;
        let head = self.data()[..end].to_vec();
        self.consume(end);
        Some(head)
    }

    fn take(&mut self, out: &mut [u8]) -> usize {
        let n = out.len().min(self.data().len());
        out[..n].copy_from_slice(&self.data()[..n]);
        self.consume(n);
        n
    }

    /// Whatever is there, buffered or not.
    pub fn read_any(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if self.data().is_empty() {
            self.fill()?;
        }
        Ok(self.take(out))
    }

    fn line(&mut self, limit: usize) -> io::Result<Vec<u8>> {
        loop {
            if let Some(i) = self.data().iter().position(|b| *b == b'\n') {
                let line = self.data()[..i].to_vec();
                self.consume(i + 1);
                return line
                    .strip_suffix(b"\r")
                    .filter(|l| !l.contains(&b'\r'))
                    .map(<[u8]>::to_vec)
                    .ok_or_else(|| malformed("a line in the body does not end with CRLF"));
            }
            if self.data().len() > limit {
                return Err(malformed("an overlong line in the body"));
            }
            if self.fill()? == 0 {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
        }
    }
}

fn malformed(why: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, why)
}

/// Reads one body to its end and not a byte further.
///
/// An error that is only a timeout leaves everything in place, so the caller may
/// look around and call again.
pub struct BodyReader {
    state: State,
}

enum State {
    Length(u64),
    ChunkSize,
    ChunkData(u64),
    ChunkEnd,
    Trailers(usize),
    UntilClose,
    Done,
}

impl BodyReader {
    pub fn new(framing: Framing) -> Self {
        BodyReader {
            state: match framing {
                Framing::None | Framing::Length(0) => State::Done,
                Framing::Length(n) => State::Length(n),
                Framing::Chunked => State::ChunkSize,
                Framing::UntilClose => State::UntilClose,
            },
        }
    }

    pub fn is_done(&self) -> bool {
        matches!(self.state, State::Done)
    }

    /// Some bytes of the body as soon as there are any; `Ok(0)` is its proper
    /// end. A connection that ends before is an error.
    pub fn read<R: Read>(&mut self, src: &mut Buffered<R>, out: &mut [u8]) -> io::Result<usize> {
        loop {
            match self.state {
                State::Done => return Ok(0),
                State::UntilClose => {
                    let n = src.read_any(out)?;
                    if n == 0 {
                        self.state = State::Done;
                    }
                    return Ok(n);
                }
                State::Length(left) => {
                    let n = Self::some(src, out, left)?;
                    self.state = match left - n as u64 {
                        0 => State::Done,
                        left => State::Length(left),
                    };
                    return Ok(n);
                }
                State::ChunkData(left) => {
                    let n = Self::some(src, out, left)?;
                    self.state = match left - n as u64 {
                        0 => State::ChunkEnd,
                        left => State::ChunkData(left),
                    };
                    return Ok(n);
                }
                State::ChunkEnd => {
                    // Not `line()`: that would read on through a wrong size.
                    while src.data().len() < 2 {
                        if src.fill()? == 0 {
                            return Err(io::ErrorKind::UnexpectedEof.into());
                        }
                    }
                    if !src.data().starts_with(b"\r\n") {
                        return Err(malformed("a chunk is longer than it says"));
                    }
                    src.consume(2);
                    self.state = State::ChunkSize;
                }
                State::ChunkSize => {
                    let line = src.line(MAX_CHUNK_LINE)?;
                    self.state = match chunk_size(&line) {
                        None => return Err(malformed("an invalid chunk size")),
                        Some(0) => State::Trailers(0),
                        Some(n) => State::ChunkData(n),
                    };
                }
                State::Trailers(seen) => {
                    let line = src.line(MAX_TRAILERS)?;
                    let seen = seen + line.len();
                    if seen > MAX_TRAILERS {
                        return Err(malformed("too many trailers"));
                    }
                    // Trailers are dropped: they may not be used for anything
                    // that matters, and nothing has looked at them.
                    self.state = if line.is_empty() {
                        State::Done
                    } else {
                        State::Trailers(seen)
                    };
                }
            }
        }
    }

    fn some<R: Read>(src: &mut Buffered<R>, out: &mut [u8], left: u64) -> io::Result<usize> {
        let limit = out.len().min(usize::try_from(left).unwrap_or(usize::MAX));
        match src.read_any(&mut out[..limit])? {
            0 => Err(io::ErrorKind::UnexpectedEof.into()),
            n => Ok(n),
        }
    }
}

/// Hex digits, then nothing or an extension.
fn chunk_size(line: &[u8]) -> Option<u64> {
    let end = line.iter().position(|b| *b == b';').unwrap_or(line.len());
    let digits = &line[..end];
    if digits.is_empty() || digits.len() > 15 || !digits.iter().all(u8::is_ascii_hexdigit) {
        return None;
    }
    u64::from_str_radix(std::str::from_utf8(digits).ok()?, 16).ok()
}

/// Write a piece of a body, as a chunk if `chunked`.
pub fn write_piece<W: Write>(out: &mut W, piece: &[u8], chunked: bool) -> io::Result<()> {
    if piece.is_empty() {
        return Ok(()); // an empty chunk would be the end
    }
    if !chunked {
        return out.write_all(piece);
    }
    // One write, so that a small piece is one packet.
    let mut framed = format!("{:x}\r\n", piece.len()).into_bytes();
    framed.extend_from_slice(piece);
    framed.extend_from_slice(b"\r\n");
    out.write_all(&framed)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Hands out its data in pieces of the given sizes, with a timeout between.
    struct Pieces<'a> {
        data: &'a [u8],
        sizes: Vec<usize>,
        wait: bool,
    }

    impl Read for Pieces<'_> {
        fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
            self.wait = !self.wait;
            if self.wait {
                return Err(io::ErrorKind::WouldBlock.into());
            }
            let size = self.sizes.pop().unwrap_or(1).max(1);
            let n = size.min(out.len()).min(self.data.len());
            out[..n].copy_from_slice(&self.data[..n]);
            self.data = &self.data[n..];
            Ok(n)
        }
    }

    fn body(framing: Framing, src: &mut Buffered<Pieces>) -> io::Result<Vec<u8>> {
        let mut reader = BodyReader::new(framing);
        let mut all = Vec::new();
        let mut buf = [0u8; 7];
        loop {
            match reader.read(src, &mut buf) {
                Ok(0) => return Ok(all),
                Ok(n) => all.extend_from_slice(&buf[..n]),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                Err(e) => return Err(e),
            }
        }
    }

    #[test]
    fn a_body_reads_the_same_however_it_is_cut_up() {
        let mut seed = 7u32;
        let mut random = |n: usize| {
            seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            (seed >> 8) as usize % n
        };
        for _ in 0..1500 {
            let content: Vec<u8> = (0..random(60)).map(|_| b"\r\n0;a"[random(5)]).collect();
            let mut wire = Vec::new();
            let framing = if random(2) == 0 {
                wire.extend_from_slice(&content);
                Framing::Length(content.len() as u64)
            } else {
                let mut rest = &content[..];
                while !rest.is_empty() {
                    let (piece, after) = rest.split_at(1 + random(rest.len()));
                    write_piece(&mut wire, piece, true).unwrap();
                    rest = after;
                }
                wire.extend_from_slice([&b"0\r\n\r\n"[..], b"0;x=1\r\nA: b\r\n\r\n"][random(2)]);
                Framing::Chunked
            };
            let whole = wire.len();
            wire.extend_from_slice(b"GET /next");
            let cuts = |r: &mut dyn FnMut(usize) -> usize| (0..90).map(|_| r(9)).collect();
            let pieces = Pieces {
                data: &wire,
                sizes: cuts(&mut random),
                wait: false,
            };
            let mut src = Buffered::new(pieces);
            assert_eq!(body(framing, &mut src).unwrap(), content);
            // Not one byte of the next request was touched.
            let mut left = src.data().to_vec();
            left.extend_from_slice(src.inner.data);
            assert_eq!(left, b"GET /next");

            // Cut off anywhere, it is never mistaken for a complete body.
            let pieces = Pieces {
                data: &wire[..random(whole.max(1))],
                sizes: cuts(&mut random),
                wait: false,
            };
            if whole > 0 {
                assert!(body(framing, &mut Buffered::new(pieces)).is_err());
            }
        }
    }

    #[test]
    fn no_input_makes_the_parsers_panic_and_accepted_heads_are_unambiguous() {
        let words: &[&[u8]] = &[
            b"GET ",
            b"POST ",
            b"/a",
            b" HTTP/1.1",
            b"HTTP/1.1 200 OK",
            b"\r\n",
            b"\n",
            b"\r",
            b"Host: a",
            b"Content-Length: 5",
            b"Transfer-Encoding: chunked",
            b":",
            b" ",
            b"\t",
            b"\0",
            b"\xff",
            b"Content-Length",
            b"5",
            b"\r\n\r\n",
            b"X: y",
        ];
        let mut seed = 99u32;
        let mut accepted = 0;
        for _ in 0..50_000 {
            let mut head = b"GET /a HTTP/1.1\r\nHost: a\r\n".to_vec();
            for _ in 0..seed % 6 {
                seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                head.extend_from_slice(words[(seed >> 9) as usize % words.len()]);
            }
            seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            head.extend_from_slice(b"\r\n\r\n");
            let _ = Response::parse(&head);
            let Ok(r) = Request::parse(&head) else {
                continue;
            };
            accepted += 1;
            // What a sloppier reader would find in the same bytes: one that ends
            // lines at any control character and ignores white space.
            let text = String::from_utf8_lossy(&head).to_ascii_lowercase();
            let found = |name: &str| {
                text.split(|c: char| c.is_control() && c != '\t')
                    .filter_map(|l| l.split_once(':'))
                    .filter(|(n, _)| n.trim() == name)
                    .count()
            };
            let (lengths, codings) = (found("content-length"), found("transfer-encoding"));
            match r.framing {
                Framing::None => assert_eq!((lengths, codings), (0, 0), "{text:?}"),
                Framing::Length(_) => assert_eq!((lengths, codings), (1, 0), "{text:?}"),
                Framing::Chunked => assert_eq!((lengths, codings), (0, 1), "{text:?}"),
                Framing::UntilClose => panic!("{text:?}"),
            }
        }
        assert!(accepted > 1000, "{accepted}");
    }

    #[test]
    fn responses_end_where_the_standard_says() {
        let framing = |head: &str, method| {
            Response::parse(format!("{head}\r\n\r\n").as_bytes())
                .unwrap()
                .framing(method)
        };
        use Framing::*;
        let ok = "HTTP/1.1 200 OK";
        assert_eq!(framing(ok, "GET"), Ok(UntilClose));
        let five = "HTTP/1.1 200 OK\r\nContent-Length: 5";
        assert_eq!(framing(five, "GET"), Ok(Length(5)));
        assert_eq!(framing(five, "HEAD"), Ok(None));
        assert_eq!(
            framing(&format!("{five}\r\nTransfer-Encoding: chunked"), "GET"),
            Ok(Chunked)
        );
        assert_eq!(
            framing(&format!("{five}\r\nContent-Length: 5"), "GET"),
            Ok(Length(5))
        );
        assert!(framing(&format!("{five}\r\nContent-Length: 6"), "GET").is_err());
        for none in [
            "204 No Content",
            "304 Not Modified",
            "101 Switching Protocols",
        ] {
            let head = format!("HTTP/1.1 {none}\r\nContent-Length: 5");
            assert_eq!(framing(&head, "GET"), Ok(None), "{none}");
        }
        assert!(
            Response::parse(b"HTTP/1.1 200\r\n\r\n").is_ok(),
            "no reason"
        );
        assert!(Response::parse(b"HTTP/2 200\r\n\r\n").is_err());
    }
}
