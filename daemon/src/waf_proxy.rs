//! The proxy half of `ufw-waf`: takes requests from the web server, has them
//! inspected, and passes them to the application.
//!
//! * One connection from the web server carries many requests. Towards the
//!   application every request gets a connection of its own, so there is no
//!   second request on it that the two of us could disagree about.
//! * The first part of a body ([`Config::inspect_bytes`], for forms and JSON
//!   [`Config::inspect_form_bytes`]) is read, unpacked and inspected before the
//!   application hears of the request. The rest is passed on as it arrives and never
//!   collected, and so is every response. The fields of an upload are inspected on
//!   the way, and an attack in one ends the connection to the application before the
//!   request is complete.
//! * Everything a client can hold open is limited in number or in time.

use std::io::{self, Read, Write};
use std::net::{IpAddr, Shutdown, SocketAddr, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use ufw_shared::policy_types::Cidr;

use crate::duplex::{self, is_timeout, Line, ReadHalf, WriteHalf};
use crate::http1::{self, BodyReader, Buffered, Framing, Header, Refusal, Request, Response};
use crate::tls::MaybeTls;
use crate::waf::{WafEngine, WafHit};
use crate::waf_limits::{self, Limits};
use crate::waf_text::{Packaging, Unseen};

/// An idle connection is closed only after the web server would have closed it,
/// so that it never sends a request into a connection that is just going away.
/// (Caddy gives up after 2 minutes.)
const IDLE: Duration = Duration::from_secs(180);
/// How long a client may pause in the middle of a body.
const BODY_PAUSE: Duration = Duration::from_secs(30);
/// How long the application may take to begin its answer.
const ANSWER: Duration = Duration::from_secs(300);
/// How long an open response or WebSocket may be silent.
const SILENCE: Duration = Duration::from_secs(3600);
/// How often a thread that waits for one side looks at the other.
const LOOK: Duration = Duration::from_secs(1);
const WRITE: Duration = Duration::from_secs(30);

pub struct Config {
    /// The application. `localhost` can be two addresses; the first that answers
    /// is used.
    pub backend: Vec<SocketAddr>,
    /// Refuse what the signatures match. Otherwise only report it.
    pub block: bool,
    /// What it starts with; see [`Proxy::trust`].
    pub trusted_proxies: Vec<Cidr>,
    pub exceptions: Vec<Exception>,
    pub inspect_bytes: usize,
    /// The same for forms and JSON, and for all the fields of an upload together.
    pub inspect_form_bytes: usize,
    /// Refuse a form or JSON that cannot be inspected completely.
    pub refuse_uninspected: bool,
    /// How much one visitor may ask for.
    pub limits: waf_limits::Settings,
    pub max_connections: usize,
    pub header_timeout: Duration,
    /// Whether clients reach us over TLS.
    pub tls: bool,
}

/// A path that some or all signatures do not apply to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Exception {
    path: String,
    /// Empty means all of them.
    signatures: Vec<String>,
}

impl Exception {
    /// `/path [signature …]`
    pub fn parse(s: &str) -> Result<Self, String> {
        let mut words = s.split_whitespace();
        let path = words.next().unwrap_or("");
        if !path.starts_with('/') || path == "/" || !is_plain(path.as_bytes()) {
            return Err(format!(
                "exception `{s}`: expected a path such as `/admin/templates`, optionally \
                 followed by signature names"
            ));
        }
        Ok(Exception {
            path: path.trim_end_matches('/').to_string(),
            signatures: words.map(str::to_string).collect(),
        })
    }

    fn covers(&self, target: &[u8]) -> bool {
        let path = target.split(|b| *b == b'?').next().unwrap_or_default();
        is_plain(path)
            && path
                .strip_prefix(self.path.as_bytes())
                .is_some_and(|rest| rest.is_empty() || rest[0] == b'/')
    }
}

/// Whether a path means the same to everyone. `/admin/..%2flogin` does not: it
/// would claim the exception for `/admin` here and be `/login` over there.
fn is_plain(path: &[u8]) -> bool {
    path.iter()
        .all(|b| b.is_ascii_alphanumeric() || b"/-_.~@:+,=".contains(b))
        && !path.windows(2).any(|w| w == b"//" || w == b"..")
        && !path.windows(3).any(|w| w == b"/./")
}

#[derive(Default)]
pub struct Counters {
    pub requests: AtomicU64,
    /// Requests that matched a signature, blocked or not.
    pub flagged: AtomicU64,
    pub blocked: AtomicU64,
    /// Forms and JSON that were too long or unreadable, refused or not.
    pub uninspected: AtomicU64,
    /// Requests over a limit of their visitor, refused or not.
    pub limited: AtomicU64,
    /// Visitors blocked for a while after repeated attacks, in reality or not.
    pub visitors_blocked: AtomicU64,
    /// Requests refused because they were not proper HTTP.
    pub refused: AtomicU64,
    /// When a request last came from another machine.
    pub last_visitor_at: AtomicU64,
}

pub struct Proxy {
    config: Config,
    trusted: RwLock<Arc<Vec<Cidr>>>,
    engine: WafEngine,
    pub counters: Counters,
    limits: Limits,
    /// Whether the log has said that visitors cannot be told apart.
    told_nameless: AtomicBool,
    open: AtomicUsize,
    log: Mutex<LogBudget>,
}

/// Who a request is from.
#[derive(Clone, Copy)]
struct Visitor {
    ip: IpAddr,
    /// Whether that is a visitor, and not merely the last proxy we know of.
    named: bool,
}

/// What becomes of the client's connection after a request.
enum Next {
    KeepOpen,
    Close,
}

type Client = Buffered<ReadHalf>;

impl Proxy {
    pub fn new(config: Config, engine: WafEngine) -> Self {
        Proxy {
            limits: Limits::new(config.limits.clone(), config.block),
            trusted: RwLock::new(Arc::new(config.trusted_proxies.clone())),
            told_nameless: AtomicBool::new(false),
            config,
            engine,
            counters: Counters::default(),
            open: AtomicUsize::new(0),
            log: Mutex::new(LogBudget::new()),
        }
    }

    /// Exchange the list of trusted proxies, without a restart and without touching
    /// a connection.
    pub fn trust(&self, proxies: Vec<Cidr>) {
        *self.trusted.write().unwrap_or_else(|e| e.into_inner()) = Arc::new(proxies);
    }

    fn trusted(&self) -> Arc<Vec<Cidr>> {
        let now = self.trusted.read();
        now.unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// Reserve room for one more connection.
    pub fn admit(&self) -> Option<Slot<'_>> {
        let slot = Slot(&self.open); // gives back what the next line takes
        (self.open.fetch_add(1, Ordering::SeqCst) < self.config.max_connections).then_some(slot)
    }

    /// Tell a client that there is no room. Must not take long.
    pub fn turn_away(&self, mut stream: TcpStream) {
        let _ = stream.set_write_timeout(Some(Duration::from_millis(100)));
        let _ = stream.write_all(&answer(503, "text/plain", "too many connections\n"));
        // See `drain`. Short, because nobody else is let in meanwhile.
        let _ = stream.shutdown(Shutdown::Write);
        let _ = stream.set_read_timeout(Some(Duration::from_millis(20)));
        let _ = stream.read(&mut [0u8; 4096]);
        self.say("ufw-waf: max_connections reached, turning clients away".into());
    }

    /// Everything one client says, until either side has had enough.
    pub fn serve(&self, stream: MaybeTls, _slot: &Slot) {
        let Ok((reader, mut writer, line)) = duplex::split(stream) else {
            return;
        };
        let Ok(peer) = line.peer() else { return };
        let peer = unmap(peer.ip());
        let mut client = Buffered::new(reader);
        let mut first = true;
        loop {
            let request = match self.next_request(&mut client, std::mem::take(&mut first)) {
                Ok(Some(r)) => r,
                Ok(None) => return,
                Err(refusal) => {
                    self.refuse(&mut writer, peer, refusal);
                    return linger(&mut client, &mut writer);
                }
            };
            match self.exchange(&mut client, &mut writer, &line, peer, &request) {
                Next::KeepOpen => {}
                Next::Close => return linger(&mut client, &mut writer),
            }
        }
    }

    /// The next request head. `None` if the client left or stayed silent.
    fn next_request(&self, client: &mut Client, first: bool) -> Result<Option<Request>, Refusal> {
        // The clock for the headers starts with their first byte. A client that
        // has never said anything gets no more time than that either.
        let mut started = first || !client.data().is_empty();
        let mut deadline = if started {
            self.header_deadline()
        } else {
            Instant::now() + IDLE
        };
        loop {
            if let Some(head) = client.take_head() {
                if head.len() > http1::MAX_HEAD {
                    return Err(TOO_LARGE);
                }
                return Request::parse(&head).map(Some);
            }
            if client.data().len() > http1::MAX_HEAD {
                return Err(TOO_LARGE);
            }
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                // Nothing said, nothing answered: the web server may just have
                // opened a connection in advance.
                return if client.data().is_empty() {
                    Ok(None)
                } else {
                    Err(TOO_SLOW)
                };
            }
            if client.inner.set_timeout(left).is_err() {
                return Ok(None);
            }
            match client.fill() {
                Ok(0) => return Ok(None),
                Ok(_) if !started => {
                    started = true;
                    deadline = self.header_deadline();
                }
                Ok(_) => {}
                Err(e) if is_timeout(&e) => {}
                Err(_) => return Ok(None),
            }
        }
    }

    fn header_deadline(&self) -> Instant {
        Instant::now() + self.config.header_timeout
    }

    /// One request and its answer.
    fn exchange(
        &self,
        client: &mut Client,
        writer: &mut WriteHalf,
        line: &Line,
        peer: IpAddr,
        request: &Request,
    ) -> Next {
        let visitor = self.visitor(peer, &request.headers);
        self.counters.requests.fetch_add(1, Ordering::Relaxed);
        if !visitor.ip.is_loopback() {
            self.counters
                .last_visitor_at
                .store(now_unix(), Ordering::Relaxed);
        }
        if let Some(answer) = self.over_limit(visitor, request) {
            let _ = writer.write_all(&answer);
            return Next::Close;
        }

        if http1::has_token(&request.headers, "expect", "100-continue")
            && writer.write_all(b"HTTP/1.1 100 Continue\r\n\r\n").is_err()
        {
            return Next::Close;
        }
        let mut body = BodyReader::new(request.framing);
        let packaging = Packaging::of(&request.headers);
        let limit = if packaging.is_form() {
            self.config.inspect_form_bytes
        } else {
            self.config.inspect_bytes
        };
        let start = match self.first_part(client, &mut body, limit) {
            Ok(b) => b,
            Err(refusal) => {
                self.refuse(writer, visitor.ip, refusal);
                return Next::Close;
            }
        };

        let skip = self.skipped(&request.target);
        let mut fields = packaging.fields(self.config.inspect_form_bytes);
        let (text, unseen) = match &mut fields {
            Some(f) => {
                let text = f.feed(&start, body.is_done());
                (text, f.is_too_long().then_some(Unseen::TooLong))
            }
            None => packaging.open(start.clone(), body.is_done(), limit),
        };
        let refusal = skip.as_ref().and_then(|skip| {
            let hit = self.engine.judge(request, &text, |s| skip.contains(&s));
            self.verdict(visitor, request, hit, unseen)
        });
        if let Some(answer) = refusal {
            let _ = writer.write_all(&answer);
            return Next::Close;
        }

        let complete = body.is_done();
        let framing = match request.framing {
            // A small chunked body is complete by now, so its length is known.
            Framing::Chunked if complete => Framing::Length(start.len() as u64),
            f => f,
        };
        let head = self.head_for_application(request, framing, peer, visitor.ip);
        let up = match self.connect() {
            Ok(up) => up,
            Err(e) => {
                self.say(format!("ufw-waf: the application: {e}"));
                let _ = writer.write_all(&answer(502, "text/plain", "the application is down\n"));
                return Next::Close;
            }
        };
        let chunked = framing == Framing::Chunked;
        let mut out = &up;
        // An error here can mean that the application has already said no. That
        // answer is waiting to be read, so carry on.
        let sent = out
            .write_all(&head)
            .and_then(|()| http1::write_piece(&mut out, &start, chunked));

        if complete {
            return self.relay(Some(client), writer, line, &up, request, &Upload::default());
        }
        if sent.is_err() {
            body = BodyReader::new(Framing::None);
        }
        let over = AtomicBool::new(false);
        let progress = Upload::default();
        progress.running.store(true, Ordering::SeqCst);
        let mut check = |piece: &[u8], end: bool| {
            let (fields, skip) = (fields.as_mut()?, skip.as_ref()?);
            let text = fields.feed(piece, end);
            let unseen = fields.is_too_long().then_some(Unseen::TooLong);
            let hit = if text.is_empty() {
                None
            } else {
                self.engine.judge_fields(&text, |s| skip.contains(&s))
            };
            self.verdict(visitor, request, hit, unseen)
        };
        std::thread::scope(|scope| {
            let upload = scope.spawn(|| {
                let whole = upload(client, body, &up, chunked, &over, |piece, end| {
                    let answer = check(piece, end)?;
                    let _ = progress.refused.set(answer);
                    Some(())
                });
                progress.running.store(false, Ordering::SeqCst);
                if !whole {
                    drain(client, &over);
                }
                whole
            });
            let next = self.relay(None, writer, line, &up, request, &progress);
            // The answer is complete. Normally so is the upload.
            let patience = Instant::now() + Duration::from_millis(500);
            while !upload.is_finished() && Instant::now() < patience {
                std::thread::sleep(Duration::from_millis(1));
            }
            let finished = upload.is_finished();
            over.store(true, Ordering::SeqCst);
            if !finished {
                writer.finish();
                let _ = up.shutdown(Shutdown::Both);
            }
            match upload.join() {
                Ok(true) if finished && sent.is_ok() => next,
                _ => Next::Close,
            }
        })
    }

    /// The part of the body that is inspected.
    fn first_part(
        &self,
        client: &mut Client,
        body: &mut BodyReader,
        limit: usize,
    ) -> Result<Vec<u8>, Refusal> {
        let mut start = Vec::new();
        let mut buf = [0u8; 16 * 1024];
        let deadline = Instant::now() + 2 * BODY_PAUSE;
        while !body.is_done() && start.len() < limit {
            let room = buf.len().min(limit - start.len());
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() || client.inner.set_timeout(left).is_err() {
                return Err(TOO_SLOW);
            }
            match body.read(client, &mut buf[..room]) {
                Ok(n) => start.extend_from_slice(&buf[..n]),
                Err(e) if is_timeout(&e) => {}
                Err(e) if e.kind() == io::ErrorKind::InvalidData => {
                    return Err(Refusal {
                        status: 400,
                        why: "the chunks of the body do not add up",
                    })
                }
                Err(_) => {
                    return Err(Refusal {
                        status: 400,
                        why: "the body ended early",
                    })
                }
            }
        }
        Ok(start)
    }

    /// The signatures that do not apply to an address. `None` if that is all.
    fn skipped(&self, target: &[u8]) -> Option<Vec<&str>> {
        let mut out = Vec::new();
        for e in self.config.exceptions.iter().filter(|e| e.covers(target)) {
            if e.signatures.is_empty() {
                return None;
            }
            out.extend(e.signatures.iter().map(String::as_str));
        }
        Some(out)
    }

    /// Count a request of this visitor. Returns the answer if it is one too many.
    fn over_limit(&self, visitor: Visitor, request: &Request) -> Option<Vec<u8>> {
        if !self.limits.is_on() {
            return None;
        }
        if !visitor.named {
            // It could be from anybody, and a limit for everybody together would be
            // a way to close the site.
            if !self.told_nameless.swap(true, Ordering::Relaxed) {
                self.say(format!(
                    "ufw-waf: a request through {} does not say which visitor it is from. The \
                     limits for visitors do not apply to such requests.",
                    visitor.ip
                ));
            }
            return None;
        }
        let over = self
            .limits
            .ask(visitor.ip, &request.method, &request.target)?;
        let block = self.config.block;
        if over.status == 429 {
            self.counters.limited.fetch_add(1, Ordering::Relaxed);
        }
        if over.is_news {
            let did = if block { "refused" } else { "would refuse" };
            self.report(did, visitor.ip, request, &over.why);
        }
        if !block {
            return None;
        }
        let text = format!("{{\"blocked\":true,\"reason\":\"{}\"}}", over.why);
        let wait = format!("Retry-After: {}\r\n", over.retry_after);
        Some(answer_with(over.status, "application/json", &wait, &text))
    }

    fn count_attack(&self, visitor: Visitor) {
        if !visitor.named {
            return;
        }
        if let Some(how) = self.limits.attacked(visitor.ip) {
            self.counters
                .visitors_blocked
                .fetch_add(1, Ordering::Relaxed);
            let did = if self.config.block {
                "blocked"
            } else {
                "would block"
            };
            self.say(format!("ufw-waf: {did} {} {how}", visitor.ip));
        }
    }

    /// Count and report what was found. Returns the answer if that is a refusal.
    fn verdict(
        &self,
        visitor: Visitor,
        request: &Request,
        hit: Option<WafHit>,
        unseen: Option<Unseen>,
    ) -> Option<Vec<u8>> {
        let block = self.config.block;
        if let Some(hit) = hit {
            self.counters.flagged.fetch_add(1, Ordering::Relaxed);
            let did = if block { "blocked" } else { "would block" };
            let what = format!(
                "{} ({}) in the {}",
                hit.signature,
                hit.severity.as_str(),
                hit.place
            );
            self.report(did, visitor.ip, request, &what);
            self.count_attack(visitor);
            if !block {
                return None;
            }
            self.counters.blocked.fetch_add(1, Ordering::Relaxed);
            let text = format!(
                "{{\"blocked\":true,\"signature\":\"{}\",\"severity\":\"{}\"}}",
                hit.signature,
                hit.severity.as_str()
            );
            return Some(answer(403, "application/json", &text));
        }
        let unseen = unseen?;
        self.counters.uninspected.fetch_add(1, Ordering::Relaxed);
        let (status, why) = match unseen {
            Unseen::TooLong => {
                let kb = self.config.inspect_form_bytes / 1024;
                (413, format!("it is longer than {kb} KB"))
            }
            Unseen::Unreadable(why) => (415, why.to_string()),
        };
        let refuse = self.config.refuse_uninspected;
        let did = match (refuse, block) {
            (true, true) => "refused",
            (true, false) => "would refuse",
            _ => "passed without being inspected completely",
        };
        self.report(did, visitor.ip, request, &why);
        if !(refuse && block) {
            return None;
        }
        self.counters.blocked.fetch_add(1, Ordering::Relaxed);
        let text = format!("{{\"blocked\":true,\"reason\":\"{why}\"}}");
        Some(answer(status, "application/json", &text))
    }

    /// Which machine a request came from. Every proxy we trust is asked for the
    /// address *it* saw, starting with the nearest; the first answer that is not
    /// a trusted proxy itself is the visitor. What stands before that in the
    /// list was written by the visitor and proves nothing.
    fn visitor(&self, peer: IpAddr, headers: &[Header]) -> Visitor {
        let proxies = self.trusted();
        let trusted = |ip: &IpAddr| proxies.iter().any(|c| c.contains(*ip));
        // A request from this machine names nobody, even if nothing is trusted.
        let known = |ip: IpAddr| Visitor {
            ip,
            named: !ip.is_loopback(),
        };
        let nameless = |ip: IpAddr| Visitor { ip, named: false };
        if !trusted(&peer) {
            return known(peer);
        }
        let list: Vec<&[u8]> = http1::values(headers, "x-forwarded-for")
            .flat_map(|v| v.split(|b| *b == b','))
            .collect();
        let mut nearest = peer;
        for hop in list.iter().rev() {
            let Some(ip) = address(hop) else {
                return nameless(nearest);
            };
            nearest = ip;
            if !trusted(&ip) {
                return known(ip);
            }
        }
        // Only trusted proxies all the way. Cloudflare, being the outermost,
        // names the visitor in a header of its own.
        let mut named = http1::values(headers, "cf-connecting-ip");
        match (named.next().and_then(address), named.next()) {
            (Some(ip), None) => known(ip),
            _ => nameless(nearest),
        }
    }

    fn head_for_application(
        &self,
        request: &Request,
        framing: Framing,
        peer: IpAddr,
        visitor: IpAddr,
    ) -> Vec<u8> {
        let trusted = self.trusted().iter().any(|c| c.contains(peer));
        let mut out = Vec::with_capacity(1024);
        out.extend_from_slice(request.method.as_bytes());
        out.push(b' ');
        out.extend_from_slice(&request.target);
        out.extend_from_slice(b" HTTP/1.1\r\n");
        let mut add = |name: &str, value: &[u8]| {
            out.extend_from_slice(name.as_bytes());
            out.extend_from_slice(b": ");
            out.extend_from_slice(value);
            out.extend_from_slice(b"\r\n");
        };
        let mut seen_by = Vec::new();
        for (name, value) in &request.headers {
            // Some applications read `X_Forwarded_For` as `X-Forwarded-For`.
            let known_as = name.to_ascii_lowercase().replace('_', "-");
            if is_hop_by_hop(&known_as, &request.headers) || known_as == "expect" {
                continue;
            }
            if known_as == "content-length" {
                continue; // written below, from what was understood
            }
            let about_origin = known_as.starts_with("x-forwarded-")
                || matches!(
                    known_as.as_str(),
                    "forwarded" | "x-real-ip" | "true-client-ip" | "cf-connecting-ip"
                );
            if about_origin {
                if !trusted || name.contains('_') {
                    continue;
                }
                if known_as == "x-forwarded-for" {
                    seen_by.push(value.clone());
                    continue;
                }
                if known_as == "cf-connecting-ip" && address(value) != Some(visitor) {
                    continue; // somebody went around Cloudflare
                }
            }
            add(name, value);
        }
        seen_by.push(peer.to_string().into_bytes());
        add("X-Forwarded-For", &seen_by.join(&b", "[..]));
        if !trusted {
            let scheme: &[u8] = if self.config.tls { b"https" } else { b"http" };
            add("X-Forwarded-Proto", scheme);
        }
        if request.minor == 0 && http1::values(&request.headers, "host").next().is_none() {
            add("Host", self.config.backend[0].to_string().as_bytes());
        }
        match framing {
            Framing::Length(n) => add("Content-Length", n.to_string().as_bytes()),
            Framing::Chunked => add("Transfer-Encoding", b"chunked"),
            _ => {}
        }
        if request.wants_websocket() {
            add("Connection", b"Upgrade");
            add("Upgrade", b"websocket");
        } else {
            add("Connection", b"close");
        }
        out.extend_from_slice(b"\r\n");
        out
    }

    fn connect(&self) -> io::Result<TcpStream> {
        let mut up = Err(io::ErrorKind::NotFound.into());
        for a in &self.config.backend {
            up = TcpStream::connect_timeout(a, Duration::from_secs(5));
            if up.is_ok() {
                break;
            }
        }
        let up = up?;
        up.set_nodelay(true)?;
        up.set_write_timeout(Some(WRITE))?;
        up.set_read_timeout(Some(LOOK))?;
        Ok(up)
    }

    /// Pass the application's answer on. `client` is there if nobody else is
    /// reading from it.
    fn relay(
        &self,
        mut client: Option<&mut Client>,
        writer: &mut WriteHalf,
        line: &Line,
        up: &TcpStream,
        request: &Request,
        upload: &Upload,
    ) -> Next {
        let mut from = Buffered::new(up);
        let response = loop {
            let head = match wait_for_head(&mut from, client.as_deref(), &upload.running) {
                Ok(head) => head,
                Err(_) if upload.refused.get().is_some() => {
                    let _ = writer.write_all(upload.refused.get().map_or(&[], |a| a));
                    return Next::Close;
                }
                Err(e) => {
                    if e.kind() != io::ErrorKind::ConnectionAborted {
                        let (status, text) = if is_timeout(&e) {
                            (504, "the application did not answer\n")
                        } else {
                            (502, "the application did not answer properly\n")
                        };
                        self.say(format!("ufw-waf: {}", text.trim_end()));
                        let _ = writer.write_all(&answer(status, "text/plain", text));
                    }
                    return Next::Close;
                }
            };
            match Response::parse(&head) {
                Ok(r) if r.status == 101 && request.wants_websocket() => {
                    let head = head_for_client(&r, Framing::None, request, true);
                    if writer.write_all(&head).is_ok() {
                        if let Some(client) = client {
                            tunnel(client, writer, line, &mut from);
                        }
                    }
                    return Next::Close;
                }
                Ok(r) if (102..200).contains(&r.status) => {
                    let head = head_for_client(&r, Framing::None, request, true);
                    if request.minor == 1 && writer.write_all(&head).is_err() {
                        return Next::Close;
                    }
                }
                Ok(r) if r.status == 100 => {}
                Ok(r) if r.status != 101 => break r,
                other => {
                    let why = other.err().unwrap_or("an upgrade nobody asked for");
                    self.say(format!("ufw-waf: the application sent {why}"));
                    let _ = writer.write_all(&answer(502, "text/plain", "invalid response\n"));
                    return Next::Close;
                }
            }
        };
        let framing = match response.framing(&request.method) {
            Ok(f) => f,
            Err(why) => {
                self.say(format!("ufw-waf: the application sent {why}"));
                let _ = writer.write_all(&answer(502, "text/plain", "invalid response\n"));
                return Next::Close;
            }
        };
        let endless = request.minor == 0 && !matches!(framing, Framing::None | Framing::Length(_));
        let keep = request.keep_alive() && !endless;
        let mut head = head_for_client(&response, framing, request, keep);
        let chunked = !endless && matches!(framing, Framing::Chunked | Framing::UntilClose);
        let mut body = BodyReader::new(framing);
        let mut buf = vec![0u8; 32 * 1024];
        loop {
            // The first piece travels with the head if it is already here.
            let alone = from.data().is_empty() || body.is_done();
            if alone && writer.write_all(&std::mem::take(&mut head)).is_err() {
                return Next::Close;
            }
            let quiet_since = Instant::now();
            let n = loop {
                match body.read(&mut from, &mut buf) {
                    Ok(n) => break n,
                    Err(e) if is_timeout(&e) => {
                        let gone = client.as_deref_mut().is_some_and(|c| c.inner.is_gone());
                        if gone
                            || quiet_since.elapsed() > SILENCE
                            || writer.write_all(&std::mem::take(&mut head)).is_err()
                        {
                            return Next::Close;
                        }
                    }
                    // Cut the client off too, or it takes this for the whole.
                    Err(_) => {
                        line.cut();
                        return Next::Close;
                    }
                }
            };
            if n == 0 {
                break;
            }
            let mut piece = std::mem::take(&mut head);
            if http1::write_piece(&mut piece, &buf[..n], chunked).is_err()
                || writer.write_all(&piece).is_err()
            {
                return Next::Close;
            }
        }
        head.extend_from_slice(if chunked { b"0\r\n\r\n" } else { b"" });
        if writer.write_all(&head).is_err() || !keep {
            return Next::Close;
        }
        Next::KeepOpen
    }

    fn refuse(&self, writer: &mut WriteHalf, visitor: IpAddr, r: Refusal) {
        self.counters.refused.fetch_add(1, Ordering::Relaxed);
        self.say(format!(
            "ufw-waf: refused {} from {visitor}: {}",
            r.status, r.why
        ));
        let _ = writer.write_all(&answer(r.status, "text/plain", &format!("{}\n", r.why)));
    }

    fn report(&self, did: &str, visitor: IpAddr, request: &Request, what: &str) {
        // The path only: what follows it can be a password. Escaped, because a
        // visitor chose it and must not be able to write lines of their own.
        let path = request.target.split(|b| *b == b'?').next().unwrap_or(b"");
        let path = path[..path.len().min(200)].escape_ascii();
        self.say(format!(
            "ufw-waf: {did} {visitor} {} {path}: {what}",
            request.method
        ));
    }

    fn say(&self, text: String) {
        let mut log = self.log.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(left_out) = log.take(Instant::now()) {
            if left_out > 0 {
                eprintln!("ufw-waf: {left_out} lines were left out");
            }
            eprintln!("{text}");
        }
    }
}

const TOO_LARGE: Refusal = Refusal {
    status: 431,
    why: "the headers are too large",
};
const TOO_SLOW: Refusal = Refusal {
    status: 408,
    why: "the request took too long",
};

/// How an upload is doing that is passed on while the application may already be
/// answering.
#[derive(Default)]
struct Upload {
    running: AtomicBool,
    /// What to tell the client instead, because of something in a later part.
    refused: OnceLock<Vec<u8>>,
}

/// Room for one connection, given back when it ends, however it ends.
pub struct Slot<'a>(&'a AtomicUsize);

impl Drop for Slot<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

/// 100 lines at once, then 2 a second. The counters count everything.
struct LogBudget {
    tokens: f64,
    since: Instant,
    left_out: u64,
}

impl LogBudget {
    fn new() -> Self {
        LogBudget {
            tokens: 100.0,
            since: Instant::now(),
            left_out: 0,
        }
    }

    /// `Some(lines left out before this one)` if a line may be written.
    fn take(&mut self, now: Instant) -> Option<u64> {
        let earned = now.saturating_duration_since(self.since).as_secs_f64() * 2.0;
        self.tokens = (self.tokens + earned).min(100.0);
        self.since = now;
        if self.tokens < 1.0 {
            self.left_out += 1;
            return None;
        }
        self.tokens -= 1.0;
        Some(std::mem::take(&mut self.left_out))
    }
}

/// Pass the rest of an upload on. True if it was complete. `check` sees every piece
/// before the application does, and ends it by returning something.
fn upload(
    client: &mut Client,
    mut body: BodyReader,
    mut up: &TcpStream,
    chunked: bool,
    over: &AtomicBool,
    mut check: impl FnMut(&[u8], bool) -> Option<()>,
) -> bool {
    let mut buf = vec![0u8; 64 * 1024];
    let mut heard = Instant::now();
    loop {
        let _ = client.inner.set_timeout(LOOK);
        match body.read(client, &mut buf) {
            Ok(0) => {
                // Only now a chunked body says that it is complete.
                if chunked && check(&[], true).is_some() {
                    break;
                }
                return !chunked || up.write_all(b"0\r\n\r\n").is_ok();
            }
            Ok(n) => {
                heard = Instant::now();
                if check(&buf[..n], body.is_done()).is_some() {
                    break;
                }
                // It does not want the rest. Its answer says why.
                if http1::write_piece(&mut up, &buf[..n], chunked).is_err() {
                    return false;
                }
            }
            Err(e) if is_timeout(&e) && !over.load(Ordering::SeqCst) => {
                if heard.elapsed() > BODY_PAUSE {
                    break;
                }
            }
            Err(_) => break,
        }
    }
    // The upload broke off. The application must not take it for complete.
    let _ = up.shutdown(Shutdown::Both);
    false
}

/// Let a client finish a sentence nobody listens to any more. Closing a
/// connection with unread data makes the kernel discard the answer that the
/// client has not read yet.
fn drain(client: &mut Client, over: &AtomicBool) {
    let mut buf = vec![0u8; 64 * 1024];
    let end = Instant::now() + 2 * BODY_PAUSE;
    let mut grace = None;
    while Instant::now() < end {
        if over.load(Ordering::SeqCst) {
            let until = *grace.get_or_insert_with(|| Instant::now() + 2 * LOOK);
            if Instant::now() > until {
                return;
            }
        }
        let _ = client.inner.set_timeout(LOOK);
        match client.read_any(&mut buf) {
            Ok(0) => return,
            Err(e) if !is_timeout(&e) => return,
            _ => {}
        }
    }
}

fn linger(client: &mut Client, writer: &mut WriteHalf) {
    writer.finish();
    drain(client, &AtomicBool::new(true));
}

/// Everything in both directions, unread, until one side is finished.
fn tunnel(
    client: &mut Client,
    writer: &mut WriteHalf,
    line: &Line,
    from: &mut Buffered<&TcpStream>,
) {
    let up = from.inner;
    let start = Instant::now();
    let last = AtomicU64::new(0);
    let quiet = || start.elapsed().as_secs() - last.load(Ordering::Relaxed) > SILENCE.as_secs();
    let touch = || last.store(start.elapsed().as_secs(), Ordering::Relaxed);
    std::thread::scope(|scope| {
        scope.spawn(|| {
            let mut buf = vec![0u8; 32 * 1024];
            let mut to = up;
            loop {
                let _ = client.inner.set_timeout(LOOK);
                match client.read_any(&mut buf) {
                    Ok(0) => break,
                    Ok(n) if to.write_all(&buf[..n]).is_ok() => touch(),
                    Err(e) if is_timeout(&e) && !quiet() => {}
                    _ => {
                        let _ = up.shutdown(Shutdown::Both);
                        return;
                    }
                }
            }
            let _ = up.shutdown(Shutdown::Write);
        });
        let mut buf = vec![0u8; 32 * 1024];
        loop {
            match from.read_any(&mut buf) {
                Ok(0) => break,
                Ok(n) if writer.write_all(&buf[..n]).is_ok() => touch(),
                Err(e) if is_timeout(&e) && !quiet() => {}
                _ => break,
            }
        }
        writer.finish();
        let _ = up.shutdown(Shutdown::Both);
        line.cut();
    });
}

/// Read the head of the application's answer. `ConnectionAborted` means that the
/// client has gone.
fn wait_for_head(
    from: &mut Buffered<&TcpStream>,
    client: Option<&Client>,
    uploading: &AtomicBool,
) -> io::Result<Vec<u8>> {
    let mut end = Instant::now() + ANSWER;
    loop {
        if let Some(head) = from.take_head() {
            return Ok(head);
        }
        if from.data().len() > 2 * http1::MAX_HEAD {
            return Err(io::ErrorKind::InvalidData.into());
        }
        match from.fill() {
            Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
            Ok(_) => {}
            Err(e) if is_timeout(&e) => {
                if client.is_some_and(|c| c.inner.is_gone()) {
                    return Err(io::ErrorKind::ConnectionAborted.into());
                }
                if uploading.load(Ordering::SeqCst) {
                    end = Instant::now() + ANSWER; // it has not been asked yet
                }
                if Instant::now() > end {
                    return Err(io::ErrorKind::TimedOut.into());
                }
            }
            Err(e) => return Err(e),
        }
    }
}

/// Headers that are about one connection and not about the message.
fn is_hop_by_hop(name: &str, headers: &[Header]) -> bool {
    match name {
        "connection" | "keep-alive" | "proxy-connection" | "te" | "trailer"
        | "transfer-encoding" | "upgrade" => true,
        // A client could use `Connection:` to have these removed on the way.
        "host" | "content-length" | "x-forwarded-for" | "cf-connecting-ip" => false,
        _ => http1::has_token(headers, "connection", name),
    }
}

fn head_for_client(r: &Response, framing: Framing, request: &Request, keep: bool) -> Vec<u8> {
    let mut out = format!("HTTP/1.1 {} ", r.status).into_bytes();
    out.extend_from_slice(&r.reason);
    out.extend_from_slice(b"\r\n");
    let mut lengths = 0;
    for (name, value) in &r.headers {
        let known_as = name.to_ascii_lowercase();
        if known_as == "content-length" {
            lengths += 1;
            if lengths > 1 || matches!(framing, Framing::Chunked) {
                continue;
            }
        } else if is_hop_by_hop(&known_as, &r.headers) {
            continue;
        }
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(b": ");
        out.extend_from_slice(value);
        out.extend_from_slice(b"\r\n");
    }
    if r.status == 101 {
        out.extend_from_slice(b"Connection: Upgrade\r\nUpgrade: websocket\r\n");
    } else if r.status >= 200 {
        if request.minor == 1 && matches!(framing, Framing::Chunked | Framing::UntilClose) {
            out.extend_from_slice(b"Transfer-Encoding: chunked\r\n");
        }
        if !keep {
            out.extend_from_slice(b"Connection: close\r\n");
        } else if request.minor == 0 {
            out.extend_from_slice(b"Connection: keep-alive\r\n");
        }
    }
    out.extend_from_slice(b"\r\n");
    out
}

/// An answer of our own. The connection ends after it.
fn answer(status: u16, kind: &str, text: &str) -> Vec<u8> {
    answer_with(status, kind, "", text)
}

/// `headers` are whole lines.
fn answer_with(status: u16, kind: &str, headers: &str, text: &str) -> Vec<u8> {
    let reason = match status {
        400 => "Bad Request",
        403 => "Forbidden",
        405 => "Method Not Allowed",
        408 => "Request Timeout",
        413 => "Content Too Large",
        415 => "Unsupported Media Type",
        429 => "Too Many Requests",
        431 => "Request Header Fields Too Large",
        501 => "Not Implemented",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        505 => "HTTP Version Not Supported",
        _ => "",
    };
    format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: {kind}\r\nContent-Length: {}\r\n\
         {headers}Connection: close\r\n\r\n{text}",
        text.len()
    )
    .into_bytes()
}

/// `1.2.3.4`, `1.2.3.4:567`, `2001:db8::1`, `[2001:db8::1]:567`
fn address(v: &[u8]) -> Option<IpAddr> {
    let s = std::str::from_utf8(v).ok()?.trim();
    s.parse::<IpAddr>()
        .or_else(|_| s.parse::<SocketAddr>().map(|a| a.ip()))
        .or_else(|_| s.trim_matches(['[', ']']).parse())
        .ok()
        .map(unmap)
}

fn unmap(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
        v4 => v4,
    }
}

pub fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}
