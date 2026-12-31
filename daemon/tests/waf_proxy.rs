//! `ufw-waf` as the thing between a web server and an application.
//!
//! Every test starts the real program, a small application behind it and a
//! client in front, all on loopback ports of their own.

use std::io::{ErrorKind, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::time::{Duration, Instant};

const SEC: Duration = Duration::from_secs(1);

// --- the pieces ------------------------------------------------------------

struct Waf {
    child: Child,
    addr: SocketAddr,
    dir: std::path::PathBuf,
}

impl Drop for Waf {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

impl Waf {
    /// Start it in front of `backend`; `config` is added to its configuration.
    fn start(backend: SocketAddr, config: &str) -> Waf {
        static N: AtomicUsize = AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!(
            "ufw-waf-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        // A port that was free a moment ago.
        let addr = TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap();
        let file = dir.join("waf.toml");
        std::fs::write(
            &file,
            format!(
                "status_file = \"{}\"\n{config}\n",
                dir.join("status.json").display()
            ),
        )
        .unwrap();
        let root = concat!(env!("CARGO_MANIFEST_DIR"), "/..");
        let child = Command::new(env!("CARGO_BIN_EXE_ufw-waf"))
            .args(["--config", file.to_str().unwrap()])
            .args(["--listen", &addr.to_string()])
            .args(["--backend", &backend.to_string()])
            .args(["--sig-dir", &format!("{root}/sig-rules")])
            .stderr(std::fs::File::create(dir.join("log")).unwrap())
            .stdout(Stdio::null())
            .spawn()
            .unwrap();
        let waf = Waf { child, addr, dir };
        let end = Instant::now() + 10 * SEC;
        while !waf.log().contains(" → ") {
            assert!(Instant::now() < end, "it did not start:\n{}", waf.log());
            std::thread::sleep(Duration::from_millis(20));
        }
        waf
    }
    fn log(&self) -> String {
        std::fs::read_to_string(self.dir.join("log")).unwrap_or_default()
    }
    /// The status file once `ready` accepts it.
    fn status(&self, ready: impl Fn(&str) -> bool) -> String {
        let end = Instant::now() + 8 * SEC;
        loop {
            let s = std::fs::read_to_string(self.dir.join("status.json")).unwrap_or_default();
            if ready(&s) || Instant::now() > end {
                return s;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }
    fn client(&self) -> Client {
        Client::to(self.addr)
    }
    /// Send `raw` on a connection of its own and return the answer.
    fn once(&self, raw: &str) -> Reply {
        let mut c = self.client();
        c.send(raw.as_bytes());
        c.reply()
    }
}

struct Reply {
    status: u16,
    head: String,
    body: Vec<u8>,
}

impl Reply {
    fn header(&self, name: &str) -> Option<&str> {
        self.head.lines().skip(1).find_map(|l| {
            let (k, v) = l.split_once(':')?;
            k.eq_ignore_ascii_case(name).then_some(v.trim())
        })
    }
    fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }
}

/// A deliberately plain HTTP client that sees exactly what is on the wire.
struct Client {
    s: TcpStream,
    buf: Vec<u8>,
}

impl Client {
    fn to(addr: SocketAddr) -> Client {
        let s = TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(5 * SEC)).unwrap();
        s.set_nodelay(true).unwrap();
        Client { s, buf: Vec::new() }
    }
    fn send(&mut self, b: &[u8]) {
        self.s.write_all(b).unwrap();
    }
    /// More bytes, or false when the other side closed.
    fn more(&mut self) -> bool {
        let mut b = [0u8; 65536];
        let n = match self.s.read(&mut b) {
            Ok(n) => n,
            Err(e) if e.kind() == ErrorKind::ConnectionReset => 0,
            Err(e) => panic!(
                "no answer: {e}; so far {:?}",
                String::from_utf8_lossy(&self.buf)
            ),
        };
        self.buf.extend_from_slice(&b[..n]);
        n > 0
    }
    /// Everything up to and including `end`.
    fn until(&mut self, end: &[u8]) -> Vec<u8> {
        loop {
            if let Some(i) = self.buf.windows(end.len()).position(|w| w == end) {
                return self.buf.drain(..i + end.len()).collect();
            }
            assert!(
                self.more(),
                "closed early: {:?}",
                String::from_utf8_lossy(&self.buf)
            );
        }
    }
    fn exactly(&mut self, n: usize) -> Vec<u8> {
        while self.buf.len() < n {
            assert!(self.more(), "closed after {} of {n} bytes", self.buf.len());
        }
        self.buf.drain(..n).collect()
    }
    fn chunk(&mut self) -> Vec<u8> {
        let line = String::from_utf8(self.until(b"\r\n")).unwrap();
        let n = usize::from_str_radix(line.trim(), 16).unwrap();
        let data = self.exactly(n);
        assert_eq!(self.exactly(2), b"\r\n");
        data
    }
    fn head(&mut self) -> Reply {
        let head = String::from_utf8(self.until(b"\r\n\r\n")).unwrap();
        let status = head.split(' ').nth(1).unwrap().parse().unwrap();
        Reply {
            status,
            head,
            body: Vec::new(),
        }
    }
    fn reply(&mut self) -> Reply {
        let mut r = self.head();
        if let Some(n) = r.header("content-length") {
            let n = n.parse().unwrap();
            r.body = self.exactly(n);
        } else if r.header("transfer-encoding").is_some() {
            loop {
                let c = self.chunk();
                if c.is_empty() {
                    break;
                }
                r.body.extend(c);
            }
        }
        r
    }
    fn is_closed(&mut self) -> bool {
        !self.more()
    }
}

/// An application: `serve` gets every connection.
fn app(serve: impl Fn(Client) + Send + Sync + 'static) -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    let serve = Arc::new(serve);
    std::thread::spawn(move || {
        for s in l.incoming().flatten() {
            let serve = Arc::clone(&serve);
            s.set_nodelay(true).unwrap();
            s.set_read_timeout(Some(20 * SEC)).unwrap();
            std::thread::spawn(move || serve(Client { s, buf: Vec::new() }));
        }
    });
    addr
}

fn ok(body: &str) -> Vec<u8> {
    format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

/// Like Node: keeps connections open, and answers every request with the head
/// it received. Also says how often it was asked.
fn echo() -> (SocketAddr, Arc<Mutex<Vec<String>>>) {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = Arc::clone(&seen);
    let addr = app(move |mut c| loop {
        while !c.buf.windows(4).any(|w| w == b"\r\n\r\n") {
            if !matches!(try_more(&mut c), Some(true)) {
                return;
            }
        }
        let r = String::from_utf8_lossy(&c.until(b"\r\n\r\n")).into_owned();
        let len = r
            .to_ascii_lowercase()
            .split("content-length:")
            .nth(1)
            .and_then(|v| v.lines().next()?.trim().parse().ok())
            .unwrap_or(0);
        c.exactly(len);
        log.lock().unwrap().push(r.clone());
        if c.s.write_all(&ok(&r)).is_err() {
            return;
        }
    });
    (addr, seen)
}

fn try_more(c: &mut Client) -> Option<bool> {
    let mut b = [0u8; 65536];
    let n = c.s.read(&mut b).ok()?;
    c.buf.extend_from_slice(&b[..n]);
    Some(n > 0)
}

fn get(target: &str) -> String {
    format!("GET {target} HTTP/1.1\r\nHost: shop.example\r\n\r\n")
}

fn post(target: &str, kind: &str, body: &str) -> String {
    format!(
        "POST {target} HTTP/1.1\r\nHost: shop.example\r\nContent-Type: {kind}\r\n\
         Content-Length: {}\r\n\r\n{body}",
        body.len()
    )
}

// --- being a good proxy ----------------------------------------------------

#[test]
fn a_kept_open_connection_costs_almost_nothing() {
    let (backend, _) = echo();
    let waf = Waf::start(backend, "");
    let time = |addr| {
        let mut c = Client::to(addr);
        (0..60)
            .map(|_| {
                let t = Instant::now();
                c.send(get("/page").as_bytes());
                assert_eq!(c.reply().status, 200);
                t.elapsed()
            })
            .max()
            .unwrap()
    };
    // The slowest request counts. Three rounds, because this machine is running
    // other tests at the same time.
    let mut rounds = (0..3).map(|_| {
        let (direct, through) = (time(backend), time(waf.addr));
        println!("slowest of 60: direct {direct:?}, through the WAF {through:?}");
        through.saturating_sub(direct)
    });
    assert!(
        rounds.any(|added| added < Duration::from_millis(20)),
        "it adds more than 20 ms"
    );
}

/// Counts body bytes and adds them up, so nothing can be lost or reordered.
fn counter() -> SocketAddr {
    app(|mut c| {
        let head = c.head_of_request();
        let (mut n, mut sum) = (0u64, 0u64);
        let mut add = |b: &[u8]| {
            for x in b {
                n += 1;
                sum = sum.wrapping_mul(31).wrapping_add(u64::from(*x));
            }
        };
        if head.contains("chunked") {
            loop {
                let b = c.chunk();
                if b.is_empty() {
                    break;
                }
                add(&b);
            }
        } else {
            let mut left = length_of(&head);
            while left > 0 {
                if c.buf.is_empty() {
                    assert!(c.more());
                }
                let take = left.min(c.buf.len());
                add(&c.buf[..take]);
                c.buf.drain(..take);
                left -= take;
            }
        }
        c.send(&ok(&format!("{n} {sum}")));
    })
}

impl Client {
    fn head_of_request(&mut self) -> String {
        String::from_utf8_lossy(&self.until(b"\r\n\r\n")).into_owned()
    }
}

fn length_of(head: &str) -> usize {
    head.to_ascii_lowercase()
        .split("content-length:")
        .nth(1)
        .and_then(|v| v.lines().next()?.trim().parse().ok())
        .unwrap_or(0)
}

#[test]
fn a_50_megabyte_upload_arrives_whole() {
    let waf = Waf::start(counter(), "mode = \"block\"");
    let piece: Vec<u8> = (0..1u32 << 20).map(|i| (i * 7 + (i >> 9)) as u8).collect();
    let mut want = (0u64, 0u64);
    for _ in 0..50 {
        for x in &piece {
            want = (
                want.0 + 1,
                want.1.wrapping_mul(31).wrapping_add(u64::from(*x)),
            );
        }
    }
    std::thread::scope(|s| {
        for chunked in [false, true] {
            let (waf, piece) = (&waf, &piece);
            s.spawn(move || {
                let mut c = waf.client();
                c.s.set_read_timeout(Some(30 * SEC)).unwrap();
                let framing = if chunked {
                    "Transfer-Encoding: chunked".to_string()
                } else {
                    format!("Content-Length: {}", piece.len() * 50)
                };
                c.send(
                    format!(
                        "POST /upload HTTP/1.1\r\nHost: shop.example\r\n\
                         Content-Type: application/octet-stream\r\n{framing}\r\n\r\n"
                    )
                    .as_bytes(),
                );
                for _ in 0..50 {
                    if chunked {
                        c.send(format!("{:x}\r\n", piece.len()).as_bytes());
                    }
                    c.send(piece);
                    if chunked {
                        c.send(b"\r\n");
                    }
                }
                if chunked {
                    c.send(b"0\r\n\r\n");
                }
                let r = c.reply();
                assert_eq!(
                    (r.status, r.text()),
                    (200, format!("{} {}", want.0, want.1))
                );
            });
        }
    });
}

#[test]
fn a_chunked_body_may_arrive_after_the_headers() {
    let waf = Waf::start(counter(), "");
    let mut c = waf.client();
    c.send(b"POST /x HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n");
    for part in [
        "5\r\nhel",
        "lo\r",
        "\n6;note=1\r\n world\r\n0\r\n",
        "X-Sum: 1\r\n\r\n",
    ] {
        std::thread::sleep(Duration::from_millis(60));
        c.send(part.as_bytes());
    }
    let sum = b"hello world"
        .iter()
        .fold(0u64, |s, x| s.wrapping_mul(31).wrapping_add(u64::from(*x)));
    assert_eq!(c.reply().text(), format!("11 {sum}"));
}

#[test]
fn a_client_that_waits_for_permission_to_send_gets_it() {
    let waf = Waf::start(counter(), "");
    let mut c = waf.client();
    c.send(b"POST /x HTTP/1.1\r\nHost: a\r\nExpect: 100-continue\r\nContent-Length: 2\r\n\r\n");
    assert_eq!(c.head().status, 100);
    c.send(b"hi");
    assert!(c.reply().text().starts_with("2 "));
}

#[test]
fn server_sent_events_arrive_one_by_one() {
    // The application sends the second event only after the client has confirmed
    // the first, so anything that collects the response first never finishes.
    let (confirm, confirmed) = mpsc::channel::<()>();
    let confirmed = Mutex::new(confirmed);
    let backend = app(move |mut c| {
        c.head_of_request();
        c.send(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n");
        for i in 0..5 {
            let e = format!("data: {i}\n\n");
            c.send(format!("{:x}\r\n{e}\r\n", e.len()).as_bytes());
            if confirmed.lock().unwrap().recv_timeout(5 * SEC).is_err() {
                return;
            }
        }
        c.send(b"0\r\n\r\n");
    });
    let waf = Waf::start(backend, "");
    let mut c = waf.client();
    c.send(get("/events").as_bytes());
    let r = c.head();
    assert_eq!(r.header("content-type"), Some("text/event-stream"));
    for i in 0..5 {
        let t = Instant::now();
        assert_eq!(c.chunk(), format!("data: {i}\n\n").as_bytes());
        assert!(
            t.elapsed() < Duration::from_millis(200),
            "{:?}",
            t.elapsed()
        );
        confirm.send(()).unwrap();
    }
    assert!(c.chunk().is_empty());
}

#[test]
fn a_websocket_passes_in_both_directions() {
    let backend = app(|mut c| {
        let head = c.head_of_request().to_ascii_lowercase();
        assert!(head.contains("upgrade: websocket"), "{head}");
        assert!(head.contains("connection: upgrade"), "{head}");
        assert!(head.contains("sec-websocket-key: abc"), "{head}");
        // The server speaks first, in the same packet as its answer.
        c.send(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\nhello");
        loop {
            if c.buf.is_empty() && !matches!(try_more(&mut c), Some(true)) {
                return;
            }
            let b = std::mem::take(&mut c.buf);
            c.send(&b);
        }
    });
    let waf = Waf::start(backend, "");
    let mut c = waf.client();
    // And the client sends its first frame without waiting for the answer.
    c.send(b"GET /ws HTTP/1.1\r\nHost: a\r\nConnection: keep-alive, Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: abc\r\n\r\nearly");
    assert_eq!(c.head().status, 101);
    assert_eq!(c.exactly(10), b"helloearly");
    for i in 0..20 {
        let frame = vec![i as u8; 1 << (i % 17)];
        c.send(&frame);
        assert_eq!(c.exactly(frame.len()), frame);
    }
    c.s.shutdown(Shutdown::Write).unwrap();
    assert!(c.is_closed());
}

#[test]
fn only_websocket_upgrades_reach_the_application() {
    // Upgrading to cleartext HTTP/2 would carry requests nobody looks at.
    let (backend, seen) = echo();
    let waf = Waf::start(backend, "");
    let r = waf.once(
        "GET / HTTP/1.1\r\nHost: a\r\nConnection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\n\
         HTTP2-Settings: AAMAAABkAAQAoAAAAAIAAAAA\r\n\r\n",
    );
    assert_eq!(r.status, 200);
    let head = seen.lock().unwrap()[0].to_ascii_lowercase();
    assert!(
        !head.contains("upgrade") && !head.contains("http2"),
        "{head}"
    );
}

#[test]
fn answers_without_a_body_do_not_hang_the_connection() {
    let backend = app(|mut c| {
        let head = c.head_of_request();
        let answer: &[u8] = match head.split(' ').nth(1).unwrap() {
            "/head" => b"HTTP/1.1 200 OK\r\nContent-Length: 1000\r\n\r\n",
            "/204" => b"HTTP/1.1 204 No Content\r\n\r\n",
            "/304" => b"HTTP/1.1 304 Not Modified\r\nContent-Length: 77\r\n\r\n",
            "/hints" => b"HTTP/1.1 103 Early Hints\r\nLink: </a.css>\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
            _ => b"HTTP/1.1 200 OK\r\n\r\nuntil it closes",
        };
        c.send(answer);
        if head.contains("/head") || head.contains("/204") || head.contains("/304") {
            // Stay open: the proxy has to know by itself that this is all.
            let _ = c.s.read(&mut [0u8; 1]);
        }
    });
    let waf = Waf::start(backend, "");
    let mut c = waf.client();
    c.send(b"HEAD /head HTTP/1.1\r\nHost: a\r\n\r\n");
    assert_eq!(c.head().header("content-length"), Some("1000"));
    c.send(get("/204").as_bytes());
    assert_eq!(c.head().status, 204);
    c.send(get("/304").as_bytes());
    assert_eq!(c.head().status, 304);
    c.send(get("/hints").as_bytes());
    assert_eq!(c.head().status, 103);
    assert_eq!(c.reply().text(), "ok");
    c.send(get("/close").as_bytes());
    assert_eq!(c.reply().text(), "until it closes");
    // The same connection still works after all of that.
    c.send(get("/close").as_bytes());
    assert_eq!(c.reply().status, 200);

    // An HTTP/1.0 client knows neither chunks nor open connections.
    let mut old = waf.client();
    old.send(b"GET /close HTTP/1.0\r\n\r\n");
    let r = old.head();
    assert_eq!(r.header("transfer-encoding"), None);
    while old.more() {}
    assert_eq!(old.buf, b"until it closes");
}

#[test]
fn requests_sent_back_to_back_are_answered_in_order() {
    let (backend, _) = echo();
    let waf = Waf::start(backend, "");
    let mut c = waf.client();
    c.send(
        format!(
            "{}{}{}",
            get("/1"),
            post("/2", "text/plain", "body"),
            get("/3")
        )
        .as_bytes(),
    );
    for i in 1..=3 {
        assert!(c.reply().text().contains(&format!(" /{i} ")));
    }
}

#[test]
fn an_application_that_is_down_or_says_no_early_is_reported() {
    let closed = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap();
    let waf = Waf::start(closed, "");
    assert_eq!(waf.once(&get("/")).status, 502);

    // "Too large", said after the first few bytes of a big upload.
    let backend = app(|mut c| {
        c.head_of_request();
        c.send(
            b"HTTP/1.1 413 Payload Too Large\r\nContent-Length: 3\r\nConnection: close\r\n\r\nbig",
        );
        while matches!(try_more(&mut c), Some(true)) {
            c.buf.clear();
        }
    });
    let waf = Waf::start(backend, "");
    let mut c = waf.client();
    c.send(b"POST /u HTTP/1.1\r\nHost: a\r\nContent-Length: 100000000\r\n\r\n");
    for _ in 0..40 {
        if c.s.write_all(&[b'x'; 65536]).is_err() {
            break;
        }
    }
    let r = c.reply();
    assert_eq!((r.status, r.text()), (413, "big".to_string()));
}

// --- being a firewall ------------------------------------------------------

const FORM: &str = "application/x-www-form-urlencoded";

#[test]
fn an_attack_is_logged_by_default_and_blocked_on_request() {
    let attack = get("/item?id=1%27%20OR%20%271%27=%271");
    let (backend, seen) = echo();

    let waf = Waf::start(backend, "");
    assert_eq!(waf.once(&attack).status, 200);
    let log = waf.log();
    assert!(log.contains("would block") && log.contains("sqli"), "{log}");

    let waf = Waf::start(backend, "mode = \"block\"");
    assert_eq!(waf.once(&attack).status, 403);
    assert_eq!(seen.lock().unwrap().len(), 1, "it reached the application");
}

#[test]
fn ways_to_write_always_true() {
    let (backend, _) = echo();
    let waf = Waf::start(backend, "mode = \"block\"");
    for attack in [
        "1' OR '1'='1",
        "1' or '1' = '1' -- ",
        "x' OR 'a'='a",
        "\" or \"\"=\"",
        "1') OR ('1'='1",
        "1'/**/oR/**/'1'='1",
        "' || '1'='1",
        "1 or 2=2",
        "1' AND '1'='1",
        "' or 1=1#",
        "' or true--",
    ] {
        let coded: String = attack.bytes().map(|b| format!("%{b:02X}")).collect();
        assert_eq!(
            waf.once(&get(&format!("/i?id={coded}"))).status,
            403,
            "query {attack}"
        );
        assert_eq!(
            waf.once(&post("/login", FORM, &format!("user={coded}&pw=x")))
                .status,
            403,
            "form {attack}"
        );
        let json = attack.replace('"', "\\\"");
        assert_eq!(
            waf.once(&post(
                "/login",
                "application/json",
                &format!("{{\"u\":\"{json}\"}}")
            ))
            .status,
            403,
            "json {attack}"
        );
    }
}

#[test]
fn logins_and_admin_forms_are_not_blocked() {
    let (backend, _) = echo();
    let waf = Waf::start(backend, "mode = \"block\"");
    let coded = |s: &str| -> String {
        s.bytes()
            .map(|b| match b {
                b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' => (b as char).to_string(),
                b' ' => "+".into(),
                b => format!("%{b:02X}"),
            })
            .collect()
    };
    let article = "Our credit union opened in 1998.\r\n\r\nPlease select a branch, or call us: \
                   it's open 9-5 & free.\r\nSee <a href=\"../contact.html\">contact</a>, \
                   <img src=\"../img/team.jpg\"> and \"terms\" or \"privacy\".\r\nا ب پ — 100% ✓";
    let mut cases = vec![
        (
            "login",
            post(
                "/login",
                FORM,
                "email=a%40b.example&password=correct+horse&remember=1",
            ),
        ),
        (
            "O'Brien",
            post(
                "/users",
                FORM,
                &format!(
                    "name={}&bio={}",
                    coded("Pat O'Brien"),
                    coded("either 'a' or 'b'")
                ),
            ),
        ),
        (
            "json login",
            post(
                "/api/login",
                "application/json",
                "{\"user\":\"alice\",\"password\":\"it's 1=1 or not\"}",
            ),
        ),
        (
            "article",
            post(
                "/admin/posts/7",
                FORM,
                &format!("title=Hours&body={}&tags=", coded(article)),
            ),
        ),
        (
            "article json",
            post(
                "/admin/posts/7",
                "application/json",
                &format!("{{\"body\":{article:?}}}"),
            ),
        ),
        (
            "settings",
            post(
                "/admin/settings",
                FORM,
                "robots=User-agent%3A+*%0D%0ADisallow%3A+%2Ftmp%0D%0A&tz=UTC%2B1&limit=10",
            ),
        ),
        (
            "graphql",
            post(
                "/graphql",
                "application/json",
                "{\"query\":\"{user(id:1){id,name}}\",\"variables\":{\"a\":{\"b\":1}}}",
            ),
        ),
        (
            "search",
            get("/search?q=union+select+committee&sort=price&dir=asc"),
        ),
        (
            "oauth",
            get("/auth/callback?state=eyJ0IjoiYSJ9.x&code=4%2F0AfJohXn-abc&scope=email%20openid"),
        ),
    ];
    // Passwords a password manager makes up.
    for pw in [
        "a$(kQ9!", "x${9pL", "{{Zt}7", "';--x\"", "../a|b", "50%00ff", "&&||<>",
    ] {
        cases.push((
            "password",
            post("/login", FORM, &format!("u=a&password={}", coded(pw))),
        ));
        cases.push((
            "password",
            post(
                "/login",
                "application/json",
                &format!("{{\"u\":\"a\",\"password\":{pw:?}}}"),
            ),
        ));
    }
    for (what, request) in &cases {
        let r = waf.once(request);
        assert_eq!(r.status, 200, "{what}: {}\n{request}", r.text());
    }

    // A photo in an admin form: random bytes, and among them every short pattern.
    let mut x = 1u32;
    let mut random = |n: usize| -> Vec<u8> {
        (0..n)
            .map(|_| {
                x = x.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                (x >> 24) as u8
            })
            .collect()
    };
    let photo = [
        b"\xff\xd8\xff\xe0",
        &random(300)[..],
        b"$(\x00a)${\x01}{{ }}../../../\xac\xed\x00\x05' or 1=1",
        &random(3 << 20)[..],
    ]
    .concat();
    let mut body = b"--B\r\nContent-Disposition: form-data; name=\"title\"\r\n\r\nTeam 2026\r\n\
                     --B\r\nContent-Disposition: form-data; name=\"photo\"; filename=\"team.jpg\"\r\n\
                     Content-Type: image/jpeg\r\n\r\n"
        .to_vec();
    body.extend_from_slice(&photo);
    body.extend_from_slice(b"\r\n--B--\r\n");
    for (kind, body) in [
        ("multipart/form-data; boundary=B", &body),
        ("image/jpeg", &photo),
    ] {
        let mut c = waf.client();
        c.send(format!(
            "POST /admin/photos HTTP/1.1\r\nHost: a\r\nContent-Type: {kind}\r\nContent-Length: {}\r\n\r\n",
            body.len()
        ).as_bytes());
        c.send(body);
        assert_eq!(c.reply().status, 200, "{kind}");
    }
    // The other fields of such a form are still looked at.
    let r = waf.once(&post(
        "/admin/photos",
        "multipart/form-data; boundary=B",
        "--B\r\nContent-Disposition: form-data; name=\"title\"\r\n\r\n1' OR '1'='1\r\n--B--\r\n",
    ));
    assert_eq!(r.status, 403);
}

#[test]
fn padding_does_not_hide_an_attack() {
    let (backend, _) = echo();
    let waf = Waf::start(backend, "mode = \"block\"");
    // Beyond the 4 KB a kernel signature looks at: cookies first, then a field.
    let cookie = "c=".to_string() + &"x".repeat(6000);
    let body = "q=%27+or+1%3D1";
    let r = waf.once(&format!(
        "POST /s HTTP/1.1\r\nHost: a\r\nCookie: {cookie}\r\nContent-Type: {FORM}\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    ));
    assert_eq!(r.status, 403);
    let body = format!("pad={}&q=%27+or+1%3D1", "y".repeat(20_000));
    assert_eq!(waf.once(&post("/s", FORM, &body)).status, 403);

    // The first part of the body arriving late is waited for.
    let mut c = waf.client();
    let body = "a=1&q=%3Cscript%3Ealert(1)%3C/script%3E";
    c.send(
        format!(
            "POST /s HTTP/1.1\r\nHost: a\r\nContent-Type: {FORM}\r\nContent-Length: {}\r\n\r\n",
            body.len()
        )
        .as_bytes(),
    );
    for half in [&body[..10], &body[10..]] {
        std::thread::sleep(Duration::from_millis(100));
        c.send(half.as_bytes());
    }
    assert_eq!(c.reply().status, 403);
}

#[test]
fn an_exception_covers_its_path_and_nothing_else() {
    let (backend, _) = echo();
    let waf = Waf::start(
        backend,
        "mode = \"block\"\nexceptions = [\"/admin/templates\", \"/hooks owasp-xss-script-tag\"]",
    );
    let script = |path: &str| {
        waf.once(&post(path, FORM, "html=%3Cscript%3E1%3C%2Fscript%3E"))
            .status
    };
    let sql = |path: &str| waf.once(&post(path, FORM, "q=1%27+or+1%3D1--")).status;
    assert_eq!(script("/admin/templates"), 200);
    assert_eq!(script("/admin/templates/7?x=1"), 200);
    assert_eq!(sql("/admin/templates/7"), 200);
    assert_eq!(script("/hooks/in"), 200);
    assert_eq!(
        sql("/hooks/in"),
        403,
        "only the named signature is excepted"
    );
    for elsewhere in [
        "/admin/templatesX",
        "/admin",
        "/",
        "/admin/templates/../../login",
        "/admin/templates/..%2f..%2flogin",
        "/admin/templates/%2e%2e/login",
        "/admin/templates//login",
        "/admin/templates;/../login",
        "/admin/templates\\..\\login",
    ] {
        assert_ne!(script(elsewhere), 200, "{elsewhere}");
    }
}

#[test]
fn requests_that_could_be_read_in_two_ways_are_refused() {
    let (backend, seen) = echo();
    let waf = Waf::start(backend, "");
    let p = "POST /x HTTP/1.1\r\nHost: a\r\n";
    for (what, raw) in [
        (
            "both framings",
            format!("{p}Content-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"),
        ),
        (
            "two lengths",
            format!("{p}Content-Length: 5\r\nContent-Length: 6\r\n\r\nhello!"),
        ),
        (
            "the same length twice",
            format!("{p}Content-Length: 5\r\nContent-Length: 5\r\n\r\nhello"),
        ),
        (
            "a list of lengths",
            format!("{p}Content-Length: 5, 5\r\n\r\nhello"),
        ),
        (
            "a signed length",
            format!("{p}Content-Length: +5\r\n\r\nhello"),
        ),
        (
            "a hex length",
            format!("{p}Content-Length: 0x5\r\n\r\nhello"),
        ),
        ("an empty length", format!("{p}Content-Length:\r\n\r\n")),
        (
            "a huge length",
            format!("{p}Content-Length: 99999999999999999999999\r\n\r\n"),
        ),
        (
            "an unknown coding",
            format!("{p}Transfer-Encoding: xchunked\r\n\r\n0\r\n\r\n"),
        ),
        (
            "two codings",
            format!("{p}Transfer-Encoding: gzip, chunked\r\n\r\n0\r\n\r\n"),
        ),
        (
            "chunked twice",
            format!("{p}Transfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"),
        ),
        (
            "a space before the colon",
            format!("{p}Transfer-Encoding : chunked\r\n\r\n0\r\n\r\n"),
        ),
        (
            "a folded header",
            format!("{p}X: a\r\n Transfer-Encoding: chunked\r\nContent-Length: 0\r\n\r\n"),
        ),
        ("a bare line feed", "GET / HTTP/1.1\nHost: a\r\n\r\n".into()),
        (
            "a bare line feed in a header",
            "GET / HTTP/1.1\r\nHost: a\r\nX: 1\nY: 2\r\n\r\n".into(),
        ),
        (
            "a bare carriage return",
            "GET / HTTP/1.1\r\nHost: a\r\nX: 1\rY: 2\r\n\r\n".into(),
        ),
        (
            "a NUL",
            "GET / HTTP/1.1\r\nHost: a\r\nX: 1\0\r\n\r\n".into(),
        ),
        (
            "two hosts",
            "GET / HTTP/1.1\r\nHost: a\r\nHost: b\r\n\r\n".into(),
        ),
        ("no host", "GET / HTTP/1.1\r\n\r\n".into()),
        (
            "a space in the address",
            "GET /a b HTTP/1.1\r\nHost: a\r\n\r\n".into(),
        ),
        (
            "another site's address",
            "GET http://evil.example/ HTTP/1.1\r\nHost: a\r\n\r\n".into(),
        ),
        (
            "a tunnel",
            "CONNECT a:443 HTTP/1.1\r\nHost: a\r\n\r\n".into(),
        ),
        (
            "an old client with chunks",
            "POST / HTTP/1.0\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n".into(),
        ),
        (
            "a bad chunk size",
            format!("{p}Transfer-Encoding: chunked\r\n\r\n5 \r\nhello\r\n0\r\n\r\n"),
        ),
        (
            "a signed chunk size",
            format!("{p}Transfer-Encoding: chunked\r\n\r\n+5\r\nhello\r\n0\r\n\r\n"),
        ),
        (
            "a chunk longer than it says",
            format!("{p}Transfer-Encoding: chunked\r\n\r\n3\r\nhello\r\n0\r\n\r\n"),
        ),
        (
            "a chunk ended by a line feed",
            format!("{p}Transfer-Encoding: chunked\r\n\r\n5\nhello\r\n0\r\n\r\n"),
        ),
    ] {
        let mut c = waf.client();
        // A second request behind it must never be believed.
        c.send(format!("{raw}{}", get("/smuggled")).as_bytes());
        let r = c.reply();
        assert!(matches!(r.status, 400 | 405 | 501), "{what}: {}", r.status);
        assert!(c.is_closed(), "{what}: left open");
    }
    assert_eq!(seen.lock().unwrap().len(), 0, "{:?}", seen.lock().unwrap());
}

#[test]
fn slow_and_countless_clients_are_let_go() {
    let (backend, _) = echo();
    let waf = Waf::start(backend, "max_connections = 6\nheader_timeout_seconds = 1");
    // One byte at a time would keep a per-read timeout happy for ever.
    let t = Instant::now();
    let mut slow = waf.client();
    for b in b"GET / HTTP/1.1\r\nHost: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" {
        if slow.s.write_all(&[*b]).is_err() {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    slow.s.set_read_timeout(Some(SEC)).unwrap();
    assert_eq!(slow.reply().status, 408);
    assert!(t.elapsed() < 4 * SEC, "{:?}", t.elapsed());
    drop(slow);
    std::thread::sleep(Duration::from_millis(200));

    let mut held: Vec<Client> = (0..6).map(|_| waf.client()).collect();
    for c in &mut held {
        c.send(get("/").as_bytes());
        assert_eq!(c.reply().status, 200);
    }
    assert_eq!(waf.once(&get("/")).status, 503);
    held.pop();
    std::thread::sleep(Duration::from_millis(200));
    assert_eq!(waf.once(&get("/")).status, 200);
    held[0].send(get("/").as_bytes());
    assert_eq!(held[0].reply().status, 200, "others were not disturbed");

    let huge = format!(
        "GET / HTTP/1.1\r\nHost: a\r\nX: {}\r\n\r\n",
        "x".repeat(200_000)
    );
    drop(held);
    std::thread::sleep(Duration::from_millis(200));
    let mut c = waf.client();
    let _ = c.s.write_all(huge.as_bytes());
    assert_eq!(c.reply().status, 431);
}

#[test]
fn a_visitor_cannot_choose_the_address_they_appear_under() {
    let (backend, _) = echo();
    let ask = |waf: &Waf, headers: &str| {
        waf.once(&format!("GET / HTTP/1.1\r\nHost: a\r\n{headers}\r\n"))
            .text()
            .to_ascii_lowercase()
    };
    // Nobody is trusted: whatever a client claims is removed.
    let waf = Waf::start(backend, "");
    let r = ask(
        &waf,
        "X-Forwarded-For: 9.9.9.9\r\nCF-Connecting-IP: 9.9.9.9\r\nX_Forwarded_For: 9.9.9.9\r\n\
         Forwarded: for=9.9.9.9\r\nX-Real-IP: 9.9.9.9\r\nX-Forwarded-Proto: https\r\n",
    );
    assert!(!r.contains("9.9.9.9"), "{r}");
    assert!(r.contains("x-forwarded-for: 127.0.0.1\r\n"), "{r}");
    assert!(r.contains("x-forwarded-proto: http\r\n"), "{r}");

    // Caddy on this host, with Cloudflare in front of it.
    let waf = Waf::start(
        backend,
        "trusted_proxies = [\"127.0.0.1\", \"173.245.48.0/20\"]\nmode = \"block\"",
    );
    let who = |headers: &str| {
        let before = waf.log().len();
        waf.once(&format!(
            "GET /?q=%3Cscript%3E HTTP/1.1\r\nHost: a\r\n{headers}\r\n"
        ));
        waf.log()[before..].to_string()
    };
    let cf = "X-Forwarded-For: 173.245.48.10\r\nCF-Connecting-IP: 203.0.113.50\r\n";
    assert!(who(cf).contains("203.0.113.50"));
    assert!(who("X-Forwarded-For: 203.0.113.50, 173.245.48.10\r\n").contains("203.0.113.50"));
    // Someone who reached Caddy without going through Cloudflare, claiming to be
    // somebody else in both headers.
    let forged = "X-Forwarded-For: 9.9.9.9, 198.51.100.66\r\nCF-Connecting-IP: 9.9.9.9\r\n";
    let line = who(forged);
    assert!(
        line.contains("198.51.100.66") && !line.contains("9.9.9.9"),
        "{line}"
    );
    let r = ask(&waf, forged);
    assert!(!r.contains("cf-connecting-ip"), "{r}");
    let r = ask(&waf, &format!("{cf}X-Forwarded-Proto: https\r\n"));
    assert!(
        r.contains("x-forwarded-for: 173.245.48.10, 127.0.0.1\r\n"),
        "{r}"
    );
    assert!(r.contains("cf-connecting-ip: 203.0.113.50\r\n"), "{r}");
    assert!(r.contains("x-forwarded-proto: https\r\n"), "{r}");
}

#[test]
fn a_flood_of_attacks_does_not_fill_the_log() {
    let (backend, _) = echo();
    let waf = Waf::start(backend, "");
    let mut c = waf.client();
    for i in 0..600 {
        c.send(get(&format!("/{i}%0aFORGED?q=%3Cscript%3E")).as_bytes());
        c.reply();
    }
    let log = waf.log();
    let lines = log.matches("would block").count();
    assert!((20..250).contains(&lines), "{lines} lines for 600 attacks");
    assert!(!log.lines().any(|l| l.starts_with("FORGED")), "{log}");
    assert!(waf
        .status(|s| s.contains("\"flagged\":600"))
        .contains("\"flagged\":600"));
}

#[test]
fn the_status_tells_visitors_from_silence() {
    let (backend, _) = echo();
    let waf = Waf::start(backend, "trusted_proxies = [\"127.0.0.1\"]");
    let quiet = waf.status(|s| s.contains("mode"));
    assert!(quiet.contains("\"last_visitor_at\":0"), "{quiet}");
    // A check from this machine is not a visitor.
    waf.once(&get("/"));
    let checked = waf.status(|s| s.contains("\"requests\":1"));
    assert!(checked.contains("\"last_visitor_at\":0"), "{checked}");
    waf.once("GET / HTTP/1.1\r\nHost: a\r\nX-Forwarded-For: 203.0.113.50\r\n\r\n");
    let visited = waf.status(|s| s.contains("\"requests\":2"));
    assert!(!visited.contains("\"last_visitor_at\":0"), "{visited}");
    assert!(visited.contains("\"mode\":\"log\""), "{visited}");
}

/// The same proxy when it terminates TLS itself. `openssl s_client` is the
/// browser, so nothing of ours is on both ends.
#[cfg(feature = "tls")]
#[test]
fn over_tls_both_directions_are_open_at_the_same_time() {
    let dir = std::env::temp_dir().join(format!("ufw-waf-tls-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let (cert, key) = (dir.join("cert.pem"), dir.join("key.pem"));
    let minted = Command::new("openssl")
        .args(["req", "-x509", "-newkey", "ec", "-pkeyopt"])
        .args(["ec_paramgen_curve:prime256v1", "-nodes", "-subj", "/CN=t"])
        .arg("-keyout")
        .arg(&key)
        .arg("-out")
        .arg(&cert)
        .output();
    if !minted.is_ok_and(|o| o.status.success()) {
        eprintln!("skipping: no openssl to make a certificate with");
        return;
    }
    let browser = |waf: &Waf| {
        Command::new("openssl")
            .args(["s_client", "-quiet", "-connect", &waf.addr.to_string()])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap()
    };
    let config = format!(
        "mode = \"block\"\ntls_cert = \"{}\"\ntls_key = \"{}\"",
        cert.display(),
        key.display()
    );
    // Answers each line of the upload while the upload is still going on. With
    // one lock around the TLS session this would stand still.
    let backend = app(|mut c| {
        let head = c.head_of_request();
        assert!(head.contains("X-Forwarded-Proto: https"), "{head}");
        c.send(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n");
        loop {
            let piece = c.chunk();
            c.send(format!("{:x}\r\n", piece.len()).as_bytes());
            c.send(&piece);
            c.send(b"\r\n");
            if piece.is_empty() {
                return;
            }
        }
    });
    let waf = Waf::start(backend, &format!("{config}\ninspect_kilobytes = 4"));
    let mut b = browser(&waf);
    let (mut to, mut from) = (b.stdin.take().unwrap(), b.stdout.take().unwrap());
    let first = "x".repeat(5000);
    to.write_all(
        format!(
            "POST /talk HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n{first}\r\n",
            first.len()
        )
        .as_bytes(),
    )
    .unwrap();
    let mut seen = Vec::new();
    let mut wait_for = |what: &str| {
        let mut buf = [0u8; 4096];
        while !seen.windows(what.len()).any(|w| w == what.as_bytes()) {
            let n = from.read(&mut buf).unwrap();
            assert!(n > 0, "closed before {what:?}");
            seen.extend_from_slice(&buf[..n]);
        }
    };
    for i in 0..5 {
        let line = format!("line {i}");
        to.write_all(format!("{:x}\r\n{line}\r\n", line.len()).as_bytes())
            .unwrap();
        wait_for(&line);
    }
    to.write_all(b"0\r\n\r\n").unwrap();
    wait_for("\r\n0\r\n\r\n");
    // The connection is still good, and an attack on it is still seen.
    to.write_all(get("/?q=%3Cscript%3E").as_bytes()).unwrap();
    wait_for("403 Forbidden");
    let _ = b.kill();
    let _ = b.wait();
    let _ = std::fs::remove_dir_all(&dir);
}
