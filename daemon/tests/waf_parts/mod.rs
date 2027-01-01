//! The real program, a small application behind it and a client in front.

#![allow(dead_code)] // each test file uses its own part of this

use std::io::{ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

pub const SEC: Duration = Duration::from_secs(1);

pub struct Waf {
    pub child: Child,
    pub addr: SocketAddr,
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
    pub fn start(backend: SocketAddr, config: &str) -> Waf {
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
    pub fn log(&self) -> String {
        std::fs::read_to_string(self.dir.join("log")).unwrap_or_default()
    }
    /// The status file once `ready` accepts it.
    pub fn status(&self, ready: impl Fn(&str) -> bool) -> String {
        let end = Instant::now() + 8 * SEC;
        loop {
            let s = std::fs::read_to_string(self.dir.join("status.json")).unwrap_or_default();
            if ready(&s) || Instant::now() > end {
                return s;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }
    pub fn client(&self) -> Client {
        Client::to(self.addr)
    }
    /// Send `raw` on a connection of its own and return the answer.
    pub fn once(&self, raw: &str) -> Reply {
        let mut c = self.client();
        c.send(raw.as_bytes());
        c.reply()
    }
}

pub struct Reply {
    pub status: u16,
    pub head: String,
    pub body: Vec<u8>,
}

impl Reply {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.head.lines().skip(1).find_map(|l| {
            let (k, v) = l.split_once(':')?;
            k.eq_ignore_ascii_case(name).then_some(v.trim())
        })
    }
    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }
}

/// A deliberately plain HTTP client that sees exactly what is on the wire.
pub struct Client {
    pub s: TcpStream,
    pub buf: Vec<u8>,
}

impl Client {
    pub fn to(addr: SocketAddr) -> Client {
        let s = TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(5 * SEC)).unwrap();
        s.set_nodelay(true).unwrap();
        Client { s, buf: Vec::new() }
    }
    pub fn send(&mut self, b: &[u8]) {
        self.s.write_all(b).unwrap();
    }
    /// More bytes, or false when the other side closed.
    pub fn more(&mut self) -> bool {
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
    pub fn until(&mut self, end: &[u8]) -> Vec<u8> {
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
    pub fn exactly(&mut self, n: usize) -> Vec<u8> {
        while self.buf.len() < n {
            assert!(self.more(), "closed after {} of {n} bytes", self.buf.len());
        }
        self.buf.drain(..n).collect()
    }
    pub fn chunk(&mut self) -> Vec<u8> {
        let line = String::from_utf8(self.until(b"\r\n")).unwrap();
        let n = usize::from_str_radix(line.trim(), 16).unwrap();
        let data = self.exactly(n);
        assert_eq!(self.exactly(2), b"\r\n");
        data
    }
    pub fn head(&mut self) -> Reply {
        let head = String::from_utf8(self.until(b"\r\n\r\n")).unwrap();
        let status = head.split(' ').nth(1).unwrap().parse().unwrap();
        Reply {
            status,
            head,
            body: Vec::new(),
        }
    }
    pub fn reply(&mut self) -> Reply {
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
    pub fn is_closed(&mut self) -> bool {
        !self.more()
    }
}

/// An application: `serve` gets every connection.
pub fn app(serve: impl Fn(Client) + Send + Sync + 'static) -> SocketAddr {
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

pub fn ok(body: &str) -> Vec<u8> {
    format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

/// Like Node: keeps connections open, and answers every request with the head
/// it received. Also says how often it was asked.
pub fn echo() -> (SocketAddr, Arc<Mutex<Vec<String>>>) {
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

pub fn try_more(c: &mut Client) -> Option<bool> {
    let mut b = [0u8; 65536];
    let n = c.s.read(&mut b).ok()?;
    c.buf.extend_from_slice(&b[..n]);
    Some(n > 0)
}

pub fn get(target: &str) -> String {
    format!("GET {target} HTTP/1.1\r\nHost: shop.example\r\n\r\n")
}

pub fn post(target: &str, kind: &str, body: &str) -> String {
    format!(
        "POST {target} HTTP/1.1\r\nHost: shop.example\r\nContent-Type: {kind}\r\n\
         Content-Length: {}\r\n\r\n{body}",
        body.len()
    )
}

pub const FORM: &str = "application/x-www-form-urlencoded";

impl Client {
    pub fn head_of_request(&mut self) -> String {
        String::from_utf8_lossy(&self.until(b"\r\n\r\n")).into_owned()
    }
}

pub fn length_of(head: &str) -> usize {
    head.to_ascii_lowercase()
        .split("content-length:")
        .nth(1)
        .and_then(|v| v.lines().next()?.trim().parse().ok())
        .unwrap_or(0)
}

/// An application that reads everything and says how much it was.
pub fn byte_counter() -> SocketAddr {
    app(|mut c| {
        let size = length_of(&c.head_of_request());
        let mut n = c.buf.len();
        let mut b = vec![0u8; 1 << 20];
        while n < size {
            match c.s.read(&mut b) {
                Ok(0) | Err(_) => return,
                Ok(more) => n += more,
            }
        }
        c.send(&ok(&n.to_string()));
    })
}
