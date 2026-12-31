//! Both directions of one connection, usable from two threads.
//!
//! A proxy has to receive an upload while the answer may already be coming back,
//! and a WebSocket talks both ways at any time. A plain socket allows that; a TLS
//! session is one object, so its two halves share it behind a lock that is never
//! held while waiting for the other side to send.

use std::io::{self, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpStream};
use std::sync::Arc;
use std::time::Duration;

use crate::tls::MaybeTls;

#[cfg(feature = "tls")]
type Session = Arc<std::sync::Mutex<rustls::ServerConnection>>;

pub struct ReadHalf {
    raw: Arc<TcpStream>,
    #[cfg(feature = "tls")]
    tls: Option<Session>,
}

pub struct WriteHalf {
    raw: Arc<TcpStream>,
    #[cfg(feature = "tls")]
    tls: Option<Session>,
}

/// The connection itself, to look at it or end it from anywhere.
pub struct Line(Arc<TcpStream>);

/// Split an accepted connection. All parts share one file descriptor.
pub fn split(stream: MaybeTls) -> io::Result<(ReadHalf, WriteHalf, Line)> {
    let parts = |raw: TcpStream, #[cfg(feature = "tls")] tls: Option<Session>| {
        let raw = Arc::new(raw);
        (
            ReadHalf {
                raw: raw.clone(),
                #[cfg(feature = "tls")]
                tls: tls.clone(),
            },
            WriteHalf {
                raw: raw.clone(),
                #[cfg(feature = "tls")]
                tls,
            },
            Line(raw),
        )
    };
    match stream {
        MaybeTls::Plain(raw) => Ok(parts(
            raw,
            #[cfg(feature = "tls")]
            None,
        )),
        #[cfg(feature = "tls")]
        MaybeTls::Tls(s) => {
            let (conn, raw) = s.into_parts();
            Ok(parts(raw, Some(Arc::new(std::sync::Mutex::new(conn)))))
        }
        #[cfg(feature = "tls")]
        MaybeTls::TlsClient(_) => Err(io::Error::other("not an accepted connection")),
    }
}

impl ReadHalf {
    /// How long one wait for data may take.
    pub fn set_timeout(&self, t: Duration) -> io::Result<()> {
        self.raw.set_read_timeout(Some(t))
    }

    /// Whether the client has hung up. Does not wait and loses nothing, but may
    /// only be asked while nobody is reading: the timeout belongs to the socket.
    pub fn is_gone(&self) -> bool {
        #[cfg(feature = "tls")]
        if let Some(session) = &self.tls {
            // What is there may be only the notice that the session is over.
            while let Some(more) = self.peek_now() {
                let mut conn = lock(session);
                if !more {
                    return true;
                }
                if conn.read_tls(&mut &*self.raw).is_err() {
                    return false; // more requests are waiting than fit
                }
                match conn.process_new_packets() {
                    Ok(state) if !state.peer_has_closed() => {}
                    _ => return true,
                }
            }
            return false;
        }
        self.peek_now() == Some(false)
    }

    /// Whether there is data (`true`) or the end (`false`), if either is there.
    fn peek_now(&self) -> Option<bool> {
        let _ = self.raw.set_read_timeout(Some(Duration::from_millis(1)));
        match self.raw.peek(&mut [0]) {
            Ok(n) => Some(n > 0),
            Err(e) if is_timeout(&e) => None,
            Err(_) => Some(false),
        }
    }
}

/// A wait that ended without data. The kernel reports it under either name.
pub fn is_timeout(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
    )
}

impl Read for ReadHalf {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        #[cfg(feature = "tls")]
        if let Some(session) = &self.tls {
            let ready = |s: &mut rustls::ServerConnection, buf: &mut [u8]| s.reader().read(buf);
            match ready(&mut lock(session), buf) {
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                done => return done,
            }
            // Wait without the lock, so that the other half can write.
            if self.raw.peek(&mut [0])? == 0 {
                return Ok(0);
            }
            let mut conn = lock(session);
            let mut sock = &*self.raw;
            conn.read_tls(&mut sock)?;
            let state = conn.process_new_packets();
            // Handshake messages, or the alert that says what went wrong.
            while conn.wants_write() {
                conn.write_tls(&mut sock)?;
            }
            state.map_err(io::Error::other)?;
            // Perhaps no data yet, only a part of the handshake. That counts as
            // a timeout, so that the caller's deadline holds for it as well.
            return ready(&mut conn, buf);
        }
        (&*self.raw).read(buf)
    }
}

impl Write for WriteHalf {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        #[cfg(feature = "tls")]
        if let Some(session) = &self.tls {
            let mut conn = lock(session);
            let mut sock = &*self.raw;
            let n = conn.writer().write(buf)?;
            while conn.wants_write() {
                conn.write_tls(&mut sock)?;
            }
            return Ok(n);
        }
        (&*self.raw).write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        (&*self.raw).flush()
    }
}

impl WriteHalf {
    /// Say that nothing more will come. What was sent still arrives.
    pub fn finish(&mut self) {
        #[cfg(feature = "tls")]
        if let Some(session) = &self.tls {
            let mut conn = lock(session);
            let mut sock = &*self.raw;
            conn.send_close_notify();
            while conn.wants_write() && conn.write_tls(&mut sock).is_ok() {}
        }
        let _ = self.raw.shutdown(Shutdown::Write);
    }
}

#[cfg(feature = "tls")]
fn lock(s: &Session) -> std::sync::MutexGuard<'_, rustls::ServerConnection> {
    s.lock().unwrap_or_else(|e| e.into_inner())
}

impl Line {
    pub fn peer(&self) -> io::Result<SocketAddr> {
        self.0.peer_addr()
    }

    /// End both directions at once, whoever is waiting on them.
    pub fn cut(&self) {
        let _ = self.0.shutdown(Shutdown::Both);
    }
}
