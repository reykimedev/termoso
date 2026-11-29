//! A stream over a blocking connection of the Go library (`go/conn.go`), for
//! platforms without a socket pair to hand over (Windows). Two threads move
//! the bytes between the connection and an in-memory duplex pipe; the SSH
//! session reads and writes the other end of that pipe.

use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf};

/// Bytes buffered in each direction, and the size of one FFI read or write.
const CHUNK: usize = 64 * 1024;

/// A connection whose calls block. One thread reads while another writes;
/// `close` may come from any thread and makes both return.
pub(crate) trait BlockingConn: Send + Sync + 'static {
    /// Read some bytes; `Ok(0)` at the end of the stream.
    fn read(&self, buf: &mut [u8]) -> io::Result<usize>;
    fn write_all(&self, buf: &[u8]) -> io::Result<()>;
    /// No more bytes from us; reads go on.
    fn close_write(&self);
    /// Make blocked and later reads and writes fail.
    fn close(&self);
}

/// The stream the session uses. Dropping it closes the connection, which
/// ends both threads; the last of them drops the connection itself.
pub(crate) struct PumpStream {
    inner: DuplexStream,
    conn: Arc<dyn BlockingConn>,
}

impl Drop for PumpStream {
    fn drop(&mut self) {
        self.conn.close();
    }
}

/// Start the two threads for `conn`. Must run inside a Tokio runtime.
pub(crate) fn stream(conn: Arc<dyn BlockingConn>) -> io::Result<PumpStream> {
    let rt = tokio::runtime::Handle::current();
    let (ours, theirs) = tokio::io::duplex(CHUNK);
    let (mut from_app, mut to_app) = tokio::io::split(theirs);

    let (c, h) = (conn.clone(), rt.clone());
    std::thread::Builder::new()
        .name("vpn-conn-read".into())
        .spawn(move || {
            let mut buf = vec![0u8; CHUNK];
            loop {
                match c.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        if h.block_on(to_app.write_all(&buf[..n])).is_err() {
                            // The session is gone.
                            c.close();
                            return;
                        }
                    }
                    Err(_) => break,
                }
            }
            // The remote end finished (or failed): the session reads EOF.
            let _ = h.block_on(to_app.shutdown());
        })?;

    let c = conn.clone();
    let spawned = std::thread::Builder::new()
        .name("vpn-conn-write".into())
        .spawn(move || {
            let mut buf = vec![0u8; CHUNK];
            loop {
                match rt.block_on(from_app.read(&mut buf)) {
                    Ok(0) => {
                        c.close_write();
                        return;
                    }
                    Ok(n) => {
                        if c.write_all(&buf[..n]).is_err() {
                            c.close();
                            return;
                        }
                    }
                    Err(_) => {
                        c.close();
                        return;
                    }
                }
            }
        });
    if let Err(e) = spawned {
        conn.close();
        return Err(e);
    }
    Ok(PumpStream { inner: ours, conn })
}

impl AsyncRead for PumpStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for PumpStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::time::Duration;

    use super::*;

    /// A TCP connection driven with blocking calls, like the Go side.
    struct Tcp {
        s: std::net::TcpStream,
        closed: AtomicBool,
        dropped: Arc<AtomicUsize>,
    }

    impl BlockingConn for Tcp {
        fn read(&self, buf: &mut [u8]) -> io::Result<usize> {
            io::Read::read(&mut &self.s, buf)
        }
        fn write_all(&self, buf: &[u8]) -> io::Result<()> {
            io::Write::write_all(&mut &self.s, buf)
        }
        fn close_write(&self) {
            let _ = self.s.shutdown(std::net::Shutdown::Write);
        }
        fn close(&self) {
            self.closed.store(true, Ordering::SeqCst);
            let _ = self.s.shutdown(std::net::Shutdown::Both);
        }
    }

    impl Drop for Tcp {
        fn drop(&mut self) {
            self.dropped.fetch_add(1, Ordering::SeqCst);
        }
    }

    fn pair() -> (Arc<Tcp>, std::net::TcpStream, Arc<AtomicUsize>) {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let a = std::net::TcpStream::connect(l.local_addr().unwrap()).unwrap();
        let (b, _) = l.accept().unwrap();
        let dropped = Arc::new(AtomicUsize::new(0));
        let conn = Arc::new(Tcp {
            s: a,
            closed: AtomicBool::new(false),
            dropped: dropped.clone(),
        });
        (conn, b, dropped)
    }

    async fn eventually(what: &str, f: impl Fn() -> bool) {
        for _ in 0..200 {
            if f() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("timed out waiting for {what}");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn bytes_flow_both_ways_and_half_close_carries_over() {
        let (conn, remote, dropped) = pair();
        let mut s = stream(conn).unwrap();
        // The remote echoes everything until we stop writing, then closes.
        let echo = std::thread::spawn(move || {
            let mut r = &remote;
            let mut got = Vec::new();
            io::Read::read_to_end(&mut r, &mut got).unwrap();
            io::Write::write_all(&mut r, &got).unwrap();
            got.len()
        });
        // More than one chunk and more than the duplex buffer.
        let data: Vec<u8> = (0..300_000u32).map(|i| (i % 251) as u8).collect();
        let (mut rd, mut wr) = tokio::io::split(&mut s);
        let send = async {
            wr.write_all(&data).await.unwrap();
            wr.shutdown().await.unwrap();
        };
        let mut back = Vec::new();
        let recv = rd.read_to_end(&mut back);
        let ((), n) = tokio::join!(send, recv);
        n.unwrap();
        assert_eq!(echo.join().unwrap(), data.len());
        assert_eq!(back, data);
        drop(s);
        eventually("the connection to be dropped", || {
            dropped.load(Ordering::SeqCst) == 1
        })
        .await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn dropping_the_stream_closes_an_idle_connection() {
        let (conn, remote, dropped) = pair();
        let closed = Arc::new(Mutex::new(conn.clone()));
        let s = stream(conn).unwrap();
        // Nothing is sent either way, so both threads sit in a blocking call.
        tokio::time::sleep(Duration::from_millis(50)).await;
        drop(s);
        eventually("close", || {
            closed.lock().unwrap().closed.load(Ordering::SeqCst)
        })
        .await;
        drop(closed);
        eventually("the connection to be dropped", || {
            dropped.load(Ordering::SeqCst) == 1
        })
        .await;
        // The remote sees the end of the stream.
        let mut buf = [0u8; 1];
        assert_eq!(io::Read::read(&mut &remote, &mut buf).unwrap(), 0);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn remote_close_ends_the_stream() {
        let (conn, remote, _) = pair();
        let mut s = stream(conn).unwrap();
        io::Write::write_all(&mut &remote, b"bye").unwrap();
        drop(remote);
        let mut got = Vec::new();
        s.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, b"bye");
    }
}
