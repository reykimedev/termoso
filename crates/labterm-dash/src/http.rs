//! Just enough HTTP/1.1 for `GET`s to a Kubernetes API server over one kept-alive TLS
//! connection: a request encoder and a response parser that the caller feeds bytes.
//! No compression is asked for, so bodies arrive as they are.

use crate::{Error, Result};

/// Largest response accepted, in bytes (a pod list of a big cluster runs to tens of MB).
pub const MAX_RESPONSE: usize = 64 * 1024 * 1024;

/// `GET path` with a bearer token if there is one.
pub fn get(host: &str, path: &str, bearer: Option<&str>) -> Vec<u8> {
    get_accept(host, path, bearer, "application/json")
}

/// `GET path` asking for `accept` (a server-side `Table`, say).
pub fn get_accept(host: &str, path: &str, bearer: Option<&str>, accept: &str) -> Vec<u8> {
    let mut r = format!(
        "GET {path} HTTP/1.1\r\nHost: {host}\r\nAccept: {accept}\r\nUser-Agent: labterm-dashboard\r\nConnection: keep-alive\r\n"
    );
    if let Some(t) = bearer {
        r.push_str("Authorization: Bearer ");
        r.push_str(t.trim());
        r.push_str("\r\n");
    }
    r.push_str("\r\n");
    r.into_bytes()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Response {
    pub status: u16,
    pub body: Vec<u8>,
    /// The server closes the connection after this response.
    pub close: bool,
}

/// Try to read one whole response from the start of `buf`. `Ok(None)` = more bytes needed;
/// `Ok(Some((response, used)))` = done, the first `used` bytes belong to it. `eof` says the
/// connection ended, which completes a body that has neither a length nor chunks.
pub fn parse(buf: &[u8], eof: bool) -> Result<Option<(Response, usize)>> {
    let Some(head_end) = find(buf, b"\r\n\r\n") else {
        if buf.len() > 64 * 1024 {
            return Err(Error::Parse("response header too long".into()));
        }
        return if eof {
            Err(Error::Parse("connection closed before the answer".into()))
        } else {
            Ok(None)
        };
    };
    let head = std::str::from_utf8(&buf[..head_end])
        .map_err(|_| Error::Parse("response header is not text".into()))?;
    let mut lines = head.split("\r\n");
    let status_line = lines.next().unwrap_or("");
    let mut parts = status_line.splitn(3, ' ');
    let version = parts.next().unwrap_or("");
    if !version.starts_with("HTTP/1.") {
        return Err(Error::Parse(format!("not an HTTP answer: {status_line}")));
    }
    let status: u16 = parts
        .next()
        .and_then(|c| c.parse().ok())
        .ok_or_else(|| Error::Parse(format!("bad status line: {status_line}")))?;
    let mut length: Option<usize> = None;
    let mut chunked = false;
    let mut close = version == "HTTP/1.0";
    for l in lines {
        let Some((k, v)) = l.split_once(':') else {
            continue;
        };
        let v = v.trim();
        match k.trim().to_ascii_lowercase().as_str() {
            "content-length" => {
                length = Some(
                    v.parse()
                        .map_err(|_| Error::Parse("bad Content-Length".into()))?,
                )
            }
            "transfer-encoding" => chunked = v.to_ascii_lowercase().contains("chunked"),
            "connection" => close = v.eq_ignore_ascii_case("close"),
            _ => {}
        }
    }
    let body_start = head_end + 4;
    let rest = &buf[body_start..];
    if chunked {
        let mut body = Vec::new();
        let mut at = 0;
        loop {
            let Some(line_end) = find(&rest[at..], b"\r\n") else {
                return need_more(eof);
            };
            let size_text = std::str::from_utf8(&rest[at..at + line_end])
                .map_err(|_| Error::Parse("bad chunk size".into()))?;
            let size_text = size_text.split(';').next().unwrap_or("").trim();
            let size = usize::from_str_radix(size_text, 16)
                .map_err(|_| Error::Parse("bad chunk size".into()))?;
            at += line_end + 2;
            if size == 0 {
                // Trailers end with an empty line.
                let Some(end) = find(&rest[at..], b"\r\n") else {
                    return need_more(eof);
                };
                if end == 0 {
                    at += 2;
                } else {
                    let Some(t) = find(&rest[at..], b"\r\n\r\n") else {
                        return need_more(eof);
                    };
                    at += t + 4;
                }
                return Ok(Some((
                    Response {
                        status,
                        body,
                        close,
                    },
                    body_start + at,
                )));
            }
            if body.len() + size > MAX_RESPONSE {
                return Err(Error::Parse("response too large".into()));
            }
            if rest.len() < at + size + 2 {
                return need_more(eof);
            }
            body.extend_from_slice(&rest[at..at + size]);
            at += size + 2;
        }
    }
    if let Some(len) = length {
        if len > MAX_RESPONSE {
            return Err(Error::Parse("response too large".into()));
        }
        if rest.len() < len {
            return need_more(eof);
        }
        return Ok(Some((
            Response {
                status,
                body: rest[..len].to_vec(),
                close,
            },
            body_start + len,
        )));
    }
    if status == 204 || status == 304 || (100..200).contains(&status) {
        return Ok(Some((
            Response {
                status,
                body: Vec::new(),
                close,
            },
            body_start,
        )));
    }
    // Until the connection closes.
    if rest.len() > MAX_RESPONSE {
        return Err(Error::Parse("response too large".into()));
    }
    if eof {
        Ok(Some((
            Response {
                status,
                body: rest.to_vec(),
                close: true,
            },
            buf.len(),
        )))
    } else {
        Ok(None)
    }
}

fn need_more<T>(eof: bool) -> Result<Option<T>> {
    if eof {
        Err(Error::Parse(
            "connection closed in the middle of the answer".into(),
        ))
    } else {
        Ok(None)
    }
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_has_token() {
        let r =
            String::from_utf8(get("k8s.example.com:6443", "/api/v1/nodes", Some("abc"))).unwrap();
        assert!(r.starts_with("GET /api/v1/nodes HTTP/1.1\r\nHost: k8s.example.com:6443\r\n"));
        assert!(r.contains("Authorization: Bearer abc\r\n"));
        assert!(r.ends_with("\r\n\r\n"));
    }

    #[test]
    fn content_length_and_keep_alive() {
        let two = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nokHTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n";
        let (r, used) = parse(two, false).unwrap().unwrap();
        assert_eq!(
            (r.status, r.body.as_slice(), r.close),
            (200, &b"ok"[..], false)
        );
        let (r2, _) = parse(&two[used..], false).unwrap().unwrap();
        assert_eq!(r2.status, 404);
        assert_eq!(parse(&two[..20], false).unwrap(), None);
    }

    #[test]
    fn chunked() {
        let b = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n2;x=y\r\nde\r\n0\r\n\r\n";
        let (r, used) = parse(b, false).unwrap().unwrap();
        assert_eq!(r.body, b"abcde");
        assert_eq!(used, b.len());
        assert_eq!(parse(&b[..b.len() - 3], false).unwrap(), None);
        assert!(parse(&b[..b.len() - 3], true).is_err());
    }

    #[test]
    fn until_close() {
        let b = b"HTTP/1.0 200 OK\r\n\r\nhello";
        assert_eq!(parse(b, false).unwrap(), None);
        let (r, _) = parse(b, true).unwrap().unwrap();
        assert_eq!(r.body, b"hello");
        assert!(r.close);
    }
}
