//! Reader and writer for Web Page Replay Go archives: gzipped JSON holding
//! base64 HTTP/1.1 serializations of each request and response.

use std::collections::BTreeMap;
use std::io::{Read, Write};

use anyhow::{Context, Result, bail};
use base64::{Engine, engine::general_purpose::STANDARD};
use bytes::Bytes;
use serde::{Deserialize, Serialize};

use super::mitm::split_authority;
use super::{Archive, Exchange, Headers, header_str};

type Requests = BTreeMap<String, BTreeMap<String, Vec<Entry>>>;

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct ReadFile {
    requests: Requests,
    #[serde(default)]
    negotiated_protocol: Option<BTreeMap<String, String>>,
}

#[derive(Serialize)]
#[serde(rename_all = "PascalCase")]
struct WriteFile {
    requests: Requests,
    negotiated_protocol: BTreeMap<String, String>,
    deterministic_time_seed_ms: i64,
    injected_scripts: BTreeMap<String, String>,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Entry {
    serialized_request: Option<String>,
    serialized_response: Option<String>,
    #[serde(default)]
    last_served_session_id: u32,
}

pub fn parse(data: &[u8]) -> Result<Archive> {
    let mut json = Vec::new();
    flate2::read::MultiGzDecoder::new(data).read_to_end(&mut json)?;
    let file: ReadFile = serde_json::from_slice(&json)?;
    let mut archive = Archive {
        alpn: file
            .negotiated_protocol
            .unwrap_or_default()
            .into_iter()
            .map(|(host, proto)| (host.to_ascii_lowercase(), proto))
            .collect(),
        ..Archive::default()
    };
    for (url, entries) in file.requests.values().flatten() {
        for entry in entries {
            let Some(response) = entry
                .serialized_response
                .as_deref()
                .filter(|r| !r.is_empty())
            else {
                *archive.skipped.entry("no response recorded").or_default() += 1;
                continue;
            };
            let request = STANDARD.decode(entry.serialized_request.as_deref().unwrap_or(""))?;
            let response = STANDARD.decode(response)?;
            let e = exchange(url, &request, &response).with_context(|| format!("entry {url}"))?;
            archive.exchanges.push(e);
        }
    }
    Ok(archive)
}

fn exchange(url: &str, request: &[u8], response: &[u8]) -> Result<Exchange> {
    let (scheme, rest) = url.split_once("://").context("relative URL")?;
    let split = rest.find(['/', '?']).unwrap_or(rest.len());
    let (host, port) = split_authority(&rest[..split]);
    let target = match &rest[split..] {
        "" => "/".to_owned(),
        t if t.starts_with('?') => format!("/{t}"),
        t => t.to_owned(),
    };

    let mut storage = [httparse::EMPTY_HEADER; 256];
    let mut req = httparse::Request::new(&mut storage);
    let httparse::Status::Complete(at) = req.parse(request)? else {
        bail!("truncated request");
    };
    let method = req.method.unwrap_or("GET").to_owned();
    let request_headers = owned(req.headers);
    let request_body = body(&request_headers, &request[at..])?;

    // Go writes the original protocol into the status line ("HTTP/2.0 200 OK"),
    // which httparse rejects.
    let version_len = response
        .iter()
        .position(|b| *b == b' ')
        .context("bad status line")?;
    let http_version = String::from_utf8_lossy(&response[..version_len]).into_owned();
    let response = [b"HTTP/1.1", &response[version_len..]].concat();
    let mut storage = [httparse::EMPTY_HEADER; 256];
    let mut resp = httparse::Response::new(&mut storage);
    let httparse::Status::Complete(at) = resp.parse(&response)? else {
        bail!("truncated response");
    };
    let status = resp.code.context("no status code")?;
    let headers = owned(resp.headers);
    // HEAD, 204 and 304 can declare a length or chunking without a body.
    let body = if method == "HEAD" || matches!(status, 100..=199 | 204 | 304) {
        Bytes::new()
    } else {
        body(&headers, &response[at..])?
    };

    Ok(Exchange {
        method,
        port: port.unwrap_or(if scheme == "https" { 443 } else { 80 }),
        scheme: scheme.to_owned(),
        host,
        target,
        request_headers,
        request_body,
        status,
        headers,
        body,
        http_version,
        timing: None,
        started: None,
    })
}

fn owned(headers: &[httparse::Header]) -> Headers {
    headers
        .iter()
        .map(|h| (h.name.to_owned(), Bytes::copy_from_slice(h.value)))
        .collect()
}

fn body(headers: &Headers, raw: &[u8]) -> Result<Bytes> {
    let chunked = header_str(headers, "transfer-encoding")
        .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"));
    if !chunked {
        return Ok(Bytes::copy_from_slice(raw));
    }
    let (mut out, mut rest) = (Vec::with_capacity(raw.len()), raw);
    loop {
        let httparse::Status::Complete((at, len)) =
            httparse::parse_chunk_size(rest).map_err(|_| anyhow::anyhow!("bad chunk size"))?
        else {
            bail!("truncated chunked body");
        };
        if len == 0 {
            return Ok(out.into());
        }
        let end = at + len as usize;
        out.extend_from_slice(rest.get(at..end).context("truncated chunk")?);
        rest = rest.get(end + 2..).context("truncated chunk")?;
    }
}

/// Writes an archive WPR Go can replay. Timing and duplicate order across
/// URLs are lost, because the format has no place for them.
pub fn write(archive: &Archive, out: impl Write) -> Result<()> {
    let mut requests = Requests::new();
    for e in &archive.exchanges {
        let default = if e.scheme == "https" { 443 } else { 80 };
        let host = if e.port == default {
            e.host.clone()
        } else {
            format!("{}:{}", e.host, e.port)
        };
        let mut req =
            format!("{} {} HTTP/1.1\r\nHost: {host}\r\n", e.method, e.target).into_bytes();
        let length = (!e.request_body.is_empty()).then(|| e.request_body.len().to_string());
        message(&mut req, &e.request_headers, &e.request_body, length);
        let reason = http::StatusCode::from_u16(e.status)
            .ok()
            .and_then(|s| s.canonical_reason())
            .unwrap_or("Unknown");
        let version = if e.http_version.starts_with("HTTP/2") {
            "HTTP/2.0"
        } else {
            "HTTP/1.1"
        };
        let mut resp = format!("{version} {} {reason}\r\n", e.status).into_bytes();
        // Without a declared length the body runs to the end of the entry.
        let length = header_str(&e.headers, "content-length").map(|declared| {
            if e.is_bodyless() {
                declared.to_owned()
            } else {
                e.body.len().to_string()
            }
        });
        let content: &[u8] = if e.is_bodyless() { b"" } else { &e.body };
        message(&mut resp, &e.headers, content, length);
        requests
            .entry(host)
            .or_default()
            .entry(e.url())
            .or_default()
            .push(Entry {
                serialized_request: Some(STANDARD.encode(req)),
                serialized_response: Some(STANDARD.encode(resp)),
                last_served_session_id: 0,
            });
    }
    let negotiated_protocol = archive
        .alpn_by_host()
        .into_iter()
        .map(|(h, h2)| (h, if h2 { "h2" } else { "http/1.1" }.to_owned()))
        .collect();
    let file = WriteFile {
        requests,
        negotiated_protocol,
        deterministic_time_seed_ms: 0,
        injected_scripts: BTreeMap::new(),
    };
    let mut gz = flate2::write::GzEncoder::new(out, flate2::Compression::fast());
    serde_json::to_writer(&mut gz, &file)?;
    gz.finish()?;
    Ok(())
}

fn message(out: &mut Vec<u8>, headers: &Headers, body: &[u8], length: Option<String>) {
    for (k, v) in headers {
        let skip = ["host", "content-length", "transfer-encoding", "connection"];
        if k.starts_with(':') || skip.iter().any(|s| k.eq_ignore_ascii_case(s)) {
            continue;
        }
        out.extend_from_slice(k.as_bytes());
        out.extend_from_slice(b": ");
        out.extend_from_slice(v);
        out.extend_from_slice(b"\r\n");
    }
    if let Some(length) = length {
        out.extend_from_slice(format!("Content-Length: {length}\r\n").as_bytes());
    }
    out.extend_from_slice(b"\r\n");
    out.extend_from_slice(body);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dechunks() {
        let h = vec![("Transfer-Encoding".to_owned(), Bytes::from("chunked"))];
        assert_eq!(
            body(&h, b"3\r\nabc\r\n2\r\nde\r\n0\r\n\r\n").unwrap(),
            "abcde"
        );
        assert!(body(&h, b"9\r\nabc").is_err());
    }

    #[test]
    fn round_trips() {
        let e = exchange(
            "https://a.com/x?q=1",
            b"GET /x?q=1 HTTP/1.1\r\nHost: a.com\r\nAccept: */*\r\n\r\n",
            b"HTTP/2.0 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\n\r\nhi",
        )
        .unwrap();
        let mut buf = Vec::new();
        write(
            &Archive {
                exchanges: vec![e],
                ..Default::default()
            },
            &mut buf,
        )
        .unwrap();
        let back = parse(&buf).unwrap();
        let e = &back.exchanges[0];
        assert_eq!(
            (e.url().as_str(), e.status, &e.body[..]),
            ("https://a.com/x?q=1", 200, &b"hi"[..])
        );
        assert!(back.alpn_by_host()["a.com"]);
    }

    #[test]
    fn bodyless_entries_do_not_break_the_archive() {
        let head = exchange(
            "https://a.com/f",
            b"HEAD /f HTTP/1.1\r\nHost: a.com\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n",
        )
        .unwrap();
        assert!(head.body.is_empty());
        let head = exchange(
            "https://a.com/f",
            b"HEAD /f HTTP/1.1\r\nHost: a.com\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\n\r\n",
        )
        .unwrap();
        let open_ended = exchange(
            "https://a.com/g",
            b"GET /g HTTP/1.1\r\nHost: a.com\r\n\r\n",
            b"HTTP/2.0 200 OK\r\n\r\nhello",
        )
        .unwrap();
        let mut buf = Vec::new();
        let archive = Archive {
            exchanges: vec![head, open_ended],
            ..Default::default()
        };
        write(&archive, &mut buf).unwrap();
        let back = parse(&buf).unwrap().exchanges;
        assert_eq!(header_str(&back[0].headers, "content-length"), Some("7"));
        assert_eq!(header_str(&back[1].headers, "content-length"), None);
        assert_eq!(back[1].body, "hello");
    }
}
