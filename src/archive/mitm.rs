//! Reader for mitmproxy flow files (concatenated tnetstrings).

use anyhow::{Context, Result, bail};
use bytes::Bytes;

use super::{Archive, Exchange, Headers, Timing, header_str};

#[derive(Debug, Clone, PartialEq)]
pub enum Value<'a> {
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    Bytes(&'a [u8]),
    Str(&'a str),
    List(Vec<Value<'a>>),
    Dict(Vec<(Value<'a>, Value<'a>)>),
}

impl<'a> Value<'a> {
    fn get(&self, key: &str) -> Option<&Value<'a>> {
        let Value::Dict(items) = self else {
            return None;
        };
        items
            .iter()
            .find(|(k, _)| k.as_bytes() == Some(key.as_bytes()))
            .map(|(_, v)| v)
    }

    fn as_bytes(&self) -> Option<&'a [u8]> {
        match self {
            Value::Bytes(b) => Some(b),
            Value::Str(s) => Some(s.as_bytes()),
            _ => None,
        }
    }

    fn as_text(&self) -> Option<String> {
        self.as_bytes()
            .map(|b| String::from_utf8_lossy(b).into_owned())
    }

    fn as_f64(&self) -> Option<f64> {
        match self {
            Value::Float(f) => Some(*f),
            Value::Int(i) => Some(*i as f64),
            _ => None,
        }
    }
}

/// Parses one tnetstring and returns it with the remaining input.
pub fn parse_value(data: &[u8]) -> Result<(Value<'_>, &[u8])> {
    let colon = data
        .iter()
        .take(13)
        .position(|b| *b == b':')
        .context("tnetstring: missing length")?;
    let len: usize = std::str::from_utf8(&data[..colon])?.parse()?;
    let start = colon + 1;
    let end = start
        .checked_add(len)
        .context("tnetstring: length overflow")?;
    if end >= data.len() {
        bail!(
            "tnetstring: truncated (need {end} bytes, have {})",
            data.len()
        );
    }
    let payload = &data[start..end];
    let value = match data[end] {
        b'~' => Value::Null,
        b'!' => Value::Bool(payload == b"true"),
        b'#' => Value::Int(std::str::from_utf8(payload)?.parse()?),
        b'^' => Value::Float(std::str::from_utf8(payload)?.parse()?),
        b',' => Value::Bytes(payload),
        b';' => Value::Str(std::str::from_utf8(payload)?),
        b']' => {
            let (mut items, mut rest) = (Vec::new(), payload);
            while !rest.is_empty() {
                let (v, r) = parse_value(rest)?;
                items.push(v);
                rest = r;
            }
            Value::List(items)
        }
        b'}' => {
            let (mut items, mut rest) = (Vec::new(), payload);
            while !rest.is_empty() {
                let (k, r) = parse_value(rest)?;
                let (v, r) = parse_value(r)?;
                items.push((k, v));
                rest = r;
            }
            Value::Dict(items)
        }
        t => bail!("tnetstring: unknown type tag {:?}", t as char),
    };
    Ok((value, &data[end + 1..]))
}

pub fn parse(mut data: &[u8]) -> Result<Archive> {
    let mut archive = Archive::default();
    while !data.is_empty() {
        let (flow, rest) = parse_value(data)?;
        data = rest;
        match exchange(&flow) {
            Ok(e) => archive.exchanges.push(e),
            Err(reason) => *archive.skipped.entry(reason).or_default() += 1,
        }
    }
    Ok(archive)
}

fn exchange(flow: &Value) -> std::result::Result<Exchange, &'static str> {
    if flow.get("type").and_then(Value::as_bytes) != Some(b"http") {
        return Err("not an HTTP flow");
    }
    if matches!(flow.get("websocket"), Some(Value::Dict(_))) {
        return Err("websocket");
    }
    let req = flow.get("request").ok_or("no request")?;
    let resp = match flow.get("response") {
        Some(r @ Value::Dict(_)) => r,
        _ => return Err("no response recorded"),
    };
    let body = resp
        .get("content")
        .and_then(Value::as_bytes)
        .ok_or("response body missing")?;
    let text = |v: &Value, k| v.get(k).and_then(Value::as_text).unwrap_or_default();
    let time = |v: &Value, k| v.get(k).and_then(Value::as_f64);

    let request_headers = headers(req);
    let scheme = text(req, "scheme");
    let mut port = match req.get("port") {
        Some(Value::Int(p)) => *p as u16,
        _ => 443,
    };
    // Same precedence as mitmproxy's pretty_host: what the client asked for,
    // not the address that was dialled.
    let authority = header_str(&request_headers, "host")
        .map(str::to_owned)
        .or_else(|| Some(text(req, "authority")).filter(|a| !a.is_empty()));
    let host = match authority {
        Some(a) => {
            let (h, p) = split_authority(&a);
            if let Some(p) = p {
                port = p;
            }
            h
        }
        None => text(req, "host").to_ascii_lowercase(),
    };
    let timing = match (
        time(req, "timestamp_end"),
        time(resp, "timestamp_start"),
        time(resp, "timestamp_end"),
    ) {
        (Some(sent), Some(first), Some(last)) => Some(Timing {
            ttfb: (first - sent).max(0.0),
            body: (last - first).max(0.0),
        }),
        _ => None,
    };
    let status = match resp.get("status_code") {
        Some(Value::Int(s)) => *s as u16,
        _ => return Err("no status code"),
    };
    Ok(Exchange {
        method: text(req, "method"),
        scheme,
        host,
        port,
        target: text(req, "path"),
        request_headers,
        request_body: Bytes::copy_from_slice(
            req.get("content")
                .and_then(Value::as_bytes)
                .unwrap_or_default(),
        ),
        status,
        headers: headers(resp),
        body: Bytes::copy_from_slice(body),
        http_version: text(resp, "http_version"),
        timing,
        started: time(req, "timestamp_start"),
    })
}

pub fn split_authority(authority: &str) -> (String, Option<u16>) {
    if let Some((h, p)) = authority.rsplit_once(':')
        && let Ok(p) = p.parse()
    {
        return (h.to_ascii_lowercase(), Some(p));
    }
    (authority.to_ascii_lowercase(), None)
}

fn headers(message: &Value) -> Headers {
    let Some(Value::List(items)) = message.get("headers") else {
        return Vec::new();
    };
    items
        .iter()
        .filter_map(|pair| {
            let Value::List(kv) = pair else { return None };
            Some((
                kv.first()?.as_text()?,
                Bytes::copy_from_slice(kv.get(1)?.as_bytes()?),
            ))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_nested_values() {
        let (v, rest) = parse_value(b"16:1:a,2:12#1:b;0:~}3:1.5^").unwrap();
        assert_eq!(v.get("a"), Some(&Value::Int(12)));
        assert_eq!(v.get("b"), Some(&Value::Null));
        assert_eq!(parse_value(rest).unwrap().0, Value::Float(1.5));
    }

    #[test]
    fn rejects_truncated_input() {
        assert!(parse_value(b"5:abc,").is_err());
        assert!(parse_value(b"99999999999999999999:").is_err());
        assert!(parse_value(b"3:abc?").is_err());
    }

    #[test]
    fn authority_with_and_without_port() {
        assert_eq!(split_authority("A.com:8443"), ("a.com".into(), Some(8443)));
        assert_eq!(split_authority("a.com"), ("a.com".into(), None));
    }
}
