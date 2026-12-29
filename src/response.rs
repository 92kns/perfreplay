//! Turns a recorded exchange into the response sent to the browser.

use std::io::Read;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Result, bail};
use bytes::Bytes;
use http::{HeaderMap, HeaderName, HeaderValue};
use httpdate::{fmt_http_date, parse_http_date};

use crate::archive::{Exchange, header, header_str};

const HOP_BY_HOP: [&str; 7] = [
    "connection",
    "keep-alive",
    "proxy-connection",
    "transfer-encoding",
    "te",
    "trailer",
    "upgrade",
];

pub struct Prepared {
    pub headers: HeaderMap,
    pub body: Bytes,
    /// Whether the origin declared a length. Not added when it didn't.
    pub declared_length: bool,
    /// Set when the body had to be decoded for this client.
    pub decoded_from: Option<String>,
}

pub fn prepare(e: &Exchange, accept_encoding: &str, now: SystemTime) -> Result<Prepared> {
    let mut body = e.body.clone();
    let mut decoded_from = None;
    if let Some(ce) = header_str(&e.headers, "content-encoding")
        && !body.is_empty()
        && !accepts(accept_encoding, ce)
    {
        body = decode(ce, &body)?.into();
        decoded_from = Some(ce.to_owned());
    }
    let recorded = header_str(&e.headers, "date")
        .and_then(|d| parse_http_date(d).ok())
        .or_else(|| Some(UNIX_EPOCH + Duration::try_from_secs_f64(e.started?).ok()?));
    let shift = recorded
        .and_then(|r| now.duration_since(r).ok())
        .unwrap_or_default();

    let mut headers = HeaderMap::with_capacity(e.headers.len());
    for (name, value) in &e.headers {
        let lower = name.to_ascii_lowercase();
        if HOP_BY_HOP.contains(&lower.as_str())
            || lower == "content-length"
            || (decoded_from.is_some() && lower == "content-encoding")
        {
            continue;
        }
        let shifted = match lower.as_str() {
            "date" | "expires" | "last-modified" => shift_date(value, shift),
            "set-cookie" => shift_cookie(value, shift),
            _ => None,
        };
        let value = shifted.map_or_else(
            || HeaderValue::from_maybe_shared(value.clone()),
            |v| HeaderValue::from_str(&v),
        );
        let (Ok(name), Ok(value)) = (HeaderName::from_bytes(lower.as_bytes()), value) else {
            continue;
        };
        headers.append(name, value);
    }
    Ok(Prepared {
        headers,
        declared_length: header(&e.headers, "content-length").is_some(),
        body,
        decoded_from,
    })
}

fn accepts(accept: &str, encoding: &str) -> bool {
    encoding.split(',').all(|want| {
        let want = want.trim();
        want.eq_ignore_ascii_case("identity")
            || accept.split(',').any(|a| {
                let mut parts = a.split(';');
                let name = parts.next().unwrap_or("").trim();
                let refused =
                    parts.any(|q| matches!(q.trim(), "q=0" | "q=0.0" | "q=0.00" | "q=0.000"));
                name.eq_ignore_ascii_case(want) && !refused
            })
    })
}

pub fn decode(encodings: &str, body: &[u8]) -> Result<Vec<u8>> {
    let mut data = body.to_vec();
    for encoding in encodings.rsplit(',') {
        let mut out = Vec::new();
        match encoding.trim().to_ascii_lowercase().as_str() {
            "" | "identity" => continue,
            "gzip" | "x-gzip" => {
                flate2::read::MultiGzDecoder::new(&data[..]).read_to_end(&mut out)?;
            }
            "deflate" => {
                if flate2::read::ZlibDecoder::new(&data[..])
                    .read_to_end(&mut out)
                    .is_err()
                {
                    out.clear();
                    flate2::read::DeflateDecoder::new(&data[..]).read_to_end(&mut out)?;
                }
            }
            "br" => {
                brotli::Decompressor::new(&data[..], 1 << 16).read_to_end(&mut out)?;
            }
            "zstd" => out = zstd::decode_all(&data[..])?,
            other => bail!("cannot decode content-encoding {other}"),
        }
        data = out;
    }
    Ok(data)
}

fn shift_date(value: &[u8], shift: Duration) -> Option<String> {
    let t = parse_http_date(std::str::from_utf8(value).ok()?).ok()?;
    // "Expires: Thu, 01 Jan 1970" and similar mean "already stale"; keep them.
    if t.duration_since(UNIX_EPOCH).ok()? < Duration::from_secs(86_400 * 365) {
        return None;
    }
    Some(fmt_http_date(t + shift))
}

/// Moves a cookie's absolute expiry, so old archives keep setting live cookies
/// while deletions (dates before the recording) stay deletions.
fn shift_cookie(value: &[u8], shift: Duration) -> Option<String> {
    let cookie = std::str::from_utf8(value).ok()?;
    let mut changed = false;
    let parts: Vec<String> = cookie
        .split(';')
        .map(|part| {
            if let Some((k, v)) = part.split_once('=')
                && k.trim().eq_ignore_ascii_case("expires")
                && let Some(d) = shift_date(v.trim().replace('-', " ").as_bytes(), shift)
            {
                changed = true;
                return format!("{k}={d}");
            }
            part.to_owned()
        })
        .collect();
    changed.then(|| parts.join(";"))
}

#[cfg(test)]
mod tests {
    use super::*;

    const DAY: Duration = Duration::from_secs(86_400);

    #[test]
    fn negotiates_encodings() {
        assert!(accepts("gzip, deflate, br, zstd", "br"));
        assert!(!accepts("gzip, br;q=0", "br"));
        assert!(!accepts("gzip", "br"));
        assert!(!accepts("", "gzip"));
        assert!(accepts("", "identity"));
    }

    #[test]
    fn shifts_dates_and_cookies() {
        assert_eq!(
            shift_date(b"Wed, 09 Dec 2026 10:00:00 GMT", DAY).unwrap(),
            "Thu, 10 Dec 2026 10:00:00 GMT"
        );
        assert_eq!(shift_date(b"0", DAY), None);
        assert_eq!(
            shift_cookie(b"a=b; Expires=Wed, 09-Dec-2026 10:00:00 GMT; Secure", DAY).unwrap(),
            "a=b; Expires=Thu, 10 Dec 2026 10:00:00 GMT; Secure"
        );
        assert_eq!(
            shift_cookie(b"a=; expires=Thu, 01 Jan 1970 00:00:00 GMT", DAY),
            None
        );
    }

    #[test]
    fn decodes_each_encoding() {
        use std::io::Write;
        let text = b"hello hello hello".to_vec();
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), Default::default());
        gz.write_all(&text).unwrap();
        assert_eq!(decode("gzip", &gz.finish().unwrap()).unwrap(), text);
        assert_eq!(
            decode("zstd", &zstd::encode_all(&text[..], 1).unwrap()).unwrap(),
            text
        );
        assert!(decode("dcb", b"x").is_err());
    }
}
