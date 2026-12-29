//! Archive-independent model of a recording, plus format detection.

pub mod mitm;
pub mod wprgo;

use std::collections::{BTreeMap, HashMap};
use std::path::Path;

use anyhow::{Context, Result, bail};
use bytes::Bytes;

/// Header list in recorded order. Names keep their recorded case.
pub type Headers = Vec<(String, Bytes)>;

pub fn header<'a>(headers: &'a Headers, name: &str) -> Option<&'a [u8]> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_ref())
}

pub fn header_str<'a>(headers: &'a Headers, name: &str) -> Option<&'a str> {
    header(headers, name).and_then(|v| std::str::from_utf8(v).ok())
}

/// Seconds, relative to the end of the request.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Timing {
    pub ttfb: f64,
    pub body: f64,
}

#[derive(Debug, Clone)]
pub struct Exchange {
    pub method: String,
    pub scheme: String,
    /// Lower-case, without port.
    pub host: String,
    pub port: u16,
    /// Path and query exactly as recorded.
    pub target: String,
    pub request_headers: Headers,
    pub request_body: Bytes,
    pub status: u16,
    pub headers: Headers,
    pub body: Bytes,
    /// Protocol the response was recorded over, e.g. "HTTP/2.0".
    pub http_version: String,
    pub timing: Option<Timing>,
    /// Unix time the request was sent, when the format stores it.
    pub started: Option<f64>,
}

impl Exchange {
    /// Whether HTTP forbids a body here, whatever the headers say.
    pub fn is_bodyless(&self) -> bool {
        self.method == "HEAD" || matches!(self.status, 100..=199 | 204 | 304)
    }

    pub fn url(&self) -> String {
        let default = if self.scheme == "https" { 443 } else { 80 };
        if self.port == default {
            format!("{}://{}{}", self.scheme, self.host, self.target)
        } else {
            format!(
                "{}://{}:{}{}",
                self.scheme, self.host, self.port, self.target
            )
        }
    }
}

#[derive(Debug, Default)]
pub struct Archive {
    pub exchanges: Vec<Exchange>,
    /// Host to ALPN id, when the format records it.
    pub alpn: HashMap<String, String>,
    /// Entries that cannot be replayed, by reason.
    pub skipped: BTreeMap<&'static str, usize>,
}

impl Archive {
    pub fn load(path: &Path) -> Result<Self> {
        let data = std::fs::read(path).with_context(|| format!("reading {}", path.display()))?;
        Self::parse(data).with_context(|| format!("parsing {}", path.display()))
    }

    fn parse(data: Vec<u8>) -> Result<Self> {
        if data.starts_with(b"PK\x03\x04") {
            return mitm::parse(&unzip_dump(data)?);
        }
        if data.starts_with(&[0x1f, 0x8b]) {
            return wprgo::parse(&data);
        }
        if data.first().is_some_and(u8::is_ascii_digit) {
            return mitm::parse(&data);
        }
        bail!("unknown archive format (expected mitmproxy flows, a mozproxy zip, or .wprgo)")
    }

    pub fn load_all<P: AsRef<Path>>(paths: &[P]) -> Result<Self> {
        let mut merged = Self::default();
        for path in paths {
            let a = Self::load(path.as_ref())?;
            merged.exchanges.extend(a.exchanges);
            merged.alpn.extend(a.alpn);
            for (reason, n) in a.skipped {
                *merged.skipped.entry(reason).or_default() += n;
            }
        }
        if merged.exchanges.is_empty() {
            bail!("no replayable exchanges in archive");
        }
        Ok(merged)
    }

    /// ALPN per host, inferred from recorded responses where not stored.
    pub fn alpn_by_host(&self) -> HashMap<String, bool> {
        let mut h2: HashMap<String, bool> = HashMap::new();
        for e in self.exchanges.iter().filter(|e| e.scheme == "https") {
            *h2.entry(e.host.clone()).or_default() |=
                e.http_version.starts_with("HTTP/2") || e.http_version.starts_with("HTTP/3");
        }
        for (host, proto) in &self.alpn {
            h2.insert(host.clone(), proto == "h2");
        }
        h2
    }
}

fn unzip_dump(data: Vec<u8>) -> Result<Vec<u8>> {
    use std::io::Read;
    let mut zip = zip::ZipArchive::new(std::io::Cursor::new(data))?;
    let mut out = Vec::new();
    // Flow files can be concatenated, so several recordings become one.
    for i in 0..zip.len() {
        let mut file = zip.by_index(i)?;
        if file.name_raw().ends_with(b".mp") {
            file.read_to_end(&mut out)?;
        }
    }
    if out.is_empty() {
        bail!("zip contains no .mp recording");
    }
    Ok(out)
}
