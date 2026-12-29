//! Finds properties of a recording that make replay differ from the live site.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt;

use serde::Serialize;

use crate::archive::{Archive, header_str};
use crate::matcher::only_304;
use crate::response::decode;

/// Present in both WPR's deterministic.js and mozproxy's copy of it.
const DETERMINISTIC_MARKER: &[u8] = b"random_count_threshold";

#[derive(Debug, Default, Serialize)]
pub struct Report {
    pub entries: usize,
    pub hosts: usize,
    pub urls: usize,
    pub body_bytes: usize,
    pub has_timing: bool,
    pub skipped: BTreeMap<&'static str, usize>,
    pub statuses: BTreeMap<u16, usize>,
    pub encodings: BTreeMap<String, usize>,
    pub protocols: BTreeMap<String, usize>,
    pub html: usize,
    /// HTML with a Date/Math.random override injected at record time.
    pub html_deterministic: usize,
    pub html_uncompressed_bytes: usize,
    /// URLs recorded more than once with different status or body.
    pub ambiguous_urls: usize,
    /// URLs whose newest recorded response is a 304 although a full one exists.
    pub newest_is_304: Vec<String>,
    /// URLs with nothing but 304s: a cold cache gets no content.
    pub only_304: Vec<String>,
    /// Encodings that need state the replay server doesn't have.
    pub undecodable: Vec<String>,
}

pub fn inspect(archive: &Archive) -> Report {
    let mut r = Report {
        entries: archive.exchanges.len(),
        skipped: archive.skipped.clone(),
        has_timing: archive.exchanges.iter().any(|e| e.timing.is_some()),
        only_304: only_304(archive),
        ..Default::default()
    };
    let mut hosts = HashSet::new();
    let mut by_url: HashMap<(String, String), Vec<usize>> = HashMap::new();
    for (i, e) in archive.exchanges.iter().enumerate() {
        hosts.insert(&e.host);
        by_url
            .entry((e.method.clone(), e.url()))
            .or_default()
            .push(i);
        r.body_bytes += e.body.len();
        *r.statuses.entry(e.status).or_default() += 1;
        *r.protocols.entry(e.http_version.clone()).or_default() += 1;
        let encoding = header_str(&e.headers, "content-encoding").unwrap_or("identity");
        *r.encodings.entry(encoding.to_owned()).or_default() += 1;
        let decoded = decode(encoding, &e.body);
        if decoded.is_err() && !e.body.is_empty() {
            r.undecodable.push(format!("{} ({encoding})", e.url()));
        }
        if header_str(&e.headers, "content-type").is_some_and(|c| c.contains("text/html")) {
            r.html += 1;
            if encoding == "identity" {
                r.html_uncompressed_bytes += e.body.len();
            }
            let injected = decoded.is_ok_and(|b| {
                b.windows(DETERMINISTIC_MARKER.len())
                    .any(|w| w == DETERMINISTIC_MARKER)
            });
            r.html_deterministic += usize::from(injected);
        }
    }
    r.hosts = hosts.len();
    r.urls = by_url.len();
    let at = |i: usize| &archive.exchanges[i];
    for ((_, url), list) in &by_url {
        let first = at(list[0]);
        if list
            .iter()
            .any(|&i| at(i).status != first.status || at(i).body != first.body)
        {
            r.ambiguous_urls += 1;
        }
        let newest = at(*list.last().expect("never empty"));
        if newest.status == 304 && list.iter().any(|&i| at(i).status == 200) {
            r.newest_is_304.push(url.clone());
        }
    }
    r.newest_is_304.sort();
    r
}

impl fmt::Display for Report {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(
            f,
            "{} entries, {} URLs, {} hosts, {:.1} MB, timing: {}",
            self.entries,
            self.urls,
            self.hosts,
            self.body_bytes as f64 / 1e6,
            if self.has_timing { "yes" } else { "no" }
        )?;
        writeln!(f, "status     {:?}", self.statuses)?;
        writeln!(f, "encoding   {:?}", self.encodings)?;
        writeln!(f, "protocol   {:?}", self.protocols)?;
        writeln!(f, "skipped    {:?}", self.skipped)?;
        writeln!(
            f,
            "html       {} documents, {} with injected deterministic.js, {:.1} MB stored uncompressed",
            self.html,
            self.html_deterministic,
            self.html_uncompressed_bytes as f64 / 1e6
        )?;
        writeln!(
            f,
            "ambiguous  {} URLs recorded with differing responses",
            self.ambiguous_urls
        )?;
        for (label, urls) in [
            (
                "newest response is a 304, older one has the content",
                &self.newest_is_304,
            ),
            ("only 304 recorded", &self.only_304),
            ("cannot be decoded", &self.undecodable),
        ] {
            if urls.is_empty() {
                continue;
            }
            writeln!(f, "hazard: {label}: {}", urls.len())?;
            for u in urls.iter().take(5) {
                writeln!(f, "  {}", u.chars().take(140).collect::<String>())?;
            }
        }
        Ok(())
    }
}
