//! Explainable request matching.
//!
//! A request is looked up in tiers, from strictest to loosest. Whatever tier
//! answers is reported, along with how many recorded candidates there were.

use std::collections::HashMap;

use clap::ValueEnum;
use http::HeaderMap;
use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::archive::{Archive, Exchange, Headers};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, ValueEnum)]
#[serde(rename_all = "kebab-case")]
pub enum Tier {
    /// Method, URL and request body.
    Exact,
    /// Method and URL; the request body differs.
    Url,
    /// Method and URL without ignored query parameters.
    Normalized,
    /// Method, host and path; the recorded URL with the most similar query.
    Fuzzy,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum Duplicates {
    /// The one whose request headers are most like the incoming ones, then the
    /// first. Tells apart, say, a bot check and the page served once a cookie
    /// is set.
    Closest,
    First,
    Last,
}

#[derive(Debug, Clone)]
pub struct Policy {
    pub loosest: Tier,
    pub ignore_params: Vec<String>,
    /// Lowest query similarity (0 to 1) a fuzzy match may have.
    pub fuzzy_min: f64,
    pub duplicates: Duplicates,
    /// Avoid answering an unconditional request with a recorded 304.
    pub guard_304: bool,
}

pub struct Request<'a> {
    pub method: &'a str,
    pub scheme: &'a str,
    pub host: &'a str,
    pub port: u16,
    pub target: &'a str,
    pub body: &'a [u8],
    pub headers: &'a HeaderMap,
    pub conditional: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize)]
pub struct Match {
    #[serde(skip)]
    pub index: usize,
    pub tier: Tier,
    /// Recorded responses that shared the winning key.
    pub candidates: usize,
    /// Whether those candidates had different status codes or bodies.
    pub ambiguous: bool,
    /// Query similarity for fuzzy matches, otherwise 1.
    pub similarity: f64,
}

type Key = [u8; 32];

pub struct Matcher {
    policy: Policy,
    tiers: [HashMap<Key, Vec<usize>>; 3],
    by_path: HashMap<Key, Vec<usize>>,
}

fn key(parts: &[&[u8]]) -> Key {
    let mut h = Sha256::new();
    for p in parts {
        h.update((p.len() as u64).to_le_bytes());
        h.update(p);
    }
    h.finalize().into()
}

fn split_target(target: &str) -> (&str, &str) {
    target.split_once('?').unwrap_or((target, ""))
}

/// One spelling for equivalent targets, because recorders and browsers escape
/// differently: Firefox sends `|` as is, while a `.wprgo` file has `%7C`. Go
/// re-escapes the whole path once one character needs it, so in paths every
/// escape is undone except those that would change the structure. In queries
/// only escapes of unreserved characters are.
fn canonical(target: &str) -> String {
    let (path, query) = split_target(target);
    let mut out = String::with_capacity(target.len());
    escape(path, &mut out, |c| !b"/?#%".contains(&c));
    if target.contains('?') {
        out.push('?');
        escape(query, &mut out, |c| {
            c.is_ascii_alphanumeric() || b"-._~".contains(&c)
        });
    }
    out
}

fn escape(part: &str, out: &mut String, undo: impl Fn(u8) -> bool) {
    let hex = |b: Option<&u8>| b.and_then(|b| (*b as char).to_digit(16));
    let bytes = part.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let mut c = bytes[i];
        let mut keep_escaped = false;
        if c == b'%'
            && let (Some(high), Some(low)) = (hex(bytes.get(i + 1)), hex(bytes.get(i + 2)))
        {
            c = (high * 16 + low) as u8;
            keep_escaped = !undo(c);
            i += 2;
        }
        i += 1;
        let legal = c.is_ascii_alphanumeric() || b"-._~!$&'()*+,;=:@/?%[]".contains(&c);
        if legal && !keep_escaped {
            out.push(c as char);
        } else {
            out.push_str(&format!("%{c:02X}"));
        }
    }
}

fn params(query: &str) -> impl Iterator<Item = (&str, &str)> {
    query
        .split('&')
        .filter(|p| !p.is_empty())
        .map(|p| p.split_once('=').unwrap_or((p, "")))
}

/// 2M/T over query parameters; 1 when neither side has any.
fn similarity(a: &str, b: &str) -> f64 {
    let mut counts: HashMap<(&str, &str), isize> = HashMap::new();
    let (mut total, mut same) = (0, 0);
    for p in params(a) {
        *counts.entry(p).or_default() += 1;
        total += 1;
    }
    for p in params(b) {
        total += 1;
        if let Some(n) = counts.get_mut(&p)
            && *n > 0
        {
            *n -= 1;
            same += 1;
        }
    }
    if total == 0 {
        1.0
    } else {
        2.0 * same as f64 / total as f64
    }
}

impl Matcher {
    pub fn new(archive: &Archive, policy: Policy) -> Self {
        let no_headers = HeaderMap::new();
        let mut m = Matcher {
            policy,
            tiers: Default::default(),
            by_path: HashMap::new(),
        };
        for (i, e) in archive.exchanges.iter().enumerate() {
            let r = Request {
                method: &e.method,
                scheme: &e.scheme,
                host: &e.host,
                port: e.port,
                target: &e.target,
                body: &e.request_body,
                headers: &no_headers,
                conditional: false,
            };
            for (tier, k) in m.keys(&r).into_iter().enumerate() {
                m.tiers[tier].entry(k).or_default().push(i);
            }
            m.by_path.entry(path_key(&r)).or_default().push(i);
        }
        m
    }

    fn keys(&self, r: &Request) -> [Key; 3] {
        let port = r.port.to_le_bytes();
        let [method, scheme, host] = [r.method, r.scheme, r.host].map(str::as_bytes);
        let target = canonical(r.target);
        let (path, query) = split_target(&target);
        let target = target.as_bytes();
        let kept: Vec<String> = params(query)
            .filter(|(k, _)| !self.policy.ignore_params.iter().any(|i| i == k))
            .map(|(k, v)| format!("{k}={v}"))
            .collect();
        let kept = kept.join("&");
        [
            key(&[method, scheme, host, &port, target, r.body]),
            key(&[method, scheme, host, &port, target]),
            key(&[
                method,
                scheme,
                host,
                &port,
                path.as_bytes(),
                kept.as_bytes(),
            ]),
        ]
    }

    pub fn find(&self, archive: &Archive, r: &Request) -> Option<Match> {
        let order = [Tier::Exact, Tier::Url, Tier::Normalized];
        // A 304 the client can't use, kept in case no tier has anything better.
        let mut unusable = None;
        for ((tier, map), k) in order.into_iter().zip(&self.tiers).zip(self.keys(r)) {
            if tier > self.policy.loosest {
                return unusable;
            }
            if let Some(found) = map.get(&k) {
                let m = self.pick(archive, r, tier, found, 1.0);
                if self.is_usable(archive, r, m.index) {
                    return Some(m);
                }
                unusable = unusable.or(Some(m));
            }
        }
        if self.policy.loosest < Tier::Fuzzy {
            return unusable;
        }
        self.fuzzy(archive, r).or(unusable)
    }

    fn is_usable(&self, archive: &Archive, r: &Request, i: usize) -> bool {
        !self.policy.guard_304 || r.conditional || archive.exchanges[i].status != 304
    }

    fn fuzzy(&self, archive: &Archive, r: &Request) -> Option<Match> {
        let wanted = canonical(r.target);
        let (_, query) = split_target(&wanted);
        let mut best: (f64, &str) = (-1.0, "");
        let recorded = self.by_path.get(&path_key(r))?;
        let candidates: Vec<usize> = recorded
            .iter()
            .copied()
            .filter(|&i| self.is_usable(archive, r, i))
            .collect();
        if candidates.is_empty() {
            return None;
        }
        for &i in &candidates {
            let target = archive.exchanges[i].target.as_str();
            let s = similarity(query, split_target(&canonical(target)).1);
            // Ties go to the smaller URL so the choice never depends on order.
            if s > best.0 || (s == best.0 && target < best.1) {
                best = (s, target);
            }
        }
        if best.0 < self.policy.fuzzy_min {
            return None;
        }
        let found: Vec<usize> = candidates
            .iter()
            .copied()
            .filter(|&i| archive.exchanges[i].target == best.1)
            .collect();
        Some(self.pick(archive, r, Tier::Fuzzy, &found, best.0))
    }

    fn pick(
        &self,
        archive: &Archive,
        r: &Request,
        tier: Tier,
        found: &[usize],
        similarity: f64,
    ) -> Match {
        let at = |i: usize| -> &Exchange { &archive.exchanges[i] };
        let usable = |i: &usize| self.is_usable(archive, r, *i);
        let choose = |list: Vec<usize>| match self.policy.duplicates {
            Duplicates::First => list.first().copied(),
            Duplicates::Last => list.last().copied(),
            // max_by keeps the last of equals, so reversing prefers the first.
            Duplicates::Closest => list.into_iter().rev().max_by(|&a, &b| {
                let score = |i| header_similarity(r.headers, &at(i).request_headers);
                score(a).total_cmp(&score(b))
            }),
        };
        let index = choose(found.iter().copied().filter(usable).collect())
            .or_else(|| choose(found.to_vec()))
            .expect("candidate lists are never empty");
        let first = at(found[0]);
        Match {
            index,
            tier,
            candidates: found.len(),
            ambiguous: found
                .iter()
                .any(|&i| at(i).status != first.status || at(i).body != first.body),
            similarity,
        }
    }
}

/// 2M/T over headers, as WPR does, but a header that is present on both sides
/// with different values counts half: cookies rarely repeat exactly.
fn header_similarity(incoming: &HeaderMap, recorded: &Headers) -> f64 {
    let same: f64 = recorded
        .iter()
        .filter_map(|(k, v)| {
            let value = incoming.get(k.as_str())?;
            Some(if value.as_bytes() == v { 1.0 } else { 0.5 })
        })
        .sum();
    2.0 * same / (incoming.len() + recorded.len()).max(1) as f64
}

fn path_key(r: &Request) -> Key {
    key(&[
        r.method.as_bytes(),
        r.scheme.as_bytes(),
        r.host.as_bytes(),
        &r.port.to_le_bytes(),
        split_target(&canonical(r.target)).0.as_bytes(),
    ])
}

/// Keys whose only recorded responses are 304: a cold cache can't use them.
pub fn only_304(archive: &Archive) -> Vec<String> {
    let mut usable: HashMap<(String, String), bool> = HashMap::new();
    for e in &archive.exchanges {
        *usable.entry((e.method.clone(), e.url())).or_default() |= e.status != 304;
    }
    let mut urls: Vec<_> = usable
        .into_iter()
        .filter(|(_, ok)| !ok)
        .map(|((_, url), _)| url)
        .collect();
    urls.sort();
    urls
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;

    fn ex(method: &str, target: &str, status: u16, body: &str) -> Exchange {
        Exchange {
            method: method.into(),
            scheme: "https".into(),
            host: "a.com".into(),
            port: 443,
            target: target.into(),
            request_headers: vec![],
            request_body: Bytes::new(),
            status,
            headers: vec![],
            body: Bytes::copy_from_slice(body.as_bytes()),
            http_version: "HTTP/2.0".into(),
            timing: None,
            started: None,
        }
    }

    fn policy() -> Policy {
        Policy {
            loosest: Tier::Fuzzy,
            ignore_params: vec!["cb".into()],
            fuzzy_min: 0.5,
            duplicates: Duplicates::First,
            guard_304: true,
        }
    }

    fn find(
        a: &Archive,
        p: Policy,
        method: &str,
        target: &str,
        body: &[u8],
    ) -> Option<(usize, Tier)> {
        let headers = HeaderMap::new();
        let r = Request {
            method,
            scheme: "https",
            host: "a.com",
            port: 443,
            target,
            body,
            headers: &headers,
            conditional: false,
        };
        Matcher::new(a, p).find(a, &r).map(|m| (m.index, m.tier))
    }

    #[test]
    fn tiers_are_tried_in_order() {
        let a = Archive {
            exchanges: vec![
                ex("GET", "/x?a=1&b=2&cb=9", 200, "one"),
                ex("POST", "/p", 200, "two"),
            ],
            ..Default::default()
        };
        assert_eq!(
            find(&a, policy(), "GET", "/x?a=1&b=2&cb=9", b""),
            Some((0, Tier::Exact))
        );
        assert_eq!(
            find(&a, policy(), "POST", "/p", b"new"),
            Some((1, Tier::Url))
        );
        assert_eq!(
            find(&a, policy(), "GET", "/x?a=1&b=2&cb=7", b""),
            Some((0, Tier::Normalized))
        );
        assert_eq!(find(&a, policy(), "GET", "/x?a=1&b=3", b""), None);
        assert_eq!(
            find(&a, policy(), "GET", "/x?a=1&b=2&c=3", b""),
            Some((0, Tier::Fuzzy))
        );
        assert_eq!(find(&a, policy(), "HEAD", "/x?a=1&b=2&cb=9", b""), None);
        let strict = Policy {
            loosest: Tier::Url,
            ..policy()
        };
        assert_eq!(find(&a, strict, "GET", "/x?a=1&b=2&cb=7", b""), None);
    }

    #[test]
    fn recorded_304_is_not_used_for_a_cold_cache() {
        let a = Archive {
            exchanges: vec![
                ex("GET", "/", 304, ""),
                ex("GET", "/", 200, "page"),
                ex("GET", "/", 304, ""),
            ],
            ..Default::default()
        };
        assert_eq!(find(&a, policy(), "GET", "/", b""), Some((1, Tier::Exact)));
        let naive = Policy {
            guard_304: false,
            duplicates: Duplicates::Last,
            ..policy()
        };
        assert_eq!(find(&a, naive, "GET", "/", b""), Some((2, Tier::Exact)));
        assert!(only_304(&a).is_empty());
    }

    #[test]
    fn similarity_counts_repeated_params_once_each() {
        assert_eq!(similarity("a=1&a=1", "a=1"), 2.0 / 3.0);
        assert_eq!(similarity("", ""), 1.0);
        assert_eq!(similarity("a=1", ""), 0.0);
    }

    #[test]
    fn an_unusable_304_falls_through_to_looser_tiers() {
        let a = Archive {
            exchanges: vec![
                ex("GET", "/x?cb=1", 304, ""),
                ex("GET", "/x?cb=2", 200, "page"),
            ],
            ..Default::default()
        };
        assert_eq!(
            find(&a, policy(), "GET", "/x?cb=1", b""),
            Some((1, Tier::Normalized))
        );
        let only = Archive {
            exchanges: vec![ex("GET", "/x", 304, "")],
            ..Default::default()
        };
        assert_eq!(
            find(&only, policy(), "GET", "/x", b""),
            Some((0, Tier::Exact))
        );
    }

    #[test]
    fn escaping_differences_do_not_matter() {
        // As Firefox sends it, and as Go writes it to a .wprgo file.
        assert_eq!(
            canonical("/I/01._RC|11.css,2(3).css_.css?A/B|c"),
            canonical("/I/01._RC%7C11.css%2C2%283%29.css_.css?A/B%7cc")
        );
        for (a, b) in [
            ("/a%2Fb", "/a/b"),
            ("/a%3Fb", "/a?b"),
            ("/a%2541", "/a%41"),
            ("/?a=1%262", "/?a=1&2"),
            ("/?a=1%2B2", "/?a=1+2"),
            ("/a?", "/a"),
        ] {
            assert_ne!(canonical(a), canonical(b), "{a} {b}");
        }
        assert_eq!(canonical("/100%"), "/100%");
        let a = Archive {
            exchanges: vec![ex("GET", "/a%7Cb.css", 200, "css")],
            ..Default::default()
        };
        assert_eq!(
            find(&a, policy(), "GET", "/a|b.css", b""),
            Some((0, Tier::Exact))
        );
    }

    #[test]
    fn ports_are_different_origins() {
        let mut other = ex("GET", "/", 200, "8443");
        other.port = 8443;
        let a = Archive {
            exchanges: vec![other, ex("GET", "/", 200, "443")],
            ..Default::default()
        };
        assert_eq!(find(&a, policy(), "GET", "/", b""), Some((1, Tier::Exact)));
    }

    #[test]
    fn duplicates_are_told_apart_by_request_headers() {
        let mut page = ex("GET", "/", 200, "page");
        page.request_headers = vec![("Cookie".into(), Bytes::from("ok=1"))];
        let a = Archive {
            exchanges: vec![ex("GET", "/", 200, "bot check"), page],
            ..Default::default()
        };
        let p = Policy {
            duplicates: Duplicates::Closest,
            ..policy()
        };
        let m = Matcher::new(&a, p);
        let mut headers = HeaderMap::new();
        let find = |headers: &HeaderMap| {
            let r = Request {
                method: "GET",
                scheme: "https",
                host: "a.com",
                port: 443,
                target: "/",
                body: b"",
                headers,
                conditional: false,
            };
            m.find(&a, &r).unwrap().index
        };
        assert_eq!(find(&headers), 0);
        headers.insert("cookie", "ok=2".parse().unwrap());
        assert_eq!(find(&headers), 1);
    }
}
