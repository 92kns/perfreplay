//! Requests every replayable GET in a recording from a running replay server
//! and reports latency. Works against any server in origin mode, so the same
//! client measures perfreplay, WPR Go and mitmproxy.
//!
//! loadgen <archive> <https-port> [concurrency] [rounds]

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use std::time::{Duration, Instant};

use perfreplay::archive::{Archive, header_str};
use reqwest::redirect::Policy;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let args: Vec<String> = std::env::args().collect();
    let archive = Archive::load(args[1].as_ref())?;
    let port: u16 = args[2].parse()?;
    let concurrency: usize = args.get(3).map_or(Ok(1), |s| s.parse())?;
    let rounds: usize = args.get(4).map_or(Ok(1), |s| s.parse())?;

    // Only URLs with one recorded 200, so every server has one right answer.
    let mut seen: HashMap<String, usize> = HashMap::new();
    for e in &archive.exchanges {
        *seen.entry(e.url()).or_default() += 1;
    }
    let encodings = ["gzip", "br", "zstd", "deflate"];
    let mut requests: Vec<(String, usize)> = archive
        .exchanges
        .iter()
        .filter(|e| {
            e.method == "GET"
                && e.scheme == "https"
                && e.port == 443
                && e.status == 200
                && seen[&e.url()] == 1
                && header_str(&e.headers, "content-encoding").is_none_or(|c| encodings.contains(&c))
        })
        .map(|e| (e.url(), e.body.len()))
        .collect();
    requests.sort();
    let hosts: HashSet<String> = archive.exchanges.iter().map(|e| e.host.clone()).collect();

    let mut builder = reqwest::Client::builder()
        .tls_danger_accept_invalid_certs(true)
        .redirect(Policy::none())
        .no_proxy()
        .timeout(Duration::from_secs(30));
    for host in &hosts {
        builder = builder.resolve(host, ([127, 0, 0, 1], port).into());
    }
    let client = builder.build()?;
    // URLs have no port, so hyper keeps the one from the resolver override and
    // the authority stays the recorded one.
    let requests = Arc::new(requests);

    // Connect to every host first, so that handshakes are not in the numbers.
    let mut warmed = HashSet::new();
    for (url, _) in requests.iter() {
        let host = url.split('/').nth(2).unwrap_or_default();
        if warmed.insert(host) {
            let _ = client.get(url).send().await;
        }
    }

    let next = Arc::new(AtomicUsize::new(0));
    let total = requests.len() * rounds;
    let started = Instant::now();
    let workers: Vec<_> = (0..concurrency)
        .map(|_| {
            let (client, next, requests) = (client.clone(), next.clone(), requests.clone());
            tokio::spawn(async move {
                let mut results = Vec::new();
                loop {
                    let i = next.fetch_add(1, Relaxed);
                    if i >= total {
                        return results;
                    }
                    let (url, len) = &requests[i % requests.len()];
                    let t = Instant::now();
                    let sent = client
                        .get(url)
                        .header("accept-encoding", "gzip, deflate, br, zstd")
                        .send()
                        .await;
                    let first = t.elapsed();
                    let ok = match sent {
                        Ok(r) if r.status() == 200 => {
                            r.bytes().await.is_ok_and(|b| b.len() == *len)
                        }
                        _ => false,
                    };
                    results.push((first, t.elapsed(), *len, ok));
                }
            })
        })
        .collect();
    let mut results = Vec::new();
    for w in workers {
        results.extend(w.await?);
    }
    let wall = started.elapsed().as_secs_f64();
    let bytes: usize = results.iter().map(|r| r.2).sum();
    let wrong = results.iter().filter(|r| !r.3).count();
    let mut first: Vec<f64> = results.iter().map(|r| r.0.as_secs_f64() * 1e3).collect();
    let mut all: Vec<f64> = results.iter().map(|r| r.1.as_secs_f64() * 1e3).collect();
    first.sort_by(f64::total_cmp);
    all.sort_by(f64::total_cmp);
    let p = |v: &[f64], q: f64| (v[((v.len() - 1) as f64 * q) as usize] * 1e3).round() / 1e3;
    println!(
        "{}",
        serde_json::json!({
            "concurrency": concurrency, "requests": total, "wrong": wrong,
            "seconds": wall, "req_per_s": total as f64 / wall, "mb_per_s": bytes as f64 / 1e6 / wall,
            "ttfb_ms": {"p50": p(&first, 0.5), "p95": p(&first, 0.95), "p99": p(&first, 0.99)},
            "total_ms": {"p50": p(&all, 0.5), "p95": p(&all, 0.95), "p99": p(&all, 0.99)},
        })
    );
    Ok(())
}
