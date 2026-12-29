//! End to end: a real client against a real listener.

use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use perfreplay::archive::{Archive, Exchange, Timing};
use perfreplay::matcher::{Duplicates, Matcher, Policy, Tier};
use perfreplay::report::{Reporter, Summary};
use perfreplay::server::{self, Delay, Latency, State};
use perfreplay::tls;

fn exchange(
    host: &str,
    target: &str,
    version: &str,
    headers: &[(&str, &str)],
    body: Vec<u8>,
) -> Exchange {
    Exchange {
        method: "GET".into(),
        scheme: "https".into(),
        host: host.into(),
        port: 443,
        target: target.into(),
        request_headers: vec![],
        request_body: Bytes::new(),
        status: 200,
        headers: headers
            .iter()
            .map(|(k, v)| ((*k).to_owned(), Bytes::copy_from_slice(v.as_bytes())))
            .collect(),
        body: body.into(),
        http_version: version.into(),
        timing: Some(Timing {
            ttfb: 0.08,
            body: 0.0,
        }),
        started: None,
    }
}

struct Server {
    port: u16,
    ca: Vec<u8>,
    reporter: Reporter,
    summary: std::thread::JoinHandle<Summary>,
    _dir: tempfile::TempDir,
}

fn start(exchanges: Vec<Exchange>, latency: Latency, delays: Vec<Delay>) -> Server {
    let dir = tempfile::tempdir().unwrap();
    let ca = std::fs::read(tls::ensure_ca(dir.path()).unwrap()).unwrap();
    let archive = Archive {
        exchanges,
        ..Default::default()
    };
    let policy = Policy {
        loosest: Tier::Fuzzy,
        ignore_params: vec![],
        fuzzy_min: 0.5,
        duplicates: Duplicates::First,
        guard_304: true,
    };
    let alpn = archive.alpn_by_host();
    let (reporter, summary) = Reporter::start(None, archive.exchanges.len()).unwrap();
    let state = Arc::new(State {
        matcher: Matcher::new(&archive, policy),
        tls: tls::Configs::new(dir.path(), alpn.keys()).unwrap(),
        alpn,
        archive,
        latency,
        delays,
        max_streams: 100,
        reporter: reporter.clone(),
        connections: Default::default(),
    });
    let listener = server::bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(server::listen(listener, true, state));
    Server {
        port,
        ca,
        reporter,
        summary,
        _dir: dir,
    }
}

impl Server {
    fn client(&self) -> reqwest::ClientBuilder {
        reqwest::Client::builder()
            .tls_certs_only([reqwest::Certificate::from_pem(&self.ca).unwrap()])
            .timeout(Duration::from_secs(10))
    }

    /// Resolves test hosts to the server, the way a browser would be set up.
    fn origin_client(&self) -> reqwest::Client {
        let addr = ([127, 0, 0, 1], self.port).into();
        self.client()
            .no_proxy()
            .resolve("h2.test", addr)
            .resolve("h1.test", addr)
            .build()
            .unwrap()
    }

    fn url(&self, host: &str, target: &str) -> String {
        format!("https://{host}{target}")
    }
}

#[tokio::test]
async fn serves_recorded_bytes_over_the_recorded_protocol() {
    let big: Vec<u8> = (0..3_000_000u32).map(|i| (i % 251) as u8).collect();
    let gz = {
        use std::io::Write;
        let mut e = flate2::write::GzEncoder::new(Vec::new(), Default::default());
        e.write_all(b"plain").unwrap();
        e.finish().unwrap()
    };
    let s = start(
        vec![
            exchange(
                "h2.test",
                "/big?v=1",
                "HTTP/2.0",
                &[("content-length", "3000000"), ("x-a", "1"), ("x-a", "2")],
                big.clone(),
            ),
            exchange(
                "h1.test",
                "/",
                "HTTP/1.1",
                &[("Transfer-Encoding", "chunked")],
                b"old".to_vec(),
            ),
            exchange(
                "h2.test",
                "/gz",
                "HTTP/2.0",
                &[("content-encoding", "gzip")],
                gz.clone(),
            ),
            {
                let mut e = exchange(
                    "h2.test",
                    "/file",
                    "HTTP/2.0",
                    &[("content-length", "7")],
                    vec![],
                );
                e.method = "HEAD".into();
                e
            },
        ],
        Latency::None,
        vec![],
    );
    let c = s.origin_client();

    let r = c.get(s.url("h2.test", "/big?v=1")).send().await.unwrap();
    assert_eq!(
        (r.status().as_u16(), r.version()),
        (200, reqwest::Version::HTTP_2)
    );
    assert_eq!(r.headers()["content-length"], "3000000");
    assert_eq!(r.headers().get_all("x-a").iter().count(), 2);
    assert_eq!(r.bytes().await.unwrap(), big);

    let r = c.get(s.url("h1.test", "/")).send().await.unwrap();
    assert_eq!(r.version(), reqwest::Version::HTTP_11);
    assert!(!r.headers().contains_key("content-length"));
    assert_eq!(r.text().await.unwrap(), "old");

    let r = c
        .get(s.url("h2.test", "/gz"))
        .header("accept-encoding", "gzip, br")
        .send()
        .await
        .unwrap();
    assert_eq!(r.headers()["content-encoding"], "gzip");
    assert!(!r.headers().contains_key("content-length"));
    assert_eq!(r.bytes().await.unwrap(), gz);
    let r = c.get(s.url("h2.test", "/gz")).send().await.unwrap();
    assert!(!r.headers().contains_key("content-encoding"));
    assert_eq!(r.text().await.unwrap(), "plain");

    let r = c.head(s.url("h2.test", "/file")).send().await.unwrap();
    assert_eq!(r.headers()["content-length"], "7");

    let r = c.get(s.url("h2.test", "/absent")).send().await.unwrap();
    assert_eq!(r.status().as_u16(), 404);

    s.reporter.finish();
    let summary = s.summary.join().unwrap();
    assert_eq!(
        (
            summary.requests,
            summary.misses,
            summary.entries_used,
            summary.decoded
        ),
        (6, 1, 4, 1)
    );
    assert_eq!(summary.incomplete, 0);
}

#[tokio::test]
async fn works_as_an_explicit_proxy() {
    let s = start(
        vec![exchange(
            "h2.test",
            "/",
            "HTTP/2.0",
            &[],
            b"via connect".to_vec(),
        )],
        Latency::None,
        vec![],
    );
    // The listener is TLS here, so the proxy itself is addressed over HTTPS.
    let proxy = reqwest::Proxy::all(format!("https://localhost:{}", s.port)).unwrap();
    let c = s.client().proxy(proxy).build().unwrap();
    let r = c.get("https://h2.test/").send().await.unwrap();
    assert_eq!(r.version(), reqwest::Version::HTTP_2);
    assert_eq!(r.text().await.unwrap(), "via connect");
}

#[tokio::test]
async fn applies_recorded_latency_and_targeted_delay() {
    let s = start(
        vec![
            exchange("h2.test", "/a", "HTTP/2.0", &[], b"a".to_vec()),
            exchange("h2.test", "/slow.css", "HTTP/2.0", &[], b"b".to_vec()),
        ],
        Latency::Recorded(1.0),
        vec![Delay {
            url_substring: "slow.css".into(),
            by: Duration::from_millis(200),
        }],
    );
    let c = s.origin_client();
    let timed = async |target| {
        let t = Instant::now();
        c.get(s.url("h2.test", target))
            .send()
            .await
            .unwrap()
            .bytes()
            .await
            .unwrap();
        t.elapsed().as_millis()
    };
    timed("/a").await;
    let (a, slow) = (timed("/a").await, timed("/slow.css").await);
    assert!((80..180).contains(&a), "{a}");
    assert!((280..400).contains(&slow), "{slow}");
}
