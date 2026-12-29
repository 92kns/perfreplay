use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use clap::{Args, Parser, Subcommand};
use perfreplay::archive::{Archive, wprgo};
use perfreplay::matcher::{Duplicates, Matcher, Policy, Request, Tier};
use perfreplay::report::Reporter;
use perfreplay::server::{self, Delay, Latency, State};
use perfreplay::{inspect, tls};

/// Replays recorded web traffic to browsers for performance tests.
#[derive(Parser)]
#[command(version)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Serve recordings. Never contacts the network.
    Replay(ReplayArgs),
    /// Summarize a recording and list replay hazards.
    Inspect {
        #[arg(required = true)]
        archives: Vec<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Show what a request would match, and why.
    Explain {
        url: String,
        #[arg(required = true)]
        archives: Vec<PathBuf>,
        #[arg(long, default_value = "GET")]
        method: String,
        #[command(flatten)]
        policy: PolicyArgs,
    },
    /// Convert recordings to a WPR Go archive.
    ToWprgo {
        out: PathBuf,
        #[arg(required = true)]
        archives: Vec<PathBuf>,
    },
    /// Create the local CA if needed and print its certificate path.
    Ca {
        #[arg(long)]
        ca_dir: PathBuf,
    },
}

#[derive(Args)]
struct PolicyArgs {
    /// Loosest kind of match allowed.
    #[arg(long = "match", value_enum, default_value = "fuzzy")]
    loosest: Tier,
    /// Lowest query similarity for a fuzzy match, 0 to 1.
    #[arg(long, default_value_t = 0.5)]
    fuzzy_min: f64,
    /// Query parameters to ignore, comma separated.
    #[arg(long, value_delimiter = ',')]
    ignore_params: Vec<String>,
    /// Which response to serve when a request was recorded more than once.
    #[arg(long, value_enum, default_value = "closest")]
    duplicates: Duplicates,
    /// Serve recorded 304s even to requests that aren't conditional.
    #[arg(long)]
    allow_unconditional_304: bool,
}

impl PolicyArgs {
    fn policy(self) -> Policy {
        Policy {
            loosest: self.loosest,
            ignore_params: self.ignore_params,
            fuzzy_min: self.fuzzy_min,
            duplicates: self.duplicates,
            guard_304: !self.allow_unconditional_304,
        }
    }
}

#[derive(Args)]
struct ReplayArgs {
    /// mitmproxy flows, mozproxy zips or .wprgo files; earlier ones first.
    #[arg(required = true)]
    archives: Vec<PathBuf>,
    #[arg(long, default_value = "127.0.0.1")]
    host: IpAddr,
    /// 0 picks a free port.
    #[arg(long, default_value_t = 0)]
    http_port: u16,
    #[arg(long, default_value_t = 0)]
    https_port: u16,
    /// Where the local CA lives. Created on first use.
    #[arg(long)]
    ca_dir: PathBuf,
    /// Write one JSON line per request here.
    #[arg(long)]
    log: Option<PathBuf>,
    /// Write the summary JSON here on exit.
    #[arg(long)]
    summary: Option<PathBuf>,
    /// Response latency: "none", "50ms", "recorded" or "recorded:0.5".
    #[arg(long, default_value = "none", value_parser = parse_latency)]
    latency: Latency,
    /// Delay matching URLs, as "substring=100ms". For regression checks.
    #[arg(long = "delay", value_parser = parse_delay)]
    delays: Vec<Delay>,
    #[arg(long, default_value_t = 100)]
    max_streams: u32,
    /// Worker threads. Default is one per core.
    #[arg(long)]
    threads: Option<usize>,
    #[command(flatten)]
    policy: PolicyArgs,
}

fn parse_ms(s: &str) -> Result<Duration> {
    let ms: f64 = s
        .strip_suffix("ms")
        .context("expected a value like 50ms")?
        .parse()?;
    Duration::try_from_secs_f64(ms / 1e3).context("invalid duration")
}

fn parse_latency(s: &str) -> Result<Latency> {
    let scale = match s {
        "none" => return Ok(Latency::None),
        "recorded" => 1.0,
        _ => match s.strip_prefix("recorded:") {
            Some(f) => f.parse()?,
            None => return parse_ms(s).map(Latency::Fixed),
        },
    };
    if !(0.0..=100.0).contains(&scale) {
        bail!("latency scale must be between 0 and 100");
    }
    Ok(Latency::Recorded(scale))
}

fn parse_delay(s: &str) -> Result<Delay> {
    let (url, by) = s.rsplit_once('=').context("expected substring=100ms")?;
    Ok(Delay {
        url_substring: url.to_owned(),
        by: parse_ms(by)?,
    })
}

fn main() -> Result<()> {
    match Cli::parse().command {
        Command::Replay(args) => replay(args),
        Command::Inspect { archives, json } => {
            let report = inspect::inspect(&Archive::load_all(&archives)?);
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                print!("{report}");
            }
            Ok(())
        }
        Command::Explain {
            url,
            archives,
            method,
            policy,
        } => explain(&url, &method, &archives, policy),
        Command::ToWprgo { out, archives } => {
            let archive = Archive::load_all(&archives)?;
            wprgo::write(&archive, std::fs::File::create(&out)?)?;
            println!(
                "{} exchanges written to {}",
                archive.exchanges.len(),
                out.display()
            );
            Ok(())
        }
        Command::Ca { ca_dir } => {
            println!("{}", tls::ensure_ca(&ca_dir)?.display());
            Ok(())
        }
    }
}

fn explain(url: &str, method: &str, archives: &[PathBuf], policy: PolicyArgs) -> Result<()> {
    let uri: http::Uri = url.parse()?;
    let scheme = uri.scheme_str().context("expected an absolute URL")?;
    let host = uri.host().unwrap_or_default().to_ascii_lowercase();
    let default = if scheme == "https" { 443 } else { 80 };
    let target = uri.path_and_query().map_or("/", |p| p.as_str());
    let archive = Archive::load_all(archives)?;
    let matcher = Matcher::new(&archive, policy.policy());
    let request = Request {
        method,
        scheme,
        host: &host,
        port: uri.port_u16().unwrap_or(default),
        target,
        body: b"",
        headers: &http::HeaderMap::new(),
        conditional: false,
    };
    let Some(m) = matcher.find(&archive, &request) else {
        println!("miss: would be answered with 404");
        std::process::exit(1);
    };
    println!("{}", serde_json::to_string_pretty(&m)?);
    let e = &archive.exchanges[m.index];
    println!(
        "{} {} -> {} ({} bytes)",
        e.method,
        e.url(),
        e.status,
        e.body.len()
    );
    Ok(())
}

fn replay(args: ReplayArgs) -> Result<()> {
    let begun = Instant::now();
    let archive = Archive::load_all(&args.archives)?;
    if matches!(args.latency, Latency::Recorded(_))
        && archive.exchanges.iter().all(|e| e.timing.is_none())
    {
        bail!("--latency recorded needs timing, and this archive format has none");
    }
    let mut runtime = tokio::runtime::Builder::new_multi_thread();
    runtime.enable_all();
    if let Some(n) = args.threads {
        runtime.worker_threads(n);
    }
    let ca = tls::ensure_ca(&args.ca_dir)?;
    let alpn = archive.alpn_by_host();
    let (reporter, summary) = Reporter::start(args.log, archive.exchanges.len())?;
    let state = Arc::new(State {
        matcher: Matcher::new(&archive, args.policy.policy()),
        tls: tls::Configs::new(&args.ca_dir, alpn.keys())?,
        alpn,
        archive,
        latency: args.latency,
        delays: args.delays,
        max_streams: args.max_streams,
        reporter: reporter.clone(),
        connections: Default::default(),
    });
    runtime.build()?.block_on(async {
        let http = server::bind(SocketAddr::new(args.host, args.http_port))?;
        let https = server::bind(SocketAddr::new(args.host, args.https_port))?;
        // A single line, so a harness can wait for it and read the ports.
        println!(
            "{}",
            serde_json::json!({
                "ready": true,
                "http": http.local_addr()?.port(),
                "https": https.local_addr()?.port(),
                "ca": ca,
                "entries": state.archive.exchanges.len(),
                "startup_ms": begun.elapsed().as_millis() as u64,
            })
        );
        tokio::spawn(server::listen(http, false, state.clone()));
        tokio::spawn(server::listen(https, true, state.clone()));
        shutdown().await
    })?;
    reporter.finish();
    let summary = summary
        .join()
        .map_err(|_| anyhow::anyhow!("report thread panicked"))?;
    if let Some(path) = args.summary {
        std::fs::write(path, serde_json::to_vec_pretty(&summary)?)?;
    }
    eprintln!(
        "{} requests, {} misses, {} of {} entries used, tiers {:?}",
        summary.requests,
        summary.misses,
        summary.entries_used,
        summary.archive_entries,
        summary.by_tier
    );
    Ok(())
}

async fn shutdown() -> Result<()> {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut term = signal(SignalKind::terminate())?;
        tokio::select! {
            r = tokio::signal::ctrl_c() => r?,
            _ = term.recv() => {}
        }
    }
    #[cfg(not(unix))]
    tokio::signal::ctrl_c().await?;
    Ok(())
}
