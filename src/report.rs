//! Machine-readable diagnostics: one JSON line per request, plus a summary.
//! Lines are formatted and written on their own thread, off the serving path.

use std::collections::{BTreeMap, HashSet};
use std::io::{BufWriter, Write};
use std::path::PathBuf;
use std::sync::mpsc::{Receiver, Sender, channel};
use std::thread::JoinHandle;
use std::time::Instant;

use anyhow::Result;
use serde::Serialize;

use crate::matcher::Match;

#[derive(Debug, Serialize)]
pub struct Event {
    /// Microseconds since the server started.
    pub start_us: u64,
    /// When the last body byte was handed to the HTTP stack, or the client left.
    pub end_us: u64,
    pub conn: u64,
    pub proto: &'static str,
    pub method: String,
    pub url: String,
    pub status: u16,
    pub bytes: u64,
    #[serde(flatten)]
    pub matched: Option<Match>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recorded_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub decoded_from: Option<String>,
    /// Added latency, in milliseconds.
    pub delay_ms: f64,
    pub complete: bool,
}

#[derive(Debug, Default, Serialize)]
pub struct Summary {
    pub archive_entries: usize,
    pub entries_used: usize,
    pub requests: usize,
    pub misses: usize,
    pub incomplete: usize,
    pub ambiguous: usize,
    pub decoded: usize,
    pub by_tier: BTreeMap<String, usize>,
    pub by_protocol: BTreeMap<&'static str, usize>,
    pub missed_urls: BTreeMap<String, usize>,
}

#[derive(Clone)]
pub struct Reporter {
    epoch: Instant,
    tx: Sender<Option<Event>>,
}

impl Reporter {
    pub fn start(
        log: Option<PathBuf>,
        archive_entries: usize,
    ) -> Result<(Self, JoinHandle<Summary>)> {
        let out = log
            .map(std::fs::File::create)
            .transpose()?
            .map(BufWriter::new);
        let (tx, rx) = channel();
        let handle = std::thread::spawn(move || run(rx, out, archive_entries));
        let epoch = Instant::now();
        Ok((Self { epoch, tx }, handle))
    }

    pub fn now(&self) -> u64 {
        self.epoch.elapsed().as_micros() as u64
    }

    pub fn send(&self, event: Event) {
        let _ = self.tx.send(Some(event));
    }

    pub fn finish(&self) {
        let _ = self.tx.send(None);
    }
}

fn run(
    rx: Receiver<Option<Event>>,
    mut out: Option<BufWriter<std::fs::File>>,
    entries: usize,
) -> Summary {
    let mut s = Summary {
        archive_entries: entries,
        ..Default::default()
    };
    let mut used = HashSet::new();
    loop {
        // Flush whenever the queue runs dry, so readers see whole lines.
        let next = rx.try_recv().or_else(|_| {
            if let Some(w) = &mut out {
                let _ = w.flush();
            }
            rx.recv()
        });
        let Ok(Some(e)) = next else { break };
        s.requests += 1;
        *s.by_protocol.entry(e.proto).or_default() += 1;
        s.incomplete += usize::from(!e.complete);
        s.decoded += usize::from(e.decoded_from.is_some());
        match &e.matched {
            Some(m) => {
                used.insert(m.index);
                s.ambiguous += usize::from(m.ambiguous);
                let tier = format!("{:?}", m.tier).to_lowercase();
                *s.by_tier.entry(tier).or_default() += 1;
            }
            None => {
                s.misses += 1;
                *s.missed_urls.entry(e.url.clone()).or_default() += 1;
            }
        }
        if let Some(w) = &mut out
            && let Err(err) = write_line(w, &e)
        {
            eprintln!("request log: {err}; logging stopped");
            out = None;
        }
    }
    if let Some(mut w) = out
        && let Err(err) = w.flush()
    {
        eprintln!("request log: {err}");
    }
    s.entries_used = used.len();
    s
}

fn write_line(w: &mut impl Write, e: &Event) -> std::io::Result<()> {
    serde_json::to_writer(&mut *w, e)?;
    w.write_all(b"\n")
}
