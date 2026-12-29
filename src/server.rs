//! Replay server. Speaks to browsers as the origin (DNS and ports remapped to
//! it) and also as an explicit proxy, on the same listeners.

use std::collections::HashMap;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::task::{Context, Poll};
use std::time::{Duration, SystemTime};

use anyhow::Result;
use bytes::{Bytes, BytesMut};
use http::{HeaderValue, Method, Request, Response, StatusCode, Version, header};
use http_body::{Body, Frame, SizeHint};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use hyper_util::server::conn::auto::Builder;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpListener, TcpSocket, TcpStream};
use tokio_rustls::LazyConfigAcceptor;
use tokio_rustls::rustls::server::Acceptor;

use crate::archive::mitm::split_authority;
use crate::archive::{self, Archive};
use crate::matcher::{self, Matcher};
use crate::report::{Event, Reporter};
use crate::response::prepare;
use crate::tls::Configs;

#[derive(Debug, Clone, Copy)]
pub enum Latency {
    None,
    Fixed(Duration),
    /// Recorded time to first byte, multiplied by this factor.
    Recorded(f64),
}

#[derive(Debug, Clone)]
pub struct Delay {
    pub url_substring: String,
    pub by: Duration,
}

pub struct State {
    pub archive: Archive,
    pub matcher: Matcher,
    pub tls: Configs,
    pub alpn: HashMap<String, bool>,
    pub latency: Latency,
    pub delays: Vec<Delay>,
    pub max_streams: u32,
    pub reporter: Reporter,
    pub connections: AtomicU64,
}

const CHUNK: usize = 64 * 1024;

pub struct ReplayBody {
    data: Bytes,
    exact: bool,
    event: Option<Event>,
    reporter: Reporter,
}

impl ReplayBody {
    fn report(&mut self, complete: bool) {
        if let Some(mut e) = self.event.take() {
            e.end_us = self.reporter.now();
            e.complete = complete;
            self.reporter.send(e);
        }
    }
}

impl Body for ReplayBody {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Infallible>>> {
        if self.data.is_empty() {
            self.report(true);
            return Poll::Ready(None);
        }
        let n = self.data.len().min(CHUNK);
        let chunk = self.data.split_to(n);
        if self.data.is_empty() {
            self.report(true);
        }
        Poll::Ready(Some(Ok(Frame::data(chunk))))
    }

    fn is_end_stream(&self) -> bool {
        self.data.is_empty()
    }

    fn size_hint(&self) -> SizeHint {
        // hyper adds Content-Length from an exact hint. Only allow that when
        // the origin declared one.
        if self.exact {
            SizeHint::with_exact(self.data.len() as u64)
        } else {
            SizeHint::default()
        }
    }
}

impl Drop for ReplayBody {
    fn drop(&mut self) {
        let complete = self.data.is_empty();
        self.report(complete);
    }
}

pub fn bind(addr: SocketAddr) -> Result<TcpListener> {
    let socket = if addr.is_ipv6() {
        TcpSocket::new_v6()?
    } else {
        TcpSocket::new_v4()?
    };
    #[cfg(unix)]
    socket.set_reuseaddr(true)?;
    socket.bind(addr)?;
    Ok(socket.listen(1024)?)
}

pub async fn listen(listener: TcpListener, tls: bool, state: Arc<State>) {
    loop {
        match listener.accept().await {
            Ok((stream, _)) => {
                tokio::spawn(connection(stream, tls, state.clone()));
            }
            Err(e) => {
                eprintln!("accept: {e}");
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }
    }
}

async fn connection(stream: TcpStream, tls: bool, state: Arc<State>) {
    let _ = stream.set_nodelay(true);
    let id = state.connections.fetch_add(1, Relaxed);
    if tls {
        serve_tls(stream, id, state).await;
    } else {
        serve(stream, id, "http", state).await;
    }
}

async fn serve_tls<S>(stream: S, id: u64, state: Arc<State>)
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let Ok(start) = LazyConfigAcceptor::new(Acceptor::default(), stream).await else {
        return;
    };
    let h2 = start
        .client_hello()
        .server_name()
        .and_then(|h| state.alpn.get(&h.to_ascii_lowercase()))
        .copied()
        .unwrap_or(true);
    if let Ok(stream) = start.into_stream(state.tls.select(h2)).await {
        serve(stream, id, "https", state).await;
    }
}

async fn serve<S>(stream: S, id: u64, scheme: &'static str, state: Arc<State>)
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let mut builder = Builder::new(TokioExecutor::new());
    builder.http1().timer(TokioTimer::new());
    builder
        .http2()
        .timer(TokioTimer::new())
        .max_concurrent_streams(state.max_streams);
    let service = service_fn(move |req| {
        let state = state.clone();
        async move { Ok::<_, Infallible>(handle(req, id, scheme, state).await) }
    });
    // Browsers drop connections routinely; per-request effects are in the log.
    let _ = builder
        .serve_connection_with_upgrades(TokioIo::new(stream), service)
        .await;
}

async fn handle(
    req: Request<Incoming>,
    conn: u64,
    scheme: &'static str,
    state: Arc<State>,
) -> Response<ReplayBody> {
    let start_us = state.reporter.now();
    if req.method() == Method::CONNECT {
        return tunnel(req, conn, state);
    }
    let proto = match req.version() {
        Version::HTTP_2 => "h2",
        _ => "http/1.1",
    };
    let host_header = || req.headers().get(header::HOST)?.to_str().ok();
    let authority = req
        .uri()
        .authority()
        .map(|a| a.as_str())
        .or_else(host_header)
        .unwrap_or_default()
        .to_owned();
    let (host, port) = split_authority(&authority);
    let scheme = match req.uri().scheme_str() {
        Some("http") => "http",
        Some("https") => "https",
        _ => scheme,
    };
    let target = req
        .uri()
        .path_and_query()
        .map_or("/", |p| p.as_str())
        .to_owned();
    let (parts, incoming) = req.into_parts();
    let body = read_body(incoming).await;

    let request = matcher::Request {
        method: parts.method.as_str(),
        scheme,
        host: &host,
        port: port.unwrap_or(if scheme == "https" { 443 } else { 80 }),
        target: &target,
        body: &body,
        headers: &parts.headers,
        conditional: parts.headers.contains_key(header::IF_NONE_MATCH)
            || parts.headers.contains_key(header::IF_MODIFIED_SINCE),
    };
    let matched = state.matcher.find(&state.archive, &request);
    let mut event = Event {
        start_us,
        end_us: 0,
        conn,
        proto,
        method: parts.method.to_string(),
        url: format!("{scheme}://{authority}{target}"),
        status: 404,
        bytes: 0,
        matched,
        recorded_url: None,
        decoded_from: None,
        delay_ms: 0.0,
        complete: false,
    };
    let empty = |mut event: Event, status: StatusCode| {
        event.status = status.as_u16();
        respond(status, Bytes::new(), true, event, &state)
    };
    let Some(m) = matched else {
        return empty(event, StatusCode::NOT_FOUND);
    };

    let e = &state.archive.exchanges[m.index];
    if e.target != target {
        event.recorded_url = Some(e.url());
    }
    let mut delay = match (state.latency, e.timing) {
        (Latency::Fixed(d), _) => d,
        (Latency::Recorded(scale), Some(t)) => Duration::from_secs_f64(t.ttfb * scale),
        _ => Duration::ZERO,
    };
    delay += state
        .delays
        .iter()
        .filter(|d| event.url.contains(&d.url_substring))
        .map(|d| d.by)
        .sum::<Duration>();
    if !delay.is_zero() {
        event.delay_ms = delay.as_secs_f64() * 1e3;
        tokio::time::sleep(delay).await;
    }

    let accept = parts
        .headers
        .get(header::ACCEPT_ENCODING)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let prepared = match prepare(e, accept, SystemTime::now()) {
        Ok(p) => p,
        Err(err) => {
            eprintln!("{}: {err:#}", event.url);
            return empty(event, StatusCode::BAD_GATEWAY);
        }
    };
    let status = StatusCode::from_u16(e.status).unwrap_or(StatusCode::BAD_GATEWAY);
    let bodyless = parts.method == Method::HEAD
        || matches!(status, StatusCode::NO_CONTENT | StatusCode::NOT_MODIFIED);
    let data = if bodyless {
        Bytes::new()
    } else {
        prepared.body
    };
    event.status = status.as_u16();
    event.bytes = data.len() as u64;
    event.decoded_from = prepared.decoded_from;
    let exact = prepared.declared_length && !bodyless;
    let mut r = respond(status, data, exact, event, &state);
    *r.headers_mut() = prepared.headers;
    // HEAD describes the body it doesn't send.
    if parts.method == Method::HEAD
        && let Some(length) = archive::header(&e.headers, "content-length")
        && let Ok(length) = HeaderValue::from_bytes(length)
    {
        r.headers_mut().insert(header::CONTENT_LENGTH, length);
    }
    r
}

fn respond(
    status: StatusCode,
    data: Bytes,
    exact: bool,
    event: Event,
    state: &State,
) -> Response<ReplayBody> {
    let mut r = Response::new(ReplayBody {
        data,
        exact,
        event: Some(event),
        reporter: state.reporter.clone(),
    });
    *r.status_mut() = status;
    r
}

/// Drains the request body. A client that aborts an upload gets matched on
/// what arrived.
async fn read_body(mut body: Incoming) -> Bytes {
    let mut out = BytesMut::new();
    while let Some(Ok(frame)) = std::future::poll_fn(|cx| Pin::new(&mut body).poll_frame(cx)).await
    {
        if let Ok(data) = frame.into_data() {
            out.extend_from_slice(&data);
        }
    }
    out.freeze()
}

/// CONNECT in explicit proxy mode: always terminated here, never forwarded.
fn tunnel(req: Request<Incoming>, id: u64, state: Arc<State>) -> Response<ReplayBody> {
    let reporter = state.reporter.clone();
    let tls = req.uri().port_u16() != Some(80);
    // Boxed because serving a tunnel is recursive: serve -> handle -> tunnel.
    let task: Pin<Box<dyn Future<Output = ()> + Send>> = Box::pin(async move {
        if let Ok(upgraded) = hyper::upgrade::on(req).await {
            let io = TokioIo::new(upgraded);
            if tls {
                serve_tls(io, id, state).await;
            } else {
                serve(io, id, "http", state).await;
            }
        }
    });
    tokio::spawn(task);
    Response::new(ReplayBody {
        data: Bytes::new(),
        exact: false,
        event: None,
        reporter,
    })
}
