# Design

perfreplay is a replay server and nothing else. It loads mitmproxy flows, mozproxy
zips or .wprgo files into one in-memory model and answers from that.

- **Never touches the network.** There is no client code outside the tests.
- **Matching is explainable.** Tiers run strictest first: `exact` (method, URL,
  body), `url`, `normalized` (ignored parameters removed), `fuzzy` (most similar
  query on the same path, with a minimum similarity). Every logged request says
  which tier answered, how many candidates there were and whether they differed.
  `--match` caps the loosest tier. `perfreplay explain URL ARCHIVE` shows one lookup.
- **Stateless.** A request gets the same answer however many came before it, so
  runs don't depend on each other. The cost is that a polling endpoint always gets
  the same response.
- **Serves what was recorded.** Original encodings, repeated headers, and no
  Content-Length where the origin sent none. A body is decoded only if the client
  can't accept its encoding. `Date`, `Expires`, `Last-Modified` and cookie expiry
  move forward by the age of the recording.
- **Escaping doesn't matter.** `|` and `%7C` are the same URL. Escapes that change a
  URL's structure, such as `%2F`, stay distinct.
- **Duplicates.** The recording whose request headers are most like the incoming ones
  wins, then the first. `--duplicates first` or `last` overrides that.
- **304 guard.** A recorded 304 is not served to an unconditional request if any
  other response exists, even one from a looser tier.
- **Latency is opt-in.** `--latency 50ms`, or `recorded` to replay each response's
  time to first byte (mitmproxy recordings only). `--delay substring=100ms` slows
  chosen URLs for sensitivity checks.
- **Origin and proxy modes** share the same listeners.

Not implemented: recording, HTTP/3, WebSockets, bandwidth shaping, body pacing,
priorities, one IP per origin.

Known gaps:

- `Range` is ignored; a recorded 206 is served as it is.
- `.wprgo` entries without a `Date` header don't get their dates shifted, because the
  format doesn't say when they were recorded.
- Deeply nested mitmproxy flow files could overflow the stack. Only load recordings
  you trust.
