# perfreplay

An experimental server that replays recorded web traffic to browsers for
performance tests. It reads mitmproxy flows, mozproxy zips and WPR Go archives. It
does not record.

```sh
cargo build --release
P=target/release/perfreplay
$P inspect RECORDING                       # what is in it, and replay hazards
$P explain https://example.com/ RECORDING  # what would answer this, and why
$P replay --ca-dir work/ca --log requests.jsonl RECORDING
```

`replay` listens on 127.0.0.1 and prints its ports. It never contacts the network.
Use a disposable browser profile and trust the generated CA only there; `$P ca`
prints its path.

See [docs/design.md](docs/design.md) for how it works and what is missing.
