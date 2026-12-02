# zec-watch

A Rust CLI and HTTP watcher for scanning and decrypting Zcash Orchard shielded notes and memos directly from a `lightwalletd` gRPC endpoint.

Built for the Zypherpunk Zcash Privacy Hackathon using `librustzcash` crates (`orchard`, `zcash_client_backend`, `zcash_primitives`, `zcash_note_encryption`, `zcash_address`, `zip32`), `tonic`, `tokio`, and `axum`.

## Capabilities

- **Light-wallet gRPC streaming:** Connects over TLS to `lightwalletd` (`CompactTxStreamer`) to fetch compact blocks and raw transactions without running a full node.
- **Client-side Orchard trial decryption:** Parses Unified Full Viewing Keys (UFVK / `uview...`), Orchard viewing keys (`zxview...`), or raw hex keys and decrypts shielded notes and memos locally with `orchard` and `zcash_note_encryption`.
- **Live chain tailing & JSONL output:** Supports single-range scans or continuous chain-following (`--follow`), confirmation thresholds (`--min-confirms`), and machine-readable JSON lines (`--json`).
- **Key generation:** Derives fresh ZIP-32 Orchard Unified Addresses and Full Viewing Keys for local testing (`zec-watch keys`).
- **ZecWall HTTP server:** Serves a live shielded memo wall (`zec-watch wall`) backed by an in-memory note store and `/api/events` JSON endpoint.

## Build & test

```sh
cargo test
cargo build --release
```

Note: `.cargo/config.toml` sets `--cfg zcash_unstable="orchard"` required by `zcash_client_backend`.

## Usage

Check latest block height from a `lightwalletd` server:

```sh
zec-watch --lwd https://zec.rocks:443
```

Scan a block range for Orchard memos using a viewing key:

```sh
zec-watch memos --ufvk <uview...> --start 2700000 --end 2700500 --json
```

Tail new blocks continuously:

```sh
zec-watch memos --ufvk <uview...> --follow --min-confirms 1 --json
```

Generate a test Orchard Unified Address and UFVK:

```sh
zec-watch keys
```

Run the shielded memo wall HTTP server:

```sh
zec-watch wall --ufvk <uview...> --address <u1...> --bind 127.0.0.1:8080
```

## License

MIT
