# zec-watch

A Rust CLI and HTTP watcher for scanning and decrypting Zcash **Orchard** shielded notes and memos directly from a `lightwalletd` gRPC endpoint, using only a viewing key (never a spending key).

Originally built for the November 2025 Zypherpunk Zcash Privacy Hackathon; modernized to current `librustzcash` crates (`orchard 0.16`, `zcash_client_backend 0.25`, `zcash_keys 0.17`, `zcash_note_encryption 0.5`, `zip32 0.3`) with modular architecture, compact-block trial decryption, and vendored `protoc`.

## Architecture

- [`src/keys.rs`](src/keys.rs): Parses Unified Full Viewing Keys (`uview...`), Bech32m Orchard FVKs (`zxviews...`), or raw 96-byte hex FVKs into a `PreparedIncomingViewingKey` (`Scope::External`), derives default Unified Addresses (`ZIP-316`), and provides a `ZIP-32` mainnet test-key generator (`0600` permissions).
- [`src/rpc.rs`](src/rpc.rs): TLS gRPC client (`tonic` + `prost`) against `lightwalletd`'s `CompactTxStreamer` service.
- [`src/scanner.rs`](src/scanner.rs): Two-pass Orchard scanner:
  1. Streams `CompactBlock`s and performs local **compact trial decryption** (`zcash_note_encryption::try_compact_note_decryption`) on each 52-byte `CompactOrchardAction`.
  2. Only fetches full consensus transactions (`GetTransaction`) for matched txids, parses `Transaction::read`, and decrypts the full 580-byte ciphertext (`try_note_decryption`) to recover the 512-byte encrypted memo.
- [`src/memo.rs`](src/memo.rs): Memo NUL-trimming, little-endian to display-order txid formatting, structured `sku/email/qty` order memo parsing, and bounded thread-safe in-memory stores.
- [`src/wall.rs`](src/wall.rs): Live `axum` shielded memo wall HTTP server (`/` and `/api/events`), automatically deriving the display Unified Address from the provided viewing key when `--address` is omitted.

## Privacy model & tradeoffs

- **Viewing-key isolation:** `zec-watch memos` and `zec-watch wall` only accept a viewing key (`UFVK`/`FVK`), never a spending key. Compromising a watcher host cannot spend funds.
- **Compact filtering vs. `GetTransaction` metadata:** By default, `zec-watch` trial-decrypts compact blocks locally and only calls `GetTransaction(txid)` on matches. Against a third-party `lightwalletd`, requesting specific txids reveals which transactions matched your viewing key. Run against your own trusted `lightwalletd`/Zaino node, or pass `--fetch-all` to fetch every Orchard transaction in the scanned window.

## Build & test

```sh
cargo test
cargo clippy --all-targets -- -D warnings
cargo build --release
```

`build.rs` uses `protoc-bin-vendored` automatically when `PROTOC` is not set, and `.cargo/config.toml` sets `--cfg zcash_unstable="orchard"`.

## Usage

Check latest block height:

```sh
zec-watch --lwd https://zec.rocks:443
```

Scan a block range and emit JSONL memo events:

```sh
zec-watch memos --ufvk <uview...> --start 2700000 --end 2700500 --json
```

Tail confirmed blocks continuously:

```sh
zec-watch memos --ufvk <uview...> --follow --min-confirms 1 --json
```

Generate a throwaway local test Orchard UA + UFVK:

```sh
zec-watch keys
```

Run the live shielded memo wall HTTP server:

```sh
zec-watch wall --ufvk <uview...> --bind 127.0.0.1:8080
```

## License

MIT
