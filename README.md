# fuzzkit

Shared helpers for `cargo-fuzz` targets.

The crate has no dependencies. A fuzz package pins one git revision.

## Helpers

- [`ChunkedInput`] splits a stream by one leading size byte.
- [`assert_chunked_matches_whole`] checks that a parser ignores chunk boundaries.
- [`assert_round_trip`] checks that a value survives encode and decode.
- [`Input`] reads bounded choices from fuzz bytes.
- [`ScratchDir`] is one canonical temporary directory for the process.

## Develop

```bash
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
bash scripts/check-max-lines.sh
cargo test --locked
```
