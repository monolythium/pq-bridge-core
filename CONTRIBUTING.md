# Contributing

Contributions should keep the crate chain-agnostic and `no_std` compatible.

Required local checks:

```bash
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
cargo build --target wasm32-unknown-unknown
```

Do not add chain-specific account, consensus, precompile, or relayer types to
this crate. Bridge integrations should live in downstream adapters and
contracts.

Crypto dependencies must be exact-pinned.
