# pq-bridge-core

> ## Experimental / unaudited / testnet only
>
> This crate is research-stage bridge authorization and policy code. It has
> had no independent cryptographic review or security audit. Use at your own
> risk. It depends on the RustCrypto `ml-dsa` crate, which is itself marked
> unaudited. This crate is not yet recommended for production.

`pq-bridge-core` is a portable post-quantum bridge-authorization and route
policy kit. It verifies ML-DSA-65 committee attestations, computes
domain-separated bridge-intent and route-policy message hashes, and enforces
route safety policy:
drain caps, circuit breakers, cooldown/finality thresholds, trust disclosure,
insurance references, and immutable route config after activation.

The API has no Monolythium chain types, no consensus logic, no precompile
logic, and no relayer assumptions. It is intended to be embedded by bridge
adapters and on-chain contracts, including `wasm32-unknown-unknown` targets.

This is not a claim to be the first post-quantum bridge. Algorand State Proofs
are prior art for post-quantum cross-chain attestation using FALCON. This
crate's scope is narrower: a reusable ML-DSA-65 bridge authorization and
policy floor.

## Install

```toml
[dependencies]
pq-bridge-core = "0.0.1"
```

Default features are off. The default build is `no_std` plus `alloc`.

## Minimal Usage

```rust
use pq_bridge_core::{
    evaluate_policy, verify_attestation, BridgeIntent, OperatorSet, PolicyDecision,
    RouteConfig, RouteState, Threshold,
};

fn verify_route(
    intent: &BridgeIntent,
    sigs: &[(u16, pq_bridge_core::MlDsaSignatureBytes)],
    operators: &OperatorSet,
    cfg: &RouteConfig,
    state: &RouteState,
    now: u64,
) -> bool {
    verify_attestation(intent, sigs, operators, Threshold { k: 3, n: 5 }, now).is_ok()
        && evaluate_policy(cfg, state, intent, now) == PolicyDecision::Allow
}
```

Operators sign `attestation_hash(intent, operators)`. That binds the canonical
bridge intent to the operator epoch and roster hash, so signatures cannot be
replayed under a stale committee.

## Route-Policy Messages

`BridgeIntent` remains available for fixed numeric-chain routes. For routes that
need named/non-EVM chains or account recipients, use `RoutePolicyMessage`.

`RoutePolicyMessage` provides:

- deterministic 32-byte route, chain, adapter, asset, and policy keys
- fixed-width canonical bytes for signing
- NEAR account-recipient validation
- `route_policy_message_hash`
- `route_policy_attestation_hash`
- `verify_route_policy_attestation`

The initial testnet route labels are included:

- `mono:testnet-69420`
- `near:testnet`
- `mono-testnet-near-testnet-lyth-v1`
- `policy:pq-attested:v1`

## NEAR Testnet Skeleton

The NEAR `wLYTH` bridge skeleton lives in
[`contracts/near-wlyth`](./contracts/near-wlyth). It exposes a NEP-141 wrapped
token and gates mint claims with `RoutePolicyMessage` plus ML-DSA-65 committee
attestations.

It is a testnet scaffold. NEAR accounts remain classical unless NEAR adds or
adopts a post-quantum account/signature path; this contract only makes the
bridge claim path PQ-attested.

## Safety Model

- ML-DSA-65 signatures are post-quantum signatures under FIPS 204.
- The v1 bridge model is committee attestation, not a light client.
- The route policy is a safety floor, not a full bridge implementation.
- The relayer is not trusted to enforce policy; callers should enforce policy
  in the on-chain adapter/contract.
- Route configuration is immutable after activation by config hash.

## Gates

The release gate is:

```bash
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
cargo build --target wasm32-unknown-unknown
cargo publish --dry-run
```

## Security

Report security issues privately using the contact path in
[`SECURITY.md`](./SECURITY.md).

## License

Apache-2.0. See [`LICENSE`](./LICENSE).
