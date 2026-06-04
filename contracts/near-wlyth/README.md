# near-wlyth-bridge

NEAR testnet `wLYTH` bridge contract skeleton for the
`mono-testnet-near-testnet-lyth-v1` route.

This contract is intended for testnet integration work. It exposes a NEP-141
wrapped token and gates mint claims with `pq-bridge-core` route-policy messages
and ML-DSA-65 committee attestations.

## What It Does

- Mints `wLYTH` on NEAR after a valid PQ committee attestation over a
  `RoutePolicyMessage`.
- Rejects replayed message hashes.
- Pins the route to:
  - source chain: `mono:testnet-69420`
  - destination chain: `near:testnet`
  - asset: `asset:LYTH`
  - destination adapter label: `near:testnet:wlyth.testnet`
- Supports owner-managed operator-set rotation.
- Supports burning `wLYTH` for the reverse route event/indexer flow.
- Uses the standard NEAR fungible-token and storage-management interfaces.

## What It Does Not Do Yet

- It does not make NEAR account keys post-quantum. NEAR account access remains
  whatever NEAR supports at the protocol/account layer.
- It is not a light client.
- It does not include relayer/indexer code.
- It has not been audited or gas-profiled.
- It is not production-ready.

## Build

```bash
cargo check --target wasm32-unknown-unknown
cargo near build
```

Build output for deployment is under:

```text
target/wasm32-unknown-unknown/release/near_wlyth_bridge.wasm
```

## Claim Flow

1. The Monolythium source-side lock/burn event is finalized under the route
   policy.
2. Operators sign the `route_policy_attestation_hash`.
3. The relayer submits `claim(message, signatures)` on NEAR.
4. The contract verifies the operator set, threshold signatures, route fields,
   expiry, and replay status.
5. The contract mints `wLYTH` to the NEAR recipient.

Recipients must register storage with `storage_deposit` before receiving a
claim, per NEP-141 storage rules.
