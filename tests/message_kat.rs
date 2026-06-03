//! Message hashing KATs.

#![allow(clippy::panic)]

use pq_bridge_core::{canonical_hash, BridgeIntent};

fn sample_intent() -> BridgeIntent {
    BridgeIntent {
        source_chain_id: 69_420,
        dest_chain_id: 39_799,
        nonce: 7,
        asset_id: [0xA5; 32],
        amount: 12_345_678_901_234,
        recipient: [0xB6; 32],
        source_anchor_height: 8_000,
        source_anchor_hash: [0xC7; 32],
        expiry: 9_000,
    }
}

#[test]
fn canonical_hash_golden_vector() {
    let hash = canonical_hash(&sample_intent());
    assert_eq!(
        hex::encode(hash),
        "1cdc793bc4d723f070ee01a0417bf1e1db45cee424a1e5bca0b22c57ed90b47a"
    );
}

#[test]
fn canonical_hash_binds_replay_fields() {
    let base = sample_intent();
    let base_hash = canonical_hash(&base);

    let mut changed_dest = base;
    changed_dest.dest_chain_id += 1;
    assert_ne!(base_hash, canonical_hash(&changed_dest));

    let mut changed_nonce = base;
    changed_nonce.nonce += 1;
    assert_ne!(base_hash, canonical_hash(&changed_nonce));

    let mut changed_expiry = base;
    changed_expiry.expiry += 1;
    assert_ne!(base_hash, canonical_hash(&changed_expiry));

    let mut changed_anchor_height = base;
    changed_anchor_height.source_anchor_height += 1;
    assert_ne!(base_hash, canonical_hash(&changed_anchor_height));

    let mut changed_anchor_hash = base;
    changed_anchor_hash.source_anchor_hash[0] ^= 0x01;
    assert_ne!(base_hash, canonical_hash(&changed_anchor_hash));
}
