//! Route-policy message KATs.

#![allow(clippy::panic)]

use pq_bridge_core::{
    adapter_key, is_valid_near_account_id, lyth_asset_id, mono_near_testnet_lyth_route_id,
    monolythium_testnet_69420_chain_key, near_testnet_chain_key, pq_attested_policy_id,
    route_policy_attestation_hash, route_policy_message_hash, MessageError, OperatorSet,
    RouteAction, RoutePolicyMessage, ROUTE_POLICY_MESSAGE_CANONICAL_LEN,
};

fn sample_message() -> RoutePolicyMessage {
    match RoutePolicyMessage::new_near_recipient(
        mono_near_testnet_lyth_route_id(),
        monolythium_testnet_69420_chain_key(),
        near_testnet_chain_key(),
        adapter_key(b"mono:testnet-69420:lockbox"),
        adapter_key(b"near:testnet:wlyth.testnet"),
        lyth_asset_id(),
        RouteAction::LockAndMint,
        7,
        123_456_789_012_345,
        b"alice.testnet",
        8_000,
        [0xC7; 32],
        9_000,
        pq_attested_policy_id(),
    ) {
        Ok(message) => message,
        Err(err) => panic!("valid sample message rejected: {err}"),
    }
}

#[test]
fn route_policy_message_hash_golden_vector() {
    let message = sample_message();

    assert_eq!(
        message.canonical_bytes().len(),
        ROUTE_POLICY_MESSAGE_CANONICAL_LEN
    );
    assert_eq!(
        hex::encode(route_policy_message_hash(&message)),
        "8620136253d9b18f0933463aab7ad1bf6fcc44d1d1a1e03dbb7516d5737210e6"
    );
}

#[test]
fn route_policy_message_binds_replay_fields() {
    let base = sample_message();
    let base_hash = route_policy_message_hash(&base);

    let mut changed_action = base;
    changed_action.action = RouteAction::BurnAndRelease;
    assert_ne!(base_hash, route_policy_message_hash(&changed_action));

    let mut changed_dest = base;
    changed_dest.dest_chain[0] ^= 0x01;
    assert_ne!(base_hash, route_policy_message_hash(&changed_dest));

    let mut changed_nonce = base;
    changed_nonce.nonce += 1;
    assert_ne!(base_hash, route_policy_message_hash(&changed_nonce));

    let mut changed_recipient = base;
    changed_recipient.recipient[0] ^= 0x01;
    assert_ne!(base_hash, route_policy_message_hash(&changed_recipient));

    let mut changed_policy = base;
    changed_policy.policy_id[0] ^= 0x01;
    assert_ne!(base_hash, route_policy_message_hash(&changed_policy));
}

#[test]
fn near_recipient_validation_is_conservative() {
    for account_id in [
        "alice.testnet",
        "bridge-ops.testnet",
        "a_1.testnet",
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
    ] {
        assert!(is_valid_near_account_id(account_id.as_bytes()));
    }

    for account_id in [
        "",
        "a",
        ".alice.testnet",
        "alice..testnet",
        "alice-.testnet",
        "Alice.testnet",
        "alice.testnet.",
    ] {
        assert!(!is_valid_near_account_id(account_id.as_bytes()));
    }
}

#[test]
fn constructor_rejects_invalid_near_recipient() {
    let Err(err) = RoutePolicyMessage::new_near_recipient(
        mono_near_testnet_lyth_route_id(),
        monolythium_testnet_69420_chain_key(),
        near_testnet_chain_key(),
        adapter_key(b"mono:testnet-69420:lockbox"),
        adapter_key(b"near:testnet:wlyth.testnet"),
        lyth_asset_id(),
        RouteAction::LockAndMint,
        7,
        123_456_789_012_345,
        b"Alice.testnet",
        8_000,
        [0xC7; 32],
        9_000,
        pq_attested_policy_id(),
    ) else {
        panic!("uppercase NEAR account id was accepted");
    };

    assert_eq!(err, MessageError::InvalidNearAccountId);
}

#[test]
fn route_policy_attestation_hash_binds_operator_set() {
    let message = sample_message();
    let operators = OperatorSet::new(42, vec![]);

    assert_eq!(
        hex::encode(route_policy_attestation_hash(&message, &operators)),
        "8d107fbe646cab19715a1470e3d6d0f0c143cf5e2c0e25965cc0edb3dd245759"
    );
}
