//! Attestation KATs.

#![allow(clippy::expect_used, clippy::panic, clippy::unwrap_used)]

use ml_dsa::MlDsa65;
use pq_bridge_core::{
    attestation::roster_hash, attestation_hash, verify_attestation, BridgeIntent, IndexedSignature,
    MlDsaSignatureBytes, OperatorSet, Threshold, VerifyError,
};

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

fn signers(n: u8) -> (OperatorSet, Vec<ml_dsa::SigningKey<MlDsa65>>) {
    let mut keys = Vec::new();
    let mut signing_keys = Vec::new();
    for i in 0..n {
        let seed = ml_dsa::Seed::from([i.wrapping_add(1); 32]);
        let sk = ml_dsa::SigningKey::<MlDsa65>::from_seed(&seed);
        let vk = ml_dsa::Keypair::verifying_key(&sk);
        let encoded = vk.encode();
        let mut key = [0u8; pq_bridge_core::ML_DSA_65_PUBLIC_KEY_LEN];
        key.copy_from_slice(&encoded);
        keys.push(key);
        signing_keys.push(sk);
    }
    (OperatorSet::new(77, keys), signing_keys)
}

fn sign(
    intent: &BridgeIntent,
    operators: &OperatorSet,
    sk: &ml_dsa::SigningKey<MlDsa65>,
) -> MlDsaSignatureBytes {
    let message = attestation_hash(intent, operators);
    let sig = ml_dsa::Signer::sign(sk, &message);
    let encoded = sig.encode();
    let mut out = [0u8; pq_bridge_core::ML_DSA_65_SIGNATURE_LEN];
    out.copy_from_slice(&encoded);
    out
}

fn quorum(
    intent: &BridgeIntent,
    operators: &OperatorSet,
    signing_keys: &[ml_dsa::SigningKey<MlDsa65>],
    k: usize,
) -> Vec<IndexedSignature> {
    (0..k)
        .map(|i| {
            (
                u16::try_from(i).unwrap(),
                sign(intent, operators, &signing_keys[i]),
            )
        })
        .collect()
}

#[test]
fn valid_k_of_n_passes_and_k_minus_one_fails() {
    let intent = sample_intent();
    let (operators, signing_keys) = signers(4);
    let threshold = Threshold { k: 3, n: 4 };

    let sigs = quorum(&intent, &operators, &signing_keys, 3);
    assert_eq!(
        verify_attestation(&intent, &sigs, &operators, threshold, 8_500),
        Ok(())
    );

    let too_few = quorum(&intent, &operators, &signing_keys, 2);
    assert_eq!(
        verify_attestation(&intent, &too_few, &operators, threshold, 8_500),
        Err(VerifyError::NotEnoughSignatures)
    );
}

#[test]
fn duplicate_signer_is_rejected_before_counting_threshold() {
    let intent = sample_intent();
    let (operators, signing_keys) = signers(4);
    let threshold = Threshold { k: 3, n: 4 };
    let sig = sign(&intent, &operators, &signing_keys[0]);
    let sigs = vec![
        (0, sig),
        (0, sig),
        (1, sign(&intent, &operators, &signing_keys[1])),
    ];

    assert_eq!(
        verify_attestation(&intent, &sigs, &operators, threshold, 8_500),
        Err(VerifyError::DuplicateSigner)
    );
}

#[test]
fn tampered_intent_wrong_epoch_wrong_roster_and_expiry_fail() {
    let intent = sample_intent();
    let (operators, signing_keys) = signers(4);
    let threshold = Threshold { k: 2, n: 4 };
    let sigs = quorum(&intent, &operators, &signing_keys, 2);

    let mut tampered = intent;
    tampered.dest_chain_id += 1;
    assert_eq!(
        verify_attestation(&tampered, &sigs, &operators, threshold, 8_500),
        Err(VerifyError::InvalidSignature)
    );

    let wrong_epoch = OperatorSet::new(78, operators.keys.clone());
    assert_eq!(
        verify_attestation(&intent, &sigs, &wrong_epoch, threshold, 8_500),
        Err(VerifyError::InvalidSignature)
    );

    let wrong_roster_hash = OperatorSet {
        roster_hash: [0u8; 32],
        ..operators.clone()
    };
    assert_eq!(
        verify_attestation(&intent, &sigs, &wrong_roster_hash, threshold, 8_500),
        Err(VerifyError::RosterHashMismatch)
    );

    assert_eq!(
        verify_attestation(&intent, &sigs, &operators, threshold, 9_001),
        Err(VerifyError::Expired)
    );
}

#[test]
fn exact_threshold_is_enforced_for_gas_bounding() {
    let intent = sample_intent();
    let (operators, signing_keys) = signers(4);
    let threshold = Threshold { k: 2, n: 4 };
    let sigs = quorum(&intent, &operators, &signing_keys, 3);

    assert_eq!(
        verify_attestation(&intent, &sigs, &operators, threshold, 8_500),
        Err(VerifyError::TooManySignatures)
    );
}

#[test]
fn roster_hash_is_epoch_and_order_bound() {
    let (operators, _signing_keys) = signers(3);
    let same = roster_hash(operators.epoch, &operators.keys);
    assert_eq!(same, operators.roster_hash);

    let other_epoch = roster_hash(operators.epoch + 1, &operators.keys);
    assert_ne!(same, other_epoch);

    let mut reordered = operators.keys.clone();
    reordered.swap(0, 1);
    assert_ne!(same, roster_hash(operators.epoch, &reordered));
}
