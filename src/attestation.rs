//! ML-DSA-65 committee attestation verification.

use alloc::vec::Vec;
use core::convert::TryFrom;

use ml_dsa::{EncodedSignature, EncodedVerifyingKey, MlDsa65, Signature, Verifier, VerifyingKey};
use sha3::{
    digest::{ExtendableOutput, Update, XofReader},
    Shake256,
};

use crate::{
    error::VerifyError,
    message::{canonical_hash, put_bytes, put_u64, BridgeIntent},
    route_policy_message::{route_policy_message_hash, RoutePolicyMessage},
};

/// Encoded ML-DSA-65 public key length in bytes.
pub const ML_DSA_65_PUBLIC_KEY_LEN: usize = 1952;

/// Encoded ML-DSA-65 signature length in bytes.
pub const ML_DSA_65_SIGNATURE_LEN: usize = 3309;

/// Domain for operator roster hashing.
pub const OPERATOR_ROSTER_DOMAIN: &[u8] = b"monolythium.pq-bridge.roster.v1";

/// Domain for the operator-set-bound attestation message.
pub const ATTESTATION_DOMAIN: &[u8] = b"monolythium.pq-bridge.attestation.v1";

/// Encoded ML-DSA-65 public key bytes.
pub type MlDsaPublicKeyBytes = [u8; ML_DSA_65_PUBLIC_KEY_LEN];

/// Encoded ML-DSA-65 signature bytes.
pub type MlDsaSignatureBytes = [u8; ML_DSA_65_SIGNATURE_LEN];

/// Indexed operator signature.
pub type IndexedSignature = (u16, MlDsaSignatureBytes);

/// Operator set used for one bridge-attestation epoch.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OperatorSet {
    /// Operator-set epoch.
    pub epoch: u64,
    /// Encoded ML-DSA-65 public keys, indexed by operator slot.
    pub keys: Vec<MlDsaPublicKeyBytes>,
    /// SHAKE256 hash of `epoch || ordered public keys`.
    pub roster_hash: [u8; 32],
}

impl OperatorSet {
    /// Construct an operator set and compute its roster hash.
    #[must_use]
    pub fn new(epoch: u64, keys: Vec<MlDsaPublicKeyBytes>) -> Self {
        let roster_hash = roster_hash(epoch, &keys);
        Self {
            epoch,
            keys,
            roster_hash,
        }
    }

    /// Validate that `roster_hash` matches the current ordered keys.
    #[must_use]
    pub fn has_valid_roster_hash(&self) -> bool {
        self.roster_hash == roster_hash(self.epoch, &self.keys)
    }
}

/// Bridge committee threshold.
#[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Threshold {
    /// Required signatures.
    pub k: u16,
    /// Total operators.
    pub n: u16,
}

/// Compute the operator roster hash for an epoch and ordered public-key list.
#[must_use]
pub fn roster_hash(epoch: u64, keys: &[MlDsaPublicKeyBytes]) -> [u8; 32] {
    let mut hasher = Shake256::default();
    hasher.update(OPERATOR_ROSTER_DOMAIN);
    hasher.update(&epoch.to_le_bytes());
    hasher.update(&(keys.len() as u64).to_le_bytes());
    for key in keys {
        hasher.update(key);
    }

    let mut out = [0u8; 32];
    hasher.finalize_xof().read(&mut out);
    out
}

/// Compute the exact byte message operators sign for an intent and operator set.
///
/// This binds the canonical intent to the operator epoch and roster hash, which
/// prevents replaying otherwise-valid signatures under a stale committee.
#[must_use]
pub fn attestation_hash(intent: &BridgeIntent, operators: &OperatorSet) -> [u8; 32] {
    attestation_hash_for_message(&canonical_hash(intent), operators)
}

/// Compute the exact byte message operators sign for a route-policy message.
///
/// This uses the same operator-epoch and roster binding as [`attestation_hash`],
/// with [`route_policy_message_hash`] as the attested message digest.
#[must_use]
pub fn route_policy_attestation_hash(
    message: &RoutePolicyMessage,
    operators: &OperatorSet,
) -> [u8; 32] {
    attestation_hash_for_message(&route_policy_message_hash(message), operators)
}

/// Compute an operator-set-bound attestation hash for any canonical message hash.
#[must_use]
pub fn attestation_hash_for_message(message_hash: &[u8; 32], operators: &OperatorSet) -> [u8; 32] {
    let mut ctx = [0u8; 32 + 8 + 32];
    let mut offset = 0;
    put_bytes(&mut ctx, &mut offset, message_hash);
    put_u64(&mut ctx, &mut offset, operators.epoch);
    put_bytes(&mut ctx, &mut offset, &operators.roster_hash);

    let mut hasher = Shake256::default();
    hasher.update(ATTESTATION_DOMAIN);
    hasher.update(&ctx);

    let mut out = [0u8; 32];
    hasher.finalize_xof().read(&mut out);
    out
}

/// Verify exactly `threshold.k` distinct ML-DSA-65 operator signatures.
///
/// The signature message is [`attestation_hash`]. The exact-threshold rule is
/// intentional: on-chain callers should pass the chosen quorum, not the full
/// committee, so gas scales with `k`.
pub fn verify_attestation(
    intent: &BridgeIntent,
    sigs: &[IndexedSignature],
    operators: &OperatorSet,
    threshold: Threshold,
    now: u64,
) -> Result<(), VerifyError> {
    validate_static_inputs(intent, sigs, operators, threshold, now)?;

    let attested = attestation_hash(intent, operators);
    verify_signatures(sigs, operators, &attested)
}

/// Verify exactly `threshold.k` distinct ML-DSA-65 operator signatures for a
/// route-policy message.
///
/// The signature message is [`route_policy_attestation_hash`].
pub fn verify_route_policy_attestation(
    message: &RoutePolicyMessage,
    sigs: &[IndexedSignature],
    operators: &OperatorSet,
    threshold: Threshold,
    now: u64,
) -> Result<(), VerifyError> {
    validate_attestation_inputs(message.expiry, sigs, operators, threshold, now)?;

    let attested = route_policy_attestation_hash(message, operators);
    verify_signatures(sigs, operators, &attested)
}

fn validate_static_inputs(
    intent: &BridgeIntent,
    sigs: &[IndexedSignature],
    operators: &OperatorSet,
    threshold: Threshold,
    now: u64,
) -> Result<(), VerifyError> {
    validate_attestation_inputs(intent.expiry, sigs, operators, threshold, now)
}

fn validate_attestation_inputs(
    expiry: u64,
    sigs: &[IndexedSignature],
    operators: &OperatorSet,
    threshold: Threshold,
    now: u64,
) -> Result<(), VerifyError> {
    let k = usize::from(threshold.k);
    let n = usize::from(threshold.n);
    if threshold.k == 0 || threshold.k > threshold.n {
        return Err(VerifyError::InvalidThreshold);
    }
    if operators.keys.len() != n {
        return Err(VerifyError::OperatorSetSizeMismatch);
    }
    if !operators.has_valid_roster_hash() {
        return Err(VerifyError::RosterHashMismatch);
    }
    if now > expiry {
        return Err(VerifyError::Expired);
    }
    if sigs.len() < k {
        return Err(VerifyError::NotEnoughSignatures);
    }
    if sigs.len() > k {
        return Err(VerifyError::TooManySignatures);
    }
    Ok(())
}

fn verify_signatures(
    sigs: &[IndexedSignature],
    operators: &OperatorSet,
    message: &[u8; 32],
) -> Result<(), VerifyError> {
    let mut seen = Vec::with_capacity(sigs.len());

    for (index, sig_bytes) in sigs {
        if seen.contains(index) {
            return Err(VerifyError::DuplicateSigner);
        }
        seen.push(*index);

        let key = operators
            .keys
            .get(usize::from(*index))
            .ok_or(VerifyError::OperatorIndexOutOfRange)?;
        verify_one(key, sig_bytes, message)?;
    }

    Ok(())
}

fn verify_one(
    key_bytes: &MlDsaPublicKeyBytes,
    sig_bytes: &MlDsaSignatureBytes,
    message: &[u8; 32],
) -> Result<(), VerifyError> {
    let encoded_key = EncodedVerifyingKey::<MlDsa65>::try_from(key_bytes.as_slice())
        .map_err(|_| VerifyError::MalformedCryptoBytes)?;
    let encoded_sig = EncodedSignature::<MlDsa65>::try_from(sig_bytes.as_slice())
        .map_err(|_| VerifyError::MalformedCryptoBytes)?;
    let vk = VerifyingKey::<MlDsa65>::decode(&encoded_key);
    let sig =
        Signature::<MlDsa65>::decode(&encoded_sig).ok_or(VerifyError::MalformedCryptoBytes)?;

    vk.verify(message, &sig)
        .map_err(|_| VerifyError::InvalidSignature)
}
