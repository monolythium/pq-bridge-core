//! Canonical bridge intent encoding and replay-bound hashing.

use sha3::{
    digest::{ExtendableOutput, Update, XofReader},
    Shake256,
};

/// Domain for [`canonical_hash`].
pub const BRIDGE_INTENT_DOMAIN: &[u8] = b"monolythium.pq-bridge.intent.v1";

/// Fixed byte length of the canonical bridge-intent encoding.
pub const BRIDGE_INTENT_CANONICAL_LEN: usize = 8 + 8 + 8 + 32 + 16 + 32 + 8 + 32 + 8;

/// A chain-agnostic bridge authorization intent.
///
/// The hash binds destination chain, nonce, source anchor and expiry so an
/// attestation cannot be replayed into a different route or after its validity
/// window.
#[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BridgeIntent {
    /// Source chain identifier.
    pub source_chain_id: u64,
    /// Destination chain identifier.
    pub dest_chain_id: u64,
    /// Source-chain route nonce.
    pub nonce: u64,
    /// Chain-agnostic asset identifier.
    pub asset_id: [u8; 32],
    /// Transfer amount in the asset's smallest unit.
    pub amount: u128,
    /// Chain-agnostic recipient bytes.
    pub recipient: [u8; 32],
    /// Source anchor height used for finality/cooldown policy.
    pub source_anchor_height: u64,
    /// Source anchor hash.
    pub source_anchor_hash: [u8; 32],
    /// Attestation validity deadline.
    pub expiry: u64,
}

impl BridgeIntent {
    /// Return the fixed canonical encoding used by [`canonical_hash`].
    #[must_use]
    pub fn canonical_bytes(&self) -> [u8; BRIDGE_INTENT_CANONICAL_LEN] {
        let mut out = [0u8; BRIDGE_INTENT_CANONICAL_LEN];
        let mut offset = 0;

        put_u64(&mut out, &mut offset, self.source_chain_id);
        put_u64(&mut out, &mut offset, self.dest_chain_id);
        put_u64(&mut out, &mut offset, self.nonce);
        put_bytes(&mut out, &mut offset, &self.asset_id);
        put_u128(&mut out, &mut offset, self.amount);
        put_bytes(&mut out, &mut offset, &self.recipient);
        put_u64(&mut out, &mut offset, self.source_anchor_height);
        put_bytes(&mut out, &mut offset, &self.source_anchor_hash);
        put_u64(&mut out, &mut offset, self.expiry);

        out
    }
}

/// SHAKE256 domain-separated hash of the canonical bridge intent.
#[must_use]
pub fn canonical_hash(intent: &BridgeIntent) -> [u8; 32] {
    let mut hasher = Shake256::default();
    hasher.update(BRIDGE_INTENT_DOMAIN);
    hasher.update(&intent.canonical_bytes());

    let mut out = [0u8; 32];
    hasher.finalize_xof().read(&mut out);
    out
}

pub(crate) fn put_u64(out: &mut [u8], offset: &mut usize, value: u64) {
    put_bytes(out, offset, &value.to_le_bytes());
}

pub(crate) fn put_u128(out: &mut [u8], offset: &mut usize, value: u128) {
    put_bytes(out, offset, &value.to_le_bytes());
}

pub(crate) fn put_bytes(out: &mut [u8], offset: &mut usize, value: &[u8]) {
    let end = *offset + value.len();
    out[*offset..end].copy_from_slice(value);
    *offset = end;
}
