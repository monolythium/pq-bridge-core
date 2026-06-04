//! Canonical route-policy messages for non-EVM bridge adapters.

use sha3::{
    digest::{ExtendableOutput, Update, XofReader},
    Shake256,
};

use crate::{
    error::MessageError,
    message::{put_bytes, put_u128, put_u64},
};

/// Fixed hash/key length used for chain, route, adapter, asset, and policy ids.
pub const ROUTE_POLICY_KEY_LEN: usize = 32;

/// Maximum byte length for an encoded destination recipient.
pub const ROUTE_POLICY_RECIPIENT_LEN: usize = 64;

/// Domain for [`route_policy_message_hash`].
pub const ROUTE_POLICY_MESSAGE_DOMAIN: &[u8] = b"monolythium.pq-bridge.route-policy-message.v1";

/// Domain for deterministic route-label hashing.
pub const ROUTE_LABEL_DOMAIN: &[u8] = b"monolythium.pq-bridge.route-label.v1";

/// Domain for deterministic chain-label hashing.
pub const CHAIN_LABEL_DOMAIN: &[u8] = b"monolythium.pq-bridge.chain-label.v1";

/// Domain for deterministic asset-label hashing.
pub const ASSET_LABEL_DOMAIN: &[u8] = b"monolythium.pq-bridge.asset-label.v1";

/// Domain for deterministic adapter-label hashing.
pub const ADAPTER_LABEL_DOMAIN: &[u8] = b"monolythium.pq-bridge.adapter-label.v1";

/// Domain for deterministic policy-label hashing.
pub const POLICY_LABEL_DOMAIN: &[u8] = b"monolythium.pq-bridge.policy-label.v1";

/// Label for the Monolythium EVM-compatible testnet route endpoint.
pub const MONOLYTHIUM_TESTNET_69420_LABEL: &[u8] = b"mono:testnet-69420";

/// Label for the NEAR testnet route endpoint.
pub const NEAR_TESTNET_LABEL: &[u8] = b"near:testnet";

/// Label for the first Monolythium testnet to NEAR testnet LYTH route.
pub const MONO_NEAR_TESTNET_LYTH_ROUTE_LABEL: &[u8] = b"mono-testnet-near-testnet-lyth-v1";

/// Label for native LYTH under the route-policy namespace.
pub const LYTH_ASSET_LABEL: &[u8] = b"asset:LYTH";

/// Label for wrapped LYTH on NEAR testnet under the route-policy namespace.
pub const NEAR_TESTNET_WLYTH_ASSET_LABEL: &[u8] = b"near:testnet:wLYTH";

/// Label for the initial PQ-attested bridge policy profile.
pub const PQ_ATTESTED_POLICY_LABEL: &[u8] = b"policy:pq-attested:v1";

/// Fixed byte length of the canonical route-policy message encoding.
pub const ROUTE_POLICY_MESSAGE_CANONICAL_LEN: usize =
    ROUTE_POLICY_KEY_LEN * 8 + 1 + 8 + 16 + 1 + ROUTE_POLICY_RECIPIENT_LEN + 8 + 8;

/// Bridge route action bound into a route-policy message.
#[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum RouteAction {
    /// Source chain locks/burns the native asset and destination mints wrapped asset.
    LockAndMint = 1,
    /// Source chain burns wrapped asset and destination releases/unlocks native asset.
    BurnAndRelease = 2,
}

impl RouteAction {
    /// Convert an encoded route-action byte into a typed value.
    pub fn from_byte(value: u8) -> Result<Self, MessageError> {
        match value {
            1 => Ok(Self::LockAndMint),
            2 => Ok(Self::BurnAndRelease),
            _ => Err(MessageError::InvalidAction),
        }
    }

    /// Return the stable byte encoded into canonical messages.
    #[must_use]
    pub const fn as_byte(self) -> u8 {
        self as u8
    }
}

/// Canonical bridge route-policy message.
///
/// Unlike [`crate::BridgeIntent`], this format supports non-numeric chain ids
/// and variable-length destination account identifiers while retaining a fixed
/// canonical byte layout for signing and attestation.
#[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RoutePolicyMessage {
    /// Route identifier selected by governance/policy.
    pub route_id: [u8; ROUTE_POLICY_KEY_LEN],
    /// Deterministic source chain key.
    pub source_chain: [u8; ROUTE_POLICY_KEY_LEN],
    /// Deterministic destination chain key.
    pub dest_chain: [u8; ROUTE_POLICY_KEY_LEN],
    /// Source adapter or bridge endpoint key.
    pub source_adapter: [u8; ROUTE_POLICY_KEY_LEN],
    /// Destination adapter or bridge endpoint key.
    pub dest_adapter: [u8; ROUTE_POLICY_KEY_LEN],
    /// Route asset identifier.
    pub asset_id: [u8; ROUTE_POLICY_KEY_LEN],
    /// Bridge action.
    pub action: RouteAction,
    /// Source-chain route nonce.
    pub nonce: u64,
    /// Transfer amount in the asset's smallest unit.
    pub amount: u128,
    /// Number of valid bytes in [`Self::recipient`].
    pub recipient_len: u8,
    /// Destination recipient bytes, zero-padded after [`Self::recipient_len`].
    pub recipient: [u8; ROUTE_POLICY_RECIPIENT_LEN],
    /// Source anchor height used for finality/cooldown policy.
    pub source_anchor_height: u64,
    /// Source anchor hash.
    pub source_anchor_hash: [u8; ROUTE_POLICY_KEY_LEN],
    /// Attestation validity deadline.
    pub expiry: u64,
    /// Policy profile bound into the attested message.
    pub policy_id: [u8; ROUTE_POLICY_KEY_LEN],
}

impl RoutePolicyMessage {
    /// Construct a canonical route-policy message with a generic byte recipient.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        route_id: [u8; ROUTE_POLICY_KEY_LEN],
        source_chain: [u8; ROUTE_POLICY_KEY_LEN],
        dest_chain: [u8; ROUTE_POLICY_KEY_LEN],
        source_adapter: [u8; ROUTE_POLICY_KEY_LEN],
        dest_adapter: [u8; ROUTE_POLICY_KEY_LEN],
        asset_id: [u8; ROUTE_POLICY_KEY_LEN],
        action: RouteAction,
        nonce: u64,
        amount: u128,
        recipient: &[u8],
        source_anchor_height: u64,
        source_anchor_hash: [u8; ROUTE_POLICY_KEY_LEN],
        expiry: u64,
        policy_id: [u8; ROUTE_POLICY_KEY_LEN],
    ) -> Result<Self, MessageError> {
        let (recipient_len, recipient) = encode_recipient(recipient)?;

        Ok(Self {
            route_id,
            source_chain,
            dest_chain,
            source_adapter,
            dest_adapter,
            asset_id,
            action,
            nonce,
            amount,
            recipient_len,
            recipient,
            source_anchor_height,
            source_anchor_hash,
            expiry,
            policy_id,
        })
    }

    /// Construct a route-policy message for a NEAR account recipient.
    #[allow(clippy::too_many_arguments)]
    pub fn new_near_recipient(
        route_id: [u8; ROUTE_POLICY_KEY_LEN],
        source_chain: [u8; ROUTE_POLICY_KEY_LEN],
        dest_chain: [u8; ROUTE_POLICY_KEY_LEN],
        source_adapter: [u8; ROUTE_POLICY_KEY_LEN],
        dest_adapter: [u8; ROUTE_POLICY_KEY_LEN],
        asset_id: [u8; ROUTE_POLICY_KEY_LEN],
        action: RouteAction,
        nonce: u64,
        amount: u128,
        recipient: &[u8],
        source_anchor_height: u64,
        source_anchor_hash: [u8; ROUTE_POLICY_KEY_LEN],
        expiry: u64,
        policy_id: [u8; ROUTE_POLICY_KEY_LEN],
    ) -> Result<Self, MessageError> {
        if !is_valid_near_account_id(recipient) {
            return Err(MessageError::InvalidNearAccountId);
        }

        Self::new(
            route_id,
            source_chain,
            dest_chain,
            source_adapter,
            dest_adapter,
            asset_id,
            action,
            nonce,
            amount,
            recipient,
            source_anchor_height,
            source_anchor_hash,
            expiry,
            policy_id,
        )
    }

    /// Return the canonical destination recipient bytes.
    #[must_use]
    pub fn recipient_bytes(&self) -> &[u8] {
        &self.recipient[..usize::from(self.recipient_len)]
    }

    /// Return the fixed canonical encoding used by [`route_policy_message_hash`].
    #[must_use]
    pub fn canonical_bytes(&self) -> [u8; ROUTE_POLICY_MESSAGE_CANONICAL_LEN] {
        let mut out = [0u8; ROUTE_POLICY_MESSAGE_CANONICAL_LEN];
        let mut offset = 0;

        put_bytes(&mut out, &mut offset, &self.route_id);
        put_bytes(&mut out, &mut offset, &self.source_chain);
        put_bytes(&mut out, &mut offset, &self.dest_chain);
        put_bytes(&mut out, &mut offset, &self.source_adapter);
        put_bytes(&mut out, &mut offset, &self.dest_adapter);
        put_bytes(&mut out, &mut offset, &self.asset_id);
        put_bytes(&mut out, &mut offset, &[self.action.as_byte()]);
        put_u64(&mut out, &mut offset, self.nonce);
        put_u128(&mut out, &mut offset, self.amount);
        put_bytes(&mut out, &mut offset, &[self.recipient_len]);
        put_bytes(&mut out, &mut offset, &self.recipient);
        put_u64(&mut out, &mut offset, self.source_anchor_height);
        put_bytes(&mut out, &mut offset, &self.source_anchor_hash);
        put_u64(&mut out, &mut offset, self.expiry);
        put_bytes(&mut out, &mut offset, &self.policy_id);

        out
    }
}

/// SHAKE256 domain-separated hash of the canonical route-policy message.
#[must_use]
pub fn route_policy_message_hash(message: &RoutePolicyMessage) -> [u8; 32] {
    let mut hasher = Shake256::default();
    hasher.update(ROUTE_POLICY_MESSAGE_DOMAIN);
    hasher.update(&message.canonical_bytes());

    let mut out = [0u8; 32];
    hasher.finalize_xof().read(&mut out);
    out
}

/// Hash a route label into a fixed route id.
#[must_use]
pub fn route_key(label: &[u8]) -> [u8; ROUTE_POLICY_KEY_LEN] {
    label_hash(ROUTE_LABEL_DOMAIN, label)
}

/// Hash a chain label into a fixed chain key.
#[must_use]
pub fn chain_key(label: &[u8]) -> [u8; ROUTE_POLICY_KEY_LEN] {
    label_hash(CHAIN_LABEL_DOMAIN, label)
}

/// Hash an asset label into a fixed asset key.
#[must_use]
pub fn asset_key(label: &[u8]) -> [u8; ROUTE_POLICY_KEY_LEN] {
    label_hash(ASSET_LABEL_DOMAIN, label)
}

/// Hash an adapter label into a fixed adapter key.
#[must_use]
pub fn adapter_key(label: &[u8]) -> [u8; ROUTE_POLICY_KEY_LEN] {
    label_hash(ADAPTER_LABEL_DOMAIN, label)
}

/// Hash a policy label into a fixed policy key.
#[must_use]
pub fn policy_key(label: &[u8]) -> [u8; ROUTE_POLICY_KEY_LEN] {
    label_hash(POLICY_LABEL_DOMAIN, label)
}

/// Route id for the initial Monolythium testnet to NEAR testnet LYTH route.
#[must_use]
pub fn mono_near_testnet_lyth_route_id() -> [u8; ROUTE_POLICY_KEY_LEN] {
    route_key(MONO_NEAR_TESTNET_LYTH_ROUTE_LABEL)
}

/// Chain key for Monolythium EVM-compatible testnet 69420.
#[must_use]
pub fn monolythium_testnet_69420_chain_key() -> [u8; ROUTE_POLICY_KEY_LEN] {
    chain_key(MONOLYTHIUM_TESTNET_69420_LABEL)
}

/// Chain key for NEAR testnet.
#[must_use]
pub fn near_testnet_chain_key() -> [u8; ROUTE_POLICY_KEY_LEN] {
    chain_key(NEAR_TESTNET_LABEL)
}

/// Asset key for native LYTH.
#[must_use]
pub fn lyth_asset_id() -> [u8; ROUTE_POLICY_KEY_LEN] {
    asset_key(LYTH_ASSET_LABEL)
}

/// Asset key for wrapped LYTH on NEAR testnet.
#[must_use]
pub fn near_testnet_wlyth_asset_id() -> [u8; ROUTE_POLICY_KEY_LEN] {
    asset_key(NEAR_TESTNET_WLYTH_ASSET_LABEL)
}

/// Policy key for the initial PQ-attested route profile.
#[must_use]
pub fn pq_attested_policy_id() -> [u8; ROUTE_POLICY_KEY_LEN] {
    policy_key(PQ_ATTESTED_POLICY_LABEL)
}

/// Return true when `account_id` follows the NEAR named-account byte rules.
#[must_use]
pub fn is_valid_near_account_id(account_id: &[u8]) -> bool {
    if account_id.len() < 2 || account_id.len() > ROUTE_POLICY_RECIPIENT_LEN {
        return false;
    }

    let mut previous_was_separator = true;
    let mut previous_was_alnum = false;

    for byte in account_id {
        match *byte {
            b'a'..=b'z' | b'0'..=b'9' => {
                previous_was_separator = false;
                previous_was_alnum = true;
            }
            b'_' | b'-' => {
                if previous_was_separator {
                    return false;
                }
                previous_was_separator = false;
                previous_was_alnum = false;
            }
            b'.' => {
                if previous_was_separator || !previous_was_alnum {
                    return false;
                }
                previous_was_separator = true;
                previous_was_alnum = false;
            }
            _ => return false,
        }
    }

    !previous_was_separator && previous_was_alnum
}

fn encode_recipient(
    recipient: &[u8],
) -> Result<(u8, [u8; ROUTE_POLICY_RECIPIENT_LEN]), MessageError> {
    if recipient.is_empty() {
        return Err(MessageError::EmptyRecipient);
    }
    if recipient.len() > ROUTE_POLICY_RECIPIENT_LEN {
        return Err(MessageError::RecipientTooLong);
    }

    let mut out = [0u8; ROUTE_POLICY_RECIPIENT_LEN];
    out[..recipient.len()].copy_from_slice(recipient);

    Ok((recipient.len() as u8, out))
}

fn label_hash(domain: &[u8], label: &[u8]) -> [u8; ROUTE_POLICY_KEY_LEN] {
    let mut hasher = Shake256::default();
    hasher.update(domain);
    hasher.update(&(label.len() as u64).to_le_bytes());
    hasher.update(label);

    let mut out = [0u8; ROUTE_POLICY_KEY_LEN];
    hasher.finalize_xof().read(&mut out);
    out
}
