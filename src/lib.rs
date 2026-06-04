#![no_std]
#![forbid(unsafe_code)]
#![doc = include_str!("../README.md")]

//! Crate docs are in the repository README.

extern crate alloc;
#[cfg(feature = "std")]
extern crate std;

pub mod attestation;
pub mod error;
pub mod message;
pub mod policy;
pub mod route;
pub mod route_policy_message;

#[cfg(test)]
mod vectors;

pub use attestation::{
    attestation_hash, attestation_hash_for_message, route_policy_attestation_hash,
    verify_attestation, verify_route_policy_attestation, IndexedSignature, MlDsaPublicKeyBytes,
    MlDsaSignatureBytes, OperatorSet, Threshold, ML_DSA_65_PUBLIC_KEY_LEN, ML_DSA_65_SIGNATURE_LEN,
};
pub use error::{MessageError, PolicyError, RouteError, VerifyError};
pub use message::{canonical_hash, BridgeIntent, BRIDGE_INTENT_DOMAIN};
pub use policy::{apply_drain, evaluate_policy, trip_breaker, PolicyDecision};
pub use route::{activate_route, BreakerReason, RouteConfig, RouteState, ROUTE_CONFIG_DOMAIN};
pub use route_policy_message::{
    adapter_key, asset_key, chain_key, is_valid_near_account_id, lyth_asset_id,
    mono_near_testnet_lyth_route_id, monolythium_testnet_69420_chain_key, near_testnet_chain_key,
    near_testnet_wlyth_asset_id, policy_key, pq_attested_policy_id, route_key,
    route_policy_message_hash, RouteAction, RoutePolicyMessage, ADAPTER_LABEL_DOMAIN,
    ASSET_LABEL_DOMAIN, CHAIN_LABEL_DOMAIN, LYTH_ASSET_LABEL, MONOLYTHIUM_TESTNET_69420_LABEL,
    MONO_NEAR_TESTNET_LYTH_ROUTE_LABEL, NEAR_TESTNET_LABEL, NEAR_TESTNET_WLYTH_ASSET_LABEL,
    POLICY_LABEL_DOMAIN, PQ_ATTESTED_POLICY_LABEL, ROUTE_LABEL_DOMAIN, ROUTE_POLICY_KEY_LEN,
    ROUTE_POLICY_MESSAGE_CANONICAL_LEN, ROUTE_POLICY_MESSAGE_DOMAIN, ROUTE_POLICY_RECIPIENT_LEN,
};
