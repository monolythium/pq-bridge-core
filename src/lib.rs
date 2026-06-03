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

#[cfg(test)]
mod vectors;

pub use attestation::{
    attestation_hash, verify_attestation, IndexedSignature, MlDsaPublicKeyBytes,
    MlDsaSignatureBytes, OperatorSet, Threshold, ML_DSA_65_PUBLIC_KEY_LEN, ML_DSA_65_SIGNATURE_LEN,
};
pub use error::{PolicyError, RouteError, VerifyError};
pub use message::{canonical_hash, BridgeIntent, BRIDGE_INTENT_DOMAIN};
pub use policy::{apply_drain, evaluate_policy, trip_breaker, PolicyDecision};
pub use route::{activate_route, BreakerReason, RouteConfig, RouteState, ROUTE_CONFIG_DOMAIN};
