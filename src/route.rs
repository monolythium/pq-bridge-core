//! Route configuration and mutable route state.

use sha3::{
    digest::{ExtendableOutput, Update, XofReader},
    Shake256,
};

use crate::{
    error::RouteError,
    message::{put_bytes, put_u128, put_u64},
};

/// Domain for route-configuration hashing.
pub const ROUTE_CONFIG_DOMAIN: &[u8] = b"monolythium.pq-bridge.route-config.v1";

const ROUTE_CONFIG_CANONICAL_LEN: usize = 32 + 32 + 16 + 16 + 8 + 8 + 8 + 8 + 32 + 32;

/// Immutable route policy configuration.
#[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RouteConfig {
    /// Chain-agnostic route identifier.
    pub route_id: [u8; 32],
    /// Asset this route accepts.
    pub asset_id: [u8; 32],
    /// Maximum amount per intent.
    pub max_amount_per_intent: u128,
    /// Maximum drained amount per rolling window.
    pub drain_window_cap: u128,
    /// Rolling drain-window length in seconds.
    pub drain_window_seconds: u64,
    /// Cooldown between accepted drains.
    pub cooldown_seconds: u64,
    /// Minimum accepted source anchor height.
    pub min_source_anchor_height: u64,
    /// Breaker trips automatically after this many failed verification reports.
    pub max_failed_verifications: u64,
    /// Hash of route trust disclosure text/metadata.
    pub trust_disclosure_hash: [u8; 32],
    /// Hash/reference for funded route insurance or slashable coverage.
    pub insurance_ref: [u8; 32],
}

impl RouteConfig {
    /// Return deterministic bytes committed by [`Self::config_hash`].
    #[must_use]
    pub fn canonical_bytes(&self) -> [u8; ROUTE_CONFIG_CANONICAL_LEN] {
        let mut out = [0u8; ROUTE_CONFIG_CANONICAL_LEN];
        let mut offset = 0;

        put_bytes(&mut out, &mut offset, &self.route_id);
        put_bytes(&mut out, &mut offset, &self.asset_id);
        put_u128(&mut out, &mut offset, self.max_amount_per_intent);
        put_u128(&mut out, &mut offset, self.drain_window_cap);
        put_u64(&mut out, &mut offset, self.drain_window_seconds);
        put_u64(&mut out, &mut offset, self.cooldown_seconds);
        put_u64(&mut out, &mut offset, self.min_source_anchor_height);
        put_u64(&mut out, &mut offset, self.max_failed_verifications);
        put_bytes(&mut out, &mut offset, &self.trust_disclosure_hash);
        put_bytes(&mut out, &mut offset, &self.insurance_ref);

        out
    }

    /// Hash that active route state pins forever.
    #[must_use]
    pub fn config_hash(&self) -> [u8; 32] {
        let mut hasher = Shake256::default();
        hasher.update(ROUTE_CONFIG_DOMAIN);
        hasher.update(&self.canonical_bytes());

        let mut out = [0u8; 32];
        hasher.finalize_xof().read(&mut out);
        out
    }

    /// Check whether replacing `self` with `proposed` is permitted.
    pub fn assert_update_allowed(
        &self,
        proposed: &Self,
        state: &RouteState,
    ) -> Result<(), RouteError> {
        if state.activated && self.config_hash() != proposed.config_hash() {
            return Err(RouteError::ImmutableAfterActivation);
        }
        Ok(())
    }
}

/// Breaker trip reason.
#[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BreakerReason {
    /// Manual operator/governance trip.
    Manual,
    /// Drain cap would be exceeded.
    DrainCap,
    /// Too many failed verifications were reported.
    FailedVerifications,
    /// Policy metadata is incomplete or inconsistent.
    PolicyInvariant,
}

/// Mutable route policy state.
#[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct RouteState {
    /// Whether the route has been activated.
    pub activated: bool,
    /// Hash of the immutable config that activated this route.
    pub config_hash: [u8; 32],
    /// Current drain-window start timestamp.
    pub drain_window_start: u64,
    /// Current drain-window spent amount.
    pub drain_window_spent: u128,
    /// Drain-window length in seconds, copied from the activated config.
    pub drain_window_seconds: u64,
    /// Last accepted drain timestamp.
    pub last_action_at: Option<u64>,
    /// Whether the route breaker is tripped.
    pub breaker_tripped: bool,
    /// Breaker trip reason.
    pub breaker_reason: Option<BreakerReason>,
    /// Failed verification count for automatic breaker policy.
    pub failed_verifications: u64,
}

/// Activate a route by pinning its config hash into mutable state.
pub fn activate_route(
    cfg: &RouteConfig,
    state: &mut RouteState,
    now: u64,
) -> Result<(), RouteError> {
    if state.activated {
        return Err(RouteError::AlreadyActive);
    }

    state.activated = true;
    state.config_hash = cfg.config_hash();
    state.drain_window_start = now;
    state.drain_window_spent = 0;
    state.drain_window_seconds = cfg.drain_window_seconds;
    state.last_action_at = None;
    state.breaker_tripped = false;
    state.breaker_reason = None;
    state.failed_verifications = 0;
    Ok(())
}
