//! Route policy evaluation and state transitions.

use crate::{
    error::PolicyError,
    message::BridgeIntent,
    route::{BreakerReason, RouteConfig, RouteState},
};

/// Policy evaluation result.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PolicyDecision {
    /// The intent is allowed by the route policy.
    Allow,
    /// The intent is rejected with a concrete reason.
    Reject(PolicyError),
}

/// Evaluate route policy for a bridge intent without mutating state.
#[must_use]
pub fn evaluate_policy(
    cfg: &RouteConfig,
    state: &RouteState,
    intent: &BridgeIntent,
    now: u64,
) -> PolicyDecision {
    match evaluate_policy_inner(cfg, state, intent, now) {
        Ok(()) => PolicyDecision::Allow,
        Err(err) => PolicyDecision::Reject(err),
    }
}

fn evaluate_policy_inner(
    cfg: &RouteConfig,
    state: &RouteState,
    intent: &BridgeIntent,
    now: u64,
) -> Result<(), PolicyError> {
    if !state.activated {
        return Err(PolicyError::RouteInactive);
    }
    if state.config_hash != cfg.config_hash() {
        return Err(PolicyError::RouteConfigChanged);
    }
    if state.breaker_tripped {
        return Err(PolicyError::BreakerTripped);
    }
    if cfg.asset_id != intent.asset_id {
        return Err(PolicyError::AssetMismatch);
    }
    if now > intent.expiry {
        return Err(PolicyError::Expired);
    }
    if intent.amount == 0 {
        return Err(PolicyError::ZeroAmount);
    }
    if intent.amount > cfg.max_amount_per_intent {
        return Err(PolicyError::PerIntentCapExceeded);
    }
    if intent.source_anchor_height < cfg.min_source_anchor_height {
        return Err(PolicyError::FinalityTooLow);
    }
    if is_zero32(&cfg.trust_disclosure_hash) {
        return Err(PolicyError::MissingTrustDisclosure);
    }
    if is_zero32(&cfg.insurance_ref) {
        return Err(PolicyError::MissingInsurance);
    }
    if cooldown_active(cfg, state, now) {
        return Err(PolicyError::CooldownActive);
    }
    if window_spent(state, now).saturating_add(intent.amount) > cfg.drain_window_cap {
        return Err(PolicyError::DrainCapExceeded);
    }
    Ok(())
}

/// Apply drain accounting after [`PolicyDecision::Allow`].
pub fn apply_drain(state: &mut RouteState, amount: u128, now: u64) {
    if window_elapsed(state, now) {
        state.drain_window_start = now;
        state.drain_window_spent = 0;
    }
    state.drain_window_spent = state.drain_window_spent.saturating_add(amount);
    state.last_action_at = Some(now);
}

/// Trip a route breaker.
pub fn trip_breaker(state: &mut RouteState, reason: BreakerReason) {
    state.breaker_tripped = true;
    state.breaker_reason = Some(reason);
}

fn cooldown_active(cfg: &RouteConfig, state: &RouteState, now: u64) -> bool {
    state
        .last_action_at
        .and_then(|last| last.checked_add(cfg.cooldown_seconds))
        .is_some_and(|eligible_at| now < eligible_at)
}

fn window_spent(state: &RouteState, now: u64) -> u128 {
    if window_elapsed(state, now) {
        0
    } else {
        state.drain_window_spent
    }
}

fn window_elapsed(state: &RouteState, now: u64) -> bool {
    state
        .drain_window_start
        .checked_add(state.drain_window_seconds)
        .is_none_or(|end| now >= end)
}

fn is_zero32(bytes: &[u8; 32]) -> bool {
    bytes.iter().all(|b| *b == 0)
}
