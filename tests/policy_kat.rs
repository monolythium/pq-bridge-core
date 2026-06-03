//! Route policy KATs.

#![allow(clippy::panic)]

use pq_bridge_core::{
    activate_route, apply_drain, evaluate_policy, trip_breaker, BreakerReason, BridgeIntent,
    PolicyDecision, PolicyError, RouteConfig, RouteError, RouteState,
};

fn sample_intent() -> BridgeIntent {
    BridgeIntent {
        source_chain_id: 69_420,
        dest_chain_id: 39_799,
        nonce: 7,
        asset_id: [0xA5; 32],
        amount: 900,
        recipient: [0xB6; 32],
        source_anchor_height: 8_000,
        source_anchor_hash: [0xC7; 32],
        expiry: 9_000,
    }
}

fn sample_config() -> RouteConfig {
    RouteConfig {
        route_id: [0x11; 32],
        asset_id: [0xA5; 32],
        max_amount_per_intent: 1_000,
        drain_window_cap: 2_500,
        drain_window_seconds: 60,
        cooldown_seconds: 10,
        min_source_anchor_height: 7_500,
        max_failed_verifications: 3,
        trust_disclosure_hash: [0xD1; 32],
        insurance_ref: [0xE2; 32],
    }
}

fn active_state(cfg: &RouteConfig, now: u64) -> RouteState {
    let mut state = RouteState::default();
    assert_eq!(activate_route(cfg, &mut state, now), Ok(()));
    state
}

#[test]
fn allow_then_apply_drain_updates_accounting() {
    let cfg = sample_config();
    let intent = sample_intent();
    let mut state = active_state(&cfg, 1_000);

    assert_eq!(
        evaluate_policy(&cfg, &state, &intent, 1_000),
        PolicyDecision::Allow
    );
    apply_drain(&mut state, intent.amount, 1_000);

    assert_eq!(state.drain_window_spent, 900);
    assert_eq!(state.last_action_at, Some(1_000));
}

#[test]
fn policy_rejects_drain_cap_breaker_cooldown_and_finality() {
    let cfg = sample_config();
    let mut intent = sample_intent();
    let mut state = active_state(&cfg, 1_000);

    state.drain_window_spent = 2_000;
    assert_eq!(
        evaluate_policy(&cfg, &state, &intent, 1_001),
        PolicyDecision::Reject(PolicyError::DrainCapExceeded)
    );

    state.drain_window_spent = 0;
    trip_breaker(&mut state, BreakerReason::Manual);
    assert_eq!(
        evaluate_policy(&cfg, &state, &intent, 1_001),
        PolicyDecision::Reject(PolicyError::BreakerTripped)
    );

    state.breaker_tripped = false;
    state.breaker_reason = None;
    state.last_action_at = Some(1_000);
    assert_eq!(
        evaluate_policy(&cfg, &state, &intent, 1_009),
        PolicyDecision::Reject(PolicyError::CooldownActive)
    );

    state.last_action_at = None;
    intent.source_anchor_height = 7_499;
    assert_eq!(
        evaluate_policy(&cfg, &state, &intent, 1_001),
        PolicyDecision::Reject(PolicyError::FinalityTooLow)
    );
}

#[test]
fn policy_rejects_metadata_and_amount_failures() {
    let cfg = sample_config();
    let state = active_state(&cfg, 1_000);
    let mut intent = sample_intent();

    intent.amount = 0;
    assert_eq!(
        evaluate_policy(&cfg, &state, &intent, 1_000),
        PolicyDecision::Reject(PolicyError::ZeroAmount)
    );

    intent.amount = 1_001;
    assert_eq!(
        evaluate_policy(&cfg, &state, &intent, 1_000),
        PolicyDecision::Reject(PolicyError::PerIntentCapExceeded)
    );

    intent = sample_intent();
    let missing_disclosure = RouteConfig {
        trust_disclosure_hash: [0u8; 32],
        ..cfg
    };
    let missing_disclosure_state = active_state(&missing_disclosure, 1_000);
    assert_eq!(
        evaluate_policy(
            &missing_disclosure,
            &missing_disclosure_state,
            &intent,
            1_000
        ),
        PolicyDecision::Reject(PolicyError::MissingTrustDisclosure)
    );

    let missing_insurance = RouteConfig {
        insurance_ref: [0u8; 32],
        ..cfg
    };
    let missing_insurance_state = active_state(&missing_insurance, 1_000);
    assert_eq!(
        evaluate_policy(&missing_insurance, &missing_insurance_state, &intent, 1_000),
        PolicyDecision::Reject(PolicyError::MissingInsurance)
    );
}

#[test]
fn activated_route_config_is_immutable() {
    let cfg = sample_config();
    let state = active_state(&cfg, 1_000);
    let changed = RouteConfig {
        drain_window_cap: cfg.drain_window_cap + 1,
        ..cfg
    };

    assert_eq!(
        cfg.assert_update_allowed(&changed, &state),
        Err(RouteError::ImmutableAfterActivation)
    );
    assert_eq!(
        evaluate_policy(&changed, &state, &sample_intent(), 1_000),
        PolicyDecision::Reject(PolicyError::RouteConfigChanged)
    );
}
