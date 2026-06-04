//! Error types for bridge attestation and route-policy evaluation.

use core::fmt;

/// Errors returned by ML-DSA-65 committee attestation verification.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum VerifyError {
    /// `Threshold { k, n }` is malformed.
    InvalidThreshold,
    /// The supplied operator set length does not match the declared threshold `n`.
    OperatorSetSizeMismatch,
    /// The supplied operator set roster hash is not the hash of its encoded key roster.
    RosterHashMismatch,
    /// The caller supplied fewer than `k` signatures.
    NotEnoughSignatures,
    /// The caller supplied more than `k` signatures. Verification is intentionally exact-threshold.
    TooManySignatures,
    /// A signature referenced an operator index outside the current roster.
    OperatorIndexOutOfRange,
    /// The same operator index appeared more than once.
    DuplicateSigner,
    /// The intent has expired.
    Expired,
    /// A public key or signature byte string failed ML-DSA-65 decoding.
    MalformedCryptoBytes,
    /// A signature was well-formed but invalid for the attestation message.
    InvalidSignature,
}

/// Errors returned by route configuration activation or mutation checks.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RouteError {
    /// The route is already active.
    AlreadyActive,
    /// A route configuration update was attempted after activation.
    ImmutableAfterActivation,
}

/// Errors returned by bridge route policy evaluation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PolicyError {
    /// The route has not been activated.
    RouteInactive,
    /// The active route state is bound to a different route configuration hash.
    RouteConfigChanged,
    /// The route breaker is currently tripped.
    BreakerTripped,
    /// The intent asset does not match the configured route asset.
    AssetMismatch,
    /// The intent has expired.
    Expired,
    /// The intent amount is zero.
    ZeroAmount,
    /// The intent amount exceeds the per-intent cap.
    PerIntentCapExceeded,
    /// Applying the intent would exceed the route drain cap for the active window.
    DrainCapExceeded,
    /// The route cooldown has not elapsed since the last accepted drain.
    CooldownActive,
    /// The source anchor is below the configured finality threshold.
    FinalityTooLow,
    /// The route does not carry a trust disclosure hash.
    MissingTrustDisclosure,
    /// The route does not carry an insurance reference.
    MissingInsurance,
}

/// Errors returned while constructing canonical route-policy messages.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MessageError {
    /// The route action byte is not recognized.
    InvalidAction,
    /// The encoded recipient is empty.
    EmptyRecipient,
    /// The encoded recipient exceeds the route-policy message limit.
    RecipientTooLong,
    /// The recipient is not a valid NEAR account ID for the NEAR adapter.
    InvalidNearAccountId,
}

impl fmt::Display for VerifyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidThreshold => "invalid threshold",
            Self::OperatorSetSizeMismatch => "operator set size mismatch",
            Self::RosterHashMismatch => "operator roster hash mismatch",
            Self::NotEnoughSignatures => "not enough signatures",
            Self::TooManySignatures => "too many signatures",
            Self::OperatorIndexOutOfRange => "operator index out of range",
            Self::DuplicateSigner => "duplicate signer",
            Self::Expired => "intent expired",
            Self::MalformedCryptoBytes => "malformed cryptographic bytes",
            Self::InvalidSignature => "invalid signature",
        })
    }
}

impl fmt::Display for RouteError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::AlreadyActive => "route already active",
            Self::ImmutableAfterActivation => "route config is immutable after activation",
        })
    }
}

impl fmt::Display for PolicyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::RouteInactive => "route inactive",
            Self::RouteConfigChanged => "route config changed after activation",
            Self::BreakerTripped => "breaker tripped",
            Self::AssetMismatch => "asset mismatch",
            Self::Expired => "intent expired",
            Self::ZeroAmount => "zero amount",
            Self::PerIntentCapExceeded => "per-intent cap exceeded",
            Self::DrainCapExceeded => "drain cap exceeded",
            Self::CooldownActive => "cooldown active",
            Self::FinalityTooLow => "source finality too low",
            Self::MissingTrustDisclosure => "missing trust disclosure",
            Self::MissingInsurance => "missing insurance",
        })
    }
}

impl fmt::Display for MessageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidAction => "invalid route action",
            Self::EmptyRecipient => "empty recipient",
            Self::RecipientTooLong => "recipient too long",
            Self::InvalidNearAccountId => "invalid NEAR account id",
        })
    }
}

#[cfg(feature = "std")]
impl std::error::Error for VerifyError {}

#[cfg(feature = "std")]
impl std::error::Error for RouteError {}

#[cfg(feature = "std")]
impl std::error::Error for PolicyError {}

#[cfg(feature = "std")]
impl std::error::Error for MessageError {}
