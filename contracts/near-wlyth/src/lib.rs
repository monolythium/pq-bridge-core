#![forbid(unsafe_code)]

use near_contract_standards::{
    fungible_token::{
        core::FungibleTokenCore,
        events::{FtBurn, FtMint},
        metadata::{FungibleTokenMetadata, FungibleTokenMetadataProvider, FT_METADATA_SPEC},
        resolver::FungibleTokenResolver,
        FungibleToken,
    },
    storage_management::{StorageBalance, StorageBalanceBounds, StorageManagement},
};
use near_sdk::{
    assert_one_yocto,
    collections::{LazyOption, LookupSet},
    env,
    json_types::{Base64VecU8, U128, U64},
    near, require, AccountId, NearToken, PanicOnDefault, PromiseOrValue,
};
use pq_bridge_core::{
    adapter_key, lyth_asset_id, mono_near_testnet_lyth_route_id,
    monolythium_testnet_69420_chain_key, near_testnet_chain_key, route_policy_message_hash,
    verify_route_policy_attestation, IndexedSignature, MlDsaPublicKeyBytes, MlDsaSignatureBytes,
    OperatorSet, RouteAction, RoutePolicyMessage, Threshold, ML_DSA_65_PUBLIC_KEY_LEN,
    ML_DSA_65_SIGNATURE_LEN, ROUTE_POLICY_KEY_LEN, ROUTE_POLICY_RECIPIENT_LEN,
};

const SOURCE_ADAPTER_LABEL: &[u8] = b"mono:testnet-69420:lockbox";
const DEST_ADAPTER_LABEL: &[u8] = b"near:testnet:wlyth.testnet";
const MINT_MEMO: &str = "pq bridge claim";
const BURN_MEMO: &str = "burn for Monolythium bridge";

#[near(contract_state)]
#[derive(PanicOnDefault)]
pub struct WlythBridge {
    token: FungibleToken,
    metadata: LazyOption<FungibleTokenMetadata>,
    owner_id: AccountId,
    route_id: [u8; ROUTE_POLICY_KEY_LEN],
    source_chain: [u8; ROUTE_POLICY_KEY_LEN],
    dest_chain: [u8; ROUTE_POLICY_KEY_LEN],
    source_adapter: [u8; ROUTE_POLICY_KEY_LEN],
    dest_adapter: [u8; ROUTE_POLICY_KEY_LEN],
    asset_id: [u8; ROUTE_POLICY_KEY_LEN],
    policy_id: [u8; ROUTE_POLICY_KEY_LEN],
    operator_epoch: u64,
    operator_threshold_k: u16,
    operator_keys: Vec<Vec<u8>>,
    operator_roster_hash: [u8; ROUTE_POLICY_KEY_LEN],
    used_message_hashes: LookupSet<Vec<u8>>,
    paused: bool,
}

#[near(serializers = [json])]
pub struct BridgeSignatureInput {
    pub operator_index: u16,
    pub signature: Base64VecU8,
}

#[near(serializers = [json])]
pub struct RoutePolicyMessageInput {
    pub route_id: Base64VecU8,
    pub source_chain: Base64VecU8,
    pub dest_chain: Base64VecU8,
    pub source_adapter: Base64VecU8,
    pub dest_adapter: Base64VecU8,
    pub asset_id: Base64VecU8,
    pub action: u8,
    pub nonce: U64,
    pub amount: U128,
    pub recipient: AccountId,
    pub source_anchor_height: U64,
    pub source_anchor_hash: Base64VecU8,
    pub expiry: U64,
    pub policy_id: Base64VecU8,
}

#[near(serializers = [json])]
pub struct ClaimReceipt {
    pub recipient_id: AccountId,
    pub amount: U128,
    pub message_hash: Base64VecU8,
}

#[near(serializers = [json])]
pub struct BurnReceipt {
    pub sender_id: AccountId,
    pub amount: U128,
    pub recipient: Base64VecU8,
    pub near_block_timestamp_ns: U64,
}

#[near(serializers = [json])]
pub struct RouteConfigView {
    pub route_id: Base64VecU8,
    pub source_chain: Base64VecU8,
    pub dest_chain: Base64VecU8,
    pub source_adapter: Base64VecU8,
    pub dest_adapter: Base64VecU8,
    pub asset_id: Base64VecU8,
    pub policy_id: Base64VecU8,
    pub paused: bool,
}

#[near(serializers = [json])]
pub struct OperatorSetView {
    pub epoch: U64,
    pub threshold_k: u16,
    pub operator_count: u16,
    pub roster_hash: Base64VecU8,
}

#[near]
impl WlythBridge {
    #[init]
    pub fn new(owner_id: AccountId, metadata: Option<FungibleTokenMetadata>) -> Self {
        let metadata = metadata.unwrap_or_else(default_metadata);
        metadata.assert_valid();

        let mut this = Self {
            token: FungibleToken::new(b"t".to_vec()),
            metadata: LazyOption::new(b"m".to_vec(), Some(&metadata)),
            owner_id: owner_id.clone(),
            route_id: mono_near_testnet_lyth_route_id(),
            source_chain: monolythium_testnet_69420_chain_key(),
            dest_chain: near_testnet_chain_key(),
            source_adapter: adapter_key(SOURCE_ADAPTER_LABEL),
            dest_adapter: adapter_key(DEST_ADAPTER_LABEL),
            asset_id: lyth_asset_id(),
            policy_id: pq_bridge_core::pq_attested_policy_id(),
            operator_epoch: 0,
            operator_threshold_k: 0,
            operator_keys: Vec::new(),
            operator_roster_hash: [0u8; ROUTE_POLICY_KEY_LEN],
            used_message_hashes: LookupSet::new(b"u".to_vec()),
            paused: false,
        };
        this.token.internal_register_account(&owner_id);
        this
    }

    pub fn route_config(&self) -> RouteConfigView {
        RouteConfigView {
            route_id: self.route_id.to_vec().into(),
            source_chain: self.source_chain.to_vec().into(),
            dest_chain: self.dest_chain.to_vec().into(),
            source_adapter: self.source_adapter.to_vec().into(),
            dest_adapter: self.dest_adapter.to_vec().into(),
            asset_id: self.asset_id.to_vec().into(),
            policy_id: self.policy_id.to_vec().into(),
            paused: self.paused,
        }
    }

    pub fn operator_set(&self) -> OperatorSetView {
        OperatorSetView {
            epoch: self.operator_epoch.into(),
            threshold_k: self.operator_threshold_k,
            operator_count: self.operator_keys.len() as u16,
            roster_hash: self.operator_roster_hash.to_vec().into(),
        }
    }

    pub fn preview_message_hash(&self, message: RoutePolicyMessageInput) -> Base64VecU8 {
        route_policy_message_hash(&message.to_core())
            .to_vec()
            .into()
    }

    pub fn is_message_used(&self, message_hash: Base64VecU8) -> bool {
        self.used_message_hashes.contains(&message_hash.0)
    }

    pub fn set_paused(&mut self, paused: bool) {
        self.assert_owner();
        self.paused = paused;
    }

    pub fn set_operator_set(
        &mut self,
        epoch: U64,
        threshold_k: u16,
        public_keys: Vec<Base64VecU8>,
    ) -> OperatorSetView {
        self.assert_owner();
        require!(!public_keys.is_empty(), "operator set cannot be empty");
        require!(
            public_keys.len() <= u16::MAX as usize,
            "operator set too large"
        );
        require!(
            threshold_k > 0 && usize::from(threshold_k) <= public_keys.len(),
            "invalid operator threshold"
        );

        let keys: Vec<MlDsaPublicKeyBytes> = public_keys
            .into_iter()
            .map(|key| fixed_bytes::<ML_DSA_65_PUBLIC_KEY_LEN>(&key.0, "operator key"))
            .collect();
        let operators = OperatorSet::new(epoch.0, keys.clone());

        self.operator_epoch = epoch.0;
        self.operator_threshold_k = threshold_k;
        self.operator_roster_hash = operators.roster_hash;
        self.operator_keys = keys.iter().map(|key| key.to_vec()).collect();

        self.operator_set()
    }

    pub fn claim(
        &mut self,
        message: RoutePolicyMessageInput,
        signatures: Vec<BridgeSignatureInput>,
    ) -> ClaimReceipt {
        require!(!self.paused, "bridge paused");
        require!(self.operator_threshold_k > 0, "operator set not configured");

        let recipient_id = message.recipient.clone();
        let message = message.to_core();
        self.assert_route_message(&message);

        let now = env::block_timestamp() / 1_000_000_000;
        let operators = self.current_operator_set();
        let threshold = Threshold {
            k: self.operator_threshold_k,
            n: self.operator_keys.len() as u16,
        };
        let indexed_signatures = decode_signatures(signatures);
        verify_route_policy_attestation(&message, &indexed_signatures, &operators, threshold, now)
            .unwrap_or_else(|err| env::panic_str(&format!("invalid attestation: {err}")));

        require!(
            self.token.accounts.get(&recipient_id).is_some(),
            "recipient storage not registered"
        );

        let message_hash = route_policy_message_hash(&message).to_vec();
        require!(
            !self.used_message_hashes.contains(&message_hash),
            "message already claimed"
        );
        self.used_message_hashes.insert(&message_hash);

        self.token.internal_deposit(&recipient_id, message.amount);
        FtMint {
            owner_id: &recipient_id,
            amount: U128(message.amount),
            memo: Some(MINT_MEMO),
        }
        .emit();

        ClaimReceipt {
            recipient_id,
            amount: U128(message.amount),
            message_hash: message_hash.into(),
        }
    }

    #[payable]
    pub fn burn_for_monolythium(&mut self, amount: U128, recipient: Base64VecU8) -> BurnReceipt {
        assert_one_yocto();
        require!(!self.paused, "bridge paused");
        require!(amount.0 > 0, "amount must be positive");
        require!(
            !recipient.0.is_empty() && recipient.0.len() <= ROUTE_POLICY_RECIPIENT_LEN,
            "invalid Monolythium recipient"
        );

        let sender_id = env::predecessor_account_id();
        self.token.internal_withdraw(&sender_id, amount.0);
        FtBurn {
            owner_id: &sender_id,
            amount,
            memo: Some(BURN_MEMO),
        }
        .emit();

        BurnReceipt {
            sender_id,
            amount,
            recipient,
            near_block_timestamp_ns: env::block_timestamp().into(),
        }
    }

    fn assert_owner(&self) {
        require!(env::predecessor_account_id() == self.owner_id, "owner only");
    }

    fn assert_route_message(&self, message: &RoutePolicyMessage) {
        require!(message.route_id == self.route_id, "route id mismatch");
        require!(
            message.source_chain == self.source_chain,
            "source chain mismatch"
        );
        require!(message.dest_chain == self.dest_chain, "dest chain mismatch");
        require!(
            message.source_adapter == self.source_adapter,
            "source adapter mismatch"
        );
        require!(
            message.dest_adapter == self.dest_adapter,
            "dest adapter mismatch"
        );
        require!(message.asset_id == self.asset_id, "asset mismatch");
        require!(message.policy_id == self.policy_id, "policy mismatch");
        require!(
            message.action == RouteAction::LockAndMint,
            "route action mismatch"
        );
        require!(message.amount > 0, "amount must be positive");
    }

    fn current_operator_set(&self) -> OperatorSet {
        let keys: Vec<MlDsaPublicKeyBytes> = self
            .operator_keys
            .iter()
            .map(|key| fixed_bytes::<ML_DSA_65_PUBLIC_KEY_LEN>(key, "operator key"))
            .collect();
        let operators = OperatorSet::new(self.operator_epoch, keys);
        require!(
            operators.roster_hash == self.operator_roster_hash,
            "operator roster hash mismatch"
        );
        operators
    }
}

#[near]
impl FungibleTokenCore for WlythBridge {
    #[payable]
    fn ft_transfer(&mut self, receiver_id: AccountId, amount: U128, memo: Option<String>) {
        self.token.ft_transfer(receiver_id, amount, memo);
    }

    #[payable]
    fn ft_transfer_call(
        &mut self,
        receiver_id: AccountId,
        amount: U128,
        memo: Option<String>,
        msg: String,
    ) -> PromiseOrValue<U128> {
        self.token.ft_transfer_call(receiver_id, amount, memo, msg)
    }

    fn ft_total_supply(&self) -> U128 {
        self.token.ft_total_supply()
    }

    fn ft_balance_of(&self, account_id: AccountId) -> U128 {
        self.token.ft_balance_of(account_id)
    }
}

#[near]
impl FungibleTokenResolver for WlythBridge {
    #[private]
    fn ft_resolve_transfer(
        &mut self,
        sender_id: AccountId,
        receiver_id: AccountId,
        amount: U128,
    ) -> U128 {
        let (used_amount, burned_amount) =
            self.token
                .internal_ft_resolve_transfer(&sender_id, receiver_id, amount);
        if burned_amount > 0 {
            env::log_str(&format!("resolved transfer burned {burned_amount}"));
        }
        used_amount.into()
    }
}

#[near]
impl FungibleTokenMetadataProvider for WlythBridge {
    fn ft_metadata(&self) -> FungibleTokenMetadata {
        self.metadata.get().expect("metadata not initialized")
    }
}

#[near]
impl StorageManagement for WlythBridge {
    #[payable]
    fn storage_deposit(
        &mut self,
        account_id: Option<AccountId>,
        registration_only: Option<bool>,
    ) -> StorageBalance {
        self.token.storage_deposit(account_id, registration_only)
    }

    #[payable]
    fn storage_withdraw(&mut self, amount: Option<NearToken>) -> StorageBalance {
        self.token.storage_withdraw(amount)
    }

    #[payable]
    fn storage_unregister(&mut self, force: Option<bool>) -> bool {
        self.token.internal_storage_unregister(force).is_some()
    }

    fn storage_balance_bounds(&self) -> StorageBalanceBounds {
        self.token.storage_balance_bounds()
    }

    fn storage_balance_of(&self, account_id: AccountId) -> Option<StorageBalance> {
        self.token.storage_balance_of(account_id)
    }
}

impl RoutePolicyMessageInput {
    fn to_core(&self) -> RoutePolicyMessage {
        let action = RouteAction::from_byte(self.action)
            .unwrap_or_else(|err| env::panic_str(&format!("invalid route action: {err}")));
        RoutePolicyMessage::new_near_recipient(
            fixed_bytes::<ROUTE_POLICY_KEY_LEN>(&self.route_id.0, "route id"),
            fixed_bytes::<ROUTE_POLICY_KEY_LEN>(&self.source_chain.0, "source chain"),
            fixed_bytes::<ROUTE_POLICY_KEY_LEN>(&self.dest_chain.0, "dest chain"),
            fixed_bytes::<ROUTE_POLICY_KEY_LEN>(&self.source_adapter.0, "source adapter"),
            fixed_bytes::<ROUTE_POLICY_KEY_LEN>(&self.dest_adapter.0, "dest adapter"),
            fixed_bytes::<ROUTE_POLICY_KEY_LEN>(&self.asset_id.0, "asset id"),
            action,
            self.nonce.0,
            self.amount.0,
            self.recipient.as_str().as_bytes(),
            self.source_anchor_height.0,
            fixed_bytes::<ROUTE_POLICY_KEY_LEN>(&self.source_anchor_hash.0, "source anchor hash"),
            self.expiry.0,
            fixed_bytes::<ROUTE_POLICY_KEY_LEN>(&self.policy_id.0, "policy id"),
        )
        .unwrap_or_else(|err| env::panic_str(&format!("invalid route policy message: {err}")))
    }
}

fn decode_signatures(signatures: Vec<BridgeSignatureInput>) -> Vec<IndexedSignature> {
    signatures
        .into_iter()
        .map(|entry| {
            let signature: MlDsaSignatureBytes =
                fixed_bytes::<ML_DSA_65_SIGNATURE_LEN>(&entry.signature.0, "signature");
            (entry.operator_index, signature)
        })
        .collect()
}

fn fixed_bytes<const N: usize>(bytes: &[u8], label: &str) -> [u8; N] {
    if bytes.len() != N {
        env::panic_str(&format!("{label} must be {N} bytes"));
    }

    let mut out = [0u8; N];
    out.copy_from_slice(bytes);
    out
}

fn default_metadata() -> FungibleTokenMetadata {
    FungibleTokenMetadata {
        spec: FT_METADATA_SPEC.to_string(),
        name: "Wrapped LYTH".to_string(),
        symbol: "wLYTH".to_string(),
        icon: None,
        reference: None,
        reference_hash: None,
        decimals: 18,
    }
}
