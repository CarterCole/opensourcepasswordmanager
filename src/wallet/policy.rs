//! What a delegate may sign with a wallet, and who counts as that delegate.
//!
//! A grant never hands over the key. It lets one Kith agent identity ask secretd to
//! sign, within limits checked here before the key is opened.
use anyhow::{bail, Result};
use serde::{Deserialize, Serialize};

use super::chain::Chain;
use super::erc20::{self, Amount, Call};
use super::evm::{Address, Eip1559Tx};
use crate::auth::kith::{is_instance_label, AgentPrincipal};

/// An amount in a chain's smallest unit (wei, sat, lamport, stroop, drop): a
/// decimal string, a `0x` hex string, or a JSON integer.
pub fn parse_amount(v: &serde_json::Value) -> Result<u128> {
    if let Some(n) = v.as_u64() {
        return Ok(n as u128);
    }
    let Some(s) = v.as_str() else {
        bail!("amount must be a decimal string, a 0x hex string or an integer");
    };
    let s = s.trim();
    let parsed = if let Some(h) = s.strip_prefix("0x") {
        if h.is_empty() {
            bail!("empty hex amount");
        }
        u128::from_str_radix(h, 16)
    } else {
        if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
            bail!("amount {s:?} is not a whole number");
        }
        s.parse::<u128>()
    };
    parsed.map_err(|_| anyhow::anyhow!("amount {s:?} is out of range"))
}

mod amount {
    use serde::{Deserialize, Deserializer, Serializer};
    pub fn serialize<S: Serializer>(v: &u128, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&v.to_string())
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<u128, D::Error> {
        let v = serde_json::Value::deserialize(d)?;
        super::parse_amount(&v).map_err(serde::de::Error::custom)
    }
    pub mod opt {
        use serde::{Deserialize, Deserializer, Serializer};
        pub fn serialize<S: Serializer>(v: &Option<u128>, s: S) -> Result<S::Ok, S::Error> {
            match v {
                Some(v) => s.serialize_str(&v.to_string()),
                None => s.serialize_none(),
            }
        }
        pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Option<u128>, D::Error> {
            let v = Option::<serde_json::Value>::deserialize(d)?;
            v.filter(|v| !v.is_null())
                .map(|v| super::super::parse_amount(&v).map_err(serde::de::Error::custom))
                .transpose()
        }
    }
}

/// Who a grant is for: one Kith identity, optionally one of its devices and an
/// instance label (or a `prefix*` of labels).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Delegate {
    /// The identity's DID, `did:kith:…` (the access token's `sub`).
    pub subject: String,
    /// Only this device (`dev`), e.g. the agent device. Any device when absent.
    #[serde(default)]
    pub device: Option<String>,
    /// Only this instance label (`inst`), or labels starting with what comes before
    /// a trailing `*` (`worker-*`). Any instance, or none, when absent.
    #[serde(default)]
    pub instance: Option<String>,
    /// Accept only agent sign-ins (`amr` has `agent`). On by default, so the grant
    /// cannot be used by the person's own devices by mistake.
    #[serde(default = "yes")]
    pub require_agent: bool,
}

fn yes() -> bool {
    true
}

impl Delegate {
    pub fn validate(&self) -> Result<()> {
        if !self.subject.starts_with("did:") || self.subject.len() > 512 {
            bail!("delegate subject must be a DID, e.g. did:kith:…");
        }
        if let Some(d) = &self.device {
            if d.is_empty() || d.len() > 128 {
                bail!("delegate device must be a device id");
            }
        }
        if let Some(i) = &self.instance {
            let label = i.strip_suffix('*').unwrap_or(i);
            // `*` alone would be the same as no instance: say that instead.
            if !is_instance_label(label) {
                bail!("delegate instance must be an instance label, optionally ending in *");
            }
        }
        Ok(())
    }

    /// Whether this verified caller is the delegate.
    pub fn matches(&self, p: &AgentPrincipal) -> bool {
        if p.subject != self.subject {
            return false;
        }
        // Someone acting for the identity through a Kith delegation is not the
        // identity: secretd grants are the delegation here.
        if p.actor.is_some() {
            return false;
        }
        if self.require_agent && !p.is_agent() {
            return false;
        }
        if let Some(d) = &self.device {
            if p.device.as_deref() != Some(d.as_str()) {
                return false;
            }
        }
        if let Some(want) = &self.instance {
            let Some(inst) = p.instance.as_deref() else {
                return false;
            };
            match want.strip_suffix('*') {
                Some(prefix) => {
                    if !inst.starts_with(prefix) {
                        return false;
                    }
                }
                None => {
                    if inst != want {
                        return false;
                    }
                }
            }
        }
        true
    }
}

/// Recipients a delegate may send to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Recipients {
    Any,
    Only(Vec<Address>),
}

impl Serialize for Recipients {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match self {
            Recipients::Any => s.serialize_str("*"),
            Recipients::Only(a) => a
                .iter()
                .map(|a| a.to_string())
                .collect::<Vec<_>>()
                .serialize(s),
        }
    }
}

impl<'de> Deserialize<'de> for Recipients {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        use serde::de::Error;
        match serde_json::Value::deserialize(d)? {
            serde_json::Value::String(s) if s == "*" => Ok(Recipients::Any),
            serde_json::Value::Array(a) => a
                .iter()
                .map(|v| {
                    v.as_str()
                        .ok_or_else(|| D::Error::custom("recipient must be an address"))
                        .and_then(|s| Address::parse(s).map_err(D::Error::custom))
                })
                .collect::<Result<Vec<_>, _>>()
                .map(Recipients::Only),
            _ => Err(D::Error::custom(
                r#"to must be a list of addresses, or "*" for any"#,
            )),
        }
    }
}

/// What a grant allows. Every field must be given except the optional limits, so a
/// grant says what it allows rather than inheriting a default.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Limits {
    /// EVM chain ids the delegate may sign for (1 = Ethereum, 8453 = Base, …).
    pub chain_ids: Vec<u64>,
    /// Recipients: a list of addresses, or `"*"` for any.
    pub to: Recipients,
    /// Most one transaction may cost, in wei: `value + gas_limit * max_fee_per_gas`.
    #[serde(with = "amount")]
    pub max_per_tx_wei: u128,
    /// Most all transactions signed under this grant may cost in any 24 hours.
    #[serde(default, with = "amount::opt", skip_serializing_if = "Option::is_none")]
    pub max_per_day_wei: Option<u128>,
    /// ERC-20 tokens the delegate may transfer or approve, each with its own
    /// recipients and caps in the token's base units. A call to one of these
    /// contracts must be a recognized ERC-20 call; `to` and `allow_contract_calls`
    /// do not apply to it.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tokens: Vec<TokenLimit>,
    /// Allow other transactions with `data` (contract calls), to the addresses in
    /// `to`. Their effects are not decoded, so the caps above limit only their wei.
    /// A recognized ERC-20 transfer or approval is refused here unless its contract
    /// is in `tokens`.
    #[serde(default)]
    pub allow_contract_calls: bool,
    /// Allow EIP-191 `personal_sign` messages (sign-in messages, attestations). Off
    /// by default: a signed message can be an off-chain authorization.
    #[serde(default)]
    pub allow_message_signing: bool,
}

/// Most token entries one grant may have.
pub const MAX_TOKENS: usize = 32;

/// What a grant allows with one ERC-20 token on one chain. Amounts are in the
/// token's base units (for USDC, 1 USDC is `1000000`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct TokenLimit {
    /// The chain the contract is on; must be one of the grant's `chain_ids`.
    pub chain_id: u64,
    /// The token contract.
    pub contract: Address,
    /// A label for people (`"USDC"`). Not checked against the contract.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub symbol: Option<String>,
    /// Who may receive tokens (`transfer`, `transferFrom`): addresses, or `"*"`.
    pub to: Recipients,
    /// Most one call may move or approve.
    #[serde(with = "amount")]
    pub max_per_tx: u128,
    /// Most all calls under this grant may move or approve in any 24 hours.
    #[serde(default, with = "amount::opt", skip_serializing_if = "Option::is_none")]
    pub max_per_day: Option<u128>,
    /// Who may be given an allowance (`approve`, `increaseAllowance`). Approvals
    /// are refused when absent. An approval counts against the caps in full, as if
    /// the spender took it all. Setting an allowance to zero, or lowering one, is
    /// always allowed and counts nothing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spenders: Option<Recipients>,
}

impl TokenLimit {
    fn validate(&self, chain_ids: &[u64]) -> Result<()> {
        let name = self.contract.to_string();
        if !chain_ids.contains(&self.chain_id) {
            bail!(
                "token {name}: chain_id {} is not in chain_ids",
                self.chain_id
            );
        }
        if self
            .symbol
            .as_deref()
            .is_some_and(|s| s.is_empty() || s.len() > 32)
        {
            bail!("token {name}: symbol must be 1 to 32 characters");
        }
        if matches!(&self.to, Recipients::Only(a) if a.is_empty()) {
            bail!(r#"token {name}: to must list at least one address, or be "*""#);
        }
        if matches!(&self.spenders, Some(Recipients::Only(a)) if a.is_empty()) {
            bail!("token {name}: spenders must list at least one address, or be left out");
        }
        if self.max_per_day.is_some_and(|d| d < self.max_per_tx) {
            bail!("token {name}: max_per_day is below max_per_tx");
        }
        Ok(())
    }

    /// Check one call, given what the grant moved or approved of this token in the
    /// last 24 hours. Returns the amount it counts.
    fn check(&self, call: &Call, spent_24h: u128) -> Result<u128, Denied> {
        let deny = |m: &str| Err(Denied(m.to_string()));
        let counted = match call {
            Call::Transfer { to, amount } | Call::TransferFrom { to, amount, .. } => {
                if let Recipients::Only(list) = &self.to {
                    if !list.contains(to) {
                        return deny(
                            "this grant does not allow sending this token to that address",
                        );
                    }
                }
                *amount
            }
            // Revoking or lowering an allowance can only take authority away.
            Call::Approve { amount, .. } if amount.is_zero() => Amount::Small(0),
            Call::DecreaseAllowance { .. } => Amount::Small(0),
            Call::Approve { spender, amount }
            | Call::IncreaseAllowance {
                spender,
                added: amount,
            } => {
                match &self.spenders {
                    None => return deny("this grant does not allow approvals of this token"),
                    Some(Recipients::Only(list)) if !list.contains(spender) => {
                        return deny("this grant does not allow approving that spender");
                    }
                    Some(_) => {}
                }
                *amount
            }
        };
        let Amount::Small(n) = counted else {
            return deny("token amount is more than this grant allows per transaction");
        };
        if n > self.max_per_tx {
            return deny("token amount is more than this grant allows per transaction");
        }
        if let Some(day) = self.max_per_day {
            if spent_24h.checked_add(n).is_none_or(|t| t > day) {
                return deny("token amount would pass this grant's 24-hour limit for it");
            }
        }
        Ok(n)
    }
}

/// A token call a transaction was checked as.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TokenUse {
    pub contract: Address,
    pub call: Call,
    /// What it counts against the token's caps.
    pub counted: u128,
}

/// What a transaction counts against a grant's caps.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Checked {
    pub cost_wei: u128,
    pub token: Option<TokenUse>,
}

/// Why a request was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Denied(pub String);

impl Limits {
    pub fn validate(&self) -> Result<()> {
        if self.chain_ids.is_empty() {
            bail!("chain_ids must name at least one chain");
        }
        if let Recipients::Only(a) = &self.to {
            if a.is_empty() {
                bail!(r#"to must list at least one address, or be "*""#);
            }
        }
        if let Some(day) = self.max_per_day_wei {
            if day < self.max_per_tx_wei {
                bail!("max_per_day_wei is below max_per_tx_wei");
            }
        }
        if self.tokens.len() > MAX_TOKENS {
            bail!("a grant may list at most {MAX_TOKENS} tokens");
        }
        for (i, t) in self.tokens.iter().enumerate() {
            t.validate(&self.chain_ids)?;
            if self.tokens[..i]
                .iter()
                .any(|u| u.chain_id == t.chain_id && u.contract == t.contract)
            {
                bail!(
                    "token {} is listed twice for chain {}",
                    t.contract,
                    t.chain_id
                );
            }
        }
        Ok(())
    }

    /// The token entry a transaction is a call to, if any: a transaction with
    /// `data` to a listed contract on its chain. Its 24-hour total is what
    /// [`Limits::check_tx`] needs as `token_spent_24h`.
    pub fn token_for(&self, tx: &Eip1559Tx) -> Option<&TokenLimit> {
        if tx.data.is_empty() {
            return None;
        }
        self.tokens
            .iter()
            .find(|t| t.chain_id == tx.chain_id && t.contract == tx.to)
    }

    /// Check a transaction against these limits, given what the grant has spent in
    /// wei in the last 24 hours and, for a token call, what it moved or approved of
    /// that token. Returns what the transaction counts against the caps.
    pub fn check_tx(
        &self,
        tx: &Eip1559Tx,
        spent_24h: u128,
        token_spent_24h: u128,
    ) -> Result<Checked, Denied> {
        let deny = |m: &str| Err(Denied(m.to_string()));
        if !self.chain_ids.contains(&tx.chain_id) {
            return deny("this grant does not cover that chain");
        }
        let mut token = None;
        if let Some(t) = self.token_for(tx) {
            // A listed token: only ERC-20 calls, checked against its own limits.
            let Some(call) = erc20::decode(&tx.data) else {
                return deny("this grant allows only ERC-20 transfers and approvals on this token");
            };
            if tx.value != 0 {
                return deny("a token call must not send value");
            }
            let counted = t.check(&call, token_spent_24h)?;
            token = Some(TokenUse {
                contract: t.contract,
                call,
                counted,
            });
        } else {
            if let Recipients::Only(list) = &self.to {
                if !list.contains(&tx.to) {
                    return deny("this grant does not allow sending to that address");
                }
            }
            if !tx.data.is_empty() {
                if !self.allow_contract_calls {
                    return deny("this grant does not allow contract calls (data)");
                }
                // Token amounts are capped only through `tokens`: an ERC-20 call to a
                // contract not listed there is not let through as a plain call.
                if erc20::decode(&tx.data).is_some() {
                    return deny("this grant does not list that token");
                }
            }
        }
        if tx.max_priority_fee_per_gas > tx.max_fee_per_gas {
            return deny("max_priority_fee_per_gas is above max_fee_per_gas");
        }
        let Some(cost) = tx.max_cost() else {
            return deny("transaction cost overflows");
        };
        if cost > self.max_per_tx_wei {
            return deny("transaction may cost more than this grant allows per transaction");
        }
        if let Some(day) = self.max_per_day_wei {
            if spent_24h.checked_add(cost).is_none_or(|t| t > day) {
                return deny("transaction would pass this grant's 24-hour limit");
            }
        }
        Ok(Checked {
            cost_wei: cost,
            token,
        })
    }

    pub fn check_message(&self) -> Result<(), Denied> {
        if self.allow_message_signing {
            Ok(())
        } else {
            Err(Denied("this grant does not allow signing messages".into()))
        }
    }
}

// ── Other chains ─────────────────────────────────────────────────────────────

/// Addresses on a chain other than EVM, in canonical form, or `"*"` for any.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AddressList {
    Any,
    Only(Vec<String>),
}

impl AddressList {
    pub fn allows(&self, address: &str) -> bool {
        match self {
            AddressList::Any => true,
            AddressList::Only(list) => list.iter().any(|a| a == address),
        }
    }
}

impl Serialize for AddressList {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match self {
            AddressList::Any => s.serialize_str("*"),
            AddressList::Only(a) => a.serialize(s),
        }
    }
}

impl<'de> Deserialize<'de> for AddressList {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        use serde::de::Error;
        match serde_json::Value::deserialize(d)? {
            serde_json::Value::String(s) if s == "*" => Ok(AddressList::Any),
            serde_json::Value::Array(a) => a
                .into_iter()
                .map(|v| match v {
                    serde_json::Value::String(s) => Ok(s),
                    _ => Err(D::Error::custom("recipient must be an address")),
                })
                .collect::<Result<Vec<_>, _>>()
                .map(AddressList::Only),
            _ => Err(D::Error::custom(
                r#"to must be a list of addresses, or "*" for any"#,
            )),
        }
    }
}

/// Most addresses one grant's `to` may list.
pub const MAX_RECIPIENTS: usize = 256;

/// What a grant allows on Bitcoin, Solana, Stellar, the XRP Ledger or Lightning.
/// Amounts are in the chain's smallest unit: sat, lamport, stroop, drop or msat.
/// On Lightning `to` lists payee node keys.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct NativeLimits {
    /// Stellar: required, the networks it may sign for, `public` and/or
    /// `testnet`. Lightning: the Bitcoin networks invoices may be for (`bitcoin`,
    /// `testnet`, `signet`, `regtest`), `["bitcoin"]` when left out. (A Bitcoin
    /// wallet is on one network; Solana and XRP transactions do not name one.)
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub networks: Vec<String>,
    /// Recipients: a list of addresses, or `"*"` for any. Bitcoin change (an
    /// output back to the wallet) is not a recipient.
    pub to: AddressList,
    /// Most one transaction may cost: what it sends to others plus its fee.
    #[serde(with = "amount")]
    pub max_per_tx: u128,
    /// Most all transactions signed under this grant may cost in any 24 hours.
    #[serde(default, with = "amount::opt", skip_serializing_if = "Option::is_none")]
    pub max_per_day: Option<u128>,
    /// Allow signed messages (BIP-137 on Bitcoin, off-chain text on Solana,
    /// SEP-53 on Stellar). Not available on the XRP Ledger.
    #[serde(default)]
    pub allow_message_signing: bool,
}

/// What a transaction on another chain spends, as [`NativeLimits`] checks it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NativeSpend {
    /// The network it is signed for, where the chain has one (Stellar).
    pub network: Option<&'static str>,
    /// Who it pays, in canonical form (not the wallet itself).
    pub recipients: Vec<String>,
    /// What it sends to them.
    pub value: u128,
    /// What it sends plus its fee.
    pub cost: u128,
}

impl NativeLimits {
    /// Check the limits for a wallet on `chain`, and put its addresses in
    /// canonical form.
    pub fn validate(&mut self, chain: Chain) -> Result<()> {
        if chain == Chain::Lightning {
            // Which Bitcoin network an invoice is for; mainnet unless named.
            if self.networks.is_empty() {
                self.networks.push("bitcoin".into());
            }
            for n in &self.networks {
                if !super::LIGHTNING_NETWORKS.contains(&n.as_str()) {
                    bail!(
                        "a Lightning network is one of {}",
                        super::LIGHTNING_NETWORKS.join(", ")
                    );
                }
            }
            self.networks.sort();
            self.networks.dedup();
            if self.allow_message_signing {
                bail!("a Lightning wallet does not sign messages: allow_message_signing must be false");
            }
        } else if chain == Chain::Stellar {
            if self.networks.is_empty() {
                bail!(r#"networks must name the Stellar networks it covers: "public", "testnet""#);
            }
            for n in &self.networks {
                super::xlm::Network::parse(n)?;
            }
            self.networks.sort();
            self.networks.dedup();
        } else if !self.networks.is_empty() {
            bail!("networks is only for Stellar and Lightning wallets");
        }
        if let AddressList::Only(list) = &mut self.to {
            if list.is_empty() {
                bail!(r#"to must list at least one address, or be "*""#);
            }
            if list.len() > MAX_RECIPIENTS {
                bail!("to may list at most {MAX_RECIPIENTS} addresses");
            }
            for a in list.iter_mut() {
                *a = chain.normalize_address(a)?;
            }
        }
        if let Some(day) = self.max_per_day {
            if day < self.max_per_tx {
                bail!("max_per_day is below max_per_tx");
            }
        }
        if chain == Chain::Xrpl && self.allow_message_signing {
            bail!("the XRP Ledger has no message-signing standard: allow_message_signing must be false");
        }
        Ok(())
    }

    /// Check a transaction, given what the grant has spent in the last 24 hours.
    pub fn check(&self, spend: &NativeSpend, spent_24h: u128) -> Result<(), Denied> {
        let deny = |m: &str| Err(Denied(m.to_string()));
        if let Some(n) = spend.network {
            if !self.networks.iter().any(|x| x == n) {
                return deny("this grant does not cover that network");
            }
        }
        if spend.recipients.iter().any(|r| !self.to.allows(r)) {
            return deny("this grant does not allow sending to that address");
        }
        if spend.cost > self.max_per_tx {
            return deny("transaction may cost more than this grant allows per transaction");
        }
        if let Some(day) = self.max_per_day {
            if spent_24h.checked_add(spend.cost).is_none_or(|t| t > day) {
                return deny("transaction would pass this grant's 24-hour limit");
            }
        }
        Ok(())
    }

    pub fn check_message(&self) -> Result<(), Denied> {
        if self.allow_message_signing {
            Ok(())
        } else {
            Err(Denied("this grant does not allow signing messages".into()))
        }
    }
}

/// A grant's limits, in the shape for its wallet's chain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(untagged)]
pub enum GrantLimits {
    Evm(Limits),
    Native(NativeLimits),
}

impl GrantLimits {
    /// Limits an administrator gave for a wallet on `chain`: parsed and checked.
    pub fn parse(chain: Chain, v: serde_json::Value) -> Result<Self> {
        match chain {
            Chain::Evm => {
                let l: Limits = serde_json::from_value(v)?;
                l.validate()?;
                Ok(GrantLimits::Evm(l))
            }
            _ => {
                let mut l: NativeLimits = serde_json::from_value(v)?;
                l.validate(chain)?;
                Ok(GrantLimits::Native(l))
            }
        }
    }

    /// Limits as stored. `None` if they no longer parse: such a grant grants
    /// nothing.
    pub fn stored(chain: Chain, v: serde_json::Value) -> Option<Self> {
        match chain {
            Chain::Evm => serde_json::from_value(v).ok().map(GrantLimits::Evm),
            _ => serde_json::from_value(v).ok().map(GrantLimits::Native),
        }
    }

    pub fn check_message(&self) -> Result<(), Denied> {
        match self {
            GrantLimits::Evm(l) => l.check_message(),
            GrantLimits::Native(l) => l.check_message(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn principal() -> AgentPrincipal {
        AgentPrincipal {
            issuer: "https://hub.example".into(),
            subject: "did:kith:ada".into(),
            device: Some("dev_bot".into()),
            instance: Some("worker-7".into()),
            amr: vec!["swk".into(), "agent".into()],
            aal: 1,
            actor: None,
            jti: "j".into(),
            exp: 0,
        }
    }

    fn delegate(v: serde_json::Value) -> Delegate {
        let d: Delegate = serde_json::from_value(v).unwrap();
        d.validate().unwrap();
        d
    }

    #[test]
    fn delegate_matching() {
        let p = principal();
        assert!(delegate(json!({"subject": "did:kith:ada"})).matches(&p));
        assert!(!delegate(json!({"subject": "did:kith:bob"})).matches(&p));
        assert!(delegate(json!({"subject": "did:kith:ada", "device": "dev_bot"})).matches(&p));
        assert!(!delegate(json!({"subject": "did:kith:ada", "device": "dev_x"})).matches(&p));
        assert!(delegate(json!({"subject": "did:kith:ada", "instance": "worker-7"})).matches(&p));
        assert!(delegate(json!({"subject": "did:kith:ada", "instance": "worker-*"})).matches(&p));
        assert!(!delegate(json!({"subject": "did:kith:ada", "instance": "worker-8"})).matches(&p));
        assert!(!delegate(json!({"subject": "did:kith:ada", "instance": "w-*"})).matches(&p));

        // An instance is required when the grant names one.
        let mut no_inst = p.clone();
        no_inst.instance = None;
        assert!(
            !delegate(json!({"subject": "did:kith:ada", "instance": "worker-*"})).matches(&no_inst)
        );

        // A person's own sign-in is not an agent's, unless the grant says so.
        let mut human = p.clone();
        human.amr = vec!["hwk".into()];
        assert!(!delegate(json!({"subject": "did:kith:ada"})).matches(&human));
        assert!(
            delegate(json!({"subject": "did:kith:ada", "require_agent": false})).matches(&human)
        );

        // Someone acting for the identity is not it.
        let mut acted = p.clone();
        acted.actor = Some("did:kith:mallory".into());
        assert!(!delegate(json!({"subject": "did:kith:ada"})).matches(&acted));
    }

    #[test]
    fn delegate_validation() {
        for bad in [
            json!({"subject": "ada"}),
            json!({"subject": "did:kith:ada", "instance": "*"}),
            json!({"subject": "did:kith:ada", "instance": "a b"}),
            json!({"subject": "did:kith:ada", "device": ""}),
        ] {
            let d: Delegate = serde_json::from_value(bad.clone()).unwrap();
            assert!(d.validate().is_err(), "{bad}");
        }
        assert!(
            serde_json::from_value::<Delegate>(json!({"subject": "did:kith:a", "x": 1})).is_err()
        );
    }

    fn limits(v: serde_json::Value) -> Limits {
        let l: Limits = serde_json::from_value(v).unwrap();
        l.validate().unwrap();
        l
    }

    const ALICE: &str = "0x3535353535353535353535353535353535353535";

    fn tx(value: u128) -> Eip1559Tx {
        Eip1559Tx {
            chain_id: 8453,
            nonce: 0,
            max_priority_fee_per_gas: 1,
            max_fee_per_gas: 10,
            gas_limit: 21_000,
            to: Address::parse(ALICE).unwrap(),
            value,
            data: vec![],
        }
    }

    #[test]
    fn transaction_limits() {
        let l = limits(json!({
            "chain_ids": [8453], "to": [ALICE],
            "max_per_tx_wei": "1000000", "max_per_day_wei": 1500000,
        }));
        // value + 21000 * 10 in fees
        assert_eq!(l.check_tx(&tx(100), 0, 0).map(|c| c.cost_wei), Ok(210_100));
        assert!(l
            .check_tx(&tx(1_000_000), 0, 0)
            .map(|c| c.cost_wei)
            .is_err()); // fees push it over
        assert_eq!(
            l.check_tx(&tx(790_000), 0, 0).map(|c| c.cost_wei),
            Ok(1_000_000)
        );
        assert!(l
            .check_tx(&tx(790_000), 600_000, 0)
            .map(|c| c.cost_wei)
            .is_err()); // the day's limit
        assert!(l
            .check_tx(&tx(100), u128::MAX, 0)
            .map(|c| c.cost_wei)
            .is_err());

        let other_chain = Eip1559Tx {
            chain_id: 1,
            ..tx(1)
        };
        assert!(l.check_tx(&other_chain, 0, 0).map(|c| c.cost_wei).is_err());
        let other_to = Eip1559Tx {
            to: Address::parse("0x0000000000000000000000000000000000000001").unwrap(),
            ..tx(1)
        };
        assert!(l.check_tx(&other_to, 0, 0).map(|c| c.cost_wei).is_err());
        let call = Eip1559Tx {
            data: vec![0xa9, 0x05, 0x9c, 0xbb],
            ..tx(0)
        };
        assert!(l.check_tx(&call, 0, 0).map(|c| c.cost_wei).is_err());
        let tip_over_cap = Eip1559Tx {
            max_priority_fee_per_gas: 11,
            ..tx(0)
        };
        assert!(l.check_tx(&tip_over_cap, 0, 0).map(|c| c.cost_wei).is_err());
        assert!(l.check_message().is_err());

        let open = limits(json!({
            "chain_ids": [8453], "to": "*", "max_per_tx_wei": "0xffffffffff",
            "allow_contract_calls": true, "allow_message_signing": true,
        }));
        assert!(open.check_tx(&other_to, 0, 0).map(|c| c.cost_wei).is_ok());
        assert!(open.check_tx(&call, 0, 0).map(|c| c.cost_wei).is_ok());
        assert!(open.check_message().is_ok());
    }

    const USDC: &str = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
    const SPENDER: &str = "0x1111111111111111111111111111111111111111";
    const BOB: &str = "0x0000000000000000000000000000000000000001";

    fn addr(s: &str) -> Address {
        Address::parse(s).unwrap()
    }

    fn token_tx(data: Vec<u8>) -> Eip1559Tx {
        Eip1559Tx {
            to: addr(USDC),
            gas_limit: 60_000,
            data,
            ..tx(0)
        }
    }

    fn token_limits() -> Limits {
        limits(json!({
            "chain_ids": [8453], "to": [ALICE],
            "max_per_tx_wei": "1000000", "max_per_day_wei": "5000000",
            "tokens": [{
                "chain_id": 8453, "contract": USDC, "symbol": "USDC",
                "to": [ALICE], "max_per_tx": "100", "max_per_day": "250",
                "spenders": [SPENDER],
            }],
        }))
    }

    #[test]
    fn token_transfers_count_against_token_caps() {
        let l = token_limits();
        let send = |to: &str, n: u128| token_tx(erc20::encode_transfer(&addr(to), n));

        // Counted in tokens; fees still count in wei. No allow_contract_calls needed.
        let c = l.check_tx(&send(ALICE, 100), 0, 0).unwrap();
        assert_eq!(c.cost_wei, 600_000);
        let t = c.token.unwrap();
        assert_eq!((t.contract, t.counted), (addr(USDC), 100));
        assert_eq!(t.call.function(), "transfer");

        assert!(l.check_tx(&send(ALICE, 101), 0, 0).is_err()); // per call
        assert!(l.check_tx(&send(ALICE, 100), 0, 151).is_err()); // per day
        assert!(l.check_tx(&send(ALICE, 100), 0, 150).is_ok());
        assert!(l.check_tx(&send(ALICE, 1), 0, u128::MAX).is_err());
        assert!(l.check_tx(&send(BOB, 1), 0, 0).is_err()); // recipient
                                                           // The wei caps still apply to the fees.
        assert!(l.check_tx(&send(ALICE, 1), 4_500_000, 0).is_err());

        // transferFrom: the recipient and the amount count, wherever it is from.
        let pull = |to: &str, n| token_tx(erc20::encode_transfer_from(&addr(BOB), &addr(to), n));
        assert_eq!(
            l.check_tx(&pull(ALICE, 50), 0, 0)
                .unwrap()
                .token
                .unwrap()
                .counted,
            50
        );
        assert!(l.check_tx(&pull(BOB, 50), 0, 0).is_err());
        assert!(l.check_tx(&pull(ALICE, 101), 0, 0).is_err());

        // A token call that also sends value, or an unknown function: refused.
        let paying = Eip1559Tx {
            value: 1,
            ..send(ALICE, 1)
        };
        assert!(l.check_tx(&paying, 0, 0).is_err());
        let mut unknown = erc20::encode_transfer(&addr(ALICE), 1);
        unknown[..4].copy_from_slice(&[0x40, 0xc1, 0x0f, 0x19]); // mint(address,uint256)
        assert!(l.check_tx(&token_tx(unknown), 0, 0).is_err());
        assert!(l
            .check_tx(&token_tx(vec![0xa9, 0x05, 0x9c, 0xbb]), 0, 0)
            .is_err());

        // On another chain the same address is another contract, not this token.
        let elsewhere = limits(json!({
            "chain_ids": [8453, 1], "to": [ALICE, USDC], "max_per_tx_wei": "1000000",
            "allow_contract_calls": true,
            "tokens": [{"chain_id": 8453, "contract": USDC, "to": "*", "max_per_tx": "1"}],
        }));
        let on_mainnet = Eip1559Tx {
            chain_id: 1,
            ..send(ALICE, 5)
        };
        assert!(elsewhere.check_tx(&on_mainnet, 0, 0).is_err());

        // Sending native value to the token contract is not a token call.
        let plain = Eip1559Tx {
            data: vec![],
            ..send(ALICE, 0)
        };
        assert!(l.check_tx(&plain, 0, 0).is_err()); // not in `to`
        assert!(l.token_for(&plain).is_none());
    }

    #[test]
    fn token_approvals() {
        let l = token_limits();
        let approve = |who: &str, n: u128| token_tx(erc20::encode_approve(&addr(who), n));

        // Counted in full against the same caps as transfers.
        assert_eq!(
            l.check_tx(&approve(SPENDER, 100), 0, 0)
                .unwrap()
                .token
                .unwrap()
                .counted,
            100
        );
        assert!(l.check_tx(&approve(SPENDER, 101), 0, 0).is_err());
        assert!(l.check_tx(&approve(SPENDER, 100), 0, 200).is_err());
        assert!(l.check_tx(&approve(ALICE, 1), 0, 0).is_err()); // not a spender

        // An unlimited approval is refused.
        let mut unlimited = erc20::encode_approve(&addr(SPENDER), 0);
        for b in &mut unlimited[36..] {
            *b = 0xff;
        }
        assert!(l.check_tx(&token_tx(unlimited), 0, 0).is_err());

        // Revoking is always allowed, counts nothing, even past the day's cap.
        let revoke = l.check_tx(&approve(ALICE, 0), 0, 250).unwrap();
        assert_eq!(revoke.token.unwrap().counted, 0);
        let mut lower = erc20::encode_approve(&addr(ALICE), 7);
        lower[..4].copy_from_slice(&erc20::DECREASE_ALLOWANCE);
        assert_eq!(
            l.check_tx(&token_tx(lower), 0, 250)
                .unwrap()
                .token
                .unwrap()
                .counted,
            0
        );
        let mut raise = erc20::encode_approve(&addr(SPENDER), 7);
        raise[..4].copy_from_slice(&erc20::INCREASE_ALLOWANCE);
        assert_eq!(
            l.check_tx(&token_tx(raise.clone()), 0, 0)
                .unwrap()
                .token
                .unwrap()
                .counted,
            7
        );
        assert!(l.check_tx(&token_tx(raise), 0, 245).is_err());

        // No `spenders`: no approvals.
        let no_approvals = limits(json!({
            "chain_ids": [8453], "to": "*", "max_per_tx_wei": "1000000",
            "tokens": [{"chain_id": 8453, "contract": USDC, "to": "*", "max_per_tx": "100"}],
        }));
        assert!(no_approvals.check_tx(&approve(SPENDER, 1), 0, 0).is_err());
        assert!(no_approvals.check_tx(&approve(SPENDER, 0), 0, 0).is_ok());
    }

    #[test]
    fn calls_on_unlisted_tokens_are_refused() {
        // Contract calls allowed, but a transfer on a token that is not listed is
        // refused rather than let through uncapped.
        let l = limits(json!({
            "chain_ids": [8453], "to": "*", "max_per_tx_wei": "1000000",
            "allow_contract_calls": true,
        }));
        let t = token_tx(erc20::encode_transfer(&addr(ALICE), 1));
        assert_eq!(
            l.check_tx(&t, 0, 0),
            Err(Denied("this grant does not list that token".into()))
        );
        let other = token_tx(vec![0x12, 0x34, 0x56, 0x78]);
        assert!(l.check_tx(&other, 0, 0).is_ok());
        // Without allow_contract_calls, any call is refused as before.
        let strict = limits(json!({"chain_ids": [8453], "to": "*", "max_per_tx_wei": "1000000"}));
        assert!(strict.check_tx(&other, 0, 0).is_err());
    }

    #[test]
    fn token_limits_must_be_explicit() {
        let base = |t: serde_json::Value| json!({"chain_ids": [8453], "to": "*", "max_per_tx_wei": "1", "tokens": [t]});
        // Missing fields, unknown fields, bad addresses: not parsed.
        for bad in [
            json!({"chain_id": 8453, "contract": USDC, "to": "*"}),
            json!({"chain_id": 8453, "contract": USDC, "max_per_tx": "1"}),
            json!({"contract": USDC, "to": "*", "max_per_tx": "1"}),
            json!({"chain_id": 8453, "contract": "0x12", "to": "*", "max_per_tx": "1"}),
            json!({"chain_id": 8453, "contract": USDC, "to": "*", "max_per_tx": "1", "x": 1}),
        ] {
            assert!(
                serde_json::from_value::<Limits>(base(bad.clone())).is_err(),
                "{bad}"
            );
        }
        // Parsed, but not valid.
        let ok = json!({"chain_id": 8453, "contract": USDC, "to": "*", "max_per_tx": "5"});
        for bad in [
            json!({"chain_id": 1, "contract": USDC, "to": "*", "max_per_tx": "1"}),
            json!({"chain_id": 8453, "contract": USDC, "to": [], "max_per_tx": "1"}),
            json!({"chain_id": 8453, "contract": USDC, "to": "*", "max_per_tx": "1",
                   "spenders": []}),
            json!({"chain_id": 8453, "contract": USDC, "to": "*", "max_per_tx": "2",
                   "max_per_day": "1"}),
            json!({"chain_id": 8453, "contract": USDC, "to": "*", "max_per_tx": "1",
                   "symbol": ""}),
        ] {
            let l: Limits = serde_json::from_value(base(bad.clone())).unwrap();
            assert!(l.validate().is_err(), "{bad}");
        }
        let mut twice = base(ok.clone());
        twice["tokens"] = json!([ok.clone(), ok.clone()]);
        let l: Limits = serde_json::from_value(twice).unwrap();
        assert!(l.validate().is_err());

        // Round-trips, with amounts as strings and the contract checksummed.
        let l = token_limits();
        let v = serde_json::to_value(&l).unwrap();
        assert_eq!(v["tokens"][0]["contract"], USDC);
        assert_eq!(v["tokens"][0]["max_per_tx"], "100");
        assert_eq!(serde_json::from_value::<Limits>(v).unwrap(), l);
        // No tokens: the field is left out.
        let plain = limits(json!({"chain_ids": [1], "to": "*", "max_per_tx_wei": "1"}));
        assert!(serde_json::to_value(&plain)
            .unwrap()
            .get("tokens")
            .is_none());
    }

    #[test]
    fn limits_must_be_explicit() {
        // No recipients, no per-transaction cap, unknown fields: refused.
        for bad in [
            json!({"chain_ids": [1], "max_per_tx_wei": "1"}),
            json!({"chain_ids": [1], "to": "*"}),
            json!({"chain_ids": [1], "to": "*", "max_per_tx_wei": "1", "spend": 2}),
            json!({"chain_ids": [1], "to": "any", "max_per_tx_wei": "1"}),
            json!({"chain_ids": [1], "to": ["0x12"], "max_per_tx_wei": "1"}),
            json!({"chain_ids": [1], "to": "*", "max_per_tx_wei": "-1"}),
            json!({"chain_ids": [1], "to": "*", "max_per_tx_wei": "1.5"}),
        ] {
            assert!(
                serde_json::from_value::<Limits>(bad.clone()).is_err(),
                "{bad}"
            );
        }
        for bad in [
            json!({"chain_ids": [], "to": "*", "max_per_tx_wei": "1"}),
            json!({"chain_ids": [1], "to": [], "max_per_tx_wei": "1"}),
            json!({"chain_ids": [1], "to": "*", "max_per_tx_wei": "2", "max_per_day_wei": "1"}),
        ] {
            let l: Limits = serde_json::from_value(bad.clone()).unwrap();
            assert!(l.validate().is_err(), "{bad}");
        }
    }
}
