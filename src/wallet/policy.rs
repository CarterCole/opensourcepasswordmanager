//! What a delegate may sign with a wallet, and who counts as that delegate.
//!
//! A grant never hands over the key. It lets one Kith agent identity ask secretd to
//! sign, within limits checked here before the key is opened.
use anyhow::{bail, Result};
use serde::{Deserialize, Serialize};

use super::evm::{Address, Eip1559Tx};
use crate::auth::kith::{is_instance_label, AgentPrincipal};

/// A wei amount: a decimal string, a `0x` hex string, or a JSON integer.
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
            bail!("amount {s:?} is not a whole number of wei");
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
    /// Allow a transaction with `data` (a contract call). Token transfers and
    /// approvals are contract calls whose amounts are not in `value`, so the caps
    /// above do not limit them: pair this with a `to` list of contracts you trust.
    #[serde(default)]
    pub allow_contract_calls: bool,
    /// Allow EIP-191 `personal_sign` messages (sign-in messages, attestations). Off
    /// by default: a signed message can be an off-chain authorization.
    #[serde(default)]
    pub allow_message_signing: bool,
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
        Ok(())
    }

    /// Check a transaction against these limits, given what the grant has spent in
    /// the last 24 hours. Returns what the transaction counts against the caps.
    pub fn check_tx(&self, tx: &Eip1559Tx, spent_24h: u128) -> Result<u128, Denied> {
        let deny = |m: &str| Err(Denied(m.to_string()));
        if !self.chain_ids.contains(&tx.chain_id) {
            return deny("this grant does not cover that chain");
        }
        if let Recipients::Only(list) = &self.to {
            if !list.contains(&tx.to) {
                return deny("this grant does not allow sending to that address");
            }
        }
        if !tx.data.is_empty() && !self.allow_contract_calls {
            return deny("this grant does not allow contract calls (data)");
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
        Ok(cost)
    }

    pub fn check_message(&self) -> Result<(), Denied> {
        if self.allow_message_signing {
            Ok(())
        } else {
            Err(Denied("this grant does not allow signing messages".into()))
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
        assert_eq!(l.check_tx(&tx(100), 0), Ok(210_100));
        assert!(l.check_tx(&tx(1_000_000), 0).is_err()); // fees push it over
        assert_eq!(l.check_tx(&tx(790_000), 0), Ok(1_000_000));
        assert!(l.check_tx(&tx(790_000), 600_000).is_err()); // the day's limit
        assert!(l.check_tx(&tx(100), u128::MAX).is_err());

        let other_chain = Eip1559Tx {
            chain_id: 1,
            ..tx(1)
        };
        assert!(l.check_tx(&other_chain, 0).is_err());
        let other_to = Eip1559Tx {
            to: Address::parse("0x0000000000000000000000000000000000000001").unwrap(),
            ..tx(1)
        };
        assert!(l.check_tx(&other_to, 0).is_err());
        let call = Eip1559Tx {
            data: vec![0xa9, 0x05, 0x9c, 0xbb],
            ..tx(0)
        };
        assert!(l.check_tx(&call, 0).is_err());
        let tip_over_cap = Eip1559Tx {
            max_priority_fee_per_gas: 11,
            ..tx(0)
        };
        assert!(l.check_tx(&tip_over_cap, 0).is_err());
        assert!(l.check_message().is_err());

        let open = limits(json!({
            "chain_ids": [8453], "to": "*", "max_per_tx_wei": "0xffffffffff",
            "allow_contract_calls": true, "allow_message_signing": true,
        }));
        assert!(open.check_tx(&other_to, 0).is_ok());
        assert!(open.check_tx(&call, 0).is_ok());
        assert!(open.check_message().is_ok());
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
