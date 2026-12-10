//! ERC-20 calls, decoded so a grant can cap token amounts the way it caps wei.
//!
//! Only the calls that move tokens or let someone else move them are recognized:
//! `transfer`, `transferFrom`, `approve`, and the common `increaseAllowance` /
//! `decreaseAllowance`. Decoding is strict: the calldata must be exactly the
//! selector and its static arguments, every address word must be a clean address,
//! and nothing may follow. Anything else is not a token call.
use super::evm::Address;

pub const TRANSFER: [u8; 4] = [0xa9, 0x05, 0x9c, 0xbb]; // transfer(address,uint256)
pub const TRANSFER_FROM: [u8; 4] = [0x23, 0xb8, 0x72, 0xdd]; // transferFrom(address,address,uint256)
pub const APPROVE: [u8; 4] = [0x09, 0x5e, 0xa7, 0xb3]; // approve(address,uint256)
pub const INCREASE_ALLOWANCE: [u8; 4] = [0x39, 0x50, 0x93, 0x51]; // increaseAllowance(address,uint256)
pub const DECREASE_ALLOWANCE: [u8; 4] = [0xa4, 0x57, 0xc2, 0xd7]; // decreaseAllowance(address,uint256)

/// A `uint256` argument. Amounts are kept as `u128`; anything larger is `Huge`,
/// which no cap admits (an "unlimited" approval of `2^256 - 1` is one).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Amount {
    Small(u128),
    Huge,
}

impl Amount {
    pub fn is_zero(&self) -> bool {
        *self == Amount::Small(0)
    }
}

impl std::fmt::Display for Amount {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Amount::Small(n) => write!(f, "{n}"),
            Amount::Huge => f.write_str("more than 2^128"),
        }
    }
}

/// A recognized ERC-20 call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Call {
    Transfer {
        to: Address,
        amount: Amount,
    },
    TransferFrom {
        from: Address,
        to: Address,
        amount: Amount,
    },
    Approve {
        spender: Address,
        amount: Amount,
    },
    IncreaseAllowance {
        spender: Address,
        added: Amount,
    },
    DecreaseAllowance {
        spender: Address,
        subtracted: Amount,
    },
}

impl Call {
    /// The function's name, for records.
    pub fn function(&self) -> &'static str {
        match self {
            Call::Transfer { .. } => "transfer",
            Call::TransferFrom { .. } => "transferFrom",
            Call::Approve { .. } => "approve",
            Call::IncreaseAllowance { .. } => "increaseAllowance",
            Call::DecreaseAllowance { .. } => "decreaseAllowance",
        }
    }

    /// Who receives tokens, or is allowed to take them.
    pub fn counterparty(&self) -> Address {
        match self {
            Call::Transfer { to, .. } | Call::TransferFrom { to, .. } => *to,
            Call::Approve { spender, .. }
            | Call::IncreaseAllowance { spender, .. }
            | Call::DecreaseAllowance { spender, .. } => *spender,
        }
    }

    /// The amount named in the call.
    pub fn amount(&self) -> Amount {
        match self {
            Call::Transfer { amount, .. }
            | Call::TransferFrom { amount, .. }
            | Call::Approve { amount, .. } => *amount,
            Call::IncreaseAllowance { added, .. } => *added,
            Call::DecreaseAllowance { subtracted, .. } => *subtracted,
        }
    }
}

fn word(data: &[u8], i: usize) -> &[u8; 32] {
    data[4 + 32 * i..4 + 32 * (i + 1)].try_into().unwrap()
}

fn address(w: &[u8; 32]) -> Option<Address> {
    if w[..12].iter().any(|b| *b != 0) {
        return None;
    }
    let mut a = [0u8; 20];
    a.copy_from_slice(&w[12..]);
    Some(Address(a))
}

fn amount(w: &[u8; 32]) -> Amount {
    if w[..16].iter().any(|b| *b != 0) {
        return Amount::Huge;
    }
    Amount::Small(u128::from_be_bytes(w[16..].try_into().unwrap()))
}

/// Decode calldata as an ERC-20 call, or `None` if it is not exactly one.
pub fn decode(data: &[u8]) -> Option<Call> {
    if data.len() < 4 {
        return None;
    }
    let selector: [u8; 4] = data[..4].try_into().unwrap();
    let words = match selector {
        TRANSFER_FROM => 3,
        TRANSFER | APPROVE | INCREASE_ALLOWANCE | DECREASE_ALLOWANCE => 2,
        _ => return None,
    };
    if data.len() != 4 + 32 * words {
        return None;
    }
    let call = match selector {
        TRANSFER => Call::Transfer {
            to: address(word(data, 0))?,
            amount: amount(word(data, 1)),
        },
        TRANSFER_FROM => Call::TransferFrom {
            from: address(word(data, 0))?,
            to: address(word(data, 1))?,
            amount: amount(word(data, 2)),
        },
        APPROVE => Call::Approve {
            spender: address(word(data, 0))?,
            amount: amount(word(data, 1)),
        },
        INCREASE_ALLOWANCE => Call::IncreaseAllowance {
            spender: address(word(data, 0))?,
            added: amount(word(data, 1)),
        },
        DECREASE_ALLOWANCE => Call::DecreaseAllowance {
            spender: address(word(data, 0))?,
            subtracted: amount(word(data, 1)),
        },
        _ => return None,
    };
    Some(call)
}

/// Calldata for `transfer(to, amount)`.
pub fn encode_transfer(to: &Address, amount: u128) -> Vec<u8> {
    encode(TRANSFER, &[addr_word(to), uint_word(amount)])
}

/// Calldata for `approve(spender, amount)`.
pub fn encode_approve(spender: &Address, amount: u128) -> Vec<u8> {
    encode(APPROVE, &[addr_word(spender), uint_word(amount)])
}

/// Calldata for `transferFrom(from, to, amount)`.
pub fn encode_transfer_from(from: &Address, to: &Address, amount: u128) -> Vec<u8> {
    encode(
        TRANSFER_FROM,
        &[addr_word(from), addr_word(to), uint_word(amount)],
    )
}

fn encode(selector: [u8; 4], words: &[[u8; 32]]) -> Vec<u8> {
    let mut out = selector.to_vec();
    for w in words {
        out.extend_from_slice(w);
    }
    out
}

fn addr_word(a: &Address) -> [u8; 32] {
    let mut w = [0u8; 32];
    w[12..].copy_from_slice(&a.0);
    w
}

fn uint_word(n: u128) -> [u8; 32] {
    let mut w = [0u8; 32];
    w[16..].copy_from_slice(&n.to_be_bytes());
    w
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wallet::evm::keccak256;

    #[test]
    fn selectors_are_the_standard_ones() {
        for (sig, sel) in [
            ("transfer(address,uint256)", TRANSFER),
            ("transferFrom(address,address,uint256)", TRANSFER_FROM),
            ("approve(address,uint256)", APPROVE),
            ("increaseAllowance(address,uint256)", INCREASE_ALLOWANCE),
            ("decreaseAllowance(address,uint256)", DECREASE_ALLOWANCE),
        ] {
            assert_eq!(keccak256(sig.as_bytes())[..4], sel, "{sig}");
        }
    }

    #[test]
    fn decoding_is_strict() {
        let a = Address([0x35; 20]);
        let b = Address([0x11; 20]);
        assert_eq!(
            decode(&encode_transfer(&a, 5)),
            Some(Call::Transfer {
                to: a,
                amount: Amount::Small(5)
            })
        );
        assert_eq!(
            decode(&encode_transfer_from(&b, &a, 7)),
            Some(Call::TransferFrom {
                from: b,
                to: a,
                amount: Amount::Small(7)
            })
        );
        assert_eq!(
            decode(&encode_approve(&a, 0)).unwrap().amount(),
            Amount::Small(0)
        );

        // Unlimited approval: 2^256 - 1.
        let mut unlimited = encode_approve(&a, 0);
        for b in &mut unlimited[36..] {
            *b = 0xff;
        }
        assert_eq!(decode(&unlimited).unwrap().amount(), Amount::Huge);
        // Just over u128.
        let mut big = encode_transfer(&a, 0);
        big[4 + 32 + 15] = 1;
        assert_eq!(decode(&big).unwrap().amount(), Amount::Huge);

        // Trailing bytes, short calldata, dirty address words, other functions.
        let mut trailing = encode_transfer(&a, 1);
        trailing.push(0);
        assert_eq!(decode(&trailing), None);
        assert_eq!(decode(&encode_transfer(&a, 1)[..67]), None);
        let mut dirty = encode_transfer(&a, 1);
        dirty[4] = 1;
        assert_eq!(decode(&dirty), None);
        assert_eq!(decode(&TRANSFER), None);
        assert_eq!(decode(&[]), None);
        let mut other = encode_transfer(&a, 1);
        other[..4].copy_from_slice(&[0xde, 0xad, 0xbe, 0xef]);
        assert_eq!(decode(&other), None);
    }
}
