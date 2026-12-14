//! The chains a wallet can be for, and the key behind a wallet on any of them.
//!
//! | chain             | curve     | address                     | default seed path        |
//! |-------------------|-----------|-----------------------------|--------------------------|
//! | `evm`             | secp256k1 | EIP-55 `0x…`                | `m/44'/60'/0'/0/{i}`     |
//! | `bitcoin`         | secp256k1 | P2WPKH `bc1q…` (BIP-84)     | `m/84'/0'/0'/0/{i}`      |
//! | `bitcoin-testnet` | secp256k1 | P2WPKH `tb1q…`              | `m/84'/1'/0'/0/{i}`      |
//! | `solana`          | ed25519   | Base58 public key           | `m/44'/501'/{i}'/0'`     |
//! | `stellar`         | ed25519   | StrKey `G…`                 | `m/44'/148'/{i}'`        |
//! | `xrpl`            | secp256k1 | classic `r…`                | `m/44'/144'/0'/0/{i}`    |
//! | `lightning`       | (NWC)     | NWC client public key (hex) | none                     |
//!
//! A `lightning` wallet holds no chain key: it is a Nostr Wallet Connect
//! connection to a Lightning wallet the owner runs elsewhere (see
//! [`super::nwc`]), and pays invoices through it.
//!
//! secp256k1 accounts derive along BIP-32; ed25519 accounts along SLIP-10, whose
//! paths are hardened at every step. The default paths are the ones Phantom
//! (Solana), SEP-5 wallets (Stellar), Ledger and Xaman (XRP) and BIP-84 wallets
//! (Bitcoin) use, so a seed imported here shows the same accounts.
use anyhow::{anyhow, bail, Result};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use super::evm::{hex_decode, hex_encode, Address, EvmKey};
use super::{btc, sol, xlm, xrp};

/// A chain a wallet can be for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Chain {
    Evm,
    Bitcoin,
    BitcoinTestnet,
    Solana,
    Stellar,
    Xrpl,
    /// Lightning, through a Nostr Wallet Connect connection.
    Lightning,
}

/// The two curves wallet keys are on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Curve {
    Secp256k1,
    Ed25519,
}

impl Chain {
    pub const ALL: [Chain; 7] = [
        Chain::Evm,
        Chain::Bitcoin,
        Chain::BitcoinTestnet,
        Chain::Solana,
        Chain::Stellar,
        Chain::Xrpl,
        Chain::Lightning,
    ];

    /// The chains whose wallets hold a private key (all but Lightning), which can
    /// be seed accounts.
    pub const KEYED: [Chain; 6] = [
        Chain::Evm,
        Chain::Bitcoin,
        Chain::BitcoinTestnet,
        Chain::Solana,
        Chain::Stellar,
        Chain::Xrpl,
    ];

    /// Whether wallets on this chain hold a private key (and so can be imported,
    /// generated, derived from a seed and exported as a key).
    pub fn has_key(self) -> bool {
        self != Chain::Lightning
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Chain::Evm => "evm",
            Chain::Bitcoin => "bitcoin",
            Chain::BitcoinTestnet => "bitcoin-testnet",
            Chain::Solana => "solana",
            Chain::Stellar => "stellar",
            Chain::Xrpl => "xrpl",
            Chain::Lightning => "lightning",
        }
    }

    pub fn parse(s: &str) -> Result<Self> {
        Self::ALL
            .into_iter()
            .find(|c| c.as_str() == s)
            .ok_or_else(|| {
                anyhow!(
                    "chain must be one of {}",
                    Self::ALL.map(|c| format!("{:?}", c.as_str())).join(", ")
                )
            })
    }

    pub fn curve(self) -> Curve {
        match self {
            Chain::Solana | Chain::Stellar => Curve::Ed25519,
            _ => Curve::Secp256k1,
        }
    }

    /// The smallest unit amounts are counted in.
    pub fn unit(self) -> &'static str {
        match self {
            Chain::Evm => "wei",
            Chain::Bitcoin | Chain::BitcoinTestnet => "sat",
            Chain::Solana => "lamport",
            Chain::Stellar => "stroop",
            Chain::Xrpl => "drop",
            Chain::Lightning => "msat",
        }
    }

    /// The seed path of account `index` that common wallets for this chain use
    /// (empty for Lightning, which has no seed accounts).
    pub fn default_path(self, index: u32) -> String {
        match self {
            Chain::Evm => format!("m/44'/60'/0'/0/{index}"),
            Chain::Bitcoin => format!("m/84'/0'/0'/0/{index}"),
            Chain::BitcoinTestnet => format!("m/84'/1'/0'/0/{index}"),
            Chain::Solana => format!("m/44'/501'/{index}'/0'"),
            Chain::Stellar => format!("m/44'/148'/{index}'"),
            Chain::Xrpl => format!("m/44'/144'/0'/0/{index}"),
            Chain::Lightning => String::new(),
        }
    }

    /// The account index of `path` if it is this chain's default path.
    pub fn default_index(self, path: &str) -> Option<u32> {
        let (prefix, suffix) = match self {
            Chain::Evm => ("m/44'/60'/0'/0/", ""),
            Chain::Bitcoin => ("m/84'/0'/0'/0/", ""),
            Chain::BitcoinTestnet => ("m/84'/1'/0'/0/", ""),
            Chain::Solana => ("m/44'/501'/", "'/0'"),
            Chain::Stellar => ("m/44'/148'/", "'"),
            Chain::Xrpl => ("m/44'/144'/0'/0/", ""),
            Chain::Lightning => return None,
        };
        let n = path.strip_prefix(prefix)?.strip_suffix(suffix)?;
        // Only digits: "1'/0'" must not read as index 1 on a shorter path.
        if n.is_empty() || !n.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        n.parse().ok()
    }

    /// Check an address on this chain and give its canonical form, the one stored
    /// and compared (EIP-55 for EVM, lower case for Bech32). On Lightning an
    /// address is a payee: a node's 33-byte public key, in hex.
    pub fn normalize_address(self, s: &str) -> Result<String> {
        let s = s.trim();
        match self {
            Chain::Evm => Ok(Address::parse(s)?.to_string()),
            Chain::Bitcoin => Ok(btc::Destination::parse(s, btc::Network::Main)?.address),
            Chain::BitcoinTestnet => Ok(btc::Destination::parse(s, btc::Network::Test)?.address),
            Chain::Solana => Ok(sol::Pubkey::parse(s)?.to_string()),
            Chain::Stellar => Ok(xlm::account_id(&xlm::parse_account(s)?)),
            Chain::Xrpl => Ok(xrp::encode_account(&xrp::parse_account(s)?)),
            Chain::Lightning => {
                let h = s.to_ascii_lowercase();
                let ok = h.len() == 66
                    && (h.starts_with("02") || h.starts_with("03"))
                    && h.bytes().all(|b| b.is_ascii_hexdigit());
                if !ok {
                    bail!(
                        "a Lightning payee is a node's public key: 66 hex digits starting 02 or 03"
                    );
                }
                Ok(h)
            }
        }
    }
}

impl std::fmt::Display for Chain {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

pub fn sha256(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

/// SHA-256 twice (Bitcoin's txid, sighash and Base58Check checksum).
pub fn sha256d(data: &[u8]) -> [u8; 32] {
    sha256(&sha256(data))
}

/// RIPEMD-160 of SHA-256 (Bitcoin and XRP key hashes).
pub fn hash160(data: &[u8]) -> [u8; 20] {
    use ripemd::Ripemd160;
    Ripemd160::digest(sha256(data)).into()
}

const NO_KEY: &str = "a Lightning wallet is a Nostr Wallet Connect connection, not a key";

/// A wallet's private key, on either curve. Held only while signing or exporting,
/// and zeroed on drop.
pub enum WalletKey {
    Secp256k1(EvmKey),
    Ed25519(ed25519_dalek::SigningKey),
}

impl WalletKey {
    pub fn generate(curve: Curve) -> Self {
        match curve {
            Curve::Secp256k1 => WalletKey::Secp256k1(EvmKey::generate()),
            Curve::Ed25519 => {
                WalletKey::Ed25519(ed25519_dalek::SigningKey::generate(&mut rand::rngs::OsRng))
            }
        }
    }

    /// The key from its 32 secret bytes: a secp256k1 scalar, or an ed25519 seed.
    pub fn from_secret(curve: Curve, b: &[u8]) -> Result<Self> {
        match curve {
            Curve::Secp256k1 => Ok(WalletKey::Secp256k1(EvmKey::from_bytes(b)?)),
            Curve::Ed25519 => {
                let b: &[u8; 32] = b
                    .try_into()
                    .map_err(|_| anyhow!("an ed25519 private key is 32 bytes"))?;
                Ok(WalletKey::Ed25519(ed25519_dalek::SigningKey::from_bytes(b)))
            }
        }
    }

    pub fn curve(&self) -> Curve {
        match self {
            WalletKey::Secp256k1(_) => Curve::Secp256k1,
            WalletKey::Ed25519(_) => Curve::Ed25519,
        }
    }

    /// The 32 secret bytes, for sealing at rest. Zeroed on drop.
    pub fn secret_bytes(&self) -> Zeroizing<Vec<u8>> {
        match self {
            WalletKey::Secp256k1(k) => k.secret_bytes(),
            WalletKey::Ed25519(k) => Zeroizing::new(k.to_bytes().to_vec()),
        }
    }

    pub fn secp(&self) -> Result<&EvmKey> {
        match self {
            WalletKey::Secp256k1(k) => Ok(k),
            WalletKey::Ed25519(_) => bail!("this wallet's key is not a secp256k1 key"),
        }
    }

    pub fn ed25519(&self) -> Result<&ed25519_dalek::SigningKey> {
        match self {
            WalletKey::Ed25519(k) => Ok(k),
            WalletKey::Secp256k1(_) => bail!("this wallet's key is not an ed25519 key"),
        }
    }

    /// The 33-byte compressed secp256k1 public key.
    pub fn compressed_pubkey(&self) -> Result<[u8; 33]> {
        let point = self.secp()?.verifying_key().to_encoded_point(true);
        point
            .as_bytes()
            .try_into()
            .map_err(|_| anyhow!("unexpected public key length"))
    }

    /// The wallet's address on `chain`, in canonical form.
    pub fn address(&self, chain: Chain) -> Result<String> {
        if chain.curve() != self.curve() {
            bail!("a {chain} wallet's key is on the other curve");
        }
        Ok(match chain {
            Chain::Evm => self.secp()?.address().to_string(),
            Chain::Bitcoin => btc::p2wpkh_address(&self.compressed_pubkey()?, btc::Network::Main),
            Chain::BitcoinTestnet => {
                btc::p2wpkh_address(&self.compressed_pubkey()?, btc::Network::Test)
            }
            Chain::Solana => sol::Pubkey(self.ed25519()?.verifying_key().to_bytes()).to_string(),
            Chain::Stellar => xlm::account_id(&self.ed25519()?.verifying_key().to_bytes()),
            Chain::Xrpl => xrp::encode_account(&hash160(&self.compressed_pubkey()?)),
            Chain::Lightning => bail!(NO_KEY),
        })
    }

    /// Parse a private key in the form wallets for `chain` export it:
    /// - `evm`: 64 hex digits, `0x` optional;
    /// - `bitcoin`, `bitcoin-testnet`: WIF (compressed), or 64 hex digits;
    /// - `solana`: Base58 of the 64-byte keypair (Phantom, Solflare), a
    ///   `solana-keygen` JSON array of 64 numbers, or 64 hex digits (the seed);
    /// - `stellar`: a secret seed `S…`, or 64 hex digits;
    /// - `xrpl`: a secp256k1 family seed `s…` (as `wallet_propose` gives it), or
    ///   64 hex digits (optionally with the `00` prefix XRPL tools print).
    ///
    /// Errors never repeat the key.
    pub fn import(chain: Chain, s: &str) -> Result<Self> {
        let s = s.trim();
        let hex32 = |h: &str| -> Result<Zeroizing<Vec<u8>>> {
            let h = h.strip_prefix("0x").unwrap_or(h);
            let b = Zeroizing::new(hex_decode(h).map_err(|_| anyhow!("not a recognized key"))?);
            if b.len() != 32 {
                bail!("a private key is 32 bytes (64 hex digits)");
            }
            Ok(b)
        };
        let is_hex = |h: &str| {
            let h = h.strip_prefix("0x").unwrap_or(h);
            h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit())
        };
        match chain {
            Chain::Lightning => bail!(NO_KEY),
            Chain::Evm => Ok(WalletKey::Secp256k1(EvmKey::from_hex(s)?)),
            Chain::Bitcoin | Chain::BitcoinTestnet => {
                if is_hex(s) {
                    return Self::from_secret(Curve::Secp256k1, &hex32(s)?);
                }
                let net = if chain == Chain::Bitcoin {
                    btc::Network::Main
                } else {
                    btc::Network::Test
                };
                let b = btc::wif_decode(s, net)?;
                Self::from_secret(Curve::Secp256k1, &b)
            }
            Chain::Solana => {
                if is_hex(s) {
                    return Self::from_secret(Curve::Ed25519, &hex32(s)?);
                }
                let pair: Zeroizing<Vec<u8>> = if s.starts_with('[') {
                    Zeroizing::new(
                        serde_json::from_str::<Vec<u8>>(s)
                            .map_err(|_| anyhow!("not a solana-keygen key file"))?,
                    )
                } else {
                    Zeroizing::new(
                        bs58::decode(s)
                            .into_vec()
                            .map_err(|_| anyhow!("not a recognized Solana key"))?,
                    )
                };
                if pair.len() != 64 {
                    bail!("a Solana keypair is 64 bytes");
                }
                let key = Self::from_secret(Curve::Ed25519, &pair[..32])?;
                if key.ed25519()?.verifying_key().to_bytes()[..] != pair[32..] {
                    bail!("the keypair's public half does not match its secret");
                }
                Ok(key)
            }
            Chain::Stellar => {
                if is_hex(s) {
                    return Self::from_secret(Curve::Ed25519, &hex32(s)?);
                }
                Self::from_secret(Curve::Ed25519, &xlm::decode_secret_seed(s)?[..])
            }
            Chain::Xrpl => {
                let h = s.strip_prefix("00").filter(|h| h.len() == 64).unwrap_or(s);
                if is_hex(h) {
                    return Self::from_secret(Curve::Secp256k1, &hex32(h)?);
                }
                Self::from_secret(Curve::Secp256k1, &xrp::family_seed_private_key(s)?[..])
            }
        }
    }

    /// The key in the form wallets for `chain` import it (see [`WalletKey::import`]).
    pub fn export(&self, chain: Chain) -> Result<Zeroizing<String>> {
        let secret = self.secret_bytes();
        Ok(Zeroizing::new(match chain {
            Chain::Evm => format!("0x{}", hex_encode(&secret)),
            Chain::Bitcoin => btc::wif_encode(&secret, btc::Network::Main),
            Chain::BitcoinTestnet => btc::wif_encode(&secret, btc::Network::Test),
            Chain::Solana => {
                let k = self.ed25519()?;
                let mut pair = Zeroizing::new(secret.to_vec());
                pair.extend_from_slice(&k.verifying_key().to_bytes());
                bs58::encode(&*pair).into_string()
            }
            Chain::Stellar => xlm::encode_secret_seed(&secret),
            Chain::Xrpl => hex_encode(&secret).to_uppercase(),
            Chain::Lightning => bail!(NO_KEY),
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chain_names_round_trip() {
        for c in Chain::ALL {
            assert_eq!(Chain::parse(c.as_str()).unwrap(), c);
        }
        assert_eq!(Chain::Lightning.default_index(""), None);
        for c in Chain::KEYED {
            assert_eq!(c.default_index(&c.default_path(7)), Some(7));
            assert_eq!(c.default_index(&c.default_path(0)), Some(0));
        }
        assert!(Chain::parse("btc").is_err());
        assert_eq!(Chain::Solana.default_index("m/44'/501'/3'"), None);
        assert_eq!(Chain::Stellar.default_index("m/44'/148'/1'/0'"), None);
        assert_eq!(Chain::Evm.default_index("m/44'/60'/0'/0/1/2"), None);
    }

    #[test]
    fn keys_are_on_the_chain_s_curve() {
        let ed = WalletKey::generate(Curve::Ed25519);
        assert!(ed.address(Chain::Evm).is_err());
        assert!(ed.address(Chain::Solana).is_ok());
        let secp = WalletKey::generate(Curve::Secp256k1);
        assert!(secp.address(Chain::Stellar).is_err());
        for c in [Chain::Evm, Chain::Bitcoin, Chain::Xrpl] {
            assert!(secp.address(c).is_ok());
        }
    }

    #[test]
    fn exports_import_back() {
        for c in Chain::KEYED {
            let k = WalletKey::generate(c.curve());
            let again = WalletKey::import(c, &k.export(c).unwrap()).unwrap();
            assert_eq!(k.address(c).unwrap(), again.address(c).unwrap(), "{c}");
            // And every address is already canonical.
            let a = k.address(c).unwrap();
            assert_eq!(c.normalize_address(&a).unwrap(), a, "{c}");
        }
    }

    #[test]
    fn hashes() {
        assert_eq!(
            hex_encode(&hash160(b"")),
            "b472a266d0bd89c13706a4132ccfb16f7c3b9fcb"
        );
    }
}
