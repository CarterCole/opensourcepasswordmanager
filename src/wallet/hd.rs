//! Seed-phrase wallets: BIP-39 mnemonics, and the accounts derived from them.
//!
//! A seed is a BIP-39 mnemonic (English word list) and an optional passphrase. Its
//! secp256k1 accounts (EVM, Bitcoin, XRP Ledger) are derived along BIP-32 paths,
//! for EVM by default the BIP-44 path `m/44'/60'/0'/0/{index}` that MetaMask,
//! Ledger (legacy) and most wallets use. Its ed25519 accounts (Solana, Stellar)
//! are derived along SLIP-10 paths, which are hardened at every step. Each
//! chain's default path is [`Chain::default_path`](super::chain::Chain::default_path).
//!
//! The mnemonic, the passphrase and the 64-byte seed are secrets: they are zeroed
//! when dropped, and no error message here repeats any of them.
use std::str::FromStr;

use anyhow::{anyhow, bail, Result};
use bip32::{DerivationPath, Prefix, XPrv};
use bip39::{Language, Mnemonic};
use zeroize::Zeroizing;

use super::chain::{Chain, Curve, WalletKey};
use super::evm::EvmKey;

/// Word counts a mnemonic may have.
pub const WORD_COUNTS: [usize; 5] = [12, 15, 18, 21, 24];
/// Generated mnemonics have this many words (256 bits of entropy).
pub const DEFAULT_WORDS: usize = 24;
/// Longest passphrase accepted (bytes).
pub const MAX_PASSPHRASE: usize = 1024;
/// Deepest derivation path accepted.
pub const MAX_PATH_DEPTH: usize = 10;
/// Highest account index on the default path (non-hardened indices are < 2^31).
pub const MAX_INDEX: u32 = (1 << 31) - 1;

/// The BIP-44 Ethereum path of account `index`.
pub fn evm_path(index: u32) -> String {
    format!("m/44'/60'/0'/0/{index}")
}

/// A mnemonic and its passphrase. Both are zeroed on drop.
pub struct Seed {
    mnemonic: Mnemonic,
    passphrase: Zeroizing<String>,
}

impl Seed {
    /// A new mnemonic of `words` words from the OS's random number generator.
    pub fn generate(words: usize, passphrase: &str) -> Result<Self> {
        if !WORD_COUNTS.contains(&words) {
            bail!("words must be 12, 15, 18, 21 or 24");
        }
        let mut entropy = Zeroizing::new(vec![0u8; words / 3 * 4]);
        rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut entropy);
        let mnemonic = Mnemonic::from_entropy_in(Language::English, &entropy)
            .map_err(|_| anyhow!("could not make a mnemonic"))?;
        Self::new(mnemonic, passphrase)
    }

    /// Parse an English mnemonic. Case and spacing do not matter; the words and
    /// their checksum do. Errors never repeat the words.
    pub fn import(phrase: &str, passphrase: &str) -> Result<Self> {
        let normal = Zeroizing::new(
            phrase
                .split_whitespace()
                .map(str::to_lowercase)
                .collect::<Vec<_>>()
                .join(" "),
        );
        let mnemonic = Mnemonic::parse_in_normalized(Language::English, &normal).map_err(|e| {
            anyhow!(match e {
                bip39::Error::BadWordCount(n) =>
                    format!("a mnemonic has 12, 15, 18, 21 or 24 words, not {n}"),
                bip39::Error::UnknownWord(i) =>
                    format!("word {} is not in the BIP-39 English word list", i + 1),
                bip39::Error::InvalidChecksum =>
                    "the mnemonic's checksum is wrong: a word is mistyped or out of order".into(),
                _ => "not a valid BIP-39 mnemonic".into(),
            })
        })?;
        Self::new(mnemonic, passphrase)
    }

    fn new(mnemonic: Mnemonic, passphrase: &str) -> Result<Self> {
        if passphrase.len() > MAX_PASSPHRASE {
            bail!("passphrase is too long");
        }
        Ok(Self {
            mnemonic,
            passphrase: Zeroizing::new(passphrase.to_owned()),
        })
    }

    pub fn word_count(&self) -> usize {
        self.mnemonic.word_count()
    }

    pub fn has_passphrase(&self) -> bool {
        !self.passphrase.is_empty()
    }

    /// The words, space separated: for sealing at rest or the owner's export.
    pub fn phrase(&self) -> Zeroizing<String> {
        Zeroizing::new(self.mnemonic.to_string())
    }

    pub fn passphrase(&self) -> &str {
        &self.passphrase
    }

    /// The 64-byte BIP-39 seed (PBKDF2-HMAC-SHA512, 2048 rounds).
    fn seed(&self) -> Zeroizing<[u8; 64]> {
        Zeroizing::new(self.mnemonic.to_seed(self.passphrase.as_str()))
    }

    /// The account at `path`.
    pub fn derive(&self, path: &DerivationPath) -> Result<EvmKey> {
        derive_from_seed(&*self.seed(), path)
    }

    /// Several accounts at once, computing the seed only once.
    pub fn derive_many(&self, paths: &[DerivationPath]) -> Result<Vec<EvmKey>> {
        let seed = self.seed();
        paths.iter().map(|p| derive_from_seed(&*seed, p)).collect()
    }

    /// Accounts on any chains, computing the seed only once: BIP-32 for
    /// secp256k1 chains, SLIP-10 for ed25519 ones.
    pub fn derive_keys(&self, wanted: &[(Chain, DerivationPath)]) -> Result<Vec<WalletKey>> {
        let seed = self.seed();
        wanted
            .iter()
            .map(|(chain, path)| derive_key_from_seed(&*seed, chain.curve(), path))
            .collect()
    }
}

/// An account's extended public key: what a watch-only wallet needs to see every
/// address of the account, and nothing that can spend.
pub struct AccountXpub {
    /// The account path, e.g. `m/84'/0'/0'`.
    pub path: String,
    /// The SLIP-132 form wallets for the chain expect: `zpub` for BIP-84 Bitcoin,
    /// `vpub` for testnet, `xpub` otherwise.
    pub extended_key: String,
    /// The same key with the generic `xpub` / `tpub` version.
    pub xpub: String,
    /// The master key's fingerprint, for descriptors and hardware wallets.
    pub fingerprint: [u8; 4],
}

/// SLIP-132 `vpub`: BIP-84 on testnet.
const VPUB: Prefix = Prefix::from_parts_unchecked("vpub", 0x045f_1cf6);

/// The account path and SLIP-132 version of `chain`'s account `account`. `None`
/// for ed25519 chains: SLIP-10 ed25519 has no public derivation, so no xpub.
pub fn account_path(chain: Chain, account: u32) -> Option<(String, Prefix, Prefix)> {
    Some(match chain {
        Chain::Evm => (format!("m/44'/60'/{account}'"), Prefix::XPUB, Prefix::XPUB),
        Chain::Bitcoin => (format!("m/84'/0'/{account}'"), Prefix::ZPUB, Prefix::XPUB),
        Chain::BitcoinTestnet => (format!("m/84'/1'/{account}'"), VPUB, Prefix::TPUB),
        Chain::Xrpl => (format!("m/44'/144'/{account}'"), Prefix::XPUB, Prefix::XPUB),
        Chain::Solana | Chain::Stellar | Chain::Lightning => return None,
    })
}

impl Seed {
    /// The extended public key of `chain`'s account `account` (BIP-32 chains only).
    pub fn account_xpub(&self, chain: Chain, account: u32) -> Result<AccountXpub> {
        if !chain.has_key() {
            bail!("{chain} wallets are not seed accounts");
        }
        let Some((path, slip132, generic)) = account_path(chain, account) else {
            bail!("{chain} keys are ed25519 (SLIP-10), which has no extended public keys");
        };
        if account > MAX_INDEX {
            bail!("account must be below 2^31");
        }
        let seed = self.seed();
        let master = XPrv::new(&seed[..]).map_err(|_| anyhow!("key derivation failed"))?;
        let fingerprint = master.public_key().fingerprint();
        let xpub = xprv_from_seed(&*seed, &parse_path(&path)?)?.public_key();
        Ok(AccountXpub {
            extended_key: xpub.to_string(slip132),
            xpub: xpub.to_string(generic),
            path,
            fingerprint,
        })
    }
}

/// Parse a path for `chain`: SLIP-10 ed25519 derivation has only hardened steps.
pub fn parse_path_for(chain: Chain, s: &str) -> Result<DerivationPath> {
    if !chain.has_key() {
        bail!("{chain} wallets are Nostr Wallet Connect connections, not seed accounts");
    }
    let path = parse_path(s)?;
    if chain.curve() == Curve::Ed25519 && path.iter().any(|c| !c.is_hardened()) {
        bail!(
            "{chain} accounts derive along hardened steps only, such as {}",
            chain.default_path(0)
        );
    }
    Ok(path)
}

fn derive_key_from_seed(seed: &[u8], curve: Curve, path: &DerivationPath) -> Result<WalletKey> {
    match curve {
        Curve::Secp256k1 => Ok(WalletKey::Secp256k1(derive_from_seed(seed, path)?)),
        Curve::Ed25519 => {
            let k = slip10_ed25519(seed, path)?;
            WalletKey::from_secret(Curve::Ed25519, &*k)
        }
    }
}

/// SLIP-10 ed25519 derivation: the 32-byte private key at `path` (every step
/// hardened).
fn slip10_ed25519(seed: &[u8], path: &DerivationPath) -> Result<Zeroizing<[u8; 32]>> {
    use hmac::{Hmac, Mac};
    type HmacSha512 = Hmac<sha2::Sha512>;
    let split = |i: &[u8]| -> (Zeroizing<[u8; 32]>, Zeroizing<[u8; 32]>) {
        let mut k = Zeroizing::new([0u8; 32]);
        let mut c = Zeroizing::new([0u8; 32]);
        k.copy_from_slice(&i[..32]);
        c.copy_from_slice(&i[32..]);
        (k, c)
    };
    let mut mac = HmacSha512::new_from_slice(b"ed25519 seed").expect("any key length");
    mac.update(seed);
    let (mut key, mut chain) = split(&mac.finalize().into_bytes());
    for step in path.iter() {
        if !step.is_hardened() {
            bail!("ed25519 derivation steps must all be hardened");
        }
        let mut mac = HmacSha512::new_from_slice(&*chain).expect("any key length");
        mac.update(&[0]);
        mac.update(&*key);
        mac.update(&(step.index() | 0x8000_0000).to_be_bytes());
        (key, chain) = split(&mac.finalize().into_bytes());
    }
    Ok(key)
}

/// Parse a BIP-32 path such as `m/44'/60'/0'/0/3` (`h` or `H` also mark a hardened
/// step) into its canonical form.
pub fn parse_path(s: &str) -> Result<DerivationPath> {
    let s = s.trim().replace(['h', 'H'], "'");
    let path = DerivationPath::from_str(&s)
        .map_err(|_| anyhow!("derivation path must look like m/44'/60'/0'/0/0"))?;
    if path.is_empty() {
        bail!("derivation path must have at least one step");
    }
    if path.len() > MAX_PATH_DEPTH {
        bail!("derivation path is deeper than {MAX_PATH_DEPTH} steps");
    }
    Ok(path)
}

fn xprv_from_seed(seed: &[u8], path: &DerivationPath) -> Result<XPrv> {
    XPrv::derive_from_path(seed, path).map_err(|_| anyhow!("key derivation failed"))
}

fn derive_from_seed(seed: &[u8], path: &DerivationPath) -> Result<EvmKey> {
    let xprv = xprv_from_seed(seed, path)?;
    let bytes = Zeroizing::new(xprv.private_key().to_bytes());
    EvmKey::from_bytes(&bytes[..])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        super::super::evm::hex_decode(s).unwrap()
    }

    /// The BIP-39 reference vectors (Trezor's `vectors.json`): entropy → mnemonic →
    /// seed (passphrase `TREZOR`) → BIP-32 root key.
    #[test]
    fn bip39_reference_vectors() {
        let v: serde_json::Value =
            serde_json::from_str(include_str!("../../tests/fixtures/bip39/vectors.json")).unwrap();
        let rows = v["english"].as_array().unwrap();
        assert_eq!(rows.len(), 24);
        for row in rows {
            let [entropy, phrase, seed, xprv] =
                [0, 1, 2, 3].map(|i| row[i].as_str().unwrap().to_owned());
            let m = Mnemonic::from_entropy_in(Language::English, &hex(&entropy)).unwrap();
            assert_eq!(m.to_string(), phrase);
            let s = Seed::import(&phrase, "TREZOR").unwrap();
            assert_eq!(s.phrase().as_str(), phrase);
            assert_eq!(super::super::evm::hex_encode(&*s.seed()), seed);
            let root = XPrv::new(*s.seed()).unwrap();
            assert_eq!(root.to_string(Prefix::XPRV).as_str(), xprv);
        }
    }

    /// BIP-32 test vectors 1, 2 and 3 (vector 3 is the leading-zeros case).
    #[test]
    fn bip32_reference_vectors() {
        let cases: &[(&str, &[(&str, &str)])] = &[
            (
                "000102030405060708090a0b0c0d0e0f",
                &[
                    ("m/0'", "xprv9uHRZZhk6KAJC1avXpDAp4MDc3sQKNxDiPvvkX8Br5ngLNv1TxvUxt4cV1rGL5hj6KCesnDYUhd7oWgT11eZG7XnxHrnYeSvkzY7d2bhkJ7"),
                    ("m/0'/1", "xprv9wTYmMFdV23N2TdNG573QoEsfRrWKQgWeibmLntzniatZvR9BmLnvSxqu53Kw1UmYPxLgboyZQaXwTCg8MSY3H2EU4pWcQDnRnrVA1xe8fs"),
                    ("m/0'/1/2'", "xprv9z4pot5VBttmtdRTWfWQmoH1taj2axGVzFqSb8C9xaxKymcFzXBDptWmT7FwuEzG3ryjH4ktypQSAewRiNMjANTtpgP4mLTj34bhnZX7UiM"),
                    ("m/0'/1/2'/2", "xprvA2JDeKCSNNZky6uBCviVfJSKyQ1mDYahRjijr5idH2WwLsEd4Hsb2Tyh8RfQMuPh7f7RtyzTtdrbdqqsunu5Mm3wDvUAKRHSC34sJ7in334"),
                    ("m/0H/1/2H/2/1000000000", "xprvA41z7zogVVwxVSgdKUHDy1SKmdb533PjDz7J6N6mV6uS3ze1ai8FHa8kmHScGpWmj4WggLyQjgPie1rFSruoUihUZREPSL39UNdE3BBDu76"),
                ],
            ),
            (
                "fffcf9f6f3f0edeae7e4e1dedbd8d5d2cfccc9c6c3c0bdbab7b4b1aeaba8a5a29f9c999693908d8a8784817e7b7875726f6c696663605d5a5754514e4b484542",
                &[
                    ("m/0", "xprv9vHkqa6EV4sPZHYqZznhT2NPtPCjKuDKGY38FBWLvgaDx45zo9WQRUT3dKYnjwih2yJD9mkrocEZXo1ex8G81dwSM1fwqWpWkeS3v86pgKt"),
                    ("m/0/2147483647'", "xprv9wSp6B7kry3Vj9m1zSnLvN3xH8RdsPP1Mh7fAaR7aRLcQMKTR2vidYEeEg2mUCTAwCd6vnxVrcjfy2kRgVsFawNzmjuHc2YmYRmagcEPdU9"),
                    ("m/0/2147483647'/1", "xprv9zFnWC6h2cLgpmSA46vutJzBcfJ8yaJGg8cX1e5StJh45BBciYTRXSd25UEPVuesF9yog62tGAQtHjXajPPdbRCHuWS6T8XA2ECKADdw4Ef"),
                    ("m/0/2147483647'/1/2147483646'", "xprvA1RpRA33e1JQ7ifknakTFpgNXPmW2YvmhqLQYMmrj4xJXXWYpDPS3xz7iAxn8L39njGVyuoseXzU6rcxFLJ8HFsTjSyQbLYnMpCqE2VbFWc"),
                    ("m/0/2147483647'/1/2147483646'/2", "xprvA2nrNbFZABcdryreWet9Ea4LvTJcGsqrMzxHx98MMrotbir7yrKCEXw7nadnHM8Dq38EGfSh6dqA9QWTyefMLEcBYJUuekgW4BYPJcr9E7j"),
                ],
            ),
            (
                "4b381541583be4423346c643850da4b320e46a87ae3d2a4e6da11eba819cd4acba45d239319ac14f863b8d5ab5a0d0c64d2e8a1e7d1457df2e5a3c51c73235be",
                &[("m/0'", "xprv9uPDJpEQgRQfDcW7BkF7eTya6RPxXeJCqCJGHuCJ4GiRVLzkTXBAJMu2qaMWPrS7AANYqdq6vcBcBUdJCVVFceUvJFjaPdGZ2y9WACViL4L")],
            ),
        ];
        for (seed, chains) in cases {
            let seed = hex(seed);
            for (path, want) in *chains {
                let path = parse_path(path).unwrap();
                let x = xprv_from_seed(&seed, &path).unwrap();
                assert_eq!(x.to_string(Prefix::XPRV).as_str(), *want, "{path}");
                // And the account key is that extended key's private key.
                let k = derive_from_seed(&seed, &path).unwrap();
                assert_eq!(&k.secret_bytes()[..], &x.private_key().to_bytes()[..]);
            }
        }
    }

    /// The well-known development mnemonic (Hardhat, Anvil, Foundry) and the
    /// addresses every Ethereum wallet derives from it on the BIP-44 path.
    #[test]
    fn ethereum_accounts_on_the_bip44_path() {
        let s = Seed::import(
            "test test test test test test test test test test test junk",
            "",
        )
        .unwrap();
        let paths: Vec<_> = (0..3).map(|i| parse_path(&evm_path(i)).unwrap()).collect();
        let keys = s.derive_many(&paths).unwrap();
        let addrs: Vec<String> = keys.iter().map(|k| k.address().to_string()).collect();
        assert_eq!(
            addrs,
            [
                "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266",
                "0x70997970C51812dc3A010C7d01b50e0d17dc79C8",
                "0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC",
            ]
        );
        assert_eq!(
            super::super::evm::hex_encode(&keys[0].secret_bytes()),
            "ac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80"
        );
        // A passphrase is a different wallet.
        let with = Seed::import(
            "test test test test test test test test test test test junk",
            "x",
        )
        .unwrap();
        assert_ne!(with.derive(&paths[0]).unwrap().address(), keys[0].address());
    }

    /// SLIP-10 test vector 1 for ed25519.
    #[test]
    fn slip10_ed25519_reference_vector() {
        let seed = hex("000102030405060708090a0b0c0d0e0f");
        for (path, want) in [
            (
                "m/0'",
                "68e0fe46dfb67e368c75379acec591dad19df3cde26e63b93a8e704f1dade7a3",
            ),
            (
                "m/0'/1'",
                "b1d0bad404bf35da785a64ca1ac54b2617211d2777696fbffaf208f746ae84f2",
            ),
            (
                "m/0'/1'/2'",
                "92a5b23c0b8a99e37d07df3fb9966917f5d06e02ddbd909c7e184371463e9fc9",
            ),
            (
                "m/0'/1'/2'/2'/1000000000'",
                "8f94d394a8e8fd6b1bc2f3f49f5c47e385281d5c17e65324b0f62483e37e8793",
            ),
        ] {
            let k = slip10_ed25519(&seed, &parse_path(path).unwrap()).unwrap();
            assert_eq!(super::super::evm::hex_encode(&*k), want, "{path}");
        }
        assert!(slip10_ed25519(&seed, &parse_path("m/0'/1").unwrap()).is_err());
        assert!(parse_path_for(Chain::Solana, "m/44'/501'/0'/0").is_err());
        assert!(parse_path_for(Chain::Xrpl, "m/44'/144'/0'/0/0").is_ok());
    }

    /// The SEP-5 vector (Stellar) and the Phantom path (Solana) from one seed.
    #[test]
    fn ed25519_chains_on_their_default_paths() {
        let s = Seed::import(
            "illness spike retreat truth genius clock brain pass fit cave bargain toe",
            "",
        )
        .unwrap();
        let keys = s
            .derive_keys(&[
                (
                    Chain::Stellar,
                    parse_path(&Chain::Stellar.default_path(0)).unwrap(),
                ),
                (
                    Chain::Stellar,
                    parse_path(&Chain::Stellar.default_path(1)).unwrap(),
                ),
            ])
            .unwrap();
        assert_eq!(
            keys[0].address(Chain::Stellar).unwrap(),
            "GDRXE2BQUC3AZNPVFSCEZ76NJ3WWL25FYFK6RGZGIEKWE4SOOHSUJUJ6"
        );
        assert_eq!(
            keys[1].address(Chain::Stellar).unwrap(),
            "GBAW5XGWORWVFE2XTJYDTLDHXTY2Q2MO73HYCGB3XMFMQ562Q2W2GJQX"
        );
    }

    /// The BIP-84 test vector: the account zpub of "abandon … about".
    #[test]
    fn account_xpubs() {
        let s = Seed::import(
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
            "",
        )
        .unwrap();
        let x = s.account_xpub(Chain::Bitcoin, 0).unwrap();
        assert_eq!(x.path, "m/84'/0'/0'");
        assert_eq!(
            x.extended_key,
            "zpub6rFR7y4Q2AijBEqTUquhVz398htDFrtymD9xYYfG1m4wAcvPhXNfE3EfH1r1ADqtfSdVCToUG868RvUUkgDKf31mGDtKsAYz2oz2AGutZYs"
        );
        assert!(x.xpub.starts_with("xpub"));
        assert_eq!(super::super::evm::hex_encode(&x.fingerprint), "73c5da0a");
        assert!(s
            .account_xpub(Chain::BitcoinTestnet, 0)
            .unwrap()
            .extended_key
            .starts_with("vpub"));
        assert!(s.account_xpub(Chain::Solana, 0).is_err());
    }

    #[test]
    fn imports_are_normalised_and_checked() {
        let words = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        let messy = format!("  {}\n", words.to_uppercase().replace(' ', "   "));
        assert_eq!(Seed::import(&messy, "").unwrap().phrase().as_str(), words);
        // Bad checksum, unknown word, wrong length: refused, without echoing words.
        let bad = words.replace("about", "abandon");
        let e = Seed::import(&bad, "").err().unwrap().to_string();
        assert!(e.contains("checksum") && !e.contains("abandon"), "{e}");
        let e = Seed::import(&words.replace("about", "zzzz"), "")
            .err()
            .unwrap()
            .to_string();
        assert!(e.contains("word 12") && !e.contains("zzzz"), "{e}");
        assert!(Seed::import("abandon about", "").is_err());
        assert!(Seed::import(words, &"p".repeat(MAX_PASSPHRASE + 1)).is_err());
    }

    #[test]
    fn generated_mnemonics_round_trip() {
        for n in WORD_COUNTS {
            let s = Seed::generate(n, "pw").unwrap();
            assert_eq!(s.word_count(), n);
            assert!(s.has_passphrase());
            let again = Seed::import(&s.phrase(), "pw").unwrap();
            let p = parse_path(&evm_path(0)).unwrap();
            assert_eq!(
                s.derive(&p).unwrap().address(),
                again.derive(&p).unwrap().address()
            );
        }
        assert!(Seed::generate(13, "").is_err());
        assert_ne!(
            Seed::generate(24, "").unwrap().phrase(),
            Seed::generate(24, "").unwrap().phrase()
        );
    }

    #[test]
    fn paths_are_validated() {
        assert_eq!(
            parse_path("m/44h/60H/0'/0/7").unwrap().to_string(),
            "m/44'/60'/0'/0/7"
        );
        assert!(parse_path("m").is_err());
        assert!(parse_path("44'/60'").is_err());
        assert!(parse_path("m/44'/x").is_err());
        assert!(parse_path("m/2147483648").is_err());
        assert!(parse_path(&format!("m{}", "/0".repeat(MAX_PATH_DEPTH + 1))).is_err());
        assert_eq!(evm_path(MAX_INDEX), "m/44'/60'/0'/0/2147483647");
    }
}
