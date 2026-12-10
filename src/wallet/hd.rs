//! Seed-phrase wallets: BIP-39 mnemonics and BIP-32 derivation of EVM accounts.
//!
//! A seed is a BIP-39 mnemonic (English word list) and an optional passphrase. Its
//! accounts are derived along BIP-32 paths, by default the BIP-44 Ethereum path
//! `m/44'/60'/0'/0/{index}` that MetaMask, Ledger (legacy) and most wallets use.
//!
//! The mnemonic, the passphrase and the 64-byte seed are secrets: they are zeroed
//! when dropped, and no error message here repeats any of them.
use std::str::FromStr;

use anyhow::{anyhow, bail, Result};
use bip32::{DerivationPath, XPrv};
use bip39::{Language, Mnemonic};
use zeroize::Zeroizing;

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
    use bip32::Prefix;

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
