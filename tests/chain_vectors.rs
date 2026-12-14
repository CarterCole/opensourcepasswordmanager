//! Bitcoin, Solana, Stellar and XRP Ledger wallets checked byte for byte against
//! reference libraries.
//!
//! `tests/fixtures/chains/vectors.json` was made with bitcoinjs-lib 7, @solana/web3.js
//! 1.x, @stellar/stellar-sdk 17, xrpl 5, bip32/bip39, ed25519-hd-key and
//! bitcoinjs-message, from the fixed keys and requests it records. secretd must
//! derive the same addresses, read and write the same key formats, and sign the
//! same transactions (ECDSA here is RFC 6979, ed25519 is deterministic, so the
//! signed bytes are exact).
use opensourcepasswordmanager::wallet::{
    chain::{Chain, Curve, WalletKey},
    evm::{hex_decode, hex_encode},
    hd::{parse_path_for, Seed},
    native::{sign_message, NativeTx},
    policy::NativeSpend,
};
use serde_json::Value;

fn vectors() -> Value {
    serde_json::from_str(include_str!("fixtures/chains/vectors.json")).unwrap()
}

fn s(v: &Value) -> &str {
    v.as_str().unwrap()
}

fn key(v: &Value, curve: Curve) -> WalletKey {
    let field = match curve {
        Curve::Secp256k1 => "secp_key",
        Curve::Ed25519 => "ed_key",
    };
    WalletKey::from_secret(curve, &hex_decode(s(&v[field])).unwrap()).unwrap()
}

#[test]
fn seed_accounts_match_common_wallets() {
    let v = vectors();
    let seed = Seed::import(s(&v["mnemonic"]), "").unwrap();
    let rows = v["seed_accounts"].as_array().unwrap();
    assert_eq!(rows.len(), 15);
    for r in rows {
        let chain = Chain::parse(s(&r["chain"])).unwrap();
        let path = s(&r["path"]);
        assert_eq!(chain.default_index(path).is_some(), true, "{path}");
        let k = seed
            .derive_keys(&[(chain, parse_path_for(chain, path).unwrap())])
            .unwrap()
            .pop()
            .unwrap();
        assert_eq!(
            k.address(chain).unwrap(),
            s(&r["address"]),
            "{chain} {path}"
        );
    }
}

#[test]
fn keys_import_and_export_in_each_chain_s_format() {
    let v = vectors();
    for name in ["bitcoin", "bitcoin-testnet", "solana", "stellar", "xrpl"] {
        let chain = Chain::parse(name).unwrap();
        let want = &v["keys"][name];
        let k = key(&v, chain.curve());
        assert_eq!(k.address(chain).unwrap(), s(&want["address"]), "{name}");
        assert_eq!(
            k.export(chain).unwrap().as_str(),
            s(&want["export"]),
            "{name}"
        );
        let back = WalletKey::import(chain, s(&want["export"])).unwrap();
        assert_eq!(back.address(chain).unwrap(), s(&want["address"]), "{name}");
    }
    // An XRP family seed (`s…`) imports as rippled derives it.
    let fam = &v["keys"]["xrpl_family_seed"];
    let k = WalletKey::import(Chain::Xrpl, s(&fam["seed"])).unwrap();
    assert_eq!(k.address(Chain::Xrpl).unwrap(), s(&fam["address"]));
    assert_eq!(
        hex_encode(&k.secret_bytes()).to_uppercase(),
        s(&fam["private_key"])
    );
    // The `00`-prefixed hex XRPL tools print, and a solana-keygen JSON file.
    let secp = s(&v["secp_key"]);
    assert!(WalletKey::import(Chain::Xrpl, &format!("00{secp}")).is_ok());
    let ed = key(&v, Curve::Ed25519);
    let mut pair = ed.secret_bytes().to_vec();
    pair.extend_from_slice(&ed.ed25519().unwrap().verifying_key().to_bytes());
    let json = serde_json::to_string(&pair).unwrap();
    assert_eq!(
        WalletKey::import(Chain::Solana, &json)
            .unwrap()
            .address(Chain::Solana)
            .unwrap(),
        s(&v["keys"]["solana"]["address"])
    );
    // A keypair whose halves disagree is refused.
    pair[63] ^= 1;
    let bad = bs58::encode(&pair).into_string();
    assert!(WalletKey::import(Chain::Solana, &bad).is_err());
    // A key for another network is refused, without repeating it.
    let e = WalletKey::import(Chain::Bitcoin, s(&v["keys"]["bitcoin-testnet"]["export"]))
        .err()
        .unwrap()
        .to_string();
    assert!(e.contains("another Bitcoin network"), "{e}");
    assert!(!e.contains(s(&v["keys"]["bitcoin-testnet"]["export"])));
}

fn signed(chain: Chain, curve: Curve, case: &Value) -> (Value, String, NativeSpend) {
    let v = vectors();
    let k = key(&v, curve);
    let own = k.address(chain).unwrap();
    let tx = NativeTx::parse(chain, &own, case["request"].clone()).unwrap();
    let spend = tx.spend(&own);
    let out = tx.sign(&k).unwrap();
    (out.body, out.hash, spend)
}

#[test]
fn bitcoin_transactions_match_bitcoinjs() {
    let v = vectors();
    let case = &v["bitcoin_tx"];
    let (body, hash, spend) = signed(Chain::Bitcoin, Curve::Secp256k1, case);
    assert_eq!(body["raw_transaction"], case["raw_transaction"]);
    assert_eq!(hash, s(&case["txid"]));
    assert_eq!(body["fee"], "1000");
    // The output back to the wallet is change: not a recipient, not spent.
    assert_eq!(
        spend.recipients,
        [
            "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4",
            "3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy"
        ]
    );
    assert_eq!(spend.value, 120_000);
    assert_eq!(spend.cost, 121_000);

    let k = key(&v, Curve::Secp256k1);
    let m = &v["bitcoin_message"];
    assert_eq!(
        sign_message(Chain::Bitcoin, &k, s(&m["message"]).as_bytes()).unwrap(),
        s(&m["signature"])
    );
}

#[test]
fn solana_transfers_match_web3js() {
    let v = vectors();
    for name in ["solana_tx", "solana_tx_priority"] {
        let case = &v[name];
        let (body, hash, spend) = signed(Chain::Solana, Curve::Ed25519, case);
        assert_eq!(body["transaction"], case["transaction"], "{name}");
        assert_eq!(hash, s(&case["signature"]), "{name}");
        assert_eq!(spend.value, 1_234_567);
        let fee = if name == "solana_tx" { 5000 } else { 5003 };
        assert_eq!(spend.cost, 1_234_567 + fee, "{name}");
    }
    let k = key(&v, Curve::Ed25519);
    let m = &v["solana_message"];
    assert_eq!(
        sign_message(Chain::Solana, &k, s(&m["message"]).as_bytes()).unwrap(),
        s(&m["signature"])
    );
}

#[test]
fn stellar_payments_match_the_stellar_sdk() {
    let v = vectors();
    for name in ["stellar_tx", "stellar_create"] {
        let case = &v[name];
        let (body, hash, spend) = signed(Chain::Stellar, Curve::Ed25519, case);
        assert_eq!(body["envelope_xdr"], case["envelope_xdr"], "{name}");
        assert_eq!(hash, s(&case["hash"]), "{name}");
        assert_eq!(
            spend.network,
            Some(if name == "stellar_tx" {
                "public"
            } else {
                "testnet"
            })
        );
    }
    let k = key(&v, Curve::Ed25519);
    let m = &v["stellar_message"];
    assert_eq!(
        sign_message(Chain::Stellar, &k, s(&m["message"]).as_bytes()).unwrap(),
        s(&m["signature"])
    );
}

#[test]
fn xrp_payments_match_xrpl_js() {
    let v = vectors();
    let case = &v["xrpl_tx"];
    let (body, hash, spend) = signed(Chain::Xrpl, Curve::Secp256k1, case);
    assert_eq!(body["tx_blob"], case["tx_blob"]);
    assert_eq!(hash, s(&case["hash"]));
    assert_eq!(spend.cost, 25_000_012);
    let k = key(&v, Curve::Secp256k1);
    assert!(sign_message(Chain::Xrpl, &k, b"hi").is_err());
}
