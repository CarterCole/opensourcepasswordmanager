// Generates tests/fixtures/chains/vectors.json from reference libraries:
// bitcoinjs-lib, @solana/web3.js, @stellar/stellar-sdk, xrpl, bip32/bip39,
// ed25519-hd-key, bitcoinjs-message. secretd's Rust must produce the same bytes.
const fs = require('fs');
const bip39 = require('bip39');
const ecc = require('tiny-secp256k1');
const { BIP32Factory } = require('bip32');
const { ECPairFactory } = require('ecpair');
const bitcoin = require('bitcoinjs-lib');
const bmsg = require('bitcoinjs-message');
const { derivePath } = require('ed25519-hd-key');
const sol = require('@solana/web3.js');
const stellar = require('@stellar/stellar-sdk');
const xrpl = require('xrpl');
const rkp = require('ripple-keypairs');

bitcoin.initEccLib(ecc);
const bip32 = BIP32Factory(ecc);
const ECPair = ECPairFactory(ecc);

const SECP = '4646464646464646464646464646464646464646464646464646464646464646';
const ED = '9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60';
const MNEMONIC = 'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about';
const out = { secp_key: SECP, ed_key: ED, mnemonic: MNEMONIC };

// ── Seed derivation ─────────────────────────────────────────────────────────
const seed = bip39.mnemonicToSeedSync(MNEMONIC, '');
const root = bip32.fromSeed(seed);
const p2wpkh = (pub, network) => bitcoin.payments.p2wpkh({ pubkey: Buffer.from(pub), network }).address;
const xrpAddr = (pub) => rkp.deriveAddress(Buffer.from(pub).toString('hex').toUpperCase());
out.seed_accounts = [];
for (let i = 0; i < 3; i++) {
  out.seed_accounts.push(
    { chain: 'bitcoin', path: `m/84'/0'/0'/0/${i}`, address: p2wpkh(root.derivePath(`m/84'/0'/0'/0/${i}`).publicKey, bitcoin.networks.bitcoin) },
    { chain: 'bitcoin-testnet', path: `m/84'/1'/0'/0/${i}`, address: p2wpkh(root.derivePath(`m/84'/1'/0'/0/${i}`).publicKey, bitcoin.networks.testnet) },
    { chain: 'xrpl', path: `m/44'/144'/0'/0/${i}`, address: xrpAddr(root.derivePath(`m/44'/144'/0'/0/${i}`).publicKey) },
    { chain: 'solana', path: `m/44'/501'/${i}'/0'`, address: sol.Keypair.fromSeed(derivePath(`m/44'/501'/${i}'/0'`, seed.toString('hex')).key).publicKey.toBase58() },
    { chain: 'stellar', path: `m/44'/148'/${i}'`, address: stellar.Keypair.fromRawEd25519Seed(derivePath(`m/44'/148'/${i}'`, seed.toString('hex')).key).publicKey() },
  );
}

// ── Keys: addresses and import/export formats ───────────────────────────────
const secp = ECPair.fromPrivateKey(Buffer.from(SECP, 'hex'));
const solKp = sol.Keypair.fromSeed(Buffer.from(ED, 'hex'));
const xlmKp = stellar.Keypair.fromRawEd25519Seed(Buffer.from(ED, 'hex'));
const xrpWallet = new xrpl.Wallet(Buffer.from(secp.publicKey).toString('hex').toUpperCase(), '00' + SECP.toUpperCase());
const fam = xrpl.Wallet.fromSeed('sp5fghtJtpUorTwvof1NpDXAzNwf5', { algorithm: 'ecdsa-secp256k1' });
out.keys = {
  bitcoin: { address: p2wpkh(secp.publicKey, bitcoin.networks.bitcoin), export: secp.toWIF() },
  'bitcoin-testnet': {
    address: p2wpkh(secp.publicKey, bitcoin.networks.testnet),
    export: ECPair.fromPrivateKey(Buffer.from(SECP, 'hex'), { network: bitcoin.networks.testnet }).toWIF(),
  },
  solana: { address: solKp.publicKey.toBase58(), export: require('bs58').default ? require('bs58').default.encode(solKp.secretKey) : require('bs58').encode(solKp.secretKey) },
  stellar: { address: xlmKp.publicKey(), export: xlmKp.secret() },
  xrpl: { address: xrpWallet.classicAddress, export: SECP.toUpperCase() },
  xrpl_family_seed: { seed: 'sp5fghtJtpUorTwvof1NpDXAzNwf5', address: fam.classicAddress, private_key: fam.privateKey.replace(/^00/, '') },
};

// ── Bitcoin transaction (P2WPKH inputs, BIP-143) ────────────────────────────
{
  const net = bitcoin.networks.bitcoin;
  const own = bitcoin.payments.p2wpkh({ pubkey: Buffer.from(secp.publicKey), network: net });
  const req = {
    inputs: [
      { txid: '9f96ade4b41d5433f4eda31e1738ec2b36f6e7d1420d94a6af99801a88f7f7ff', vout: 0, amount: 120000 },
      { txid: '8ac60eb9575db5b2d987e29f301b5b819ea83a5c6579d282d189cc04b8e151ef', vout: 1, amount: 30000 },
    ],
    outputs: [
      { address: 'bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4', amount: 100000 },
      { address: '3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy', amount: 20000 },
      { address: own.address, amount: 29000 },
    ],
    locktime: 850000,
  };
  const psbt = new bitcoin.Psbt({ network: net });
  psbt.setVersion(2);
  psbt.setLocktime(req.locktime);
  for (const i of req.inputs) {
    psbt.addInput({ hash: i.txid, index: i.vout, sequence: 0xfffffffd, witnessUtxo: { script: own.output, value: BigInt(i.amount) } });
  }
  for (const o of req.outputs) psbt.addOutput({ address: o.address, value: BigInt(o.amount) });
  psbt.signAllInputs(secp);
  psbt.finalizeAllInputs();
  const tx = psbt.extractTransaction();
  out.bitcoin_tx = { request: req, raw_transaction: tx.toHex(), txid: tx.getId(), fee: 1000 };
}

// ── Bitcoin signed message (BIP-137, P2WPKH) ────────────────────────────────
{
  const message = 'secretd signs this';
  const sig = bmsg.sign(message, Buffer.from(SECP, 'hex'), true, { segwitType: 'p2wpkh' });
  if (!bmsg.verify(message, out.keys.bitcoin.address, sig, null, true)) throw new Error('bip137');
  out.bitcoin_message = { message, signature: sig.toString('base64') };
}

// ── Solana transfer ─────────────────────────────────────────────────────────
for (const [name, pri] of [['solana_tx', null], ['solana_tx_priority', { price: 2500, limit: 1000 }]]) {
  const to = new sol.PublicKey('9WzDXwBbmkg8ZTbNMqUxvQRAyrZzDsGYdLVL9zYtAWWM');
  const blockhash = 'EETubP5AKHgjPAhzPAFcb8BAY1hMH639CWCFTqi3hq1k';
  const t = new sol.Transaction({ feePayer: solKp.publicKey, recentBlockhash: blockhash });
  if (pri) {
    t.add(sol.ComputeBudgetProgram.setComputeUnitLimit({ units: pri.limit }));
    t.add(sol.ComputeBudgetProgram.setComputeUnitPrice({ microLamports: pri.price }));
  }
  t.add(sol.SystemProgram.transfer({ fromPubkey: solKp.publicKey, toPubkey: to, lamports: 1234567 }));
  t.sign(solKp);
  const request = { to: to.toBase58(), lamports: 1234567, recent_blockhash: blockhash };
  if (pri) { request.compute_unit_price = pri.price; request.compute_unit_limit = pri.limit; }
  out[name] = { request, transaction: t.serialize().toString('base64'), signature: require('bs58').default ? require('bs58').default.encode(t.signature) : require('bs58').encode(t.signature) };
}
{
  const message = 'Sign in to example.com\nNonce: 42';
  const nacl = require('tweetnacl');
  out.solana_message = { message, signature: (require('bs58').default || require('bs58')).encode(nacl.sign.detached(Buffer.from(message), solKp.secretKey)) };
}

// ── Stellar payment and create_account ──────────────────────────────────────
for (const [name, create, memo] of [['stellar_tx', false, { text: 'invoice 7' }], ['stellar_create', true, { id: '123456789' }]]) {
  const dest = 'GDRXE2BQUC3AZNPVFSCEZ76NJ3WWL25FYFK6RGZGIEKWE4SOOHSUJUJ6';
  const seq = 5000000000001n; // the transaction's sequence; the account's is one less
  const acct = new stellar.Account(xlmKp.publicKey(), (seq - 1n).toString());
  const b = new stellar.TransactionBuilder(acct, { fee: '200', networkPassphrase: create ? stellar.Networks.TESTNET : stellar.Networks.PUBLIC })
    .setTimebounds(0, 1900000000)
    .addMemo(memo.text ? stellar.Memo.text(memo.text) : stellar.Memo.id(memo.id));
  b.addOperation(create
    ? stellar.Operation.createAccount({ destination: dest, startingBalance: '2.5' })
    : stellar.Operation.payment({ destination: dest, asset: stellar.Asset.native(), amount: '12.3456789' }));
  const tx = b.build();
  tx.sign(xlmKp);
  out[name] = {
    request: { network: create ? 'testnet' : 'public', to: dest, amount: create ? '25000000' : '123456789', sequence: seq.toString(), fee: 200,
               create_account: create, memo, valid_until: 1900000000 },
    envelope_xdr: tx.toEnvelope().toXDR('base64'),
    hash: Buffer.from(tx.hash()).toString('hex'),
  };
}
{
  const message = 'Hello, World!';
  out.stellar_message = { message, signature: Buffer.from(xlmKp.signMessage(message)).toString('base64') };
}

// ── XRP payment ─────────────────────────────────────────────────────────────
{
  const tx = {
    TransactionType: 'Payment', Account: xrpWallet.classicAddress, Destination: 'rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh',
    Amount: '25000000', Fee: '12', Sequence: 77, LastLedgerSequence: 95000000, DestinationTag: 31337,
  };
  const s = xrpWallet.sign(tx);
  out.xrpl_tx = {
    request: { to: tx.Destination, amount: tx.Amount, fee: tx.Fee, sequence: tx.Sequence, last_ledger_sequence: tx.LastLedgerSequence, destination_tag: tx.DestinationTag },
    tx_blob: s.tx_blob, hash: s.hash,
  };
}

fs.writeFileSync(process.argv[2], JSON.stringify(out, null, 2) + '\n');
console.log('ok');
