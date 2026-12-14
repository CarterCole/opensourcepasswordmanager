//! Nostr Wallet Connect (NIP-47): paying Lightning invoices through a wallet
//! service the owner already runs (Alby Hub, Phoenixd behind a bridge, LNbits,
//! Coinos, Primal and others).
//!
//! secretd holds the connection URI, whose `secret` is the client key that
//! authorizes payments. An agent never sees it: it asks secretd to pay an
//! invoice, secretd checks the grant, and secretd sends the encrypted request
//! over the relay.
//!
//! The URI: `nostr+walletconnect://<wallet pubkey>?relay=wss://…&secret=<hex>[&lud16=…]`.
use std::time::Duration;

use anyhow::{anyhow, bail, Result};
use futures_util::{SinkExt, StreamExt};
use serde_json::{json, Value};
use tokio_tungstenite::tungstenite::Message;
use zeroize::Zeroizing;

use super::evm::hex_encode;
use super::nostr::{hex32, nip04, nip44, Event, Keys};

/// Info event (replaceable): what the wallet service supports.
pub const KIND_INFO: u32 = 13194;
pub const KIND_REQUEST: u32 = 23194;
pub const KIND_RESPONSE: u32 = 23195;

/// Most relays one connection may name.
const MAX_RELAYS: usize = 8;

/// A wallet connection, parsed from its URI. Holds the client secret.
pub struct Connection {
    /// The wallet service's public key (x-only, hex).
    pub wallet: String,
    pub relays: Vec<String>,
    /// The client key: it signs requests and is what the wallet authorizes.
    pub secret: Keys,
    pub lud16: Option<String>,
}

impl std::fmt::Debug for Connection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Connection")
            .field("wallet", &self.wallet)
            .field("relays", &self.relays)
            .field("client", &self.secret.public_hex())
            .finish_non_exhaustive()
    }
}

fn decode_component(s: &str) -> Result<String> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'%' => {
                let h = s
                    .get(i + 1..i + 3)
                    .and_then(|h| u8::from_str_radix(h, 16).ok())
                    .ok_or_else(|| anyhow!("connection URI has a bad %-escape"))?;
                out.push(h);
                i += 3;
            }
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            c => {
                out.push(c);
                i += 1;
            }
        }
    }
    String::from_utf8(out).map_err(|_| anyhow!("connection URI is not UTF-8"))
}

fn encode_component(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn check_relay(url: &str) -> Result<()> {
    let rest = url
        .strip_prefix("wss://")
        .or_else(|| url.strip_prefix("ws://"))
        .ok_or_else(|| anyhow!("a relay must be a wss:// (or ws://) URL"))?;
    if rest.is_empty() || rest.starts_with('/') || rest.contains(char::is_whitespace) {
        bail!("a relay URL has no host");
    }
    Ok(())
}

impl Connection {
    /// Parse a connection URI. Errors never repeat the secret.
    pub fn parse(uri: &str) -> Result<Self> {
        let uri = uri.trim();
        let rest = [
            "nostr+walletconnect://",
            "nostrwalletconnect://",
            "nostr+walletconnect:",
        ]
        .iter()
        .find_map(|p| uri.strip_prefix(p))
        .ok_or_else(|| anyhow!("not a Nostr Wallet Connect URI (nostr+walletconnect://…)"))?;
        let (wallet, query) = rest.split_once('?').unwrap_or((rest, ""));
        let wallet = wallet.trim_end_matches('/').to_ascii_lowercase();
        hex32(&wallet).map_err(|_| anyhow!("the wallet's public key must be 64 hex digits"))?;
        let mut relays = vec![];
        let mut secret = None;
        let mut lud16 = None;
        for pair in query.split('&').filter(|p| !p.is_empty()) {
            let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
            match k {
                "relay" => {
                    let r = decode_component(v)?;
                    check_relay(&r)?;
                    if !relays.contains(&r) {
                        relays.push(r);
                    }
                }
                "secret" => {
                    let s = Zeroizing::new(decode_component(v)?);
                    let b = Zeroizing::new(
                        hex32(&s).map_err(|_| anyhow!("the secret must be 64 hex digits"))?,
                    );
                    secret = Some(
                        Keys::from_bytes(&*b)
                            .map_err(|_| anyhow!("the secret is not a valid key"))?,
                    );
                }
                "lud16" => lud16 = Some(decode_component(v)?),
                _ => {}
            }
        }
        if relays.is_empty() {
            bail!("the connection URI names no relay");
        }
        if relays.len() > MAX_RELAYS {
            bail!("the connection URI names more than {MAX_RELAYS} relays");
        }
        let secret = secret.ok_or_else(|| anyhow!("the connection URI has no secret"))?;
        if secret.public_hex() == wallet {
            bail!("the secret is the wallet's own key");
        }
        Ok(Connection {
            wallet,
            relays,
            secret,
            lud16,
        })
    }

    /// The URI again (for the owner's export). Zeroed on drop.
    pub fn to_uri(&self) -> Zeroizing<String> {
        let mut s = format!("nostr+walletconnect://{}?", self.wallet);
        for r in &self.relays {
            s.push_str(&format!("relay={}&", encode_component(r)));
        }
        s.push_str("secret=");
        s.push_str(&hex_encode(&*self.secret.secret_bytes()));
        if let Some(l) = &self.lud16 {
            s.push_str(&format!("&lud16={}", encode_component(l)));
        }
        Zeroizing::new(s)
    }

    /// The client's public key: names the connection in the wallet service, and
    /// is the secretd wallet's address.
    pub fn client_pubkey(&self) -> String {
        self.secret.public_hex()
    }
}

/// Why a request did not give a result.
#[derive(Debug)]
pub enum NwcError {
    /// The wallet service answered with an error (NIP-47 code and message). For
    /// `pay_invoice` this means the payment was not made.
    Wallet { code: String, message: String },
    /// No answer in time, or the relay dropped the connection after the request
    /// went out: a payment may or may not have been made.
    Unknown(String),
    /// The request never reached the relay: nothing was paid.
    NotSent(String),
}

impl std::fmt::Display for NwcError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            NwcError::Wallet { code, message } => write!(f, "wallet error {code}: {message}"),
            NwcError::Unknown(m) => write!(f, "no answer from the wallet: {m}"),
            NwcError::NotSent(m) => write!(f, "could not reach the relay: {m}"),
        }
    }
}

impl std::error::Error for NwcError {}

/// The payload encryption the wallet service speaks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Encryption {
    Nip44,
    Nip04,
}

impl Encryption {
    /// From the info event: NIP-44 v2 when offered, else NIP-04 (which is what an
    /// info event without an `encryption` tag means).
    pub fn from_info(info: Option<&Event>) -> Self {
        let offered = info.and_then(|e| e.tag("encryption")).unwrap_or("nip04");
        if offered.split_whitespace().any(|e| e == "nip44_v2") {
            Encryption::Nip44
        } else {
            Encryption::Nip04
        }
    }
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

type Ws =
    tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;

async fn send(ws: &mut Ws, v: Value) -> Result<()> {
    ws.send(Message::text(v.to_string())).await?;
    Ok(())
}

/// The next relay message, as a JSON array. `None` when the relay closed.
async fn next(ws: &mut Ws) -> Result<Option<Vec<Value>>> {
    while let Some(m) = ws.next().await {
        match m? {
            Message::Text(t) => {
                if let Ok(Value::Array(a)) = serde_json::from_str(t.as_str()) {
                    return Ok(Some(a));
                }
            }
            Message::Close(_) => return Ok(None),
            _ => {}
        }
    }
    Ok(None)
}

/// A client for one connection.
pub struct Client<'a> {
    conn: &'a Connection,
    timeout: Duration,
}

impl<'a> Client<'a> {
    pub fn new(conn: &'a Connection, timeout: Duration) -> Self {
        Client { conn, timeout }
    }

    /// Send one request (`method`, `params`) and wait for its answer's `result`.
    /// Tries the relays in order until one takes the request; a relay that took it
    /// but gave no answer in time is [`NwcError::Unknown`], and no other relay is
    /// tried, so a payment is never sent twice.
    pub async fn request(&self, method: &str, params: Value) -> Result<Value, NwcError> {
        let mut last = String::from("no relay");
        for relay in &self.conn.relays {
            match self.request_on(relay, method, &params).await {
                Err(NwcError::NotSent(m)) => last = format!("{relay}: {m}"),
                other => return other,
            }
        }
        Err(NwcError::NotSent(last))
    }

    async fn request_on(
        &self,
        relay: &str,
        method: &str,
        params: &Value,
    ) -> Result<Value, NwcError> {
        let deadline = tokio::time::Instant::now() + self.timeout;
        let not_sent = |e: anyhow::Error| NwcError::NotSent(format!("{e:#}"));
        let (mut ws, _) =
            tokio::time::timeout_at(deadline, tokio_tungstenite::connect_async(relay))
                .await
                .map_err(|_| NwcError::NotSent("timed out connecting".into()))?
                .map_err(|e| NwcError::NotSent(e.to_string()))?;

        // What the wallet speaks.
        let info = tokio::time::timeout_at(deadline, self.fetch_info(&mut ws))
            .await
            .map_err(|_| NwcError::NotSent("timed out reading the wallet's info".into()))?
            .map_err(not_sent)?;
        let enc = Encryption::from_info(info.as_ref());

        let body = json!({ "method": method, "params": params }).to_string();
        let content = match enc {
            Encryption::Nip44 => nip44::conversation_key(&self.conn.secret, &self.conn.wallet)
                .and_then(|k| nip44::encrypt(&body, &k)),
            Encryption::Nip04 => nip04::encrypt(&self.conn.secret, &self.conn.wallet, &body),
        }
        .map_err(not_sent)?;
        let mut tags = vec![vec!["p".to_string(), self.conn.wallet.clone()]];
        if enc == Encryption::Nip44 {
            tags.push(vec!["encryption".into(), "nip44_v2".into()]);
        }
        let ev = self
            .conn
            .secret
            .sign_event(now(), KIND_REQUEST, tags, content)
            .map_err(not_sent)?;

        // Subscribe to the answer before sending, so it cannot be missed.
        send(
            &mut ws,
            json!(["REQ", "res", { "kinds": [KIND_RESPONSE], "authors": [self.conn.wallet],
                                   "#e": [ev.id] }]),
        )
        .await
        .map_err(not_sent)?;
        send(&mut ws, json!(["EVENT", ev.to_value()]))
            .await
            .map_err(not_sent)?;

        let answer =
            tokio::time::timeout_at(deadline, self.await_response(&mut ws, &ev.id, enc)).await;
        let _ = ws.close(None).await;
        match answer {
            Err(_) => Err(NwcError::Unknown("timed out".into())),
            Ok(r) => r,
        }
    }

    async fn fetch_info(&self, ws: &mut Ws) -> Result<Option<Event>> {
        send(
            ws,
            json!(["REQ", "info", { "kinds": [KIND_INFO], "authors": [self.conn.wallet], "limit": 1 }]),
        )
        .await?;
        let mut info: Option<Event> = None;
        loop {
            let Some(m) = next(ws).await? else {
                bail!("the relay closed the connection");
            };
            match m.first().and_then(Value::as_str) {
                Some("EVENT") if m.get(1).and_then(Value::as_str) == Some("info") => {
                    if let Some(ev) = m
                        .get(2)
                        .and_then(|v| serde_json::from_value::<Event>(v.clone()).ok())
                    {
                        let newer = info.as_ref().is_none_or(|i| ev.created_at > i.created_at);
                        if ev.pubkey == self.conn.wallet
                            && ev.kind == KIND_INFO
                            && ev.verify().is_ok()
                            && newer
                        {
                            info = Some(ev);
                        }
                    }
                }
                Some("EOSE") if m.get(1).and_then(Value::as_str) == Some("info") => break,
                Some("CLOSED") if m.get(1).and_then(Value::as_str) == Some("info") => break,
                _ => {}
            }
        }
        send(ws, json!(["CLOSE", "info"])).await?;
        Ok(info)
    }

    async fn await_response(
        &self,
        ws: &mut Ws,
        request_id: &str,
        enc: Encryption,
    ) -> Result<Value, NwcError> {
        let lost = |m: String| NwcError::Unknown(m);
        loop {
            let m = next(ws)
                .await
                .map_err(|e| lost(e.to_string()))?
                .ok_or_else(|| lost("the relay closed the connection".into()))?;
            match m.first().and_then(Value::as_str) {
                Some("OK") if m.get(1).and_then(Value::as_str) == Some(request_id) => {
                    if m.get(2) == Some(&Value::Bool(false)) {
                        let why = m.get(3).and_then(Value::as_str).unwrap_or("").to_string();
                        // The relay refused the request: the wallet never saw it.
                        return Err(NwcError::NotSent(format!(
                            "the relay refused the request: {why}"
                        )));
                    }
                }
                Some("EVENT") if m.get(1).and_then(Value::as_str) == Some("res") => {
                    let Some(ev) = m
                        .get(2)
                        .and_then(|v| serde_json::from_value::<Event>(v.clone()).ok())
                    else {
                        continue;
                    };
                    let ours = ev.pubkey == self.conn.wallet
                        && ev.kind == KIND_RESPONSE
                        && ev
                            .tags
                            .iter()
                            .any(|t| t.len() >= 2 && t[0] == "e" && t[1] == request_id)
                        && ev.verify().is_ok();
                    if !ours {
                        continue;
                    }
                    let plain = match enc {
                        Encryption::Nip44 => {
                            nip44::conversation_key(&self.conn.secret, &self.conn.wallet)
                                .and_then(|k| nip44::decrypt(&ev.content, &k))
                        }
                        Encryption::Nip04 => {
                            nip04::decrypt(&self.conn.secret, &self.conn.wallet, &ev.content)
                        }
                    }
                    .map_err(|e| lost(format!("cannot read the answer: {e}")))?;
                    let v: Value = serde_json::from_str(&plain)
                        .map_err(|_| lost("the answer is not JSON".into()))?;
                    if let Some(e) = v.get("error").filter(|e| !e.is_null()) {
                        return Err(NwcError::Wallet {
                            code: e
                                .get("code")
                                .and_then(Value::as_str)
                                .unwrap_or("OTHER")
                                .to_string(),
                            message: e
                                .get("message")
                                .and_then(Value::as_str)
                                .unwrap_or("")
                                .to_string(),
                        });
                    }
                    return Ok(v.get("result").cloned().unwrap_or(Value::Null));
                }
                _ => {}
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const W: &str = "b889ff5b1513b641e2a139f661a661364979c5beee91842f8f0ef42ab558e9d4";
    const S: &str = "71a8c14c1407c113601079c4302dab36460f0ccd0ad506f1f2dc73b5100e4f3c";

    #[test]
    fn parses_the_nip47_example() {
        let uri = format!("nostr+walletconnect://{W}?relay=wss%3A%2F%2Frelay.damus.io&secret={S}");
        let c = Connection::parse(&uri).unwrap();
        assert_eq!(c.wallet, W);
        assert_eq!(c.relays, vec!["wss://relay.damus.io"]);
        assert_eq!(hex_encode(&*c.secret.secret_bytes()), S);
        // Round trip.
        let again = Connection::parse(&c.to_uri()).unwrap();
        assert_eq!(again.relays, c.relays);
        assert_eq!(again.client_pubkey(), c.client_pubkey());
    }

    #[test]
    fn several_relays_and_lud16() {
        let uri = format!(
            "nostr+walletconnect://{W}?relay=wss://a.example&relay=wss%3A%2F%2Fb.example%2Fv1&secret={S}&lud16=me%40example.com"
        );
        let c = Connection::parse(&uri).unwrap();
        assert_eq!(c.relays, vec!["wss://a.example", "wss://b.example/v1"]);
        assert_eq!(c.lud16.as_deref(), Some("me@example.com"));
        assert_eq!(Connection::parse(&c.to_uri()).unwrap().lud16, c.lud16);
    }

    #[test]
    fn refuses_bad_uris_without_echoing_the_secret() {
        for bad in [
            format!("https://{W}?relay=wss://r&secret={S}"),
            format!("nostr+walletconnect://{W}?secret={S}"),
            format!("nostr+walletconnect://{W}?relay=https://r&secret={S}"),
            format!("nostr+walletconnect://{W}?relay=wss://r"),
            format!("nostr+walletconnect://xyz?relay=wss://r&secret={S}"),
            format!(
                "nostr+walletconnect://{W}?relay=wss://r&secret={}",
                &S[..60]
            ),
        ] {
            let e = Connection::parse(&bad).unwrap_err().to_string();
            assert!(!e.contains(&S[..16]), "{e}");
        }
    }

    #[test]
    fn encryption_from_info() {
        assert_eq!(Encryption::from_info(None), Encryption::Nip04);
        let k = Keys::generate();
        let ev = |tags: Vec<Vec<String>>| {
            k.sign_event(1, KIND_INFO, tags, "pay_invoice".into())
                .unwrap()
        };
        assert_eq!(Encryption::from_info(Some(&ev(vec![]))), Encryption::Nip04);
        let both = ev(vec![vec!["encryption".into(), "nip44_v2 nip04".into()]]);
        assert_eq!(Encryption::from_info(Some(&both)), Encryption::Nip44);
    }
}
