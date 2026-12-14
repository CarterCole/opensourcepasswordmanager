//! Reading password-manager export files.
//!
//! - CSV, with the columns found by their headers, so one reader covers Google
//!   Password Manager / Chrome (`name,url,username,password,note`), Apple
//!   Passwords / Safari (`Title,URL,Username,Password,Notes,OTPAuth`), Bitwarden
//!   and Vaultwarden (`type,name,login_uri,login_username,login_password,...`),
//!   Firefox, and most others.
//! - Bitwarden / Vaultwarden unencrypted JSON export.
//! - FIDO Credential Exchange Format (CXF) JSON: `accounts[].items[]` with
//!   `basic-auth`, `totp` and `note` credentials.
use serde::Serialize;
use serde_json::Value;

use super::Login;

/// What an export file was read as.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Format {
    Csv,
    BitwardenJson,
    Cxf,
}

/// The logins read from a file, and the rows that could not be read.
#[derive(Debug, Default, Serialize)]
pub struct Parsed {
    pub logins: Vec<Login>,
    /// `(row, reason)`: the 1-based data row (CSV) or item (JSON) that was skipped.
    pub skipped: Vec<(usize, String)>,
}

/// Read an export file, telling CSV from JSON by its first character.
pub fn parse(content: &str) -> Result<(Format, Parsed), String> {
    let content = content.trim_start_matches('\u{feff}');
    match content.trim_start().chars().next() {
        None => Err("the file is empty".into()),
        Some('{') | Some('[') => {
            let v: Value =
                serde_json::from_str(content).map_err(|e| format!("not valid JSON: {e}"))?;
            parse_json(&v)
        }
        Some(_) => parse_csv(content).map(|p| (Format::Csv, p)),
    }
}

// ── CSV ──────────────────────────────────────────────────────────────────────

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Col {
    Title,
    Url,
    Username,
    Password,
    Notes,
    Totp,
    Type,
}

fn column(header: &str) -> Option<Col> {
    let h: String = header
        .trim()
        .to_lowercase()
        .chars()
        .filter(|c| c.is_alphanumeric())
        .collect();
    Some(match h.as_str() {
        "name" | "title" | "itemname" | "account" | "accountname" => Col::Title,
        "url" | "urls" | "website" | "websiteaddress" | "loginuri" | "uri" | "hostname"
        | "origin" | "originurl" => Col::Url,
        "username" | "loginusername" | "user" | "login" | "loginname" | "email"
        | "emailaddress" => Col::Username,
        "password" | "loginpassword" | "pass" => Col::Password,
        "note" | "notes" | "comment" | "comments" | "extra" => Col::Notes,
        "otpauth" | "totp" | "logintotp" | "otp" | "onetimepassword" => Col::Totp,
        "type" => Col::Type,
        _ => return None,
    })
}

fn parse_csv(content: &str) -> Result<Parsed, String> {
    let mut reader = csv::ReaderBuilder::new()
        .flexible(true)
        .has_headers(true)
        .from_reader(content.as_bytes());
    let headers = reader
        .headers()
        .map_err(|e| format!("could not read the CSV header: {e}"))?
        .clone();
    // The first column with each meaning wins ("username" before "email").
    let mut cols: Vec<(usize, Col)> = Vec::new();
    for (i, h) in headers.iter().enumerate() {
        if let Some(c) = column(h) {
            if !cols.iter().any(|(_, have)| *have == c) {
                cols.push((i, c));
            }
        }
    }
    if !cols.iter().any(|(_, c)| *c == Col::Password) {
        return Err(format!(
            "no password column in the CSV header ({}); export passwords as CSV from \
             Google Password Manager, Apple Passwords, Bitwarden or Vaultwarden",
            headers.iter().collect::<Vec<_>>().join(", ")
        ));
    }

    let mut out = Parsed::default();
    for (i, record) in reader.records().enumerate() {
        let row = i + 1;
        let record = match record {
            Ok(r) => r,
            Err(e) => {
                out.skipped.push((row, format!("unreadable row: {e}")));
                continue;
            }
        };
        let mut login = Login::default();
        let mut kind = String::new();
        for (idx, col) in &cols {
            let v = record.get(*idx).unwrap_or("").to_string();
            match col {
                Col::Title => login.title = v,
                Col::Url => login.url = first_url(&v),
                Col::Username => login.username = v,
                Col::Password => login.password = v,
                Col::Notes => login.notes = v,
                Col::Totp => login.totp = v,
                Col::Type => kind = v.trim().to_lowercase(),
            }
        }
        // Bitwarden's CSV also holds secure notes ("note"); only logins come in.
        if !kind.is_empty() && kind != "login" {
            out.skipped.push((row, format!("not a login ({kind})")));
            continue;
        }
        let login = login.trimmed();
        if login.is_empty() {
            out.skipped
                .push((row, "no username, password or TOTP".to_string()));
            continue;
        }
        out.logins.push(login);
    }
    Ok(out)
}

/// Bitwarden's CSV puts several URIs in one cell, comma-separated.
fn first_url(cell: &str) -> String {
    cell.split([',', '\n'])
        .map(str::trim)
        .find(|s| !s.is_empty())
        .unwrap_or("")
        .to_string()
}

// ── JSON ─────────────────────────────────────────────────────────────────────

fn parse_json(v: &Value) -> Result<(Format, Parsed), String> {
    if v.get("encrypted").and_then(Value::as_bool) == Some(true) {
        return Err(
            "this is an encrypted Bitwarden export; export again as \"JSON\" (not \
             \"JSON (Encrypted)\"), or add the Vaultwarden account as a sync source"
                .into(),
        );
    }
    if let Some(items) = v.get("items").and_then(Value::as_array) {
        return Ok((Format::BitwardenJson, parse_bitwarden_items(items)));
    }
    if let Some(accounts) = v.get("accounts").and_then(Value::as_array) {
        return Ok((Format::Cxf, parse_cxf(accounts)));
    }
    Err(
        "unrecognized JSON: expected a Bitwarden/Vaultwarden export (\"items\") or a \
         Credential Exchange Format file (\"accounts\")"
            .into(),
    )
}

fn s(v: Option<&Value>) -> String {
    v.and_then(Value::as_str).unwrap_or("").to_string()
}

fn parse_bitwarden_items(items: &[Value]) -> Parsed {
    let mut out = Parsed::default();
    for (i, item) in items.iter().enumerate() {
        let row = i + 1;
        // Type 1 is a login; 2 a secure note, 3 a card, 4 an identity.
        if item.get("type").and_then(Value::as_i64) != Some(1) {
            out.skipped.push((row, "not a login".into()));
            continue;
        }
        let login = item.get("login").cloned().unwrap_or(Value::Null);
        let url = login
            .get("uris")
            .and_then(Value::as_array)
            .and_then(|u| u.iter().map(|u| s(u.get("uri"))).find(|u| !u.is_empty()))
            .unwrap_or_default();
        let l = Login {
            title: s(item.get("name")),
            url,
            username: s(login.get("username")),
            password: s(login.get("password")),
            notes: s(item.get("notes")),
            totp: s(login.get("totp")),
        }
        .trimmed();
        if l.is_empty() {
            out.skipped
                .push((row, "no username, password or TOTP".into()));
        } else {
            out.logins.push(l);
        }
    }
    out
}

/// A CXF field: `{"fieldType": "...", "value": "..."}`, or a bare string in
/// early drafts.
fn field(v: Option<&Value>) -> String {
    match v {
        Some(Value::String(s)) => s.clone(),
        Some(o) => s(o.get("value")),
        None => String::new(),
    }
}

fn parse_cxf(accounts: &[Value]) -> Parsed {
    let mut out = Parsed::default();
    let mut row = 0;
    for account in accounts {
        let items = account
            .get("items")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        for item in &items {
            row += 1;
            let creds = item
                .get("credentials")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            let of_type = |t: &'static str| {
                creds
                    .iter()
                    .filter(move |c| c.get("type").and_then(Value::as_str) == Some(t))
            };
            let Some(basic) = of_type("basic-auth").next() else {
                out.skipped.push((row, "no basic-auth credential".into()));
                continue;
            };
            let mut urls: Vec<String> = item
                .pointer("/scope/urls")
                .and_then(Value::as_array)
                .map(|u| {
                    u.iter()
                        .filter_map(|x| x.as_str().map(String::from))
                        .collect()
                })
                .unwrap_or_default();
            if let Some(u) = basic.get("urls").and_then(Value::as_array) {
                urls.extend(u.iter().filter_map(|x| x.as_str().map(String::from)));
            }
            let totp = of_type("totp").next().map(cxf_totp).unwrap_or_default();
            let notes = of_type("note")
                .map(|n| field(n.get("content")))
                .filter(|n| !n.is_empty())
                .collect::<Vec<_>>()
                .join("\n\n");
            let l = Login {
                title: s(item.get("title")),
                url: urls.into_iter().next().unwrap_or_default(),
                username: field(basic.get("username")),
                password: field(basic.get("password")),
                notes,
                totp,
            }
            .trimmed();
            if l.is_empty() {
                out.skipped
                    .push((row, "no username, password or TOTP".into()));
            } else {
                out.logins.push(l);
            }
        }
    }
    out
}

/// A CXF `totp` credential as an `otpauth://` URI.
fn cxf_totp(c: &Value) -> String {
    let secret = s(c.get("secret"));
    if secret.is_empty() {
        return String::new();
    }
    let label = s(c.get("username"));
    let mut params = vec![format!("secret={}", enc(&secret))];
    let issuer = s(c.get("issuer"));
    if !issuer.is_empty() {
        params.push(format!("issuer={}", enc(&issuer)));
    }
    if let Some(alg) = c.get("algorithm").and_then(Value::as_str) {
        params.push(format!("algorithm={}", alg.to_uppercase()));
    }
    for k in ["digits", "period"] {
        if let Some(n) = c.get(k).and_then(Value::as_u64) {
            params.push(format!("{k}={n}"));
        }
    }
    format!("otpauth://totp/{}?{}", enc(&label), params.join("&"))
}

fn enc(s: &str) -> String {
    url::form_urlencoded::byte_serialize(s.as_bytes()).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn google_csv() {
        let csv = "name,url,username,password,note\n\
                   github.com,https://github.com/login,carter,hunter2,\n\
                   ,android://hash@com.example.app/,me@x.com,pw,\"multi\nline\"\n\
                   empty,https://e.com,,,\n";
        let (f, p) = parse(csv).unwrap();
        assert_eq!(f, Format::Csv);
        assert_eq!(p.logins.len(), 2);
        assert_eq!(p.logins[0].username, "carter");
        assert_eq!(p.logins[0].site(), "github.com");
        assert_eq!(p.logins[1].notes, "multi\nline");
        assert_eq!(p.logins[1].site(), "com.example.app");
        assert_eq!(p.skipped.len(), 1);
        assert_eq!(p.skipped[0].0, 3);
    }

    #[test]
    fn apple_csv_with_bom_and_otp() {
        let csv = "\u{feff}Title,URL,Username,Password,Notes,OTPAuth\r\n\
                   Example (me),https://www.example.com/,me,p@ss,,otpauth://totp/x?secret=ABC\r\n";
        let (_, p) = parse(csv).unwrap();
        assert_eq!(p.logins.len(), 1);
        let l = &p.logins[0];
        assert_eq!(l.title, "Example (me)");
        assert_eq!(l.site(), "example.com");
        assert_eq!(l.totp, "otpauth://totp/x?secret=ABC");
    }

    #[test]
    fn bitwarden_csv_skips_notes() {
        let csv = "folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\n\
                   ,,login,GitHub,,,0,\"https://github.com,https://gist.github.com\",carter,pw,JBSWY3DP\n\
                   ,,note,Wifi,secret note,,0,,,,\n";
        let (_, p) = parse(csv).unwrap();
        assert_eq!(p.logins.len(), 1);
        assert_eq!(p.logins[0].url, "https://github.com");
        assert_eq!(p.logins[0].totp, "JBSWY3DP");
        assert_eq!(p.skipped, vec![(2, "not a login (note)".to_string())]);
    }

    #[test]
    fn csv_without_password_column_is_refused() {
        assert!(parse("a,b\n1,2\n")
            .unwrap_err()
            .contains("no password column"));
    }

    #[test]
    fn bitwarden_json() {
        let j = r#"{"encrypted":false,"items":[
            {"type":1,"name":"GitHub","notes":"n","login":{"username":"carter","password":"pw","totp":null,"uris":[{"match":null,"uri":"https://github.com"}]}},
            {"type":2,"name":"note","notes":"x"}]}"#;
        let (f, p) = parse(j).unwrap();
        assert_eq!(f, Format::BitwardenJson);
        assert_eq!(p.logins.len(), 1);
        assert_eq!(p.logins[0].notes, "n");
        assert_eq!(p.skipped.len(), 1);
        assert!(parse(r#"{"encrypted":true,"data":"x"}"#).is_err());
    }

    #[test]
    fn cxf_json() {
        let j = r#"{"version":{"major":1,"minor":0},"exporterRpId":"apple.com","accounts":[{"id":"a","username":"","email":"","items":[
            {"id":"i1","title":"Example","scope":{"urls":["https://example.com"],"androidApps":[]},
             "credentials":[
               {"type":"basic-auth","username":{"fieldType":"string","value":"me"},"password":{"fieldType":"concealed-string","value":"pw"}},
               {"type":"totp","secret":"JBSWY3DP","period":30,"digits":6,"username":"me","algorithm":"sha1","issuer":"Example"},
               {"type":"note","content":{"fieldType":"string","value":"hello"}}]},
            {"id":"i2","title":"Passkey only","credentials":[{"type":"passkey"}]}]}]}"#;
        let (f, p) = parse(j).unwrap();
        assert_eq!(f, Format::Cxf);
        assert_eq!(p.logins.len(), 1);
        let l = &p.logins[0];
        assert_eq!(l.username, "me");
        assert_eq!(l.password, "pw");
        assert_eq!(l.notes, "hello");
        assert_eq!(
            l.totp,
            "otpauth://totp/me?secret=JBSWY3DP&issuer=Example&algorithm=SHA1&digits=6&period=30"
        );
        assert_eq!(p.skipped, vec![(2, "no basic-auth credential".to_string())]);
    }
}
