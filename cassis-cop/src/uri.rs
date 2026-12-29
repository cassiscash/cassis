//! Connection URIs: `cop://<endpoint-id>[?_relay=<url>][#<key>=<value>&...]`,
//! alone or carried in a `bitcoin:` URI's `cassis` parameter.

use base64::Engine;
use iroh::PublicKey;
use rand::RngCore;
use std::collections::BTreeMap;
use std::fmt;

/// A COP connection URI.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CopUri {
    /// The server's iroh endpoint id: 64 lowercase hex characters.
    pub endpoint: String,
    /// The relay to reach the server through, instead of the default
    /// ones. Consumed by the client, never sent in the `hello`.
    pub relay: Option<String>,
    /// The fragment parameters, all sent as `params` in the `hello`.
    pub params: BTreeMap<String, String>,
}

impl CopUri {
    /// The URI of the server at `endpoint` (64 hex characters).
    pub fn new(endpoint: &str) -> Result<Self, String> {
        let endpoint = endpoint.to_ascii_lowercase();
        if endpoint.len() != 64 || !endpoint.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err("the endpoint id must be 64 hex characters".into());
        }
        Ok(Self {
            endpoint,
            relay: None,
            params: BTreeMap::new(),
        })
    }

    /// Parse a `cop://` URI. A parameter without `=`, with an empty
    /// name, repeated, or not UTF-8 once decoded makes it invalid.
    pub fn parse(input: &str) -> Result<Self, String> {
        let input = input.trim();
        let (scheme, rest) = input.split_once("://").ok_or("not a cop:// URI")?;
        if !scheme.eq_ignore_ascii_case("cop") {
            return Err("not a cop:// URI".into());
        }
        let (rest, fragment) = match rest.split_once('#') {
            Some((rest, fragment)) => (rest, Some(fragment)),
            None => (rest, None),
        };
        let (endpoint, query) = match rest.split_once('?') {
            Some((endpoint, query)) => (endpoint, Some(query)),
            None => (rest, None),
        };
        let mut uri = Self::new(endpoint)?;
        for pair in query.into_iter().flat_map(|query| query.split('&')) {
            if let Some(("_relay", value)) = pair.split_once('=') {
                uri.relay = Some(decode(value)?);
            }
        }
        if let Some(fragment) = fragment.filter(|fragment| !fragment.is_empty()) {
            for pair in fragment.split('&') {
                let (key, value) = pair.split_once('=').ok_or("a parameter has no =")?;
                if key.is_empty() {
                    return Err("a parameter has no name".into());
                }
                if uri.params.insert(decode(key)?, decode(value)?).is_some() {
                    return Err("a parameter is repeated".into());
                }
            }
        }
        Ok(uri)
    }

    /// The `cop://` URI a `bitcoin:` URI carries in its `cassis`
    /// parameter, if it carries exactly one valid one. Its address and
    /// other parameters are a fallback for wallets without COP, and
    /// mean nothing to the flow.
    pub fn from_bitcoin(input: &str) -> Option<Self> {
        let (scheme, rest) = input.trim().split_once(':')?;
        if !scheme.eq_ignore_ascii_case("bitcoin") {
            return None;
        }
        let (_, query) = rest.split_once('?')?;
        let mut found = query
            .split('&')
            .filter_map(|pair| pair.split_once('='))
            .filter(|(key, _)| key.eq_ignore_ascii_case("cassis"));
        let (_, value) = found.next()?;
        if found.next().is_some() {
            return None;
        }
        Self::parse(&decode(value).ok()?).ok()
    }

    /// A `cop://` URI as is, or the one a `bitcoin:` URI carries.
    pub fn parse_any(input: &str) -> Result<Self, String> {
        Self::parse(input).or_else(|error| Self::from_bitcoin(input).ok_or(error))
    }

    /// The payee a gateway's portal is for: the one its invoices must
    /// pay (see `SPEC.md`, 5.5.4).
    pub fn payee(&self) -> Option<PublicKey> {
        self.params.get("payee")?.parse().ok()
    }

    /// Whether the relay is a Tor onion service, which a client must
    /// reach over Tor.
    pub fn relay_is_onion(&self) -> bool {
        self.relay.as_deref().is_some_and(|relay| {
            let rest = relay.split_once("://").map_or(relay, |(_, rest)| rest);
            rest.split(['/', ':'])
                .next()
                .is_some_and(|host| host.ends_with(".onion"))
        })
    }
}

impl fmt::Display for CopUri {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "cop://{}", self.endpoint)?;
        if let Some(relay) = &self.relay {
            write!(f, "?_relay={}", encode(relay))?;
        }
        let mut separator = '#';
        for (key, value) in &self.params {
            write!(f, "{separator}{}={}", encode(key), encode(value))?;
            separator = '&';
        }
        Ok(())
    }
}

/// A fresh `session`: 128 random bits, as the protocol requires, in
/// base64url.
pub fn new_session_id() -> String {
    let mut bytes = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

fn decode(text: &str) -> Result<String, String> {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let byte = text
                .get(i + 1..i + 3)
                .and_then(|hex| u8::from_str_radix(hex, 16).ok())
                .ok_or("bad percent-encoding")?;
            out.push(byte);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| "a value is not UTF-8".into())
}

fn encode(text: &str) -> String {
    text.bytes()
        .map(|byte| match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                (byte as char).to_string()
            }
            _ => format!("%{byte:02X}"),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const ID: &str = "5f1c9d0a27e4b6c38d2f71a09e4b5c6d8a3f2e1b0c9d8e7f6a5b4c3d2e1f0a9b";

    #[test]
    fn parses_and_prints() {
        let uri = CopUri::parse(&format!(
            "COP://{}?_relay=http%3A%2F%2Fr.example#table=12&name=Luigi%27s%20Pizza",
            ID.to_uppercase()
        ))
        .unwrap();
        assert_eq!(uri.endpoint, ID);
        assert_eq!(uri.relay.as_deref(), Some("http://r.example"));
        assert_eq!(uri.params["name"], "Luigi's Pizza");
        assert_eq!(CopUri::parse(&uri.to_string()).unwrap(), uri);
    }

    #[test]
    fn rejects_invalid() {
        assert!(CopUri::parse("cop://abc").is_err());
        assert!(CopUri::parse(&format!("cop://{ID}#a")).is_err());
        assert!(CopUri::parse(&format!("cop://{ID}#a=1&a=2")).is_err());
        assert!(CopUri::parse(&format!("cop://{ID}#=1")).is_err());
        assert!(CopUri::parse(&format!("http://{ID}")).is_err());
    }

    #[test]
    fn finds_the_uri_in_bitcoin_uris() {
        let link = format!(
            "bitcoin:bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq?amount=0.0001&cassis=cop%3A%2F%2F{ID}%23table%3D12%26name%3DLuigi%2527s%2520Pizza"
        );
        let uri = CopUri::from_bitcoin(&link).unwrap();
        assert_eq!(uri.params["table"], "12");
        assert_eq!(uri.params["name"], "Luigi's Pizza");
        let twice = format!("{link}&CASSIS=cop%3A%2F%2F{ID}");
        assert!(CopUri::from_bitcoin(&twice).is_none());
        assert!(CopUri::from_bitcoin("bitcoin:bc1q?amount=1").is_none());
    }

    #[test]
    fn sessions_are_long_and_distinct() {
        let (a, b) = (new_session_id(), new_session_id());
        assert_eq!(a.len(), 22);
        assert_ne!(a, b);
    }
}
