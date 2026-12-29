//! Where gateways and preimage servers are, as users type it: a key, the
//! URI of its role, or a web page that publishes one (`SPEC.md`, 5.2.1).

use crate::CopUri;
use cassis_core::rt::{sendable, timeout};
use cassis_core::transport::PeerAddr;
use std::fmt;
use std::time::Duration;

pub const GATEWAY: &str = "cassis-gateway";
pub const PREIMAGE_SERVER: &str = "cassis-preimage-server";

const FETCH_TIMEOUT: Duration = Duration::from_secs(12);
/// The link is in the head: what is past this does not matter.
const MAX_PAGE_BYTES: usize = 256 * 1024;
#[cfg(not(target_arch = "wasm32"))]
const MAX_REDIRECTS: usize = 3;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ResolveError {
    /// No address, or a page that has none.
    Invalid(String),
    /// The page could not be read: retrying may help.
    Fetch(String),
}

impl fmt::Display for ResolveError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Invalid(reason) | Self::Fetch(reason) => f.write_str(reason),
        }
    }
}

impl std::error::Error for ResolveError {}

#[derive(Debug, PartialEq)]
enum Address {
    Known(PeerAddr),
    Page(String),
}

/// The URI of the server at `peer`, whose `role` is also its scheme.
pub fn role_uri(role: &str, peer: &PeerAddr) -> Result<String, String> {
    let mut uri = CopUri::new(&peer.id.to_string())?;
    uri.relay = peer.relay.clone();
    Ok(uri.to_string().replacen("cop", role, 1))
}

fn parse_uri(uri: &str, role: &str) -> Result<PeerAddr, String> {
    let rest = match uri.split_once("://") {
        Some((scheme, rest)) if scheme.eq_ignore_ascii_case(role) => rest,
        _ => return Err(format!("{uri} is not a {role}:// address")),
    };
    let uri = CopUri::parse(&format!("cop://{rest}"))?;
    let id = uri.endpoint.parse();
    Ok(PeerAddr {
        id: id.map_err(|e| format!("{} is not a key: {e}", uri.endpoint))?,
        relay: uri.relay,
    })
}

fn parse_address(typed: &str, role: &str) -> Result<Address, String> {
    let typed = typed.trim();
    if let Ok(id) = typed.parse() {
        return Ok(Address::Known(PeerAddr { id, relay: None }));
    }
    let rest = match typed.split_once("://") {
        Some((scheme, rest)) if ["https", "http"].contains(&&*scheme.to_ascii_lowercase()) => rest,
        Some(_) => return parse_uri(typed, role).map(Address::Known),
        None => typed,
    };
    let host = rest.split(['/', '?', '#']).next().unwrap_or_default();
    let plain = |c: char| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':');
    if !host.contains('.') || !host.chars().all(plain) {
        return Err(format!("{typed} is not a web address or a key"));
    }
    Ok(Address::Page(format!("https://{rest}")))
}

/// The server of `role` that `typed` names, fetching its page if needed.
pub async fn resolve(typed: &str, role: &str) -> Result<PeerAddr, ResolveError> {
    let url = match parse_address(typed, role).map_err(ResolveError::Invalid)? {
        Address::Known(address) => return Ok(address),
        Address::Page(url) => url,
    };
    let page = match timeout(FETCH_TIMEOUT, sendable(fetch(&url))).await {
        Ok(page) => page,
        Err(_) => Err("no answer".into()),
    };
    let page = page.map_err(|e| ResolveError::Fetch(format!("could not open {url}: {e}")))?;
    find_link(&page, role).ok_or_else(|| ResolveError::Invalid(format!("{url} has no {role} link")))
}

#[cfg(not(target_arch = "wasm32"))]
fn client() -> reqwest::Result<reqwest::Client> {
    let redirects = reqwest::redirect::Policy::custom(|attempt| {
        if attempt.previous().len() > MAX_REDIRECTS || attempt.url().scheme() != "https" {
            attempt.stop()
        } else {
            attempt.follow()
        }
    });
    reqwest::Client::builder()
        .redirect(redirects)
        .https_only(true)
        .build()
}

/// Browsers follow the redirects, and refuse plain HTTP, themselves.
#[cfg(target_arch = "wasm32")]
fn client() -> reqwest::Result<reqwest::Client> {
    reqwest::Client::builder().build()
}

async fn fetch(url: &str) -> Result<String, String> {
    let client = client().map_err(|e| e.to_string())?;
    let response = client.get(url).send().await.map_err(|e| e.to_string())?;
    if !response.status().is_success() {
        return Err(format!("status {}", response.status()));
    }
    let page = read(response).await.map_err(|e| e.to_string())?;
    Ok(String::from_utf8_lossy(&page).into_owned())
}

#[cfg(not(target_arch = "wasm32"))]
async fn read(mut response: reqwest::Response) -> reqwest::Result<Vec<u8>> {
    let mut page = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        page.extend_from_slice(&chunk);
        if page.len() >= MAX_PAGE_BYTES {
            page.truncate(MAX_PAGE_BYTES);
            break;
        }
    }
    Ok(page)
}

#[cfg(target_arch = "wasm32")]
async fn read(response: reqwest::Response) -> reqwest::Result<Vec<u8>> {
    let mut page = response.bytes().await?.to_vec();
    page.truncate(MAX_PAGE_BYTES);
    Ok(page)
}

/// The address in the first valid `<link rel="role">` of the `<head>`.
fn find_link(html: &str, role: &str) -> Option<PeerAddr> {
    let lower = html.to_ascii_lowercase();
    let start = lower.find("<head")?;
    let end = lower[start..]
        .find("</head")
        .map_or(html.len(), |i| start + i);
    lower[start..end]
        .match_indices("<link")
        .find_map(|(i, tag)| {
            let tag = &html[start + i + tag.len()..end];
            if !tag.starts_with(|c: char| c.is_ascii_whitespace() || c == '/') {
                return None;
            }
            let attributes = attributes(tag);
            let value = |name| attributes.iter().find(|(k, _)| k == name).map(|(_, v)| *v);
            value("rel")?
                .split_ascii_whitespace()
                .find(|rel| rel.eq_ignore_ascii_case(role))?;
            parse_uri(value("href")?.trim(), role).ok()
        })
}

/// The attributes of the tag `rest` starts in, up to its `>`, their names in lower case.
fn attributes(mut rest: &str) -> Vec<(String, &str)> {
    let blank = |c: char| c.is_ascii_whitespace() || c == '/';
    let mut found = Vec::new();
    loop {
        rest = rest.trim_start_matches(blank);
        if rest.is_empty() || rest.starts_with('>') {
            return found;
        }
        let ends = |c: char| blank(c) || matches!(c, '=' | '>');
        // A stray `=` starts a name, so that each turn takes something.
        let first = rest.chars().next().map_or(0, char::len_utf8);
        let name_end = rest[first..].find(ends).map_or(rest.len(), |i| first + i);
        let name = rest[..name_end].to_ascii_lowercase();
        rest = rest[name_end..].trim_start();
        let mut value = "";
        if let Some(after) = rest.strip_prefix('=') {
            let after = after.trim_start();
            let quote = after.chars().next().filter(|c| matches!(c, '"' | '\''));
            let (from, length) = match quote {
                Some(quote) => (1, after[1..].find(quote)),
                None => (0, after.find(|c: char| c.is_ascii_whitespace() || c == '>')),
            };
            let to = length.map_or(after.len(), |length| from + length);
            value = &after[from..to];
            rest = &after[(to + from).min(after.len())..];
        }
        found.push((name, value));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &str = "3b6a27bcceb6a42d62a3a8d02a6f0d73653215771de243a63ac048a18b59da29";
    const OTHER: &str = "8a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5c";

    fn peer(key: &str) -> PeerAddr {
        PeerAddr {
            id: key.parse().unwrap(),
            relay: None,
        }
    }

    #[test]
    fn reads_keys_uris_and_web_addresses() {
        assert_eq!(parse_address(KEY, GATEWAY), Ok(Address::Known(peer(KEY))));
        let relayed = PeerAddr {
            relay: Some("https://r.example".into()),
            ..peer(KEY)
        };
        let uri = role_uri(GATEWAY, &relayed).unwrap();
        assert_eq!(
            uri,
            format!("cassis-gateway://{KEY}?_relay=https%3A%2F%2Fr.example")
        );
        assert_eq!(parse_address(&uri, GATEWAY), Ok(Address::Known(relayed)));
        assert!(parse_address(&uri, PREIMAGE_SERVER).is_err());
        for (typed, url) in [
            ("gateway.example", "https://gateway.example"),
            (" http://gateway.example/a ", "https://gateway.example/a"),
        ] {
            assert_eq!(parse_address(typed, GATEWAY), Ok(Address::Page(url.into())));
        }
        let cop = format!("cop://{KEY}");
        for typed in ["", "gateway", "ftp://a.example", "u@a.example", &cop] {
            assert!(parse_address(typed, GATEWAY).is_err(), "{typed}");
        }
    }

    #[test]
    fn finds_the_link_of_a_role() {
        let page = format!(
            r#"<!doctype html><HTML><Head lang=en><link rel="stylesheet" href="a.css">
            <linkx rel="cassis-gateway" href="cassis-gateway://{OTHER}">
            <link rel="cassis-gateway" href="cop://{OTHER}">
            <link rel=cassis-preimage-server href=cassis-preimage-server://{OTHER}>
            <LINK href='cassis-gateway://{KEY}?_relay=https%3A%2F%2Fr.example' async REL = "alternate Cassis-Gateway"/>
            </head><body><link rel="cassis-order" href="cop://{KEY}"></body></html>"#
        );
        let gateway = find_link(&page, GATEWAY).unwrap();
        assert_eq!(gateway.id, peer(KEY).id);
        assert_eq!(gateway.relay.as_deref(), Some("https://r.example"));
        assert_eq!(find_link(&page, PREIMAGE_SERVER), Some(peer(OTHER)));
        let body =
            format!(r#"<head></head><link rel="cassis-gateway" href="cassis-gateway://{KEY}">"#);
        for page in [
            "",
            "<head>",
            "<head><link",
            "<head><link rel=\"",
            "<head><link = ==>",
            &body,
        ] {
            assert_eq!(find_link(page, GATEWAY), None, "{page}");
        }
    }
}
