//! The public web page of a daemon payees are given by address: what it
//! is, and that address in a `<link>` for wallets (`SPEC.md`, 5.2.1).
//! Apart from the admin interface, which stays on loopback.

use axum::Router;
use axum::extract::State;
use axum::http::header::ACCESS_CONTROL_ALLOW_ORIGIN;
use axum::response::{Html, IntoResponse};
use axum::routing::get;
use cassis_cop::CopUri;
use cassis_core::NetworkId;
use futures::future::BoxFuture;
use serde::Deserialize;
use std::net::SocketAddr;
use std::sync::Arc;
use tracing::warn;

/// The `[web]` section of a daemon's config.
#[derive(Clone, Default, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WebSection {
    /// Where to serve the page over HTTP; empty turns it off.
    pub listen: Option<String>,
}

impl WebSection {
    pub fn listen_addr(&self, default: &str) -> Result<Option<SocketAddr>, String> {
        match self.listen.as_deref().unwrap_or(default) {
            "" => Ok(None),
            listen => listen
                .parse()
                .map(Some)
                .map_err(|e| format!("web.listen {listen}: {e}")),
        }
    }
}

pub struct Page {
    pub title: &'static str,
    /// `cassis-gateway` or `cassis-preimage-server`: the `rel` of the
    /// link and the scheme of the address.
    pub role: &'static str,
    pub about: &'static str,
    pub key: String,
    pub relay: Option<String>,
    pub networks: Vec<NetworkId>,
}

type Pages = Arc<dyn Fn() -> BoxFuture<'static, Page> + Send + Sync>;

/// Serve the page `pages` makes on each visit, until the process ends.
pub async fn serve(
    addr: SocketAddr,
    pages: impl Fn() -> BoxFuture<'static, Page> + Send + Sync + 'static,
) {
    let listener = match tokio::net::TcpListener::bind(addr).await {
        Ok(listener) => listener,
        Err(error) => return warn!("web page: listen on {addr}: {error}"),
    };
    eprintln!("web page on http://{addr}");
    let pages: Pages = Arc::new(pages);
    let app = Router::new().route("/", get(show)).with_state(pages);
    tokio::spawn(async move {
        if let Err(error) = axum::serve(listener, app).await {
            warn!("web page stopped: {error}");
        }
    });
}

/// Wallets that run in a browser read the page from another origin.
async fn show(State(pages): State<Pages>) -> impl IntoResponse {
    let page = pages().await;
    ([(ACCESS_CONTROL_ALLOW_ORIGIN, "*")], Html(page.html()))
}

fn escape(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

const STYLE: &str = "\
:root{color-scheme:light dark}\
body{max-width:44rem;margin:0 auto;padding:2rem 1rem;font:16px/1.6 system-ui,sans-serif}\
code{overflow-wrap:anywhere;font-size:.9em}\
dt{font-weight:600;margin-top:1rem}dd{margin:0}";

impl Page {
    fn address(&self) -> String {
        let uri = CopUri {
            endpoint: self.key.clone(),
            relay: self.relay.clone(),
            params: Default::default(),
        };
        uri.to_string().replacen("cop", self.role, 1)
    }

    fn html(&self) -> String {
        let networks: Vec<String> = self
            .networks
            .iter()
            .map(|network| format!("<code>{}</code>", escape(&network.0)))
            .collect();
        format!(
            "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">\
             <meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\
             <title>{title}</title><link rel=\"{role}\" href=\"{address}\">\
             <style>{STYLE}</style></head><body><h1>{title}</h1><p>{about}</p>\
             <p>To use it, type this page's address in your wallet.</p>\
             <dl><dt>Address</dt><dd><code>{address}</code></dd>\
             <dt>Networks</dt><dd>{networks}</dd></dl></body></html>",
            title = escape(self.title),
            role = self.role,
            address = escape(&self.address()),
            about = escape(self.about),
            networks = if networks.is_empty() {
                "None open at the moment.".into()
            } else {
                networks.join(", ")
            },
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn publishes_its_address_in_the_head() {
        let key = "ab".repeat(32);
        let html = Page {
            title: "Cassis gateway",
            role: "cassis-gateway",
            about: "",
            key: key.clone(),
            relay: Some("https://r.example/?a=1&b=\"2\"".into()),
            networks: vec![NetworkId("cashu::<b>".into())],
        }
        .html();
        let head = html.split("</head>").next().unwrap();
        assert!(head.contains(&format!(
            "<link rel=\"cassis-gateway\" href=\"cassis-gateway://{key}?_relay=https%3A%2F%2Fr.example%2F%3Fa%3D1%26b%3D%222%22\">"
        )));
        assert!(html.contains("cashu::&lt;b&gt;"));
    }

    #[test]
    fn listens_where_told() {
        let at = |listen: Option<&str>| {
            WebSection {
                listen: listen.map(Into::into),
            }
            .listen_addr("127.0.0.1:8081")
        };
        assert_eq!(at(None).unwrap().unwrap().port(), 8081);
        assert_eq!(at(Some("")).unwrap(), None);
        assert!(at(Some("0.0.0.0:80")).unwrap().is_some());
        assert!(at(Some("nowhere")).is_err());
    }
}
