//! `cassis-wallet request-invoice`: an invoice from a payee's portal at
//! its gateway, without showing the page.

use cassis_cop::{CopUri, OrderFlow, OrderView, Page, PaymentOffer, Value};
use cassis_core::Invoice;
use cassis_core::keys::NodeKeys;
use cassis_core::transport::Transport;
use iroh_base::PublicKey;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::mpsc;

const TIMEOUT: Duration = Duration::from_secs(60);

struct View(mpsc::UnboundedSender<Result<Value, String>>);

impl OrderView for View {
    fn on_page(&self, _: Page) {}

    fn on_payment_request(&self, invoice: Value) {
        let _ = self.0.send(Ok(invoice));
    }

    fn on_payment_offer(&self, _: PaymentOffer) {}

    fn on_closed(&self, reason: Option<String>) {
        let reason = reason.unwrap_or_else(|| "it closed".into());
        let _ = self.0.send(Err(reason));
    }
}

pub async fn invoice(
    keys: &NodeKeys,
    portal: &str,
    amount_msat: u64,
    description: Option<String>,
) -> Result<Invoice, String> {
    let mut uri = CopUri::parse_any(portal)?;
    let payee = uri.payee().ok_or("the portal names no payee")?;
    let gateway: PublicKey = uri
        .endpoint
        .parse()
        .map_err(|e| format!("the portal's gateway: {e}"))?;
    uri.params
        .insert("amount_msat".into(), amount_msat.to_string());
    if let Some(description) = description {
        uri.params.insert("description".into(), description);
    }
    let transport = Transport::bind_client(keys.peer_endpoint_secret(&gateway)).await?;
    let answer = ask(&transport, uri).await;
    transport.close().await;
    let invoice: Invoice =
        serde_json::from_value(answer?).map_err(|e| format!("invalid invoice: {e}"))?;
    invoice.verify()?;
    if *invoice.receiver.payee() != payee || invoice.body.amount_msat != amount_msat {
        return Err("the portal's invoice is not the one asked for".into());
    }
    Ok(invoice)
}

async fn ask(transport: &Transport, uri: CopUri) -> Result<Value, String> {
    let (sender, mut answers) = mpsc::unbounded_channel();
    let _flow = OrderFlow::open(transport.endpoint(), uri, None, Arc::new(View(sender))).await?;
    tokio::time::timeout(TIMEOUT, answers.recv())
        .await
        .map_err(|_| "the portal sent no invoice in time".to_string())?
        .unwrap_or_else(|| Err("it closed".into()))
        .map_err(|reason| format!("the portal sent no invoice: {reason}"))
}
