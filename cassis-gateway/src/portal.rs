//! The default portal of every payee with a standing authorization
//! (`SPEC.md`, 5.5.4): the payer names an amount, unless the link does,
//! and gets an invoice.

use crate::{Gateway, InvoiceFor, lock};
use async_trait::async_trait;
use cassis_cop::vtree::{Node, button, card, column, image, input, notice, text};
use cassis_cop::{Action, Hello, Metadata, PortalFlow, PortalHandler, SESSION_NOT_FOUND, Value};
use cassis_core::protocol::Invoice;
use cassis_core::receive::PayeeProfile;
use cassis_core::unix_now;
use hypereffect::Handler;
use iroh_base::PublicKey;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

const PAID_CHECK_INTERVAL: Duration = Duration::from_secs(1);
const MAX_DESCRIPTION_CHARS: usize = 640;

pub(crate) struct Portal {
    gateway: Gateway,
    flows: Arc<Mutex<HashMap<String, State>>>,
}

#[derive(Clone)]
struct State {
    payee: PublicKey,
    profile: PayeeProfile,
    description: Option<String>,
    /// The least and the most the payee takes, in msat.
    range: (u64, u64),
    invoice: Option<Invoice>,
    paid: bool,
    error: Option<String>,
}

impl Portal {
    pub fn new(gateway: Gateway) -> Self {
        Self {
            gateway,
            flows: Default::default(),
        }
    }

    fn open(&self, hello: &Hello) -> Result<(State, Option<u64>), String> {
        let payee: PublicKey = hello
            .params
            .get("payee")
            .ok_or("the link names no payee")?
            .parse()
            .map_err(|_| "the link's payee is not a key")?;
        if hello.params.contains_key("amount_fiat") {
            return Err("this gateway does not convert fiat amounts".into());
        }
        let amount_msat = hello
            .params
            .get("amount_msat")
            .map(|amount| amount.parse())
            .transpose()
            .map_err(|_| "the link's amount is not a number")?;
        let range = self
            .gateway
            .authorizations_of(&payee)?
            .iter()
            .map(|(a, _)| (a.min_amount_msat, a.max_amount_msat))
            .reduce(|(min, max), (low, high)| (min.min(low), max.max(high)))
            .ok_or("this gateway takes no payments for this payee")?;
        let state = State {
            payee,
            profile: self.gateway.profile_of(&payee)?.unwrap_or_default(),
            description: hello
                .params
                .get("description")
                .map(|text| text.chars().take(MAX_DESCRIPTION_CHARS).collect()),
            range,
            invoice: None,
            paid: false,
            error: None,
        };
        Ok((state, amount_msat))
    }

    /// Issue an invoice, send it, and show when it is paid.
    async fn issue(&self, flow: &PortalFlow, amount_msat: u64) -> Result<(), String> {
        let (payee, description) = {
            let flows = lock(&self.flows);
            let state = flows.get(flow.session()).ok_or(SESSION_NOT_FOUND)?;
            if state.invoice.is_some() {
                return Ok(());
            }
            (state.payee, state.description.clone())
        };
        let invoice = self
            .gateway
            .invoice_for(InvoiceFor {
                payee,
                amount_msat,
                description,
            })
            .await?;
        flow.request_payment(serde_json::to_value(&invoice).map_err(|e| e.to_string())?);
        let (hash, expires_at) = (invoice.body.payment_hash, invoice.body.expires_at);
        self.update(flow, |state| {
            state.invoice = Some(invoice);
            state.error = None;
        });
        let (gateway, flows, flow) = (self.gateway.clone(), self.flows.clone(), flow.clone());
        self.gateway.spawn(async move {
            while flow.is_open() && unix_now() < expires_at {
                if gateway.is_paid(&hash) {
                    return update(&flows, &flow, |state| state.paid = true);
                }
                tokio::time::sleep(PAID_CHECK_INTERVAL).await;
            }
        });
        Ok(())
    }

    fn update(&self, flow: &PortalFlow, change: impl FnOnce(&mut State)) {
        update(&self.flows, flow, change);
    }
}

fn update(
    flows: &Mutex<HashMap<String, State>>,
    flow: &PortalFlow,
    change: impl FnOnce(&mut State),
) {
    let mut flows = lock(flows);
    if let Some(state) = flows.get_mut(flow.session()) {
        change(state);
        flow.render(vec![state.view()]);
    }
}

#[async_trait]
impl PortalHandler for Portal {
    async fn on_open(&self, flow: PortalFlow, hello: Hello) {
        if hello.force_resume {
            return flow.close(Some(SESSION_NOT_FOUND.into()));
        }
        let (state, amount_msat) = match self.open(&hello) {
            Ok(opened) => opened,
            Err(error) => {
                flow.render(vec![
                    notice("error").variant("failure").text(error.as_str()),
                ]);
                return flow.close(Some(error));
            }
        };
        let mut metadata = Metadata::new().name(state.name());
        if let Some(message) = &state.profile.message {
            metadata = metadata.description(message.as_str());
        }
        if let Some(image) = &state.profile.image {
            metadata = metadata.icon(image.as_str());
        }
        flow.set_metadata(metadata, false);
        lock(&self.flows).insert(flow.session().into(), state);
        let Some(amount_msat) = amount_msat else {
            return self.update(&flow, |_| {});
        };
        if let Err(error) = self.issue(&flow, amount_msat).await {
            self.update(&flow, |state| state.error = Some(error.clone()));
            flow.close(Some(error));
        }
    }

    async fn on_action(&self, flow: &PortalFlow, action: Action) {
        if action.name != "pay" {
            return;
        }
        let amount_msat = action
            .signal("amount")
            .and_then(Value::as_str)
            .and_then(|amount| amount.trim().parse::<u64>().ok())
            .and_then(|sat| sat.checked_mul(1000));
        let issued = match amount_msat {
            Some(amount_msat) => self.issue(flow, amount_msat).await,
            None => Err("Enter an amount in sats.".into()),
        };
        if let Err(error) = issued {
            self.update(flow, |state| state.error = Some(error));
        }
    }

    async fn on_invoice(&self, _: &PortalFlow, _: Value) {}

    async fn on_closed(&self, flow: &PortalFlow) {
        lock(&self.flows).remove(flow.session());
    }
}

impl State {
    fn name(&self) -> String {
        self.profile
            .name
            .clone()
            .unwrap_or_else(|| format!("Payee {}", &self.payee.to_string()[..8]))
    }

    fn view(&self) -> Node {
        let picture = self
            .profile
            .image
            .as_ref()
            .map(|src| image("image").src(src.as_str()).alt(self.name()));
        let message = self
            .profile
            .message
            .as_ref()
            .map(|message| text("message").text(message.as_str()));
        let error = self
            .error
            .as_ref()
            .map(|error| notice("error").variant("failure").text(error.as_str()));
        let body = match &self.invoice {
            Some(invoice) => card("invoice")
                .title(format!("{} sat", sats(invoice.body.amount_msat)))
                .child(text("status").text(if self.paid {
                    "Paid"
                } else {
                    "Waiting for payment"
                })),
            None => card("form")
                .child(input("amount").label("Amount in sats").bind("amount"))
                .child(text("range").variant("caption").text(format!(
                    "Between {} and {} sat.",
                    sats(self.range.0),
                    sats(self.range.1)
                )))
                .child(
                    button("pay")
                        .variant("primary")
                        .label("Pay")
                        .on_press(Handler::action("pay")),
                ),
        };
        column("page")
            .children(picture)
            .child(text("name").variant("h1").text(self.name()))
            .children(message)
            .children(error)
            .child(body)
    }
}

fn sats(msat: u64) -> String {
    let text = format!("{}.{:03}", msat / 1000, msat % 1000);
    text.trim_end_matches('0').trim_end_matches('.').into()
}
