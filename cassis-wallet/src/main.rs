//! `cassis-wallet`: a Cassis wallet, living in a home directory (see
//! [`home`]). It pays and receives Cassis invoices on its networks and
//! manages each network's funds under a subcommand of its own. Each
//! network is compiled in by the cargo feature of the same name.
//! Routing is `cassis-routerd`'s job.
//!
//! The wallet is stateless between commands: nothing runs in the
//! background. Every command that opens a network first runs its routine
//! checks (see [`home::routine_checks`]); `sync` does only that, and
//! settles the HTLCs this wallet funded.

#[cfg(not(any(
    feature = "arkade",
    feature = "bark-lightning",
    feature = "bitcoin",
    feature = "cashu",
    feature = "fedimint",
    feature = "licash",
    feature = "lightning",
    feature = "liquid",
    feature = "rootstock",
    feature = "citrea",
    feature = "solana-wbtc",
    feature = "spark-lightning",
    feature = "starknet-wbtc"
)))]
compile_error!("cassis-wallet needs at least one network feature, e.g. `--features cashu`");

mod order_demo;
mod wallets;

use cassis_core::offline::{
    DEFAULT_MIN_FINAL_TIMEOUT_SECS, PayeeGatewayReceiveAuthorization, PreimageGroup,
    endpoint_public_key,
};
use cassis_core::receive::{GatewayInvoiceFor, GatewayRequest, GatewayResponse, GatewayService};
use cassis_core::routing::{self, DEFAULT_NOSTR_RELAYS, TEST_NOSTR_RELAYS};
use cassis_core::transport::{PeerAddr, Transport};
use cassis_core::{Bytes32, Invoice, NetworkId, unix_now};
use cassis_node::db::{Direction, FullDelegationId, InvoiceHash, InvoiceState};
use cassis_node::node::{
    ConfigLink, DEFAULT_MAX_ROUTES, FixedProviders, OfflineEndpoints, authorize_gateway,
    create_gateway_invoice, redeem_offline_payments, revoke_delegation,
};
use cassis_node::{DEFAULT_SETTLE_INTERVAL, Node, NodeConfig};
use cassis_wallet::Home;
use clap::{Parser, Subcommand};
use iroh_base::PublicKey;
use std::path::PathBuf;
use std::time::Duration;
use tracing::{Span, info_span};

#[derive(Parser)]
#[command(name = "cassis-wallet", about = "Cassis wallet: pay and receive")]
struct Cli {
    /// Node directory. Defaults to `$CASSIS_HOME`, else `~/.cassis`.
    #[arg(long, global = true, value_name = "DIR")]
    home: Option<PathBuf>,
    /// Nostr relay to announce and discover routes on, instead of the
    /// defaults (nostr.wine). Repeatable, or comma-separated in
    /// `$CASSIS_NOSTR_RELAYS`.
    #[arg(
        long = "nostr-relay",
        global = true,
        value_name = "URL",
        env = "CASSIS_NOSTR_RELAYS",
        value_delimiter = ','
    )]
    nostr_relays: Vec<String>,
    /// Use the relays for test money (nos.lol, relay.primal.net,
    /// relay.damus.io) instead of the defaults.
    #[arg(
        long,
        global = true,
        env = "CASSIS_TEST_RELAYS",
        conflicts_with = "nostr_relays"
    )]
    test_relays: bool,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Print the seed phrase the node's identity derives from.
    Seed,
    /// Print the node identity and its networks.
    Info,
    /// Add networks this wallet holds funds on, e.g. `cashu::mint.host`,
    /// `liquid`, `arkade::mutinynet`, `lightning`, each with a fresh
    /// mnemonic written to its config.
    Enable {
        #[arg(required = true)]
        networks: Vec<String>,
        /// LND REST URL, when enabling `lightning`.
        #[arg(long)]
        lnd_rest_url: Option<String>,
        #[arg(long)]
        lnd_tls_cert: Option<PathBuf>,
        #[arg(long)]
        lnd_macaroon: Option<PathBuf>,
        /// Go through a bark-lightning wallet at an Ark server instead of
        /// LND, when enabling `lightning`: Second's server for mainnet and
        /// signet, unless `--bark-lightning-server` names another.
        #[arg(long)]
        bark_lightning: bool,
        /// Ark server URL, with `--bark-lightning`.
        #[arg(long, value_name = "URL", requires = "bark_lightning")]
        bark_lightning_server: Option<String>,
        /// Esplora API of the Ark server's chain, with `--bark-lightning`.
        #[arg(long, value_name = "URL", requires = "bark_lightning")]
        bark_lightning_esplora: Option<String>,
        /// Go through a spark-lightning wallet (Breez's SDK) instead of
        /// LND, when enabling `lightning` or `lightning::regtest`.
        #[arg(long, conflicts_with = "bark_lightning")]
        spark_lightning: bool,
        /// Breez API key, with `--spark-lightning`; mainnet requires one.
        #[arg(long, value_name = "KEY", requires = "spark_lightning")]
        spark_lightning_api_key: Option<String>,
        /// Chain API of `arkade` and `bitcoin` networks, instead of the
        /// public one.
        #[arg(long, value_name = "URL")]
        esplora_url: Option<String>,
    },
    /// Stop using networks, keeping them and their mnemonics in this
    /// wallet's config (`disabled = true`) until enabled again.
    Disable {
        #[arg(required = true)]
        networks: Vec<String>,
    },
    /// Remove networks, and their mnemonics, from this wallet's config.
    Remove {
        #[arg(required = true)]
        networks: Vec<String>,
    },
    /// Run the routine checks of every enabled network and settle the
    /// HTLCs of this wallet's payments (refunding expired ones), and
    /// nothing else.
    Sync,
    /// Create an invoice to receive a payment, and serve the node until
    /// it is paid or expires; with `--gateway`, return at once and claim
    /// with `redeem` later.
    #[command(visible_alias = "invoice")]
    Receive {
        #[arg(long)]
        amount_msat: u64,
        /// Networks it can be paid on (with `--gateway`: the gateway pays
        /// this node on); all of the node's by default.
        #[arg(long = "network")]
        networks: Vec<String>,
        #[arg(long)]
        description: Option<String>,
        #[arg(long, default_value_t = 3600)]
        expires_in: u64,
        #[command(flatten)]
        offline: OfflineArgs,
        /// With `--gateway`: how long the gateway's HTLC to this node
        /// must stay unrefundable after the preimage is released, i.e.
        /// how long this node may stay offline before `redeem`.
        #[arg(long, value_name = "SECS", default_value_t = DEFAULT_MIN_FINAL_TIMEOUT_SECS)]
        min_final_timeout: u64,
    },
    /// Let a gateway issue invoices in this node's name while it is
    /// offline, for hashes a preimage server group issues; claim with
    /// `redeem`.
    Authorize {
        #[command(flatten)]
        offline: OfflineArgs,
        /// Where to configure the gateway further: an http(s) URL with
        /// its own token, or a cop: or hyperb: link. Kept with the
        /// delegation.
        #[arg(long, value_name = "URL")]
        gateway_link: Option<String>,
        /// Where to configure the preimage servers further, likewise.
        #[arg(long, value_name = "URL")]
        preimage_servers_link: Option<String>,
        /// Networks the gateway pays this node on; all of the node's by
        /// default.
        #[arg(long = "network")]
        networks: Vec<String>,
        /// How long the gateway may issue invoices, from now.
        #[arg(long, value_name = "SECS", default_value_t = 30 * 24 * 3600)]
        valid_for: u64,
        #[arg(long, default_value_t = 1000)]
        min_amount_msat: u64,
        #[arg(long)]
        max_amount_msat: u64,
        /// If given, every invoice the gateway issues must say this.
        #[arg(long)]
        description: Option<String>,
        /// How long the gateway's HTLC to this node must stay
        /// unrefundable after the preimage is released.
        #[arg(long, value_name = "SECS", default_value_t = DEFAULT_MIN_FINAL_TIMEOUT_SECS)]
        min_final_timeout: u64,
    },
    /// Ask a gateway for an invoice paying an offline payee that
    /// authorized it (see `authorize`).
    RequestInvoice {
        /// Iroh id of the gateway.
        #[arg(long, value_name = "ID")]
        gateway: PublicKey,
        #[arg(long, value_name = "URL")]
        gateway_relay: Option<String>,
        /// The payee's key, its iroh id (see `info`).
        #[arg(long, value_name = "KEY")]
        payee: PublicKey,
        #[arg(long)]
        amount_msat: u64,
        #[arg(long)]
        description: Option<String>,
        /// The gateway's default when absent.
        #[arg(long)]
        expires_in: Option<u64>,
    },
    /// Fetch the HTLCs gateways funded to this node from the preimage
    /// server groups that logged them, and claim them before they
    /// expire.
    Redeem {
        /// Only the group of this preimage server; by default every one
        /// this node receives through.
        #[arg(long = "preimage-server", visible_alias = "ps", value_name = "ID")]
        preimage_server: Option<PublicKey>,
        #[arg(
            long = "preimage-server-relay",
            visible_alias = "ps-relay",
            value_name = "URL",
            requires = "preimage_server"
        )]
        preimage_server_relay: Option<String>,
        /// Only payments logged since this unix time.
        #[arg(long, default_value_t = 0)]
        since: u64,
    },
    /// Stop a gateway from issuing invoices under a standing
    /// authorization (see `invoices`): revoked at its preimage servers
    /// and at the gateway. Payments made before are still redeemed.
    Revoke {
        /// The authorization's id, as `invoices` lists it.
        #[arg(long, value_name = "HEX")]
        authorization: Bytes32,
    },
    /// Pay an invoice (JSON) from one of this node's networks.
    Pay {
        #[arg(long)]
        invoice: String,
        #[arg(long)]
        from: String,
        /// Routes to try when hops refuse at PREPARE, before giving up.
        #[arg(long, default_value_t = DEFAULT_MAX_ROUTES)]
        max_routes: usize,
    },
    /// Show the best announced route between two networks, counting
    /// fees and expected wait.
    Route {
        #[arg(long)]
        from: String,
        #[arg(long)]
        to: String,
        #[arg(long)]
        amount_msat: u64,
    },
    /// Serve a demo Cassis Order Protocol flow (a coffee counter) with
    /// this node as the payee, printing its `cop:` URI.
    OrderDemo {
        #[arg(long, default_value = "Cassis Coffee")]
        name: String,
    },
    /// List the invoices this node issued.
    Invoices,
    /// List the money that moved in and out of this wallet, and the
    /// payments still in flight.
    Payments,
    #[command(flatten)]
    Wallet(wallets::Command),
}

/// The gateway and preimage server group to receive offline through.
#[derive(clap::Args)]
struct OfflineArgs {
    /// Iroh id of a gateway to be paid in this node's place, so this
    /// node can stay offline. It pays this node on with an HTLC once
    /// paid.
    #[arg(long, value_name = "ID", requires = "preimage_servers")]
    gateway: Option<PublicKey>,
    #[arg(long, value_name = "URL", requires = "gateway")]
    gateway_relay: Option<String>,
    /// Iroh id of a preimage server of the group that picks the payment
    /// hash and releases the preimage to the gateway once it paid this
    /// node. Repeat it for every server of a group of several.
    #[arg(
        long = "preimage-server",
        visible_alias = "ps",
        value_name = "ID",
        requires = "gateway"
    )]
    preimage_servers: Vec<PublicKey>,
    /// The relay of each `--preimage-server`, in the same order.
    #[arg(
        long = "preimage-server-relay",
        visible_alias = "ps-relay",
        value_name = "URL",
        requires = "preimage_servers"
    )]
    preimage_server_relays: Vec<String>,
    /// How many servers of the group must attest each payment hash.
    #[arg(long, value_name = "N", default_value_t = 1)]
    preimage_threshold: u8,
}

impl OfflineArgs {
    fn endpoints(self) -> Result<Option<OfflineEndpoints>, String> {
        let Some(gateway) = self.gateway else {
            return Ok(None);
        };
        if self.preimage_server_relays.len() > self.preimage_servers.len() {
            return Err("more --preimage-server-relay than --preimage-server".into());
        }
        let mut relays = self.preimage_server_relays.into_iter();
        Ok(Some(OfflineEndpoints {
            gateway: PeerAddr {
                id: gateway,
                relay: self.gateway_relay,
            },
            preimage_servers: PreimageGroup {
                threshold: self.preimage_threshold,
                servers: self
                    .preimage_servers
                    .into_iter()
                    .map(|id| PeerAddr {
                        id,
                        relay: relays.next(),
                    })
                    .collect(),
            },
        }))
    }
}

#[tokio::main]
async fn main() {
    cassis_core::logging::init_logging();
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let cli = Cli::parse();
    if let Err(error) = run(cli).await {
        eprintln!("error: {error}");
        std::process::exit(1);
    }
}

async fn run(cli: Cli) -> Result<(), String> {
    let relays = relays(&cli);
    let mut home = Home::open(cli.home)?;
    let span = info_span!("node", node = "wallet");
    match cli.command {
        Command::Seed => println!("{}", home.config.mnemonic),
        Command::Info => {
            println!("node pubkey: {}", home.keys.node.pubkey().to_hex());
            println!(
                "payee key (iroh id): {}",
                endpoint_public_key(&home.keys.iroh)
            );
            println!("networks:");
            for network in home.config.network_ids()? {
                println!("  {network}");
            }
        }
        Command::Enable {
            networks,
            lnd_rest_url,
            lnd_tls_cert,
            lnd_macaroon,
            bark_lightning,
            bark_lightning_server,
            bark_lightning_esplora,
            spark_lightning,
            spark_lightning_api_key,
            esplora_url,
        } => {
            for spec in &networks {
                let network = NetworkId::parse(spec)?;
                home.enable(&network, |table| {
                    table.remove("disabled");
                    if let Some(url) = &esplora_url {
                        table.insert("esplora_url", toml_edit::value(url.as_str()));
                    }
                    if network.kind() == "lightning" && bark_lightning {
                        let mut config = toml_edit::InlineTable::new();
                        if let Some(server) = &bark_lightning_server {
                            config.insert("server_url", server.as_str().into());
                        }
                        if let Some(esplora) = &bark_lightning_esplora {
                            config.insert("esplora_url", esplora.as_str().into());
                        }
                        table.insert("bark-lightning", toml_edit::value(config));
                    } else if network.kind() == "lightning" && spark_lightning {
                        let mut config = toml_edit::InlineTable::new();
                        if let Some(key) = &spark_lightning_api_key {
                            config.insert("api_key", key.as_str().into());
                        }
                        table.insert("spark-lightning", toml_edit::value(config));
                    } else if network.kind() == "lightning"
                        && let Some(rest_url) = &lnd_rest_url
                    {
                        let mut config = toml_edit::InlineTable::new();
                        config.insert("rest_url", rest_url.as_str().into());
                        for (key, path) in [
                            ("tls_cert_path", &lnd_tls_cert),
                            ("macaroon_path", &lnd_macaroon),
                        ] {
                            if let Some(path) = path {
                                config.insert(key, path.display().to_string().into());
                            }
                        }
                        table.insert("lnd", toml_edit::value(config));
                    }
                    Ok(())
                })?;
                // Fail early on networks this binary cannot open.
                home.open_network(&network, &span).await?;
            }
        }
        Command::Disable { networks } => {
            let disable = networks
                .iter()
                .map(|spec| NetworkId::parse(spec))
                .collect::<Result<Vec<_>, _>>()?;
            home.disable(&disable)?;
        }
        Command::Remove { networks } => {
            let remove = networks
                .iter()
                .map(|spec| NetworkId::parse(spec))
                .collect::<Result<Vec<_>, _>>()?;
            home.remove(&remove)?;
        }
        Command::Sync => {
            let networks = home
                .open_networks(&home.config.network_ids()?, &span)
                .await?;
            let node = Node::start(
                NodeConfig {
                    keys: home.keys.clone(),
                    db: home.db.clone(),
                    span,
                    serve: false,
                    settle_interval: DEFAULT_SETTLE_INTERVAL,
                },
                networks,
            )
            .await?;
            node.settle_once().await;
            node.shutdown().await;
        }
        Command::Receive {
            amount_msat,
            networks,
            description,
            expires_in,
            offline,
            min_final_timeout,
        } => {
            let networks = parse_networks(&home, &networks)?;
            let expires_at = unix_now() + expires_in;
            if let Some(endpoints) = offline.endpoints()? {
                let opened = home.open_networks(&networks, &span).await?;
                let transport = Transport::bind_client(home.keys.iroh).await?;
                let invoice = create_gateway_invoice(
                    &home.db,
                    &home.keys,
                    &transport,
                    endpoints,
                    &opened,
                    amount_msat,
                    expires_at,
                    description,
                    None,
                    min_final_timeout,
                )
                .await;
                transport.close().await;
                print_invoice(&invoice?)?;
                return Ok(());
            }
            let node = serve(&home, &span).await?;
            let invoice = node
                .create_invoice(&networks, amount_msat, expires_at, description, None)
                .await?;
            print_invoice(&invoice)?;
            // Some network clients install their own SIGINT handler,
            // so Ctrl-C would not end the process by itself.
            let claimed = tokio::select! {
                claimed = wait_for_claim(&home, &invoice) => claimed,
                _ = tokio::signal::ctrl_c() => Err("interrupted".into()),
            };
            if claimed.is_ok() {
                // A payer that got `Pending` from COMMIT polls again every
                // 5s. Keep the node serving for one more round trip: exiting
                // immediately leaves the payment Pending forever when the
                // payer never receives the preimage.
                tokio::time::sleep(CLAIM_GRACE).await;
            }
            node.shutdown().await;
            claimed?;
        }
        Command::Authorize {
            offline,
            gateway_link,
            preimage_servers_link,
            networks,
            valid_for,
            min_amount_msat,
            max_amount_msat,
            description,
            min_final_timeout,
        } => {
            let endpoints = offline
                .endpoints()?
                .ok_or("authorize needs --gateway and --preimage-server")?;
            let providers = FixedProviders {
                endpoints,
                gateway_link: gateway_link.as_deref().map(ConfigLink::parse).transpose()?,
                preimage_servers_link: preimage_servers_link
                    .as_deref()
                    .map(ConfigLink::parse)
                    .transpose()?,
            };
            let networks = parse_networks(&home, &networks)?;
            let opened = home.open_networks(&networks, &span).await?;
            let now = unix_now();
            let transport = Transport::bind_client(home.keys.iroh).await?;
            let authorized = authorize_gateway(
                &home.db,
                &home.keys,
                &transport,
                &providers,
                &opened,
                now,
                now + valid_for,
                min_amount_msat,
                max_amount_msat,
                min_final_timeout,
                description,
            )
            .await;
            transport.close().await;
            let authorized = authorized?;
            println!(
                "{}",
                serde_json::to_string(&authorized.authorization).map_err(|e| e.to_string())?
            );
            for (kind, link) in &authorized.links {
                eprintln!("configure {kind:?}: {link}");
            }
        }
        Command::RequestInvoice {
            gateway,
            gateway_relay,
            payee,
            amount_msat,
            description,
            expires_in,
        } => {
            let transport =
                Transport::bind_client(home.keys.peer_endpoint_secret(&gateway)).await?;
            let request = GatewayRequest::GatewayInvoiceFor(GatewayInvoiceFor {
                payee,
                amount_msat,
                expires_at: expires_in.map(|secs| unix_now() + secs),
                description,
                metadata: None,
            });
            let answer = transport
                .call::<GatewayService>(
                    &PeerAddr {
                        id: gateway,
                        relay: gateway_relay,
                    },
                    &request,
                )
                .await;
            transport.close().await;
            let invoice = match answer? {
                GatewayResponse::GatewayInvoice(Ok(invoice)) => invoice,
                GatewayResponse::GatewayInvoice(Err(reason)) | GatewayResponse::Error(reason) => {
                    return Err(format!("gateway refused: {reason}"));
                }
                other => return Err(format!("unexpected answer from gateway: {other:?}")),
            };
            invoice.verify()?;
            print_invoice(&invoice)?;
        }
        Command::Redeem {
            preimage_server,
            preimage_server_relay,
            since,
        } => redeem(&home, &span, preimage_server, preimage_server_relay, since).await?,
        Command::Revoke { authorization } => {
            let delegation = home
                .db
                .full_delegations()
                .get(FullDelegationId(authorization.0))
                .map_err(|e| e.to_string())?
                .ok_or("no standing authorization with this id")?;
            let transport = Transport::bind_client(home.keys.iroh).await?;
            let revoked = revoke_delegation(&home.keys, &transport, &delegation).await;
            transport.close().await;
            revoked?;
            println!("revoked {authorization}");
        }
        Command::Pay {
            invoice,
            from,
            max_routes,
        } => {
            let invoice: Invoice =
                serde_json::from_str(&invoice).map_err(|e| format!("invalid invoice: {e}"))?;
            let from = NetworkId::parse(&from)?;
            let sender = home.open_network(&from, &span).await?;
            let node = Node::start(
                NodeConfig {
                    keys: home.keys.clone(),
                    db: home.db.clone(),
                    span,
                    serve: false,
                    settle_interval: DEFAULT_SETTLE_INTERVAL,
                },
                vec![sender],
            )
            .await?;
            node.set_hop_limits(home.config.payer.hop_limits());
            let report = node
                .pay_retrying(&invoice, &from, &relays, max_routes)
                .await;
            node.shutdown().await;
            let report = report?;
            let route = report
                .route
                .iter()
                .map(|hop| {
                    format!(
                        "{} -> {} via {}",
                        hop.from,
                        hop.to,
                        hop.node_pubkey.to_hex()
                    )
                })
                .collect::<Vec<_>>();
            println!(
                "route: {}",
                if route.is_empty() {
                    "direct".into()
                } else {
                    route.join(", ")
                }
            );
            match report.outcome {
                Ok(preimage) => println!("paid; preimage {preimage}"),
                Err(failure) => {
                    if let Some(hop) = &failure.hop {
                        println!(
                            "failed at hop {} ({}): {}",
                            hop.index + 1,
                            hop.node.to_hex(),
                            hop.error
                        );
                    }
                    return Err(failure.message);
                }
            }
        }
        Command::Route {
            from,
            to,
            amount_msat,
        } => {
            let announcements = routing::fetch_announcements(&relays).await?;
            let to = NetworkId::parse(&to)?;
            let route = routing::find_routes(
                &announcements,
                &NetworkId::parse(&from)?,
                &to,
                amount_msat,
                1,
                &Default::default(),
                &Default::default(),
            )?
            .remove(0);
            let plan = routing::plan_route(
                &route,
                amount_msat,
                to.default_incoming_delta(),
                cassis_core::unix_now(),
            )?;
            println!("{} msat over {} hop(s)", plan.amounts[0], route.len());
            for (i, hop) in route.iter().enumerate() {
                println!(
                    "  {}: {} -> {} via {} (forwards {} msat)",
                    i + 1,
                    hop.from,
                    hop.to,
                    hop.node_pubkey.to_hex(),
                    plan.amounts[i + 1]
                );
            }
        }
        Command::OrderDemo { name } => {
            let node = serve(&home, &span).await?;
            order_demo::run(node, &name).await?;
        }
        Command::Invoices => {
            for invoice in home.db.invoices().all().map_err(|e| e.to_string())? {
                let via = invoice
                    .delegation
                    .as_ref()
                    .map(|delegation| format!(" via gateway {}", hex_key(&delegation.gateway)))
                    .unwrap_or_default();
                println!(
                    "{} {:>12} msat {:?} expires {}{via}",
                    Bytes32(invoice.payment_hash.0),
                    invoice.amount_msat,
                    invoice.state,
                    invoice.expires_at
                );
            }
            for delegation in home
                .db
                .full_delegations()
                .all()
                .map_err(|e| e.to_string())?
            {
                let authorization = &delegation.authorization;
                // An expired authorization may still have payments to
                // claim (ones issued while it was valid), so it is kept
                // for `redeem`, but it is no longer standing.
                let state = if authorization.valid_until > unix_now() {
                    "active"
                } else {
                    "expired"
                };
                let servers = delegation
                    .preimage_servers
                    .iter()
                    .map(|server| hex_key(&server.id))
                    .collect::<Vec<_>>()
                    .join(", ");
                println!(
                    "standing {state} {}: {}..{} msat until {} via gateway {}, preimage servers \
                     {servers} ({} needed)",
                    Bytes32(delegation.authorization_id.0),
                    authorization.min_amount_msat,
                    authorization.max_amount_msat,
                    authorization.valid_until,
                    hex_key(&delegation.gateway),
                    authorization.preimage_threshold
                );
                for link in &delegation.links {
                    println!("        configure {:?}: {}", link.kind, link.url);
                }
            }
        }
        Command::Payments => {
            for transaction in home.db.transactions().all().map_err(|e| e.to_string())? {
                let direction = match transaction.direction {
                    Direction::Incoming => "in ",
                    Direction::Outgoing => "out",
                };
                println!(
                    "{} {direction} {:>12} msat on {} at {}",
                    Bytes32(transaction.payment_hash.0),
                    transaction.amount_msat,
                    transaction.network,
                    transaction.at
                );
            }
            for payment in home
                .db
                .pending_payments()
                .all()
                .map_err(|e| e.to_string())?
            {
                println!(
                    "{} out {:>12} msat on {} pending until {}",
                    Bytes32(payment.payment_hash.0),
                    payment.htlc.amount_msat,
                    payment.network,
                    payment.htlc.expiry
                );
            }
        }
        Command::Wallet(command) => wallets::run(&home, command, &span).await?,
    }
    Ok(())
}

/// Start the node, serving under its identity, with all its networks.
async fn serve(home: &Home, span: &Span) -> Result<Node, String> {
    let networks = home
        .open_networks(&home.config.network_ids()?, span)
        .await?;
    if networks.is_empty() {
        return Err("no networks enabled; see `cassis-wallet enable`".into());
    }
    let node = Node::start(
        NodeConfig {
            keys: home.keys.clone(),
            db: home.db.clone(),
            span: span.clone(),
            serve: true,
            settle_interval: DEFAULT_SETTLE_INTERVAL,
        },
        networks,
    )
    .await?;
    node.set_hop_limits(home.config.payer.hop_limits());
    Ok(node)
}

fn print_invoice(invoice: &Invoice) -> Result<(), String> {
    println!(
        "{}",
        serde_json::to_string(invoice).map_err(|e| e.to_string())?
    );
    Ok(())
}

/// How long `receive` keeps serving after a claim so the payer
/// can collect the preimage from a COMMIT it was told was still pending.
const CLAIM_GRACE: Duration = Duration::from_secs(30);

async fn wait_for_claim(home: &Home, invoice: &Invoice) -> Result<(), String> {
    let key = InvoiceHash(invoice.body.payment_hash.0);
    loop {
        let record = home
            .db
            .invoices()
            .get(key.clone())
            .map_err(|e| e.to_string())?
            .ok_or("invoice disappeared")?;
        match record.state {
            InvoiceState::Settled => {
                println!("claimed");
                return Ok(());
            }
            InvoiceState::Expired => return Err("invoice expired".into()),
            InvoiceState::Waiting => tokio::time::sleep(Duration::from_secs(1)).await,
        }
    }
}

/// `redeem`: claim what preimage server groups logged, on the networks
/// this node named to gateways under each.
async fn redeem(
    home: &Home,
    span: &Span,
    preimage_server: Option<PublicKey>,
    preimage_server_relay: Option<String>,
    since: u64,
) -> Result<(), String> {
    // Every preimage server group this node receives through, by its
    // servers, with the networks it was paid on there: those of its
    // delegated invoices still waiting, and of its full delegations.
    let mut groups: Vec<(Vec<PeerAddr>, Vec<NetworkId>)> = Vec::new();
    let mut add = |servers: Vec<PeerAddr>, authorization: PayeeGatewayReceiveAuthorization| {
        let index = match groups.iter().position(|(known, _)| {
            known
                .iter()
                .map(|server| server.id)
                .eq(servers.iter().map(|server| server.id))
        }) {
            Some(index) => index,
            None => {
                groups.push((servers, Vec::new()));
                groups.len() - 1
            }
        };
        for destination in authorization.destinations {
            if !groups[index].1.contains(destination.network()) {
                groups[index].1.push(destination.network().clone());
            }
        }
    };
    let servers_of = |stored: &[cassis_node::stored::StoredPeerAddr]| {
        stored
            .iter()
            .map(PeerAddr::try_from)
            .collect::<Result<Vec<_>, String>>()
    };
    let invoices = home
        .db
        .invoices()
        .range_by_to_check_on_preimage_servers(..)
        .map_err(|e| e.to_string())?;
    for delegation in invoices
        .into_iter()
        .filter_map(|invoice| invoice.delegation)
    {
        add(
            servers_of(&delegation.preimage_servers)?,
            (&delegation.authorization).try_into()?,
        );
    }
    for delegation in home
        .db
        .full_delegations()
        .all()
        .map_err(|e| e.to_string())?
    {
        add(
            servers_of(&delegation.preimage_servers)?,
            (&delegation.authorization).try_into()?,
        );
    }
    if let Some(id) = preimage_server {
        groups.retain(|(servers, _)| servers.iter().any(|server| server.id == id));
        if groups.is_empty() {
            groups.push((
                vec![PeerAddr {
                    id,
                    relay: preimage_server_relay,
                }],
                home.config.network_ids()?,
            ));
        } else if let Some(relay) = preimage_server_relay {
            for (servers, _) in &mut groups {
                for server in servers.iter_mut().filter(|server| server.id == id) {
                    server.relay = Some(relay.clone());
                }
            }
        }
    }
    if groups.is_empty() {
        println!("this node receives through no preimage server");
        return Ok(());
    }
    let transport = Transport::bind_client(home.keys.iroh).await?;
    let result = redeem_from(home, &transport, groups, since, span).await;
    transport.close().await;
    result
}

/// Claim what each of `groups` logged for this node since `since`.
///
/// Every group is tried even when one fails, so a single unreachable
/// group does not keep the others from being redeemed from. The
/// failures are reported together at the end, after every claim that
/// could be made was made.
async fn redeem_from(
    home: &Home,
    transport: &Transport,
    groups: Vec<(Vec<PeerAddr>, Vec<NetworkId>)>,
    since: u64,
    span: &Span,
) -> Result<(), String> {
    let mut errors = Vec::new();
    for (servers, networks) in groups {
        let name = servers
            .iter()
            .map(|server| server.id.to_string())
            .collect::<Vec<_>>()
            .join(", ");
        let opened = match home.open_networks(&networks, span).await {
            Ok(opened) => opened,
            Err(error) => {
                errors.push(format!("{name}: {error}"));
                continue;
            }
        };
        let report = match redeem_offline_payments(
            &home.db, &home.keys, transport, &servers, &opened, since,
        )
        .await
        {
            Ok(report) => report,
            Err(error) => {
                errors.push(format!("{name}: {error}"));
                continue;
            }
        };
        for (hash, network, amount_msat) in &report.claimed {
            println!("claimed {hash} {amount_msat:>12} msat on {network}");
        }
        for (hash, metadata) in &report.metadata {
            println!(
                "        {hash} metadata {}",
                serde_json::to_string(metadata).map_err(|e| e.to_string())?
            );
        }
        for (hash, reason) in &report.pending {
            println!("pending {hash}: {reason}");
        }
        for (hash, reason) in &report.failed {
            println!("failed  {hash}: {reason}");
        }
    }
    if errors.is_empty() {
        Ok(())
    } else {
        Err(format!(
            "could not redeem from every preimage server group: {}",
            errors.join("; ")
        ))
    }
}

/// `specs` parsed, or every network of the node when empty.
fn parse_networks(home: &Home, specs: &[String]) -> Result<Vec<NetworkId>, String> {
    if specs.is_empty() {
        return home.config.network_ids();
    }
    specs.iter().map(|spec| NetworkId::parse(spec)).collect()
}

/// `--nostr-relay`s if given, else the test or default relays.
fn relays(cli: &Cli) -> Vec<String> {
    if !cli.nostr_relays.is_empty() {
        return cli.nostr_relays.clone();
    }
    let defaults = if cli.test_relays {
        TEST_NOSTR_RELAYS
    } else {
        DEFAULT_NOSTR_RELAYS
    };
    defaults.iter().map(|relay| relay.to_string()).collect()
}

/// The iroh endpoint id of a stored key, as peers are addressed by.
fn hex_key(key: &[u8; 32]) -> String {
    PublicKey::from_bytes(key)
        .map(|key| key.to_string())
        .unwrap_or_else(|_| "invalid key".into())
}
