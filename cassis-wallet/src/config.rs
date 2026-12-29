//! `<home>/config.toml`: the wallet's keys and its networks. Written with
//! a fresh mnemonic and no networks on first use, then edited by
//! `enable`, `disable` and `remove`, which keep its comments.
//!
//! ```toml
//! mnemonic = "twelve words ..."    # the node's identity keys derive from it
//!
//! [payer]                          # hops left out of the routes paid over
//! max_fee_ppm = 20000              # proportional fee above 2%
//! max_fixed_fee_multiple = 3       # base fee + 1.2 * upfront fee above 3 times
//!                                  # the hop's default fixed fees
//! max_hold_fee_ppm_per_hour = 50   # fee for the time funds are locked
//!
//! [networks."cashu::mint.example"]
//! mnemonic = "twelve words ..."    # wallet on this network, 12 or 24 words
//!
//! [networks.arkade]
//! mnemonic = "twelve words ..."
//! # esplora_url = "https://..."    # chain API of arkade and bitcoin
//!
//! [networks.lightning]
//! lnd = { rest_url = "https://127.0.0.1:8080", tls_cert_path = "...", macaroon_path = "..." }
//! # or: bark-lightning = {}       # Second's server, or { server_url, esplora_url }
//! # or: spark-lightning = {}      # Spark wallet; { api_key } on mainnet
//!
//! [networks.liquid]
//! mnemonic = "twelve words ..."
//! disabled = true                  # kept, with its wallet, but not used until enabled
//! ```
//!
//! Every network has a BIP39 mnemonic of its own, written when it is
//! enabled, and derives its keys from it the way that network's wallets
//! do (see each adapter in `networks/`): BIP86 taproot on `bitcoin` and
//! `arkade`, BIP84 under SLIP-44 coin type 1776 and SLIP-77 on `liquid`,
//! BIP44 under RSK's coin type on `rootstock`, BIP44 under Ethereum's on
//! `citrea`, a Stark key ground from BIP44 under Starknet's on
//! `starknet-wbtc`, SLIP-10 under Solana's on `solana-wbtc`, bark's own
//! seed on a bark-lightning `lightning`, Breez's Spark keys on a
//! spark-lightning `lightning`, fedimint's own root secret on `fedimint`.
//! Back this file up, or the mnemonics.

use cassis_core::NetworkId;
use cassis_core::keys::{Mnemonic, NodeKeys, generate_mnemonic, parse_wallet_mnemonic};
use cassis_core::routing::HopLimits;
use cassis_networks::NetworkSettings;
use serde::Deserialize;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use toml_edit::DocumentMut;

pub const FILE: &str = "config.toml";

/// The wallet's part of a config: a router's or a gateway's has more,
/// which the wallet leaves alone.
#[derive(Clone, Deserialize)]
pub struct WalletConfig {
    pub mnemonic: String,
    #[serde(default)]
    pub networks: BTreeMap<String, NetworkConfig>,
    #[serde(default)]
    pub payer: PayerConfig,
}

/// Which hops the wallet leaves out of the routes it pays over, for
/// charging too much (see [`HopLimits`]).
#[derive(Clone, Debug, Default, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PayerConfig {
    /// Highest proportional fee, in ppm.
    pub max_fee_ppm: Option<u64>,
    /// Highest base fee plus 1.2 times the upfront fee, as a multiple
    /// of the hop's default fixed fees
    /// ([`cassis_core::routing::default_fixed_fee_msat`]).
    pub max_fixed_fee_multiple: Option<u64>,
    /// Highest upfront hold fee, in ppm of the amount per hour.
    pub max_hold_fee_ppm_per_hour: Option<u64>,
}

impl PayerConfig {
    pub fn hop_limits(&self) -> HopLimits {
        let defaults = HopLimits::default();
        HopLimits {
            max_fee_ppm: self.max_fee_ppm.unwrap_or(defaults.max_fee_ppm),
            max_fixed_fee_multiple: self
                .max_fixed_fee_multiple
                .unwrap_or(defaults.max_fixed_fee_multiple),
            max_hold_fee_ppm_per_hour: self
                .max_hold_fee_ppm_per_hour
                .unwrap_or(defaults.max_hold_fee_ppm_per_hour),
        }
    }
}

/// How to open one network.
#[derive(Clone, Debug, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkConfig {
    /// BIP39 mnemonic (12 or 24 words) of the wallet on this network.
    pub mnemonic: Option<String>,
    /// Chain API of `arkade` and `bitcoin`, instead of the public one.
    pub esplora_url: Option<String>,
    /// The LND node of a `lightning` network.
    pub lnd: Option<LndConfig>,
    /// The Ark server of a `lightning` network going through
    /// bark-lightning.
    #[serde(rename = "bark-lightning")]
    pub bark_lightning: Option<BarkLightningConfig>,
    /// A `lightning` network going through a Spark lightning wallet.
    #[serde(rename = "spark-lightning")]
    pub spark_lightning: Option<SparkLightningConfig>,
    /// Not used, until enabled again: the wallet and its mnemonic stay.
    #[serde(default)]
    pub disabled: bool,
}

#[derive(Clone, Debug, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(not(feature = "lightning"), allow(dead_code))]
pub struct LndConfig {
    pub rest_url: String,
    pub tls_cert_path: Option<PathBuf>,
    pub macaroon_path: Option<PathBuf>,
}

#[derive(Clone, Debug, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(not(feature = "bark-lightning"), allow(dead_code))]
pub struct BarkLightningConfig {
    /// Second's server for mainnet and signet when unset.
    pub server_url: Option<String>,
    pub esplora_url: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(not(feature = "spark-lightning"), allow(dead_code))]
pub struct SparkLightningConfig {
    /// Breez API key, which mainnet requires.
    pub api_key: Option<String>,
}

impl WalletConfig {
    /// Read `<dir>/config.toml`, writing a fresh one first if there is
    /// none.
    pub fn load_or_create(dir: &Path) -> Result<Self, String> {
        let path = dir.join(FILE);
        if !path.exists() {
            write_private(&path, &template(&generate_mnemonic()))?;
            eprintln!(
                "wrote a new config to {}: back it up, it holds every key of this wallet",
                path.display()
            );
        }
        Self::load(dir)
    }

    /// Write a fresh config in `dir` whose node identity derives from
    /// `mnemonic`, for hosts that hold the seed themselves. Refuses to
    /// replace an existing one.
    pub fn create(dir: &Path, mnemonic: &str) -> Result<Self, String> {
        let path = dir.join(FILE);
        if path.exists() {
            return Err(format!("{} exists already", path.display()));
        }
        NodeKeys::from_mnemonic(mnemonic).map_err(|e| e.to_string())?;
        write_private(&path, &template(mnemonic))?;
        Self::load(dir)
    }

    pub fn load(dir: &Path) -> Result<Self, String> {
        let path = dir.join(FILE);
        let text =
            std::fs::read_to_string(&path).map_err(|e| format!("read {}: {e}", path.display()))?;
        Self::parse(&text).map_err(|e| format!("{}: {e}", path.display()))
    }

    fn parse(text: &str) -> Result<Self, String> {
        let config: Self = toml::from_str(text).map_err(|e| e.to_string())?;
        config.keys()?;
        for spec in config.networks.keys() {
            NetworkId::parse(spec)?;
        }
        Ok(config)
    }

    pub fn keys(&self) -> Result<NodeKeys, String> {
        NodeKeys::from_mnemonic(&self.mnemonic).map_err(|e| e.to_string())
    }

    /// The networks the wallet uses: not the disabled ones.
    pub fn network_ids(&self) -> Result<Vec<NetworkId>, String> {
        self.networks
            .iter()
            .filter(|(_, config)| !config.disabled)
            .map(|(spec, _)| NetworkId::parse(spec))
            .collect()
    }

    pub fn network(&self, network: &NetworkId) -> Result<&NetworkConfig, String> {
        match self.networks.get(&network.0) {
            Some(config) if config.disabled => {
                Err(format!("{network} is disabled; see `cassis-wallet enable`"))
            }
            Some(config) => Ok(config),
            None => Err(format!(
                "{network} is not enabled; see `cassis-wallet enable`"
            )),
        }
    }
}

impl NetworkConfig {
    /// The wallet mnemonic on `network`.
    pub fn mnemonic(&self, network: &NetworkId) -> Result<Mnemonic, String> {
        let words = self
            .mnemonic
            .as_deref()
            .ok_or_else(|| format!("networks.\"{network}\" has no mnemonic"))?;
        parse_wallet_mnemonic(words).map_err(|e| format!("{network} mnemonic: {e}"))
    }

    /// What opening `network` takes, its wallet kept under `dir`.
    #[allow(unused_variables)]
    pub fn settings(&self, network: &NetworkId, dir: &Path) -> Result<NetworkSettings, String> {
        let mnemonic = self.mnemonic(network)?;
        #[cfg(not(feature = "lightning"))]
        if self.lnd.is_some() {
            return Err(format!("{network}: this build has no LND support"));
        }
        #[cfg(not(feature = "bark-lightning"))]
        if self.bark_lightning.is_some() {
            return Err(format!(
                "{network}: this build has no bark-lightning support"
            ));
        }
        #[cfg(not(feature = "spark-lightning"))]
        if self.spark_lightning.is_some() {
            return Err(format!(
                "{network}: this build has no spark-lightning support"
            ));
        }
        #[cfg(feature = "bark-lightning")]
        let bark_lightning = match &self.bark_lightning {
            None => None,
            Some(bark_lightning) => {
                let default =
                    cassis_networks::bark_lightning::BarkLightningConfig::default_for(network);
                Some(cassis_networks::bark_lightning::BarkLightningConfig {
                    server_url: bark_lightning
                        .server_url
                        .clone()
                        .or_else(|| default.as_ref().map(|d| d.server_url.clone()))
                        .ok_or_else(|| format!("{network} has no default Ark server"))?,
                    esplora_url: bark_lightning
                        .esplora_url
                        .clone()
                        .or_else(|| default.as_ref().map(|d| d.esplora_url.clone()))
                        .ok_or_else(|| format!("{network} has no default Esplora"))?,
                })
            }
        };
        Ok(NetworkSettings {
            mnemonic,
            dir: cassis_networks::network_dir(dir, network),
            esplora_url: self.esplora_url.clone(),
            #[cfg(feature = "lightning")]
            lnd: self.lnd.as_ref().map(|lnd| {
                cassis_networks::lnd::LndConfig::new(
                    lnd.rest_url.clone(),
                    lnd.tls_cert_path.clone(),
                    lnd.macaroon_path.clone(),
                )
            }),
            #[cfg(feature = "bark-lightning")]
            bark_lightning,
            #[cfg(feature = "spark-lightning")]
            spark_lightning: self.spark_lightning.as_ref().map(|spark_lightning| {
                cassis_networks::spark_lightning::SparkLightningConfig {
                    api_key: spark_lightning.api_key.clone(),
                }
            }),
        })
    }
}

pub fn parse_secret(hex: &str) -> Result<[u8; 32], String> {
    let mut bytes = [0u8; 32];
    lowercase_hex::decode_to_slice(hex.trim(), &mut bytes)
        .map_err(|e| format!("expected 64 hex characters: {e}"))?;
    Ok(bytes)
}

/// Apply `change` to `<dir>/config.toml` as it is on disk now, keeping
/// its comments and layout, and write it back if the result is a valid
/// config, which is returned.
pub fn edit(
    dir: &Path,
    change: impl FnOnce(&mut DocumentMut) -> Result<(), String>,
) -> Result<WalletConfig, String> {
    let path = dir.join(FILE);
    let text =
        std::fs::read_to_string(&path).map_err(|e| format!("read {}: {e}", path.display()))?;
    let mut doc: DocumentMut = text
        .parse()
        .map_err(|e| format!("{}: {e}", path.display()))?;
    change(&mut doc)?;
    let text = doc.to_string();
    let config = WalletConfig::parse(&text)?;
    write_private(&path, &text)?;
    Ok(config)
}

/// The table of `network` in `doc`, made with a fresh mnemonic if
/// missing.
pub fn network_table<'a>(
    doc: &'a mut DocumentMut,
    network: &NetworkId,
) -> Result<&'a mut toml_edit::Table, String> {
    let networks = doc
        .entry("networks")
        .or_insert_with(|| {
            let mut table = toml_edit::Table::new();
            table.set_implicit(true);
            toml_edit::Item::Table(table)
        })
        .as_table_mut()
        .ok_or("networks is not a table")?;
    let table = networks
        .entry(&network.0)
        .or_insert_with(toml_edit::table)
        .as_table_mut()
        .ok_or_else(|| format!("networks.\"{network}\" is not a table"))?;
    if !table.contains_key("mnemonic") {
        table.insert("mnemonic", toml_edit::value(generate_mnemonic()));
    }
    Ok(table)
}

/// Write `text` to `path`, readable by its owner only.
pub fn write_private(path: &Path, text: &str) -> Result<(), String> {
    use std::io::Write;
    #[cfg(unix)]
    use std::os::unix::fs::OpenOptionsExt;
    let temporary = path.with_extension("toml.tmp");
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    options.mode(0o600);
    let mut file = options
        .open(&temporary)
        .map_err(|e| format!("create {}: {e}", temporary.display()))?;
    file.write_all(text.as_bytes())
        .and_then(|()| file.sync_all())
        .map_err(|e| format!("write {}: {e}", temporary.display()))?;
    std::fs::rename(&temporary, path).map_err(|e| format!("write {}: {e}", path.display()))
}

fn template(mnemonic: &str) -> String {
    format!(
        r#"# cassis-wallet config, also edited by `enable`, `disable` and `remove`,
# which keep comments. The node's identity derives from the mnemonic; every
# network has a mnemonic of its own below. Back this file up: it controls
# the wallet's funds.
mnemonic = "{mnemonic}"

# Hops left out of the routes paid over, for charging more than this:
# [payer]
# max_fee_ppm = 20000              # 2%
# max_fixed_fee_multiple = 3       # base fee + 1.2 * upfront fee, against the
#                                  # default base fee of the hop's outgoing network
# max_hold_fee_ppm_per_hour = 50   # fee for the time funds are locked

# One table per network, with the 12 or 24 words its wallet is restored
# from, e.g.:
# [networks."cashu::mint.example"]
# mnemonic = "twelve words ..."
# [networks.arkade]
# mnemonic = "twelve words ..."
# esplora_url = "https://..."
# [networks.lightning]
# mnemonic = "twelve words ..."
# lnd = {{ rest_url = "https://127.0.0.1:8080", tls_cert_path = "/path/tls.cert", macaroon_path = "/path/admin.macaroon" }}
"#
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enabling_writes_a_mnemonic_once() {
        let mut doc: DocumentMut = template(&generate_mnemonic()).parse().unwrap();
        let network = NetworkId::parse("arkade").unwrap();
        let words = network_table(&mut doc, &network).unwrap()["mnemonic"]
            .as_str()
            .unwrap()
            .to_string();
        network_table(&mut doc, &network).unwrap();
        let config = WalletConfig::parse(&doc.to_string()).unwrap();
        let entry = config.network(&network).unwrap();
        assert_eq!(entry.mnemonic.as_deref(), Some(words.as_str()));
        assert_eq!(entry.mnemonic(&network).unwrap().to_string(), words);
    }
}
