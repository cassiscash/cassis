# cassis-plugin

Cassis for wallets that already exist: Lightning, cashu, Liquid, Ark,
anything that can lock a hash-locked payment. The wallet keeps its money and
does the HTLCs; the plugin does the rest over iroh: routes, routers, payees,
invoices, the journal of what is in flight, settling, and the Cassis Order
Protocol (COP).

One crate for every host: React Native through uniffi-bindgen-react-native,
Kotlin, Swift and Python through uniffi, Flutter through
`cassis-plugin-flutter` (flutter_rust_bridge), and Rust directly, with the
same API (`default-features = false` drops uniffi). Rust hosts may also use
`cassis-node` and `cassis-cop` directly. Browsers keep `cassis-wasm`; both
share their invoice checks through `cassis_core::wallet_api`.

## What it exposes

- `Cassis` — a node in a data directory of its own (`wallet.redb`, and
  `node.pub` naming the seed it belongs to). The host passes the seed phrase
  each time (`CassisConfig::mnemonic`) and keeps it with its own secrets.
  Lifecycle is explicit: `start`, `suspend` (closes the iroh endpoints, as
  mobile hosts must when backgrounded), `resume`, `shutdown`. Then
  `create_invoice`, `find_route`, `pay`, `sync`, `payments`, `invoices`.
- `HtlcWallet` — the hooks a wallet implements on each network it pays and
  is paid on, registered with `add_wallet("cashu::mint.example", ...)`:
  - receiving: `receive_target` (a claim key, or a hold invoice),
    `cancel_receive`, `verify_incoming`, `claim_incoming`;
  - paying: `fund` (returns the HTLC's descriptor, as JSON),
    `check_outgoing` (pending, claimed with the preimage, refunded),
    `refund_outgoing`.

  The plugin checks what the hooks answer: that a funded HTLC pays the
  target asked for, that a reported preimage matches the hash.
- `CassisListener` — payments: `on_payment_update`, `on_incoming`.
- Opening order portals: `open_order(uri, resume, OrderListener)` returns an
  `OrderSession`. The listener gets the page, resolved and as JSON, to draw
  (`on_page`), payment requests (`on_payment_request`, a checked invoice for
  `pay`), payment offers (`on_payment_offer`, answered with `accept_offer`,
  which issues the invoice), and the end. The session takes `press`,
  `trigger` and `set_signal`, and keeps `session()` to `resume` later.
- Serving a portal of the wallet's own: `serve_portal(PortalListener)` and
  `portal_uri(params)`. Each flow is a `PortalSession`: `render` (a page as
  JSON; only what changed is sent), `set_signals`, `set_metadata`,
  `request_payment` (issues the invoice and sends it), `offer_payment`,
  `close`.
- Free functions: `decode_invoice`, `parse_network_id`,
  `default_incoming_delta`, `expected_hop_wait`, `generate_mnemonic`,
  `is_order_uri`, `test_nostr_relays`.

Everything crosses as plain records: keys and hashes in hex, amounts in msat,
invoices, pages and HTLC descriptors as JSON. Every error is one flat
`CassisError` (`Invalid`, `Network`, `NotYet`, `Payment`, `Storage`, `State`,
`Host`) with a message. Hooks are async; listeners are plain sync callbacks
that should hand off to the host's own thread.

## Hosts

uniffi is pinned in the workspace `Cargo.toml` to what
uniffi-bindgen-react-native supports, since ubrn lags uniffi releases. Bump
them together.

- **React Native** (minibits): a ubrn module whose `ubrn.config.yaml` points
  at this crate; see `hosts/react-native/ubrn.config.yaml`.
- **Flutter** (Bull Bitcoin): `cassis-plugin-flutter`.
- **Android / iOS / Python**: bindings from the `uniffi-bindgen` built here,
  so its version matches:

  ```sh
  cargo build -p cassis-plugin --release
  cargo run -p cassis-plugin --features bindgen --bin uniffi-bindgen -- \
      generate --library target/release/libcassis_plugin.so --language kotlin --out-dir out/kotlin
  ```

  (`--language swift` for iOS, from the `staticlib`; `--language python`.)

## Not yet

- A store the host provides (its own database) instead of the data
  directory: the node keeps its records behind `cassis-node`'s `Db`, which
  would need a trait first.
- Web addresses as order portals (an HTTPS page's `<link rel="cassis-order">`):
  hosts fetch the page and pass the `cop://` URI.
- File controls on portal pages; portals reachable only over Tor.
- Receiving offline through a gateway.
