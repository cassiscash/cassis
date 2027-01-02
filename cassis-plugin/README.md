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
`cassis-node` and `cassis-cop` directly. Rust wallets compiled for the
browser (`wasm32-unknown-unknown`) embed it too, with their own storage;
wallets written in JavaScript use `cassis-plugin-wasm`, or `cassis-wasm` for
Cassis without the hooks. Both share their invoice
checks through `cassis_core::wallet_api`.

## What it exposes

- `Cassis` — a node in a data directory of its own (`wallet.redb`, and
  `node.pub` naming the seed it belongs to). The host passes the seed phrase
  each time (`CassisConfig::mnemonic`) and keeps it with its own secrets.
  Lifecycle is explicit: `start`, `suspend` (closes the iroh endpoints, as
  mobile hosts must when backgrounded), `resume`, `shutdown`. Then
  `create_invoice`, `find_route`, `pay`, `sync`, `payments`, `invoices`.
  To let the user pick the route, `find_routes` lists the best ones with
  their fees, expected wait and routers, and `pay_with_route` takes the
  `json` of the one picked, trying no other.
  Rust hosts without a file system open it with `Cassis::with_storage`,
  the database on a `StorageBackend` of their own (redb's).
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
- Being paid while the wallet is closed (section 5 of `SPEC.md`):
  `register_gateway(providers, max_offline_secs, profile)` signs up with a
  gateway and its preimage servers, each given as a key, a
  `cassis-gateway://` or `cassis-preimage-server://` address, or a web
  address whose page publishes one in a `<link>` (`suggested_providers`
  names some). `gateway_link` makes the link payers open, for an amount in
  msat or fiat or one they pick; `check_gateway` says whether it works now
  and the currencies it takes; `create_gateway_invoice` makes one invoice
  paid the same way. While running, the plugin claims what the gateway took
  through the wallet's own `verify_incoming` and `claim_incoming`, reports
  it with `on_incoming`, and renews the registration, also when a wallet
  is added or removed. One not added yet stays registered: `remove_wallet`
  is what drops it.
  `gateway_account`, `leave_gateway`.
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
  `is_order_uri`, `test_nostr_relays`, `suggested_providers`.

Everything crosses as plain records: keys and hashes in hex, amounts in msat,
invoices, pages and HTLC descriptors as JSON. Every error is one flat
`CassisError` (`Invalid`, `Network`, `NotYet`, `Payment`, `Storage`, `State`,
`Host`) with a message. Hooks are async; listeners are plain sync callbacks
that should hand off to the host's own thread.

## Hosts

uniffi is pinned in the workspace `Cargo.toml` to what
uniffi-bindgen-react-native supports, since ubrn lags uniffi releases. Bump
them together.

- **React Native** (minibits): `cassis-plugin-react-native`, on npm as
  `react-native-cassis`. A wallet that builds a ubrn module of its own can
  start from `hosts/react-native/ubrn.config.yaml`.
- **Flutter** (Bull Bitcoin): `cassis-plugin-flutter`.
- **Web wallets in Rust** (the licash web wallet): a dependency with
  `default-features = false`, built for `wasm32-unknown-unknown` in a Web
  Worker. The node's tasks and timers run over the browser's event loop
  (`tokio_with_wasm`), iroh reaches peers through relays only, and the
  database is a `StorageBackend` on the origin's private file system:

  ```sh
  cargo check -p cassis-plugin --no-default-features --target wasm32-unknown-unknown
  ```

- **Android / iOS / Python**: bindings from the `uniffi-bindgen` built here,
  so its version matches:

  ```sh
  cargo build -p cassis-plugin --release
  cargo run -p cassis-plugin --features bindgen --bin uniffi-bindgen -- \
      generate --library target/release/libcassis_plugin.so --language kotlin --out-dir out/kotlin
  ```

  (`--language swift` for iOS, from the `staticlib`; `--language python`.)

## Not yet

- A store the host provides through the bindings: `Cassis::with_storage`
  is for Rust hosts only.
- Web addresses as order portals (an HTTPS page's `<link rel="cassis-order">`):
  hosts fetch the page and pass the `cop://` URI.
- File controls on portal pages; portals reachable only over Tor.
