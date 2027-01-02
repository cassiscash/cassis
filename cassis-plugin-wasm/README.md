# cassis-plugin-wasm

`cassis-plugin` for wallets written in JavaScript that run in a browser. The API is the plugin's, with plain objects, camelCase fields and amounts as numbers; `src/types.d.ts` lists it. Errors are `Error`s with a `kind`, and the `HtlcWallet` hooks throw the same.

## Use

```sh
npm install cassis-plugin
```

```js
import init, { Cassis } from "cassis-plugin";

await init();
const cassis = await Cassis.open(mnemonic, relays, "wallet-1");
await cassis.addWallet("cashu::mint.example", htlcWallet);
await cassis.start();
```

Run it in a dedicated worker: the database is a file in the origin private file system, which only a worker may keep open. One worker at a time can open a given name, so a second tab gets a `storage` error.

The package is an ES module with the WebAssembly already built next to it, which `init()` fetches. Bundlers that understand `new URL(..., import.meta.url)` (Vite, webpack 5) need no configuration. If yours doesn't, pass the URL of `cassis-plugin/cassis.wasm` with `init({ module_or_path: url })`. Without a bundler, import it from a CDN:

```js
import init, { Cassis } from "https://cdn.jsdelivr.net/npm/cassis-plugin/pkg/cassis_plugin_wasm.js";
```

## Build

```sh
./build.sh          # into pkg/
./build.sh <dir>
```

It needs the `wasm32-unknown-unknown` target, `clang`, and the `wasm-bindgen` CLI in the version `Cargo.toml` pins.

## Release

Pushing a `v*` tag runs `.github/workflows/release-npm.yml`, which builds the package and publishes it as `cassis-plugin`, with the version of the tag.
