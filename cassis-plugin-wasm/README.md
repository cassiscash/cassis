# cassis-plugin-wasm

`cassis-plugin` for wallets written in JavaScript that run in a browser. The API is the plugin's, with plain objects, camelCase fields and amounts as numbers; `src/types.d.ts` lists it. Errors are `Error`s with a `kind`, and the `HtlcWallet` hooks throw the same.

## Build

```sh
./build.sh          # into pkg/
./build.sh <dir>
```

It needs the `wasm32-unknown-unknown` target, `clang`, and the `wasm-bindgen` CLI in the version `Cargo.toml` pins.

## Use

```js
import init, { Cassis } from "./pkg/cassis_plugin_wasm.js";

await init();
const cassis = await Cassis.open(mnemonic, relays, "wallet-1");
await cassis.addWallet("cashu::mint.example", htlcWallet);
await cassis.start();
```

Run it in a dedicated worker: the database is a file in the origin private file system, which only a worker may keep open. One worker at a time can open a given name, so a second tab gets a `storage` error.
