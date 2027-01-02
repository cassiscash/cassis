# react-native-cassis

`cassis-plugin` for wallets written in React Native: Cassis payments and order portals, with the money left to the wallet. Android only for now (`arm64-v8a` and `x86_64`).

## Use

```sh
npm install react-native-cassis
```

```ts
import { Cassis, type HtlcWallet } from "react-native-cassis";

const cassis = new Cassis({ dataDir, mnemonic, nostrRelays });
await cassis.addWallet("cashu::mint.example", htlcWallet, undefined);
await cassis.start();
```

The package has native code, so it doesn't run in Expo Go. `htlcWallet` implements the `HtlcWallet` hooks, which lock, check, claim and refund the wallet's HTLCs. Amounts in msat and times are `bigint`s. The [README of `cassis-plugin`](https://github.com/cassiscash/cassis/blob/master/cassis-plugin/README.md) describes the whole API.

## Build

```sh
npm ci
./build.sh
```

It needs the `aarch64-linux-android` and `x86_64-linux-android` targets, `cargo-ndk`, and the Android NDK in `ANDROID_NDK_HOME`. Everything it writes (`android`, `cpp`, `src`, `lib`) is generated from `cassis-plugin` by uniffi-bindgen-react-native, except `android/proguard-rules.pro` and `android/src/main/AndroidManifestNew.xml`.

## Release

Pushing a `v*` tag runs `.github/workflows/release-npm.yml`, which builds the package and publishes it with the version of the tag.
