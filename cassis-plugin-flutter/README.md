# cassis-plugin-flutter

`cassis-plugin` for Flutter wallets, through flutter_rust_bridge (frb).
uniffi's Dart generator cannot await Dart callbacks yet, and the hooks
(`HtlcWallet`) are async, so this crate adapts the plugin to frb: Dart
closures in place of the hooks and listeners, and the records mirrored for the
codegen (`src/api/types.rs`, to keep in step with cassis-plugin's).

## Building the Dart package

With `flutter_rust_bridge_codegen` at the version pinned in `Cargo.toml`:

```sh
cd cassis-plugin-flutter
flutter create --template=plugin_ffi --platforms=android,ios dart  # once
flutter_rust_bridge_codegen generate
```

The codegen writes the bindings to `dart/lib/src/rust` and adds
`mod frb_generated;` to `src/lib.rs`. `dart/lib/cassis.dart` re-exports them,
and adds `HtlcWallet`, an abstract class for a wallet's hooks, which
`addHtlcWallet` turns into the closures:

```dart
await RustLib.init();
final cassis = CassisPlugin(config: CassisConfig(
    dataDir: dir, mnemonic: seed, nostrRelays: []));
await cassis.setListener(
    onPaymentUpdate: (u) async => ..., onIncoming: (p) async => ...);
await cassis.addHtlcWallet('cashu::mint.example', MyCashuHooks());
await cassis.start();
```

The `dart/` package is not generated here yet: neither Flutter nor the codegen
ran on this crate so far, only `cargo check`.
