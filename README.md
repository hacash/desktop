# Hacash Desktop

The Tauri 2 desktop app embeds the Next mainnet node and an isolated Explorer window. The standard build supports read-only mainnet wallet operations. The offline wallet runs in a separate process with its own commands.

## What lives here

- `src/lib.rs` and `src/main.rs` run an offline mainnet storage smoke test.
- `app/src/managed.rs` starts and stops the desktop's persistent mainnet node.
- [hacash-mainnet-rpc](rpc/src/lib.rs) reads the chain ID and genesis hash from `hacash-params` and checks the selected Next endpoint. Explorer uses `hascannext-projection` for raw block pages.
- To use an external node only, build the UI as usual, then run `cargo build --locked -p hacash-desktop --no-default-features --features custom-protocol`. This excludes the default `embedded-node` feature. Remote reads trust the selected node for consensus. The local-only payment restriction still applies.
- `app/src/explorer/` manages local Hascan v1 scans and external checkpoints.
- `app/src/wallet/` contains the watch wallet, offline vault and transaction workflow.
- `ui/` contains the Vue interface and Vite build.

## Build and test

Run from this repository root. Keep local path dependencies in sibling checkouts.
The mainnet profile accepts address versions 0, 1 and 5 independently of the Cargo working directory.
The default Cargo workspace member exercises offline mainnet storage and
reopening without GUI development packages. The app tests cover wallet
policy, signing, account recovery and the HTTP source registry.

    cargo test -p desktop
    cargo run -p desktop

## Desktop application

Install Rust 1.92 or later, Node.js 22 and your platform's [Tauri prerequisites](https://v2.tauri.app/start/prerequisites/).
On Ubuntu, the Linux desktop build uses GTK 3 and WebKitGTK 4.1 development libraries.

```sh
npm --prefix ui ci
npm --prefix ui run tauri dev
```

Tauri starts Vite on `http://localhost:1420`. To use the browser prototype on
its own, run `npm --prefix ui run dev`.

The desktop starts with the mainnet node stopped. Starting it enables outbound peer connections and a loopback API at `http://127.0.0.1:8082`. The default data folder on Linux is `$XDG_DATA_HOME/org.hacash.desktop/mainnet`, falling back to `~/.local/share/org.hacash.desktop/mainnet`. Exit stops and joins the managed node.

Open **Block explorer** to configure the Explorer data sources.
Desktop loads the Explorer from the sibling `explorernext` crate in an isolated window.
Select the runtime under **Explorer → Advanced settings**. Existing settings use
Tokio by default. The independent backend runs Explorer and its local Hascan
query listener on async-executor and async-net. Desktop saves the selection as
`"runtime": "tokio"` or `"runtime": "async"` in `explorer/settings.json`.
Changing the runtime reuses the existing index and checkpoint.
Its loopback service and any local index worker stay running until you stop them or exit Desktop.
Caching is off by default. The shipped application runs without Node.js.

## Language

Use **简体中文** or **English** in the toolbar or under **Settings**. Desktop
saves the language in its application data and applies it to an open Explorer
window. The page path, query parameters and fragment stay in place, and indexing
continues with the same checkpoint and listeners.

## Watch and offline wallets

The **Wallet** page in the normal workspace stores public watch addresses and
labels on the device. Add them directly or import a public account file from
the offline wallet. Choose a Next node in the transaction center to request a public balance. The standard build is read-only. Starting a managed full node never selects it for the wallet. Select a saved or independent Next node explicitly and review its URL. Older HTTP sources support manual, unverified reads only.

Existing DevKit selections are unavailable in standard builds. Test-chain storage and transaction history remain on disk. They are never converted to mainnet. Mainnet payments require both `mainnet-candidate` and `--mainnet-payments` on each machine. The online wallet also requires the verified, synced `http://127.0.0.1:8082` Next endpoint.

The optional isolated chain acceptance suite
is maintained separately. The desktop manifests, lockfile and tests have no
dependency on the compiler or the acceptance suite.

Build with the frontend embedded to open the independent Linux offline wallet.

```sh
npm --prefix ui run build
cargo build -p hacash-desktop --features custom-protocol
./target/debug/hacash-desktop --offline
```

The offline wallet can create random accounts, import MoneyNex account recovery
information, manage watch addresses, lock the wallet, export encrypted backups
and restore to an empty wallet directory. The wallet unlock password is separate
from the MoneyNex account password used to recover an account. Restoring a backup
requires the password that was in use when the backup was made. Update the backup
after account changes. Keep the password and backup separately available for recovery.

Sensitive inputs and account confirmation use a local native window. The offline
WebView has only offline wallet commands, and the normal workspace has only public
watch wallet commands. Set the offline language using its own toolbar. Disconnect
network access at the operating system level when using an offline machine.
