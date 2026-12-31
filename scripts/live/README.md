# Live tests

Manual end-to-end tests of `cassis-wallet` wallets, `cassis-routerd`
routers, and `cassis-gateway` and `cassis-preimage-server` on real test
networks, replacing the old `cassis-playground`. Everything runs
on **mutinynet** (through its esplora, `https://mutinynet.com/api`; no
bitcoind) and **Rootstock testnet**, plus local fake-wallet cashu mints.
Payments are never routed through bitcoin itself: only the "L2"
ledgers below.

| Ledger | Network id | Who runs it | Funded by |
|---|---|---|---|
| local cashu mint 1 | `cashu::127.0.0.1:3338` | us, `cdk-mintd` fakewallet | `mint.sh fund` (free) |
| local cashu mint 2 | `cashu::127.0.0.1:3339` | us, `cdk-mintd` fakewallet | `mint.sh fund` (free) |
| mutinynet cashu mint | `cashu::cashu.mutinynet.com` | public (Nutshell, 100 ppk input fee) | bolt11 via `mint.sh fund-external` |
| our federation | `fedimint::<fedimint.sh invite>` | us, 1-guardian `fedimintd` on mutinynet esplora | peg-in via `fedimint.sh fund` |
| mutinynet federation | `fedimint::fed11qgqzc2nh…` (see env.sh) | public | peg-in (down when tested) |
| our arkade operator | `arkade::127.0.0.1:7070` | us, `arkd-light` on mutinynet esplora | arknotes via `arkd.sh give` |
| public arkade operator | `arkade::mutinynet` | public | boarding + `onboard` |
| Rootstock testnet | `rootstock::testnet` | public node | `funder.sh send-rbtc` |
| Citrea testnet | `citrea::testnet` | public node | cBTC from its faucet to a wallet's address |
| local licash hub | `licash::127.0.0.1:8338` | us, `licash-hub` following mutinynet esplora | `licash.sh fund` (free mint to a node) |
| Bark signet | `bark::signet` | Second's Ark server (`ark.signet.2nd.dev`) | signet sats to its on-chain address, then `bark.sh onboard` |
| Spark regtest | `spark::regtest` | Lightspark/Breez's test deployment | Spark regtest sats to its Spark address |

Lightning (two LND nodes on mutinynet) is not covered yet: LND has no
esplora backend (only the unmerged lnd#10538), and neutrino rejects
mutinynet's 30s-block difficulty retargets.

## Layout

All state lives in `tmp/live/` (git-ignored):

```text
tmp/live/nodes/<name>/   homes (config.toml, wallet.redb, wallets; routers also router.redb)
tmp/live/nodes/<name>.log|.pid   daemons running in the background
tmp/live/mint<n>/        local cdk-mintd
tmp/live/fedimint/       our fedimintd (invite-code here)
tmp/live/arkd/           our arkd-light
tmp/live/licash/         our licash hub, its seed and database
tmp/live/cdk-cli/        cdk-cli wallet used to mint test ecash
```

Scripts (all source `env.sh`; `cassis <node> <args>` is the CLI on a
node's home):

| Script | Does |
|---|---|
| `funder.sh` | the faucet node: `address`, `balance`, `send-btc`, `send-rbtc` |
| `relay.sh` | private `nak serve` relay for route announcements |
| `mint.sh` | local mints; `fund` (free ecash), `fund-external` (real mints) |
| `fedimint.sh` | our federation: `start` (runs DKG through the guardian UI), `invite`, `fund` |
| `arkd.sh` | our operator: `start`, `fund` (on-chain float), `note`, `give` |
| `licash.sh` | our licash hub: `start`, `info`, `fund <node> <sats>` (free test notes) |
| `citrea.sh` | a Citrea testnet wallet: `address`, `balance`, `send` |
| `bark.sh` | a Bark signet wallet: `address`, `balance`, `onboard`, `send` |
| `spark.sh` | a Spark regtest wallet: `address`, `balance`, `send`, `invoice` |
| `node.sh` | `route`/`stop` routers in the background, `sync`, `pay`, `route-of`; `balance`, `address`, `onboard`, `hops` of a running router |
| `offline.sh` | the gateway and preimage server: `start`, `stop`, `endpoints` (`GATEWAY=multi` uses `cassis-gateway-multi`) |
| `gateway-multi.sh` | the multi-payee gateway from `../cassis_gateway_multi`: `start`, `stop`, `endpoints` |
| `demo.sh` | the demo payments of [DEMO.md](DEMO.md): `balances`, `online`, `offline` |
| `pay.sh` | one payment with the payee serving its invoice, or offline with `OFFLINE=1`, plus an optional failure hook |
| `up.sh` / `down.sh` | bring everything up / down again |
| `hooks/` | `pay.sh` failure hooks: `kill-router.sh`, `kill-payee.sh` |
| `arkd/build.sh` | builds `target/arkd-light` (needs go) |

Needs on `PATH`: `cdk-mintd`, `cdk-cli`, `nak`, `curl`, `jq`, `hypb` (`cargo
install --path crates/cli` in the hyperb repository, or `$HYPB`); and
`tmp/fedimintd-v0.12.1` (or `$CASSIS_FEDIMINTD`). For the added test
networks also build `licash-hub` in `../licash`
(`cargo build --manifest-path ../licash/apps/Cargo.toml -p licash-hub-service`,
or set `$LICASH_HUB`) and `cassis-gateway-multi` in `../cassis_gateway_multi`
(`cargo build` there, or set `$CASSIS_GATEWAY_MULTI`).

## Daemons

Routers, the gateway and the preimage server are daemons with no flags
but their directory. The scripts configure them through their admin
interfaces with `hypb`, at `hyperb://localhost:<port>`: routers `r<n>` on
port 7100+n, `gateway` on 7980, `preimage` on 7981. Open one in a
renderer to look around, or `hypb state hyperb://localhost:7101`.

The one thing written by hand is a router's first `config.toml`, by
`node.sh route`: the mnemonic, from the home's `config.toml`, so a wallet
home keeps its identity, and the networks' keys are added next to it; the private relay, so nothing reaches the public
ones; and its port, since they would otherwise all ask for 7979. Everything
else goes through actions, which `node.sh route` sends again on every run:
the networks and routes are in `router_networks` and `route_extras` there,
and overwrite fee changes made on a router's page.

While a daemon runs, its wallets are its own: `cassis <router>` refuses,
and `mint.sh fund`, `fedimint.sh fund` and `arkd.sh give` go through its
admin interface. A stopped one can be reached with `cassis` as ever, its
`config.toml` holding the same keys. `env.sh` has what the scripts use, as
`admin_act <name> <action> <json>` and `wallet_op`.

## First-time setup

```sh
cargo build -p cassis-wallet -p cassis-routerd -p cassis-gateway -p cassis-preimage-server
scripts/live/funder.sh address       # send mutinynet sats + tRBTC here
scripts/live/funder.sh balance

scripts/live/relay.sh start
scripts/live/mint.sh start 1; scripts/live/mint.sh start 2
scripts/live/fedimint.sh start
scripts/live/arkd.sh start && scripts/live/arkd.sh fund 30000
scripts/live/licash.sh start
source scripts/live/env.sh               # M1, M2, MM, R, C, SN, A, AL, L, B, SP
F=$(scripts/live/fedimint.sh invite)

# Routers: each comes up with its networks and routes, then is funded.
# r13-r16 are the second-leg routers cashu2 ↔ licash/Bark/Spark/Citrea
# for 2-hop routes through r1 (cashu1 ↔ cashu2).
for r in r1 r2 r3 r4 r5 r6 r7 r8 r9 r10 r11 r12 r13 r14 r15 r16; do
  scripts/live/node.sh route $r
done
N=scripts/live/node.sh
scripts/live/mint.sh fund 1 r1 10000;    scripts/live/mint.sh fund 2 r1 10000
scripts/live/mint.sh fund 2 r2 10000
scripts/live/funder.sh send-rbtc "$($N address r2 $R Rootstock)" 25000
scripts/live/fedimint.sh fund r3 20000
scripts/live/funder.sh send-rbtc "$($N address r3 $R Rootstock)" 5000   # claim gas
scripts/live/funder.sh send-btc "$($N address r4 $A Boarding)" 20000
$N onboard r4 $A                         # after the boarding tx confirms
scripts/live/arkd.sh give r5 10000
scripts/live/mint.sh fund 2 r6 10000
scripts/live/mint.sh fund-external cashu.mutinynet.com r6 20000          # prints quote + bolt11,
scripts/live/mint.sh fund-external cashu.mutinynet.com r6 20000 <quote>  # to pay from faucet.mutinynet.com
scripts/live/mint.sh fund 2 r7 10000;    scripts/live/arkd.sh give r7 6000

# Test-money routes: citrea and starknet-wbtc, our licash hub, Bark signet
# and Spark regtest. Fund each router on its non-cashu side.
scripts/live/mint.sh fund 1 r8 10000
scripts/live/mint.sh fund 1 r10 10000;   scripts/live/licash.sh fund r10 30000
scripts/live/mint.sh fund 1 r11 10000
scripts/live/mint.sh fund 1 r12 10000

# Citrea testnet cBTC (faucet to each address):
#   cassis r8 citrea --network $C address    (and r9, ivan, judy)
# Bark signet: send signet sats to the on-chain address (signet.2nd.dev),
# then, once confirmed, move them into Ark:
#   scripts/live/bark.sh address r11 On-chain
#   scripts/live/bark.sh onboard r11
# Spark regtest: send Spark regtest sats to the router's Spark address:
#   scripts/live/spark.sh address r12

# Second legs for 2-hop routes through r1 (cashu1 ↔ cashu2).
scripts/live/mint.sh fund 2 r13 15000; scripts/live/licash.sh fund r13 15000
scripts/live/mint.sh fund 2 r14 15000
scripts/live/bark.sh send r11 "$(scripts/live/bark.sh address r14 Ark)" 15000
scripts/live/mint.sh fund 2 r15 15000
scripts/live/spark.sh send r12 "$(scripts/live/spark.sh address r15)" 15000
scripts/live/mint.sh fund 2 r16 15000
scripts/live/citrea.sh send ivan "$(scripts/live/citrea.sh address r16)" 10000

# Wallets: alice pays; bob, carol, dave, erin, frank, grace, ivan (citrea),
# lara (licash), bruno (bark) and sara (spark) receive; henry pays from our
# arkd, through r7.
cassis alice enable $M1;         scripts/live/mint.sh fund 1 alice 40000
cassis carol enable $R           # needs a little RBTC for claim gas, see findings
cassis bob enable $M2; cassis dave enable $F; cassis erin enable $A; cassis frank enable $AL
cassis grace enable $MM
cassis henry enable $AL;         scripts/live/arkd.sh give henry 6000
cassis ivan enable $C            # fund its Citrea address from the faucet
cassis lara enable $L;           scripts/live/licash.sh fund lara 5000
cassis bruno enable $B; cassis sara enable $SP
# Optional reverse directions: send them some of the router's Ark/Spark funds.
#   scripts/live/bark.sh address bruno
#   scripts/live/bark.sh send r11 <bruno's ark address> 5000
#   scripts/live/spark.sh send r12 "$(scripts/live/spark.sh address sara)" 5000

# Receiving offline, with the gateway paying payees on mint 2.
scripts/live/offline.sh start;   scripts/live/mint.sh fund 2 gateway 10000
# Or the multi-payee gateway from ../cassis_gateway_multi, on the same
# networks (admin port 7982, website 8082):
GATEWAY=multi scripts/live/offline.sh start; scripts/live/mint.sh fund 2 gateway-multi 20000
```

Afterwards `scripts/live/up.sh` / `down.sh` restart it all;
`ROUTERS="r1 r2 r3" scripts/live/up.sh` starts only some routers.

`arkd.sh give` only works on a wallet without live VTXOs (finding m):
fund a wallet once, then move sats with `cassis <node> arkade send`, or
`admin_act <router> wallet.send '{"id":"…","to":"…","amount_sat":…}'`.
Our arkd's batches last 4h (`ARKD_VTXO_TREE_EXPIRY`, see `arkd.sh`):
coins older than that are swept and read as 0 until
`cassis <node> arkade --network $AL onboard` (`node.sh onboard <router>
$AL`) settles them into a new batch.

## Running payments

```sh
scripts/live/node.sh route-of $M1 $AL 1000000            # inspect the route
scripts/live/pay.sh alice $M1 bob 1000000                # 1 hop  (cashu → cashu)
scripts/live/pay.sh alice $M1 carol 1000000              # 2 hops (→ rootstock)
scripts/live/pay.sh alice $M1 dave 1000000               # 3 hops (→ fedimint)
scripts/live/pay.sh alice $M1 erin 1000000               # 4 hops (→ arkade::mutinynet)
scripts/live/pay.sh alice $M1 frank 1000000              # 5 hops (→ our arkade)
scripts/live/pay.sh alice $M1 grace 1000000              # 2 hops (→ cashu.mutinynet.com)
scripts/live/pay.sh grace $MM dave 500000                # 3 hops out of the public mint
scripts/live/pay.sh henry $AL dave 1000000              # 4 hops (arkade → cashu → rootstock → fedimint)
scripts/live/pay.sh alice $M1 ivan 1000000               # 1 hop  (cashu → citrea testnet)
scripts/live/pay.sh ivan $C alice 1000000                # 1 hop  (citrea → cashu)
scripts/live/pay.sh alice $M1 lara 1000000               # 1 hop  (cashu → our licash hub)
scripts/live/pay.sh lara $L alice 1000000                # 1 hop  (licash → cashu)
scripts/live/pay.sh alice $M1 bruno 1000000              # 1 hop  (cashu → bark signet)
scripts/live/pay.sh alice $M1 sara 1000000               # expected failure: Spark HTLC creation
OFFLINE=1 scripts/live/pay.sh alice $M1 bob 1000000      # bob offline: to the gateway, redeemed after
GATEWAY=multi OFFLINE=1 scripts/live/pay.sh alice $M1 bob 1000000  # same, through cassis-gateway-multi
```

The payer takes the cheapest announced route, so stop the routers of
a shorter one to force a longer one: for henry's route, `node.sh stop
r4; node.sh stop r5`, then restart the relay (`relay.sh stop; relay.sh
start`, it forgets their announcements) and the remaining routers.

Inspect state with `cassis <node> payments|invoices`, `node.sh hops
<router>` (counts by state, and the ones in flight) and the routers' logs
(`tmp/live/nodes/<router>.log`, kept across restarts). Expired HTLCs are
only refunded by a running router or, for a payer, by `node.sh sync alice`
once they expired.

## Failure and refund tests

`pay.sh`'s fifth argument is a hook run in the background with the
payment's short hash (its last 7 hex digits, as logs print it), to break
the payment midway:

```sh
H=scripts/live/hooks
# A router dies after accepting PREPARE: the payer fails at that hop,
# the routers before it refund at expiry.
ROUTER=r3 scripts/live/pay.sh henry $AL dave 1000000 $H/kill-router.sh
# A router dies after forwarding (AT=execute): restart it with
# `node.sh route r3`; it must settle or refund on its own.
AT=execute ROUTER=r3 scripts/live/pay.sh henry $AL dave 1000000 $H/kill-router.sh
# The payee dies once every hop is locked: everything refunds at expiry.
LAST=r3 PAYEE=dave scripts/live/pay.sh henry $AL dave 1000000 $H/kill-payee.sh
```

Then, for each test:

1. Routers refund on their own; the payer refunds its own HTLC with
   `scripts/live/node.sh sync henry` once it expired (step 3).
2. Note each lock's expiry: `locked … until <unix time>` in the routers'
   logs, and the payer's in `tmp/live/nodes/henry.pay.log`. The first
   leg expires last, over an hour later on long routes; rootstock and
   fedimint refunds wait for a few more blocks after it.
3. Once past it, every hop should log `<hash> refunded on <network>`:
   `grep <hash> tmp/live/nodes/*.log`, and `node.sh hops <router>` counts
   them as refunded on routers, `cassis henry payments` on the payer.

Restart killed routers with `node.sh route <router>` before the next
test.

## Results (2026-11-03)

Topology: `alice ─cashu1─ r1 ─cashu2─ r2 ─rootstock─ r3 ─fedimint(ours)─
r4 ─arkade::mutinynet─ r5 ─arkade(ours)─ frank`, payees at each stop;
plus `r6` between cashu2 and `cashu.mutinynet.com` (payee grace).

| Test | Result |
|---|---|
| 1 hop cashu → cashu | paid, 4s |
| 2 hops → rootstock | paid after fixes 1, 3 (2 min: Rootstock receipts) |
| 3 hops → fedimint | paid, 54s; payee nets 995 328 of 1 000 000 msat (finding d) |
| 4 hops → arkade::mutinynet | paid, 1m39s |
| 5 hops → our arkade | paid, 46s |
| 2 hops → cashu.mutinynet.com | paid, 5s; grace nets 999 of 1000 sat, r6 pays 1 sat too (input fees, finding d) |
| 3 hops cashu.mutinynet.com → fedimint | paid, 37s |
| amount above a router's liquidity | refused at PREPARE, nothing locked, 4s |
| expired invoice | refused before paying |
| invoice on a network no router reaches | "no route", nothing locked |
| router offline (stale announcement) | fails at PREPARE after a 60s connect timeout, nothing locked |
| payee offline | **all hops locked until expiry** (~1.8h), finding b |
| rootstock payee without RBTC | claim fails, route locked until expiry, finding a |
| router killed after EXECUTE, restarted | payer waits, then payee refuses: claim window passed (by design); everything refunds at expiry |
| router killed as payee claims, restarted | payer paid; restarted router finds the downstream claim on chain (fix 2) and settles |
| expired HTLCs | every stopped payment (payee offline, router killed, claim failed) refunded at every hop: routers on their own on cashu, rootstock, fedimint and arkade::mutinynet; the payer (3 payments, 3015 sat) once serving |

Arkade → cashu → rootstock → fedimint (2026-11-03, `henry ─arkade(ours)─
r7 ─cashu2─ r2 ─rootstock─ r3 ─fedimint─ dave`; r4/r5 stopped and the
relay restarted so the shorter arkade route is not announced):

| Test | Result |
|---|---|
| 3 hops arkade → fedimint | paid, 127s |
| r3 SIGKILLed right after accepting PREPARE | payer fails at hop 3 (connect timeout); r7 (cashu) and r2 (rootstock) refund on their own at expiry |
| payee SIGKILLed after every hop locked | r7 (cashu), r2 (rootstock), r3 (fedimint) refund on their own at expiry |
| payer's own arkade refunds (both tests) | **failed**: our arkd swept the VHTLC VTXOs at batch expiry (~1h, `ARKD_VTXO_TREE_EXPIRY=3584`) before the refunds opened (~1.5h); 2009 sat stuck, fix 7 |
| after fix 7, 1h batches | r7 announces 2270s; payer refuses before locking: `leg 0 would run 5520s, its router accepts at most 2270s` |
| after fix 7, 4h batches, r7 `--max-incoming-lifetime 13136` | paid, 74s |
| after fix 7, payee SIGKILLed after every hop locked | everyone refunds at expiry, the payer's arkade lock included (its batch outlived it by 2.4h) |
| alice → r1 → r7 → frank (arkade), r7 holding one 1005 sat VTXO | lock failed: 4 sat change, below the 330 sat dust limit (fix 8) |
| the same after fix 8, change would be 310 sat | refused at PREPARE, nothing locked, 4s |
| the same, 1000 sat of r7's 1005 + 2005 sat VTXOs | paid, 4s |
| the same 1.6h later, r7's 2010 sat change expiring 10 min before the HTLC deadline + margin | r7 refreshes it into a new batch (expiring 3.5h later), then locks: paid, 6s |

### Fixed

1. **Rootstock claims ran out of gas.** `claim()` had a fixed 30k limit
   but needs more before its storage-clear refund (net ~26k); `lock()`
   used 45.6k of 50k. Transactions now use the node's estimate + 25%.
2. **Rootstock senders could not see claims.** `check_outgoing_htlc`
   used `eth_getLogs`, which public Rootstock nodes do not serve
   (`-32601`): a router whose downstream claimed while COMMIT was lost
   would never learn the preimage. Falls back to `swaps()` and scanning
   blocks back from the tip for the `claim`/`refund` transaction.
3. **Rootstock timelocks were too short.** Blocks were assumed to be
   30s; testnet averages ~25s, so refunds opened before the agreed
   expiry, and the receiver's check failed at random at the boundary.
   Both sides now count 20s blocks, and the sender adds 10 blocks.
4. **Fedimint expirations assumed 10-minute blocks.** On a mutinynet
   (signet) federation, contracts expired 20× sooner than agreed: a
   router with fedimint as its incoming leg could see it refunded while
   its outgoing leg was still claimable. The interval now follows the
   federation's network (30s on signet).
5. **`invoice --wait` ignored Ctrl-C** (a network client installs its
   own SIGINT handler); it now stops on it.
6. **Settled hops were claimed again until they expired.** The settle
   loop worked on a hop listed at the start of its pass; when the
   payer's COMMIT settled it meanwhile, the loop found the downstream
   claim, claimed the incoming HTLC a second time (`Token Already
   Spent`, `swap has no Ether locked`), overwrote `Settled` and retried
   until expiry, ending `Failed`. No funds lost; it now reloads the hop.
7. **Arkade HTLCs could outlive their batch.** An offchain VTXO expires
   with the batch it descends from, after which the operator sweeps it
   and it can no longer be spent offchain: a VHTLC locked for longer
   could neither be refunded nor claimed (arkd: `VTXO_RECOVERABLE`), and
   the payer's payment stayed `Pending` forever. Now an HTLC must be
   over 20 minutes before its VHTLC's batch expires: receivers reject
   VHTLCs that are not, senders refresh soon-expiring coins into a new
   batch before locking, and routers announce
   `max_incoming_lifetime_secs` (the operator's batch lifetime, learnt
   from the wallet's VTXOs, less the margin; or a route's
   `max_incoming_lifetime_secs`), which payers plan within and PREPARE
   enforces. *That lifetime has since been removed everywhere, waiting
   for a better rule; receivers still reject VHTLCs too close to their
   batch's expiry, and senders still refresh before locking.*
8. **Arkade sends could leave dust change.** The SDK's coin selection
   adds one more VTXO when the change would be below the operator's
   dust limit, but fails (`AMOUNT_TOO_LOW`) when there is none left,
   after the router had accepted PREPARE and the upstream HTLC was
   locked. `can_send` now refuses such amounts at PREPARE.

### Open findings

a. A Rootstock payee with no RBTC cannot claim (`the sender account
   doesn't exist`); nothing checks `can_receive` when creating the
   invoice, so the route is locked until expiry.
b. The payer locks every hop before it ever contacts the payee: an
   offline payee ties up the whole route's liquidity until expiry.
   Pinging the payee first would avoid most of it.
c. Announcements of dead routers stay on the relay, so the same dead
   route is retried; connect timeouts take 60s; no alternative route.
d. Payee-side ledger costs come out of the invoice amount: fedimint
   claim fees (995 328 of 1 000 000 msat with base fees on), Rootstock
   claim gas (~18 sat), cashu.mutinynet.com input fees (1 sat each side).
e. `invoice --network X` accepts networks the node has not enabled; it
   would never claim such an invoice.
f. A second process on a home whose fedimint client is open (e.g. a
   leftover `invoice --wait`) hangs silently on the database lock.
g. Payers keep retrying a hop after the payee's claim window closed.
h. The public mutinynet federation (`fedimintd.fediminttwo.mutinynet.com`)
   refused connections; cassis only says "Failed to download client
   config".
i. `cassis-lnd` also converts expiries at 600s/block and `lightning`
   takes no parameter: a mutinynet LND router would announce the same
   `lightning` network as mainnet ones.
j. `invoice --expires-in 1` fails ("must be in the future") because
   opening networks takes longer than the expiry.
k. cashu.mutinynet.com rate-limits per IP (`Rate limit exceeded`), and
   cdk-cli's quote wait polls fast enough to trip it indefinitely: a
   cassis wallet polling a public mint for long could hit the same.
l. Wallet VTXOs expire with their batch too and nothing renews them
   unless an HTLC is about to be locked: a swept wallet VTXO reads as 0
   until `onboard` settles it into a new batch (henry's 4985 sat, r7's
   2005 sat). The two VHTLCs swept before fix 7 (2009 sat) stay
   recoverable at our arkd; spending them needs a batch intent, which
   ark-client 0.12 does not expose for custom scripts.
m. Redeeming an arknote into a wallet that already holds a live VTXO
   fails (`mismatch between VTXO count (2) and connector count (1)`):
   the SDK settles the note together with the VTXO and arkd builds a
   connector for the VTXO only. `arkd.sh give` only works on wallets
   without live VTXOs.
n. Fedimint HTLCs have no margin between sender and receiver: the sender
   locks as many blocks as the time left, and the receiver refuses if
   fewer are left when it verifies, so the block count moving in between
   refuses a good HTLC (`contract expires before the expiry`, 1 of 9 hops
   on 2026-11-09) after it was funded, locking the route until expiry.
o. routerd cannot raise what a network derives for
   `max_incoming_lifetime_secs` as `enable --max-incoming-lifetime` could:
   a route's value only shortens it. A router whose wallet only ever held
   VTXOs of an operator's older, shorter batches (r5) announces too little,
   and finding m keeps it from getting a new one. *Moot: the lifetime is
   gone.*
p. Payers do not try another route when the cheapest cannot carry the
   payment's lifetime (`leg N would run ...`), though a longer one could.
   *Moot as written: payers plan within no lifetime now.*
q. Payee wallets warn `listing invoices: decode record: invoice names
   another endpoint than its payee` on invoices stored before 6c2ebe5.

## Results: additional test networks (2026-12-31)

Topology added to the live setup: `r8` cashu1 ↔ Citrea testnet, `r10`
cashu1 ↔ our licash hub (`licash::127.0.0.1:8338`), `r11` cashu1 ↔ Bark
signet (`bark::signet`) and `r12` cashu1 ↔ Spark regtest
(`spark::regtest`). Payees: ivan on Citrea, lara on licash, bruno on
Bark, sara on Spark. The licash hub ran locally on mutinynet's esplora
and minted free test notes; Citrea wallets were funded from its faucet;
r12 got 100 000 Spark regtest sats; r11 was funded with signet sats and
onboarded into Ark (signet board needed 3 confirmations, about 45 min
in this run).

| Test | Result |
|---|---|
| alice cashu1 → ivan Citrea (1 hop) | paid, claimed, 23s |
| ivan Citrea → alice cashu1 (1 hop) | paid, claimed, 31s |
| alice cashu1 → lara licash (1 hop) | paid, claimed, 3s |
| lara licash → alice cashu1 (1 hop) | paid, claimed, 4s |
| alice cashu1 → bruno Bark (1 hop) | paid, claimed, 5s |
| normal Ark transfer, r11 → bruno | sent, 5 000 sat |
| bruno Bark → alice cashu1 (1 hop) | refused before locking: `could not buy upfront credits: cannot fund the first HTLC on bark::signet: invalid: the server's VTXOs live 144 blocks, too few for an HTLC of 184` |
| Spark normal transfer, r12 → sara | sent, 5 000 sat |
| alice cashu1 → sara Spark (1 hop) | **expected failure** at Spark HTLC creation, 11s; `hop 1 failed: the outgoing network refused to fund the HTLC: network: spark: Generic error: HTLC creation failed after 3 retries due to leaf spending errors` |
| sara Spark → alice cashu1 (1 hop) | **expected failure** at Spark HTLC creation before any lock, 13s; `hop 1: could not buy upfront credits: cannot fund the first HTLC on spark::regtest: network: spark: Generic error: HTLC creation failed after 3 retries due to leaf spending errors` |
| OFFLINE=1 alice cashu1 → bob cashu2 via `cassis-gateway-multi` | paid, redeemed, 2s |
| OFFLINE=1 ivan Citrea → bob cashu2 via `cassis-gateway-multi` | paid, redeemed, 20s |
| OFFLINE=1 alice cashu1 → bob cashu2 via plain `cassis-gateway` | paid, redeemed, 3s |

### 2-hop routes (through r1 cashu1 ↔ cashu2 and r13-r16)

| Test | Result |
|---|---|
| alice cashu1 → lara licash (r1 + r13) | paid, claimed, 4s |
| lara licash → alice cashu1 (r13 + r1) | paid, claimed, 5s |
| alice cashu1 → ivan Citrea (r1 + r16) | paid, claimed, 16s |
| ivan Citrea → alice cashu1 (r16 + r1) | paid, claimed, 42s |
| alice cashu1 → bruno Bark (r1 + r14) | paid, claimed, 8s |
| bruno Bark → alice cashu1 (r14 + r1) | refused before locking: same 144-block Bark VTXO lifetime limit (`HTLC of 184`) |
| alice cashu1 → sara Spark (r1 + r15) | expected failure at hop 2 Spark HTLC creation, 12s |
| sara Spark → alice cashu1 (r15 + r1) | expected failure at hop 1 Spark HTLC creation, 9s |

Bark's public signet server gives VTXOs a 144-block lifetime. A payer
locking on Bark needs the outgoing HTLC plus its exit margin to fit in
that (184 blocks here, from Bark's 30h incoming margin over 10-minute
signet blocks), so Bruno→cashu is refused before locking while
cashu→Bruno and normal Ark transfers work. The first signet faucet tx
was actually sent on mutinynet; its 100 000 sats sit at r11's on-chain
address on mutinynet, which `bark::signet` does not watch.

Spark normal transfers work (the wallet has balance and can pay a Spark
address), but user-to-user HTLCs fail in the Breez SDK before any Spark
leaf moves: the operators answer `initiate_preimage_swap_v3` with
`PermissionDenied: consensus initiate preimage swap failed: prepare
failed: ... session identity does not match request identity`. The SDK
treats `PermissionDenied` as a leaf-spending error, refreshes leaves and
retries three times, then reports `HTLC creation failed after 3 retries
due to leaf spending errors`. (The payer's cashu HTLC in the first test
stayed locked until its expiry and is refunded by a serving node.)
