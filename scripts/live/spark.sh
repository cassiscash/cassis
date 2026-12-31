#!/usr/bin/env bash
# Spark's regtest deployment, the network `spark::regtest`. Test sats
# come from Spark's regtest faucet or another Spark regtest wallet, to
# the wallet's Spark address.
#
#   scripts/live/spark.sh address <node>
#   scripts/live/spark.sh balance <node>
#   scripts/live/spark.sh send <node> <spark address> <sats>
#   scripts/live/spark.sh invoice <node> <sats>
#       print a Lightning invoice to fund <node> with and wait for it;
#       run in the background to hand the invoice out (the first line is
#       the invoice)
#
# <node> may be a running daemon (address, balance, send through its
# admin interface); invoice is a wallet command, so stop a daemon first.
set -euo pipefail
source "$(dirname "$0")/env.sh"

case "${1:-}" in
  address)
    node="$2"
    if daemon_up "$node"; then
      wallet_address "$node" "$SP" Spark
    else
      cassis "$node" spark --network "$SP" address
    fi
    ;;
  balance)
    node="$2"
    if daemon_up "$node"; then
      wallet_balance "$node" "$SP"
    else
      cassis "$node" spark --network "$SP" balance
    fi
    ;;
  send)
    node="$2" to="$3" sats="$4"
    if daemon_up "$node"; then
      wallet_op "$node" "$SP" send \
        "\"to\":$(jq -Rn --arg to "$to" '$to'),\"amount_sat\":$sats"
    else
      cassis "$node" spark --network "$SP" send --to "$to" --amount-sat "$sats"
    fi
    ;;
  invoice)
    node="$2" sats="$3"
    if daemon_up "$node"; then
      echo "$node is a running daemon: stop it to fund it with an invoice" >&2
      exit 1
    fi
    cassis "$node" spark --network "$SP" invoice --amount-sat "$sats"
    ;;
  *) echo "usage: $0 address <node> | balance <node> | send <node> <address> <sats> | invoice <node> <sats>" >&2; exit 1 ;;
esac
