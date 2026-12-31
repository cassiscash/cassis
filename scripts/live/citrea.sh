#!/usr/bin/env bash
# Citrea testnet cBTC, the network `citrea::testnet`.
#
#   scripts/live/citrea.sh address <node>
#   scripts/live/citrea.sh balance <node>
#   scripts/live/citrea.sh send <node> <0x address> <sats>
#
# <node> may be a running daemon (through its admin interface) or a
# stopped wallet. Fund an address from a Citrea testnet faucet.
set -euo pipefail
source "$(dirname "$0")/env.sh"

case "${1:-}" in
  address)
    node="$2"
    if daemon_up "$node"; then
      wallet_address "$node" "$C" Citrea
    else
      cassis "$node" citrea --network "$C" address
    fi
    ;;
  balance)
    node="$2"
    if daemon_up "$node"; then
      wallet_balance "$node" "$C"
    else
      cassis "$node" citrea --network "$C" balance
    fi
    ;;
  send)
    node="$2" to="$3" sats="$4"
    if daemon_up "$node"; then
      wallet_op "$node" "$C" send \
        "\"to\":$(jq -Rn --arg to "$to" '$to'),\"amount_sat\":$sats"
    else
      cassis "$node" citrea --network "$C" send --to "$to" --amount-msat "$((sats * 1000))"
    fi
    ;;
  *) echo "usage: $0 address <node> | balance <node> | send <node> <address> <sats>" >&2; exit 1 ;;
esac
