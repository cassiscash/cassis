#!/usr/bin/env bash
# Bark on Second's signet ark server, the network `bark::signet`.
# Test sats come from https://signet.2nd.dev (or any signet source) to
# the wallet's on-chain address, then `onboard` moves them into Ark.
#
#   scripts/live/bark.sh address <node> [label start]
#       its Ark and on-chain addresses (default: the on-chain one)
#   scripts/live/bark.sh balance <node>
#   scripts/live/bark.sh onboard <node>
#       move confirmed on-chain coins into Ark VTXOs
#   scripts/live/bark.sh send <node> <ark or bitcoin address> <sats>
#
# <node> may be a running daemon (through its admin interface) or a
# stopped wallet.
set -euo pipefail
source "$(dirname "$0")/env.sh"

case "${1:-}" in
  address)
    node="$2" label="${3:-On-chain}"
    if daemon_up "$node"; then
      wallet_address "$node" "$B" "$label"
    else
      cassis "$node" bark --network "$B" address
    fi
    ;;
  balance)
    node="$2"
    if daemon_up "$node"; then
      wallet_balance "$node" "$B"
    else
      cassis "$node" bark --network "$B" balance
    fi
    ;;
  onboard)
    node="$2"
    if daemon_up "$node"; then
      wallet_op "$node" "$B" onboard
    else
      cassis "$node" bark --network "$B" onboard
    fi
    ;;
  send)
    node="$2" to="$3" sats="$4"
    if daemon_up "$node"; then
      wallet_op "$node" "$B" send \
        "\"to\":$(jq -Rn --arg to "$to" '$to'),\"amount_sat\":$sats"
    else
      cassis "$node" bark --network "$B" send --to "$to" --amount-sat "$sats"
    fi
    ;;
  *) echo "usage: $0 address <node> [label] | balance <node> | onboard <node> | send <node> <address> <sats>" >&2; exit 1 ;;
esac
