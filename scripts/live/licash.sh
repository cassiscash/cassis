#!/usr/bin/env bash
# Our licash hub on mutinynet, reached at `licash::127.0.0.1:8338`:
# test money notes are minted by it freely (`--beyond-lent`) straight to
# a live node's licash address.
#
#   scripts/live/licash.sh start
#   scripts/live/licash.sh stop
#   scripts/live/licash.sh info           the hub's info, including height
#   scripts/live/licash.sh fund <node> <sats>
#       mint sats for <node> and claim the lock into its wallet; <node>
#       may be a running daemon (through its admin interface)
#   scripts/live/licash.sh mint <address hex> <sats>
#       mint notes to a Licash address (prints the lock claim)
#
# Needs `licash-hub`, from `$LICASH_SRC` (see env.sh) or on PATH. The hub
# follows mutinynet's esplora and charges no fees.
set -euo pipefail
source "$(dirname "$0")/env.sh"

DATA="$LIVE/licash"
HUB_URL="http://127.0.0.1:8338"
HUB_PIDFILE="$DATA/hub.pid"

hub() { "$LICASH_HUB" --data "$DATA/hub" "$@"; }

# Wait until the hub's scan has reached mutinynet's tip, so that its
# locks are admitted.
wait_synced() {
  local waited=0 height tip
  while :; do
    height="$(curl -sf "$HUB_URL/v1/info" | jq -r '.locks.height // empty' 2> /dev/null || true)"
    tip="$(curl -sf "$MUTINYNET_ESPLORA/blocks/tip/height" 2> /dev/null || true)"
    if [ -n "$height" ] && [ -n "$tip" ] && [ "$height" -ge "$tip" ] 2> /dev/null; then
      echo "licash hub at 127.0.0.1:8338 (height $height)"
      return 0
    fi
    if [ "$waited" -ge 600 ]; then
      echo "licash hub did not reach the tip (hub $height, tip $tip); see $DATA/hub.log" >&2
      return 1
    fi
    sleep 1
    waited=$((waited + 1))
  done
}

# mint <address hex> <sats>: print `<lock> <preimage>`.
mint_to() {
  local address="$1" sats="$2" out line
  out="$(hub mint --to "$address" --sat "$sats" --beyond-lent)"
  line="$(printf '%s\n' "$out" | grep '^licash-wallet lock claim' | tail -1)"
  [ -n "$line" ] || {
    echo "unexpected licash-hub mint answer: $out" >&2
    return 1
  }
  printf '%s %s\n' "$(awk '{print $(NF-1)}' <<< "$line")" "$(awk '{print $NF}' <<< "$line")"
}

case "${1:-}" in
  start)
    [ -x "$LICASH_HUB" ] || {
      echo "$LICASH_HUB is missing: build licash-hub (see scripts/live/README.md)" >&2
      exit 1
    }
    mkdir -p "$DATA/hub"
    if [ -f "$HUB_PIDFILE" ] && kill -0 "$(cat "$HUB_PIDFILE")" 2> /dev/null; then
      echo "licash hub already running (pid $(cat "$HUB_PIDFILE"))"
      wait_synced
      exit 0
    fi
    [ -f "$DATA/hub/seed" ] || hub init > /dev/null
    setsid nohup "$LICASH_HUB" --data "$DATA/hub" run \
      --listen 127.0.0.1:8338 \
      --network mutinynet \
      --chain "esplora+$MUTINYNET_ESPLORA" \
      --chain-poll 5 \
      --spend-fee-base 0 \
      --lock-fee-base 0 \
      --refund-fee-base 0 \
      --output-fee-msat 0 \
      >> "$DATA/hub.log" 2>&1 &
    echo $! > "$HUB_PIDFILE"
    until curl -sf "$HUB_URL/v1/info" > /dev/null; do
      kill -0 "$(cat "$HUB_PIDFILE")" 2> /dev/null || {
        echo "licash hub exited; end of $DATA/hub.log:" >&2
        tail -5 "$DATA/hub.log" >&2
        exit 1
      }
      sleep 0.5
    done
    wait_synced
    ;;
  stop)
    if [ -f "$HUB_PIDFILE" ]; then
      kill -INT "$(cat "$HUB_PIDFILE")" 2> /dev/null || true
      rm -f "$HUB_PIDFILE"
    fi
    ;;
  info)
    curl -sf "$HUB_URL/v1/info" | jq .
    ;;
  mint)
    hub mint --to "$2" --sat "$3" --beyond-lent
    ;;
  fund)
    node="$2" sats="$3"
    if daemon_up "$node"; then
      address="$(wallet_address "$node" "$L" Licash)"
      read -r lock preimage <<< "$(mint_to "$address" "$sats")"
      wallet_op "$node" "$L" redeem "\"token\":\"lock:$lock:$preimage\""
    else
      address="$(cassis "$node" licash --network "$L" address)"
      read -r lock preimage <<< "$(mint_to "$address" "$sats")"
      cassis "$node" licash --network "$L" claim --lock "$lock" --preimage "$preimage"
    fi
    ;;
  *) echo "usage: $0 start | stop | info | mint <address> <sats> | fund <node> <sats>" >&2; exit 1 ;;
esac
