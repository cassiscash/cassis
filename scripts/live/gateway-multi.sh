#!/usr/bin/env bash
# `cassis-gateway-multi` (from the sibling checkout) as a gateway of the
# live tests, at $LIVE/nodes/gateway-multi, admin on 7982 and website on
# 8082. It takes payments on $OFFLINE_NETWORKS (default both local mints)
# and lets any preimage server serve its payees.
#
#   scripts/live/gateway-multi.sh start
#   scripts/live/gateway-multi.sh stop
#   scripts/live/gateway-multi.sh endpoints
#       the flags of `cassis-wallet receive`/`authorize` to go through it
#       and the preimage server (which offline.sh starts)
#
# GATEWAY=multi makes offline.sh use this gateway instead of the plain
# one: `GATEWAY=multi scripts/live/offline.sh start`.
set -euo pipefail
source "$(dirname "$0")/env.sh"

NAME=gateway-multi
HOME_DIR="$LIVE/nodes/$NAME"
NETWORKS="${OFFLINE_NETWORKS:-$M1 $M2}"

write_config() {
  local config="$HOME_DIR/config.toml" seed
  [ -f "$config" ] && return 0
  mkdir -p "$HOME_DIR"
  seed="$("$CASSIS_WALLET" --home "$LIVE/nodes/$NAME.seedgen" seed 2> /dev/null)"
  (
    umask 077
    cat > "$config" << TOML
# cassis-gateway-multi config for the live tests
mnemonic = "$seed"

[networks]

[preimage_servers]
accept_all = true

[web]
listen = "127.0.0.1:8082"

[admin]
listen = "127.0.0.1:$(admin_port "$NAME")"
TOML
  )
}

endpoint() {
  admin_text "$NAME" identity/key/value
  admin_text "$NAME" identity/relay/value
}

case "${1:-}" in
  start)
    [ -x "$CASSIS_GATEWAY_MULTI" ] || {
      echo "$CASSIS_GATEWAY_MULTI is missing: cargo build ../cassis_gateway_multi" >&2
      exit 1
    }
    write_config
    start_daemon "$NAME" "$CASSIS_GATEWAY_MULTI" --home
    for network in $NETWORKS; do
      network_add "$NAME" "$network"
    done
    for network in $NETWORKS; do
      network_open "$NAME" "$network"
    done
    ;;
  stop)
    "$LIVE_SCRIPTS/node.sh" stop "$NAME"
    ;;
  endpoints)
    { read -r gateway; read -r gateway_relay; } <<< "$(endpoint)"
    { read -r preimage; read -r preimage_relay; } <<< "$(
      admin_text preimage identity/key/value
      admin_text preimage identity/relay/value
    )"
    echo "--gateway $gateway --gateway-relay $gateway_relay --ps $preimage --ps-relay $preimage_relay"
    ;;
  *) echo "usage: $0 start | stop | endpoints" >&2; exit 1 ;;
esac
