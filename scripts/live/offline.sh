#!/usr/bin/env bash
# Receiving offline: a gateway and a preimage server, daemons with their
# homes at $LIVE/nodes/{gateway,preimage}, configured through their admin
# interfaces (see env.sh). With GATEWAY=multi, `gateway-multi.sh` is the
# gateway instead (home gateway-multi, admin 7982).
#
#   scripts/live/offline.sh start      run both, on $OFFLINE_NETWORKS (by
#                                      default both local mints); logs at
#                                      $LIVE/nodes/{gateway,preimage}.log
#   scripts/live/offline.sh stop
#   scripts/live/offline.sh endpoints  the flags of `cassis-wallet receive`
#                                      and `authorize` to go through them
#
# Fund the gateway with what it pays payees from, while it runs: it is a
# <node> to `mint.sh fund`, and `node.sh balance`. pay.sh with OFFLINE=1
# runs a payment through them.
set -euo pipefail
source "$(dirname "$0")/env.sh"

NETWORKS="${OFFLINE_NETWORKS:-$M1 $M2}"
gateway_name="$([ "${GATEWAY:-}" = multi ] && echo gateway-multi || echo gateway)"

# What a client needs to reach a daemon: its id and relay, one per line.
endpoint() {
  admin_text "$1" identity/key/value
  admin_text "$1" identity/relay/value
}

# The preimage server has no network actions: its networks are edited in
# its config file, which it follows while running.
preimage_configure() {
  local config="$LIVE/nodes/preimage/config.toml" network
  mkdir -p "$LIVE/nodes/preimage"
  if [ ! -f "$config" ]; then
    cat > "$config" << TOML
[networks]

[web]
listen = ""

[admin]
listen = "127.0.0.1:$(admin_port preimage)"
TOML
  fi
  for network in $NETWORKS; do
    grep -qF "[networks.\"$network\"]" "$config" ||
      printf '\n[networks."%s"]\n' "$network" >> "$config"
  done
}

preimage_open() {
  local network check="true"
  for network in $NETWORKS; do
    check="$check && t.includes(\"$network\")"
  done
  admin_js preimage "until(() => {
    const found = element(\"identity/networks/value\");
    const t = found ? found.attrs.text : \"\";
    return ($check) ? true : undefined;
  }, 180);"
}

case "${1:-}" in
  start)
    if [ "$gateway_name" = gateway-multi ]; then
      "$LIVE_SCRIPTS/gateway-multi.sh" start
    else
      start_daemon gateway "$CASSIS_GATEWAY" --home
      for network in $NETWORKS; do
        network_add gateway "$network"
      done
      for network in $NETWORKS; do
        network_open gateway "$network"
      done
    fi
    preimage_configure
    start_daemon preimage "$CASSIS_PREIMAGE_SERVER" --home
    preimage_open
    ;;
  stop)
    "$LIVE_SCRIPTS/node.sh" stop "$gateway_name"
    "$LIVE_SCRIPTS/node.sh" stop preimage
    ;;
  endpoints)
    { read -r gateway; read -r gateway_relay; } <<< "$(endpoint "$gateway_name")"
    { read -r preimage; read -r preimage_relay; } <<< "$(endpoint preimage)"
    echo "--gateway $gateway --gateway-relay $gateway_relay --ps $preimage --ps-relay $preimage_relay"
    ;;
  *) echo "usage: $0 start | stop | endpoints" >&2; exit 1 ;;
esac
