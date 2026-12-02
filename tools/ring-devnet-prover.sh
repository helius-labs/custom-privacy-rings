#!/usr/bin/env bash
# Loopback ring prover for devnet on port 3001 that reads the key registry from the hosted ring indexer.
set -euo pipefail
: "${RING_DEVNET_INDEXER_URL:?set RING_DEVNET_INDEXER_URL to the hosted ring indexer}"
cd "$(dirname "${BASH_SOURCE[0]}")/.."

just_bin="${JUST:-just}"
port=3001
url="http://127.0.0.1:$port"
workdir=target/ring-devnet
log="$workdir/prover.log"

"$just_bin" check-custom-ring-test-keys
keys_dir="$("$just_bin" --evaluate spp-keys-dir)"
mkdir -p "$workdir"
pid_file="$workdir/prover.pid"
if [[ -f "$pid_file" ]]; then
    old_pid="$(cat "$pid_file" 2>/dev/null || true)"
    if [[ "$old_pid" =~ ^[0-9]+$ ]] && ps -o command= -p "$old_pid" 2>/dev/null | grep -q 'prover-server'; then
        kill "$old_pid" 2>/dev/null || true
    fi
fi
for pid in $(lsof -ti "tcp:$port" -sTCP:LISTEN 2>/dev/null || true); do
    if ! ps -o command= -p "$pid" 2>/dev/null | grep -q 'prover-server'; then
        echo "port $port is held by another process (pid $pid)" >&2
        exit 1
    fi
    kill "$pid" 2>/dev/null || true
done
for _ in $(seq 1 50); do
    lsof -ti "tcp:$port" -sTCP:LISTEN >/dev/null 2>&1 || break
    sleep 0.2
done
for pid in $(lsof -ti "tcp:$port" -sTCP:LISTEN 2>/dev/null || true); do
    if ! ps -o command= -p "$pid" 2>/dev/null | grep -q 'prover-server'; then
        echo "port $port is held by another process (pid $pid)" >&2
        exit 1
    fi
    kill -9 "$pid" 2>/dev/null || true
done
sleep 1
PROVER_INDEXER_URL="$RING_DEVNET_INDEXER_URL" nohup target/prover-server start --keys-dir "$keys_dir" \
    --prover-address "127.0.0.1:$port" --metrics-address 127.0.0.1:9998 --auto-download=true \
    ${ZOLANA_PROVER_REDIS_URL:+--redis-url "$ZOLANA_PROVER_REDIS_URL"} \
    > "$log" 2>&1 &
echo "$!" > "$pid_file"
printf 'waiting for prover %s ' "$url"
for _ in $(seq 1 120); do
    if curl -sf --max-time 5 "$url/health" >/dev/null 2>&1; then
        echo " ready"
        echo "  prover    $url  (indexer $RING_DEVNET_INDEXER_URL, log $log)"
        echo "stop with 'just ring-devnet-services-stop'"
        exit 0
    fi
    printf '.'
    sleep 1
done
echo " timed out"
echo "the prover did not become ready, see $log" >&2
exit 1
