#!/bin/sh
# Starts the lab, the service, the site and a real collector, then uses them in a browser. Needs root, DATABASE_URL, Go, nginx, sshd.
set -eu
cd "$(dirname "$0")/../.."
export ENVIRONMENT=test RATELIMIT_ENABLED=false SSO_ALLOW_LOCAL=true COLLECTOR_POLL_SECONDS=2 JWT_SECRET_KEY="$(openssl rand -hex 32)"
export VITE_API_URL=http://127.0.0.1:8099 CORS_ORIGINS=http://127.0.0.1:3999 FRONTEND_URL=http://127.0.0.1:3999
WORK="$(mktemp -d)"; export COLLECTOR_HOME="$WORK/collector" COLLECTOR="$WORK/quantumguard-collector"
(cd collector && CGO_ENABLED=0 go build -o "$COLLECTOR" ./cmd/collector)
mkdir "$COLLECTOR_HOME"
cat > "$COLLECTOR_HOME/collector.json" <<J
{"api": "http://127.0.0.1:8099", "allow_networks": ["10.77.0.0/27"], "deny_networks": ["10.77.0.24"], "allow_computer": true, "folders": ["$WORK/lab"]}
J
(cd dashboard && npm run build >/dev/null)
python lab/lab.py "$WORK/lab" > "$WORK/lab.log" 2>&1 & ONE=$!
python -m uvicorn main:app --port 8099 >"$WORK/api.log" 2>&1 & TWO=$!
python tests/e2e/serve.py "$PWD/dashboard/build" 3999 & THREE=$!
trap 'kill $ONE $TWO $THREE 2>/dev/null; wait $ONE 2>/dev/null' EXIT
for i in $(seq 60); do grep -q "lab runs" "$WORK/lab.log" && break; sleep 1; done
grep -q "lab runs" "$WORK/lab.log" || { cat "$WORK/lab.log"; exit 1; }
for i in $(seq 60); do curl -sf --noproxy 127.0.0.1 http://127.0.0.1:8099/health >/dev/null && break; sleep 1; done
python tests/e2e/enterprise.py "${1:-/tmp/shots}" || { grep -v INFO "$WORK/api.log" | tail -15; cat "$COLLECTOR_HOME/log" 2>/dev/null | tail; exit 1; }
