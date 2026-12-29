#!/bin/sh
# Builds the site for two addresses at once and runs corporate.py. Needs DATABASE_URL.
set -eu
cd "$(dirname "$0")/../.."
export ENVIRONMENT=test RATELIMIT_ENABLED=false SSO_ALLOW_LOCAL=true JWT_SECRET_KEY="$(openssl rand -hex 32)"
export CORS_ORIGINS=http://localhost:3998,http://127.0.0.1:3999 FRONTEND_URL=http://localhost:3998 PUBLIC_API_URLS=http://localhost:8099,http://127.0.0.1:8099
export VITE_SITES="http://localhost:3998=http://localhost:8099,http://127.0.0.1:3999=http://127.0.0.1:8099" VITE_API_URL=
export MAILBOX="$(mktemp -d)" SMTP_HOST=localhost SMTP_PORT=9465 SMTP_USER=mailer@quantumguard.test SMTP_PASSWORD="only for this test" MAIL_FROM="QuantumGuard <mailer@quantumguard.test>"
(cd dashboard && npm run build >/dev/null)
python tests/mailbox.py 9465 "$MAILBOX" & ONE=$!
python tests/company.py 9300 & TWO=$!
sleep 2
SSL_CERT_FILE="$MAILBOX/cert.pem" python -m uvicorn main:app --port 8099 >"$MAILBOX/api.log" 2>&1 & THREE=$!
python tests/e2e/serve.py "$PWD/dashboard/build" 3999 & FOUR=$!
python tests/e2e/serve.py "$PWD/dashboard/build" 3998 & FIVE=$!
trap 'kill $ONE $TWO $THREE $FOUR $FIVE 2>/dev/null' EXIT
sleep 8
python tests/e2e/corporate.py "${1:-/tmp/shots}" || { tail -20 "$MAILBOX/api.log"; exit 1; }
