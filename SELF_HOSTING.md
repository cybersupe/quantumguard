# 🖥️ Self-Hosting QuantumGuard

Host QuantumGuard entirely on your own infrastructure. Your code never leaves your network.

---

## Why Self-Host?

- **Privacy** — Code stays inside your network. Nothing sent to external servers.
- **Data residency** — You choose where scans run and where results are stored
- **Speed** — No internet latency for scanning large repos
- **Control** — Customize patterns, rate limits, and features
- **Enterprise** — Run behind your firewall

---

## Requirements

| Tool | Version | Download |
|------|---------|---------|
| Python | 3.10+ | python.org/downloads |
| Node.js | 18+ | nodejs.org |
| Git | Any | git-scm.com |

---

## Step 1 — Clone the Repository

```bash
git clone https://github.com/cybersupe/quantumguard.git
cd quantumguard
```

---

## Step 2 — Set Up the Backend (API)

```bash
# Install Python dependencies
pip install -r requirements.txt

# Start the backend server. Without a database it runs only for trying things out
export ENVIRONMENT=development JWT_SECRET_KEY="$(openssl rand -hex 32)"
uvicorn api:app --host 0.0.0.0 --port 8000

# Optional: run in background
uvicorn api:app --host 0.0.0.0 --port 8000 --daemon
```

Backend is now running at: `http://localhost:8000`

API docs available at: `http://localhost:8000/docs`

---

## Step 3 — Set Up the Frontend (Dashboard)

```bash
# Navigate to dashboard folder
cd dashboard

# Install Node dependencies
npm install

# Point the UI at your backend
export REACT_APP_API_URL=http://localhost:8000

# Start the frontend
npm start
```

Frontend is now running at: `http://localhost:3000`

---

## Step 4 — Build for Production

```bash
# Build optimized frontend
cd dashboard
npm run build

# Serve the build folder using any web server
# Example with Python:
cd build
python -m http.server 3000

# Example with nginx:
# Copy build/ contents to /var/www/html/
```

---

## Step 5 — Environment Variables

Copy `.env.example` to `.env`; every setting is explained there. `JWT_SECRET_KEY` is required.

---

## Docker Compose (Recommended)

```bash
cp .env.example .env      # set JWT_SECRET_KEY and POSTGRES_PASSWORD
docker compose up -d --build
curl http://localhost:8000/health
```

This starts PostgreSQL, Redis and the API on localhost only. It runs with `ENVIRONMENT=development`, for trying it out on this computer. For real use, remove that line, put an HTTPS reverse proxy in front, set `CORS_ORIGINS` and `FRONTEND_URL` to your `https://` address, and serve the site and the API under one domain, or browsers will not send the session cookie.

---

## Verify Installation

After setup, test these endpoints:

```bash
# Health check
curl http://localhost:8000/health

# Scan a GitHub repo
curl -X POST http://localhost:8000/scan-github \
  -H "Content-Type: application/json" \
  -d '{"github_url": "https://github.com/cybersupe/quantumguard"}'

# Check TLS
curl -X POST http://localhost:8000/analyze-tls \
  -H "Content-Type: application/json" \
  -d '{"domain": "google.com"}'
```

---

## API Endpoints Available

| Endpoint | Method | Auth | Description |
|----------|--------|------|-------------|
| `/` | GET | None | Health check |
| `/health` | GET | None | Detailed status |
| `/scan-github` | POST | None | Scan GitHub repo |
| `/public-scan-zip` | POST | None | Upload ZIP and scan |
| `/check-agility` | POST | None | Crypto agility check |
| `/analyze-tls` | POST | None | TLS domain analysis |
| `/scan` | POST | API key | Scan server path (only when `LOCAL_SCAN_ROOT` is set) |

---

## Customizing Vulnerability Patterns

Add your own patterns to `scanner/patterns.py`:

```python
# Add custom pattern
VULNERABLE_PATTERNS["MY_CUSTOM_VULN"] = {
    "patterns": [r"your_regex_pattern_here"],
    "severity": "CRITICAL",  # CRITICAL, HIGH, or MEDIUM
    "replacement": "Your recommended fix here"
}
```

---

## Security Considerations

When self-hosting:

- Run behind a reverse proxy (nginx, Caddy) with HTTPS
- Leave `LOCAL_SCAN_ROOT` unset unless you need `/scan`; it then also needs a private `API_KEY`
- Set `TRUSTED_PROXY_HOPS=1` behind one proxy, or every visitor shares one rate limit
- Set `CORS_ORIGINS` to your UI address
- Enable firewall rules to restrict access
- Keep dependencies updated: `pip install -r requirements.txt --upgrade`
- Monitor logs regularly for unusual activity

---

## Nginx Configuration (Production)

```nginx
server {
    listen 80;
    server_name your-domain.com;
    return 301 https://$host$request_uri;
}

server {
    listen 443 ssl;
    server_name your-domain.com;

    ssl_certificate /path/to/cert.pem;
    ssl_certificate_key /path/to/key.pem;

    # Frontend
    location / {
        root /var/www/quantumguard/build;
        try_files $uri /index.html;
    }

    # Backend API
    location /api/ {
        proxy_pass http://localhost:8000/;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    }
}
```

---

## Troubleshooting

**Backend won't start:**
```bash
# Check Python version
python --version  # Must be 3.10+

# Reinstall dependencies
pip install -r requirements.txt --force-reinstall
```

**Frontend can't reach API:**
```bash
# Make sure API is running
curl http://localhost:8000/health

# CORS_ORIGINS on the backend must include the UI address
# REACT_APP_API_URL must be set when the UI is built
```

**Scan reports partial results:**
Scans stop after 60 seconds or 5,000 files. Exclude folders with a `.quantumguardignore` file.

---

## Support

- **GitHub Issues:** github.com/cybersupe/quantumguard/issues
- **Email:** thisispayyavula@gmail.com
- **Live Demo:** quantumguard.site

---

## License

QuantumGuard is released under the **GNU Affero General Public License v3 (AGPL v3)**.

Copyright (c) 2026 Pavansudheer Payyavula / MANGSRI

If you modify and run this software as a network service, you must make your modified source code available to users of that service.

Full license: https://www.gnu.org/licenses/agpl-3.0.txt
