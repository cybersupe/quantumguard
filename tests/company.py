"""A small company sign-in server that really speaks OpenID Connect, for tests. Run it alone for the browser tests:
python tests/company.py 9300"""

import base64
import hashlib
import json
import secrets
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlencode, urlsplit

import jwt
from cryptography.hazmat.primitives.asymmetric import rsa


class Company:
    def __init__(self, port=0):
        self.client, self.secret = "qg-client", "s3cret/with+signs"
        self.person = {"sub": "emp-1", "email": "ann@corp.example", "email_verified": True, "name": "Ann"}
        self.codes, self.change, self.seen, self.tamper = {}, {}, [], None
        self.basic = False
        self.new_key("k1")
        company = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *a): pass

            def answer(self, body, status=200, headers=None):
                data = body.encode() if isinstance(body, str) else json.dumps(body).encode()
                self.send_response(status)
                for k, v in {"Content-Type": "text/html" if isinstance(body, str) else "application/json", "Content-Length": str(len(data)), **(headers or {})}.items():
                    self.send_header(k, v)
                self.end_headers(), self.wfile.write(data)

            def do_GET(self):
                url = urlsplit(self.path)
                if url.path == "/.well-known/openid-configuration":
                    return self.answer({"issuer": company.issuer, "authorization_endpoint": company.issuer + "/authorize", "token_endpoint": company.issuer + "/token", "jwks_uri": company.issuer + "/keys",
                                        "token_endpoint_auth_methods_supported": ["client_secret_basic"] if company.basic else ["client_secret_post"]})
                if url.path == "/keys":
                    return self.answer({"keys": [company.public]})
                if url.path == "/authorize":            # a page with one button, as if the person were known here
                    back = company.approve(self.path)
                    return self.answer(f"<h1>Corp sign-in</h1><p>{company.person['email']}</p><a href='{back.replace('&', '&amp;')}'>Continue as {company.person['name']}</a>")
                self.answer({}, 404)

            def do_POST(self):
                if self.path == "/person":              # the browser test says who works here
                    company.person = {"email_verified": True, **json.loads(self.rfile.read(int(self.headers["Content-Length"])))}
                    return self.answer({})
                form = {k: v[0] for k, v in parse_qs(self.rfile.read(int(self.headers["Content-Length"])).decode()).items()}
                company.seen.append(form)
                if company.basic:
                    given = base64.b64decode(self.headers.get("Authorization", "").removeprefix("Basic ")).decode().split(":")
                    form.update(client_id=unquote(given[0]), client_secret=unquote(given[-1]))
                ask = company.codes.pop(form.get("code"), None)
                proof = base64.urlsafe_b64encode(hashlib.sha256(form.get("code_verifier", "").encode()).digest()).rstrip(b"=").decode()
                if not ask or form.get("client_secret") != company.secret or form.get("client_id") != company.client or proof != ask["code_challenge"] or form.get("redirect_uri") != ask["redirect_uri"]:
                    return self.answer({"error": "invalid_grant"}, 400)
                self.answer({"id_token": company.token(ask), "access_token": "x", "token_type": "Bearer"})

        self.server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
        self.issuer = f"http://127.0.0.1:{self.server.server_port}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def new_key(self, name):
        self.key, self.kid = rsa.generate_private_key(public_exponent=65537, key_size=2048), name
        self.public = {**json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(self.key.public_key())), "kid": name, "use": "sig", "alg": "RS256"}

    def approve(self, url):
        """The person agrees. Returns the address the browser is sent back to."""
        ask = {k: v[0] for k, v in parse_qs(urlsplit(url).query).items()}
        code = secrets.token_urlsafe(16)
        self.codes[code] = ask
        return ask["redirect_uri"] + "?" + urlencode({"code": code, "state": ask["state"]})

    def token(self, ask):
        now = int(time.time())
        claims = {"iss": self.issuer, "aud": self.client, "iat": now, "exp": now + 300, "nonce": ask["nonce"], "auth_time": now, **self.person, **self.change}
        claims = {k: v for k, v in claims.items() if v is not None}
        if self.tamper == "none":
            return jwt.encode(claims, None, algorithm="none")
        if self.tamper == "secret":          # signed with the public key as if it were a shared secret
            return jwt.encode(claims, "x" * 40, algorithm="HS256", headers={"kid": self.kid})
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048) if self.tamper == "key" else self.key
        return jwt.encode(claims, key, algorithm="RS256", headers={"kid": self.kid})


if __name__ == "__main__":
    c = Company(int(sys.argv[1]))
    print(c.issuer, flush=True)
    threading.Event().wait()
