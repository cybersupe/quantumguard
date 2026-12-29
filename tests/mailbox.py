"""A mail server on this computer. It speaks real SMTP over TLS with a name, a password and a certificate that is checked,
and keeps what it receives. For the browser test: python tests/mailbox.py 9465 /tmp/mailbox"""

import datetime
import email
import email.policy
import ipaddress
import json
import ssl
import sys
import threading
from pathlib import Path

from aiosmtpd.controller import Controller
from aiosmtpd.smtp import AuthResult
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

NAME, WORD = "mailer@quantumguard.test", "only for this test"


def certificate(folder: Path) -> tuple[str, str]:
    key, name = ec.generate_private_key(ec.SECP256R1()), x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "localhost")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key()).serial_number(1).not_valid_before(now - datetime.timedelta(days=1)).not_valid_after(now + datetime.timedelta(days=2))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost"), x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]), False)
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), True).sign(key, hashes.SHA256()))
    (folder / "cert.pem").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    (folder / "key.pem").write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    return str(folder / "cert.pem"), str(folder / "key.pem")


class Mailbox:
    def __init__(self, folder: Path, port: int = 0):
        folder.mkdir(parents=True, exist_ok=True)
        self.mail, self.folder = [], folder
        self.cert, key = certificate(folder)
        context = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
        context.load_cert_chain(self.cert, key)

        def auth(server, session, envelope, mechanism, data):
            return AuthResult(success=(data.login, data.password) == (NAME.encode(), WORD.encode()))
        self.server = Controller(self, "127.0.0.1", port or _free(), ssl_context=context, authenticator=auth, auth_required=True, auth_require_tls=False)
        self.server.start()
        self.port = self.server.port

    async def handle_DATA(self, server, session, envelope):
        m = email.message_from_bytes(envelope.content, policy=email.policy.default)
        self.mail.append({"to": envelope.rcpt_tos, "from": m["From"], "subject": m["Subject"], "text": m.get_body(("plain",)).get_content(), "html": m.get_body(("html",)).get_content()})
        (self.folder / "mail.json").write_text(json.dumps(self.mail))
        return "250 kept"


def _free() -> int:
    import socket
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


if __name__ == "__main__":
    box = Mailbox(Path(sys.argv[2]), int(sys.argv[1]))
    print(box.port, box.cert, flush=True)
    threading.Event().wait()
