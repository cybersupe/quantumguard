"""A small corporate network with real servers, for tests and demonstrations. Every setting is known, so results can be
checked against the truth in TRUTH. Needs Linux, root (for extra addresses on the loopback interface), nginx, sshd,
openssl and Go. Nothing here can be reached from another computer.

    sudo python lab/lab.py /tmp/qg-lab         start, then wait. Ctrl+C stops everything and removes the addresses
"""

import datetime
import os
import shutil
import signal
import socket
import ssl
import subprocess
import sys
import threading
import time
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa

NETWORK, HERE = "10.77.0", Path(__file__).parent
DAY = datetime.timedelta(days=1)

# address:port -> what a perfect scanner says: kind, and the rules that must fire. Anything else is a false alarm.
TRUTH = {
    "10.77.0.11:443": ("tls", {"tls_no_pq"}),                                            # nginx, modern but classical
    "10.77.0.12:443": ("tls", {"tls_old", "tls_broken_cipher", "tls_no_fs", "tls_no_13"}),       # old appliance
    "10.77.0.13:443": ("tls", set()),                                                    # hybrid post-quantum
    "10.77.0.14:22": ("ssh", {"ssh_no_pq"}),                                             # OpenSSH without its post-quantum methods
    "10.77.0.15:22": ("ssh", {"ssh_weak", "ssh_no_pq"}),                                 # OpenSSH with old algorithms on
    "10.77.0.16:22": ("ssh", set()),                                                     # OpenSSH as delivered: offers sntrup761
    "10.77.0.17:25": ("tls", {"tls_no_pq"}),                                             # mail server, STARTTLS
    "10.77.0.18:143": ("tls", {"tls_no_pq"}),                                            # IMAP, STARTTLS
    "10.77.0.19:8443": ("port", set()),                                                  # speaks plain HTTP
    "10.77.0.20:443": ("tls", {"tls_no_pq"}),                                            # certificate expired
    "10.77.0.21:443": ("tls", {"tls_no_13", "tls_no_fs"}),                               # RSA 1024, RSA key exchange only
    "10.77.0.22:443": ("tls", set()),                                                    # TLS 1.3 only, hybrid
    "10.77.0.23:443": ("tls", {"tls_no_pq"}),                                            # certificate ends in ten days
    "10.77.0.25:8443": ("tls", {"tls_old", "tls_no_encryption", "tls_no_fs", "tls_no_13"}),      # OpenSSL that allows everything
    "10.77.0.26:5432": ("tls", {"tls_no_pq"}),                                           # PostgreSQL's way into TLS, with a classical curve only
}
# The certificate each server shows, and the rules for it
CERTIFICATES = {
    "10.77.0.11:443": {"cert_quantum"}, "10.77.0.12:443": {"cert_quantum"}, "10.77.0.13:443": {"cert_quantum"}, "10.77.0.17:25": {"cert_quantum"}, "10.77.0.18:143": {"cert_quantum"},
    "10.77.0.20:443": {"cert_quantum", "cert_expired"}, "10.77.0.21:443": {"cert_quantum", "cert_weak_key", "cert_weak_signature"}, "10.77.0.22:443": {"cert_quantum"}, "10.77.0.23:443": {"cert_quantum", "cert_soon"}, "10.77.0.25:8443": {"cert_long"}, "10.77.0.26:5432": {"cert_quantum"},
}
FORBIDDEN = "10.77.0.24"        # listens, but the collector's settings deny it: it must never be touched
touched = []


class Lab:
    def __init__(self, folder: Path):
        self.folder, self.running = folder, []
        folder.mkdir(parents=True, exist_ok=True)

    def certificate(self, name: str, key, days: tuple[int, int] = (-1, 90), old_hash: bool = False) -> tuple[str, str]:
        """Signed by the lab's own authority. SHA-1 needs the openssl command, because the library refuses it."""
        subject = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, f"{name}.lab.example")])
        now, files = datetime.datetime.now(datetime.timezone.utc), (str(self.folder / f"{name}.pem"), str(self.folder / f"{name}.key"))
        Path(files[1]).write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
        os.chmod(files[1], 0o600)
        if old_hash:
            subprocess.run(["openssl", "req", "-new", "-key", files[1], "-subj", f"/CN={name}.lab.example", "-out", files[0] + ".csr"], check=True, capture_output=True)
            subprocess.run(["openssl", "x509", "-req", "-sha1", "-days", str(days[1]), "-in", files[0] + ".csr", "-CA", self.folder / "ca.pem", "-CAkey", self.folder / "ca.key", "-CAcreateserial", "-out", files[0]], check=True, capture_output=True)
            return files
        cert = (x509.CertificateBuilder().subject_name(subject).issuer_name(self.ca_name).public_key(key.public_key()).serial_number(x509.random_serial_number())
                .not_valid_before(now + days[0] * DAY).not_valid_after(now + days[1] * DAY).add_extension(x509.SubjectAlternativeName([x509.DNSName(f"{name}.lab.example")]), False).sign(self.ca_key, hashes.SHA256()))
        Path(files[0]).write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        return files

    def run(self, *command, **more):
        log = open(self.folder / "servers.log", "a")
        self.running.append(subprocess.Popen([str(c) for c in command], stdout=log, stderr=log, stdin=subprocess.DEVNULL, **more))

    def sshd(self, last: int, *settings: str):
        key = self.folder / f"ssh{last}"
        if not key.exists():
            subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", key], check=True)
        config = self.folder / f"sshd{last}.conf"
        config.write_text("\n".join([f"ListenAddress {NETWORK}.{last}", "Port 22", f"HostKey {key}", "PasswordAuthentication no", "PidFile none", "UsePAM no", *settings]) + "\n")
        os.makedirs("/run/sshd", exist_ok=True)
        self.run(shutil.which("sshd") or "/usr/sbin/sshd", "-D", "-e", "-f", config)

    def threads(self, address: str, port: int, handle):
        """A small server of our own, for the protocols that begin in plain text."""
        s = socket.create_server((address, port))

        def one(conn):
            try:
                with conn:
                    conn.settimeout(10)
                    handle(conn)
            except OSError:
                pass

        def loop():
            while True:
                try:
                    conn, _ = s.accept()
                except OSError:
                    return
                threading.Thread(target=one, args=(conn,), daemon=True).start()
        threading.Thread(target=loop, daemon=True).start()
        self.running.append(s)

    def start(self) -> "Lab":
        subprocess.run(["ip", "link", "set", "lo", "up"], check=False)
        for last in range(32):
            subprocess.run(["ip", "addr", "add", f"{NETWORK}.{last}/32", "dev", "lo"], capture_output=True)
        p256, small = lambda: ec.generate_private_key(ec.SECP256R1()), lambda n: rsa.generate_private_key(65537, n)  # noqa: E731
        self.ca_key, self.ca_name = small(2048), x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "Lab authority")])
        now = datetime.datetime.now(datetime.timezone.utc)
        ca = x509.CertificateBuilder().subject_name(self.ca_name).issuer_name(self.ca_name).public_key(self.ca_key.public_key()).serial_number(1).not_valid_before(now - 400 * DAY).not_valid_after(now + 3000 * DAY).add_extension(x509.BasicConstraints(ca=True, path_length=None), True).sign(self.ca_key, hashes.SHA256())
        (self.folder / "ca.pem").write_bytes(ca.public_bytes(serialization.Encoding.PEM))
        (self.folder / "ca.key").write_bytes(self.ca_key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
        server = self.folder / "server"
        subprocess.run(["go", "build", "-o", server, "./server"], cwd=HERE, check=True)
        web = self.certificate("intranet", small(2048))
        (self.folder / "nginx.conf").write_text(f"""pid {self.folder}/nginx.pid; error_log {self.folder}/nginx.log; daemon off; events {{}}
http {{ access_log off; server {{ listen {NETWORK}.11:443 ssl; ssl_certificate {web[0]}; ssl_certificate_key {web[1]}; ssl_protocols TLSv1.2 TLSv1.3; ssl_ecdh_curve X25519:prime256v1; ssl_ciphers ECDHE-RSA-AES256-GCM-SHA384:ECDHE-RSA-CHACHA20-POLY1305; return 200 "ok"; }} }}""")
        self.run("nginx", "-c", self.folder / "nginx.conf")
        tls = lambda last, cert, *how: self.run(server, f"{NETWORK}.{last}:443", *cert, *how, env={**os.environ, "GODEBUG": "rsa1024min=0,tlssha1=1"})  # noqa: E731
        tls(12, self.certificate("old-appliance", small(2048)), "1.0", "1.2", "classical", "broken")
        tls(13, self.certificate("new-gateway", p256()), "1.2", "1.3", "hybrid", "default")
        self.sshd(14, "KexAlgorithms curve25519-sha256,ecdh-sha2-nistp256")
        self.sshd(15, "KexAlgorithms diffie-hellman-group14-sha1,diffie-hellman-group1-sha1", "Ciphers 3des-cbc,aes128-cbc", "MACs hmac-md5,hmac-sha1")
        self.sshd(16, "Ciphers aes256-gcm@openssh.com,chacha20-poly1305@openssh.com", "MACs hmac-sha2-256-etm@openssh.com", "KexAlgorithms sntrup761x25519-sha512@openssh.com,curve25519-sha256")
        mail = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        mail.minimum_version = ssl.TLSVersion.TLSv1_2
        mail.set_ciphers("ECDHE+AESGCM")
        mail.set_ecdh_curve("prime256v1")
        mail.load_cert_chain(*self.certificate("mail", small(3072)))

        def talk(hello: bytes, words: dict):
            def handle(conn):
                conn.sendall(hello)
                for _ in range(5):
                    line = b""
                    while not line.endswith(b"\n"):
                        got = conn.recv(1)
                        if not got:
                            return
                        line += got
                    for word, answer in words.items():
                        if word in line.upper():
                            conn.sendall(answer)
                            if word in (b"STARTTLS", b"STLS"):
                                mail.wrap_socket(conn, server_side=True).recv(100)
                                return
            return handle
        self.threads(f"{NETWORK}.17", 25, talk(b"220 mail.lab.example ESMTP\r\n", {b"EHLO": b"250-mail.lab.example\r\n250-SIZE 1000\r\n250 STARTTLS\r\n", b"STARTTLS": b"220 go ahead\r\n"}))
        self.threads(f"{NETWORK}.18", 143, talk(b"* OK IMAP4rev1 ready\r\n", {b"STARTTLS": b"a OK begin\r\n"}))
        self.threads(f"{NETWORK}.19", 8443, lambda c: (c.recv(500), c.sendall(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")))
        tls(20, self.certificate("forgotten", p256(), (-400, -35)), "1.2", "1.3", "classical", "default")
        tls(21, self.certificate("printer", small(1024), old_hash=True), "1.2", "1.2", "classical", "rsa")
        tls(22, self.certificate("vault", ed25519.Ed25519PrivateKey.generate()), "1.3", "1.3", "hybrid", "default")
        tls(23, self.certificate("shop", p256(), (-80, 10)), "1.2", "1.3", "classical", "default")

        def trap(conn):
            touched.append(time.time())
        self.threads(FORBIDDEN, 443, trap)
        everything = self.certificate("legacy", small(2048), (-1, 5000))
        self.run("openssl", "s_server", "-accept", f"{NETWORK}.25:8443", "-cert", everything[0], "-key", everything[1], "-min_protocol", "TLSv1", "-max_protocol", "TLSv1.2", "-cipher", "ALL:COMPLEMENTOFALL:@SECLEVEL=0", "-quiet")
        base = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        base.minimum_version = ssl.TLSVersion.TLSv1_2
        base.set_ciphers("ECDHE+AESGCM")
        base.set_ecdh_curve("prime256v1")
        base.load_cert_chain(*self.certificate("database", small(4096)))

        def database(conn):
            if conn.recv(8) == bytes([0, 0, 0, 8, 4, 210, 22, 47]):
                conn.sendall(b"S")
                base.wrap_socket(conn, server_side=True).recv(100)
        self.threads(f"{NETWORK}.26", 5432, database)
        for place in [*TRUTH, f"{FORBIDDEN}:443"]:
            host, port = place.split(":")
            for _ in range(100):
                try:
                    socket.create_connection((host, int(port)), timeout=1).close()
                    break
                except OSError:
                    time.sleep(0.1)
            else:
                raise RuntimeError(f"{place} did not start. See {self.folder}/servers.log")
        time.sleep(0.3)
        touched.clear()
        return self

    def stop(self):
        for r in self.running:
            r.terminate() if isinstance(r, subprocess.Popen) else r.close()
        for r in self.running:
            if isinstance(r, subprocess.Popen):
                r.wait(10)
        for last in range(32):
            subprocess.run(["ip", "addr", "del", f"{NETWORK}.{last}/32", "dev", "lo"], capture_output=True)


if __name__ == "__main__":
    lab = Lab(Path(sys.argv[1] if len(sys.argv) > 1 else "/tmp/qg-lab")).start()
    print(f"The lab runs. {len(TRUTH)} services in {NETWORK}.0/27. {FORBIDDEN} must stay untouched: put it in deny_networks.", flush=True)
    signal.signal(signal.SIGTERM, lambda *_: sys.exit())
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        pass
    finally:
        lab.stop()
