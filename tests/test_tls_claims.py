"""QG-07: only a completed, authenticated handshake counts as post-quantum key exchange."""

import datetime
import socket
import ssl
import subprocess

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from scanner import tls_analyzer
from services.store import compare, tls_report
from tests.test_scanner import node_with_pqc

NODE = ("const t=require('tls'),f=require('fs');const s=t.createServer({key:f.readFileSync(process.argv[1]),cert:f.readFileSync(process.argv[2]),"
        "ecdhCurve:process.argv[3],maxVersion:process.argv[4]||'TLSv1.3'});s.on('tlsClientError',()=>{});s.listen(0,'127.0.0.1',()=>console.log(s.address().port))")
real = pytest.mark.skipif(not node_with_pqc() or not tls_analyzer.can_verify(), reason="needs Node.js and Python with OpenSSL 3.5+")


@pytest.fixture
def server(tmp_path, monkeypatch):
    """Start a real TLS server for example.com and point the analyser at it."""
    running = []

    def start(groups, trusted=True, name="example.com", version="TLSv1.3"):
        key, now = ec.generate_private_key(ec.SECP256R1()), datetime.datetime.now(datetime.timezone.utc)
        subject = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, name)])
        cert = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject).public_key(key.public_key()).serial_number(1)
                .not_valid_before(now - datetime.timedelta(days=1)).not_valid_after(now + datetime.timedelta(days=60))
                .add_extension(x509.SubjectAlternativeName([x509.DNSName(name)]), False)
                .add_extension(x509.BasicConstraints(ca=True, path_length=None), True).sign(key, hashes.SHA256()))
        (tmp_path / "k").write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
        (tmp_path / "c").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        process = subprocess.Popen([node_with_pqc(), "-e", NODE, tmp_path / "k", tmp_path / "c", groups, version], stdout=subprocess.PIPE, text=True)
        running.append(process)
        port = int(process.stdout.readline())
        monkeypatch.setattr(tls_analyzer, "connect_public", lambda host, _port: socket.create_connection(("127.0.0.1", port)))
        make = ssl.create_default_context
        monkeypatch.setattr(tls_analyzer.ssl, "create_default_context", lambda: make(cafile=str(tmp_path / "c")) if trusted else make())
    yield start
    for process in running:
        process.kill()


@real
def test_completed_handshake_is_verified(server):
    server("X25519MLKEM768:X25519")
    r = tls_analyzer.analyze_domain("example.com")
    assert (r["pqc_key_exchange_status"], r["pqc_group"], r["grade"], r["pqc_handshake_verified"]) == ("negotiated", "X25519MLKEM768", "A+", True)
    assert "certificate's signature is still classical" in r["quantum_explanation"]


@real
def test_server_that_only_offers_it_is_not_verified(server):
    """It answers the group-only test with a HelloRetryRequest, but a normal connection to it is classical."""
    server("SecP256r1MLKEM768:X25519")
    r = tls_analyzer.analyze_domain("example.com")
    assert (r["pqc_key_exchange_status"], r["pqc_group"], r["pqc_handshake_verified"]) == ("capable", "SecP256r1MLKEM768", False)
    assert r["grade"] == "A" and r["key_exchange"] == "ECDHE / Forward Secrecy" and "not that connections use it" in r["quantum_explanation"]


@real
@pytest.mark.parametrize("version", ["TLSv1.3", "TLSv1.2"])
def test_classical_server(server, version):
    server("X25519:P-256", version=version)
    r = tls_analyzer.analyze_domain("example.com")
    assert r["pqc_key_exchange_status"] == "not_supported" and r["pqc_group"] is None and r["tls_version"] == version


@real
@pytest.mark.parametrize("options", [{"trusted": False}, {"name": "other.example"}])
def test_unauthenticated_handshake_is_never_accepted(server, options):
    server("X25519MLKEM768", **options)
    with pytest.raises(tls_analyzer.TLSCheckError, match="not trusted"):
        tls_analyzer.analyze_domain("example.com")


@pytest.fixture
def pretend(monkeypatch):
    """A server's certificate without a server: only what the two tests answer changes."""
    key, now = ec.generate_private_key(ec.SECP256R1()), datetime.datetime.now(datetime.timezone.utc)
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "example.com")])
    der = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key()).serial_number(1).not_valid_before(now)
           .not_valid_after(now + datetime.timedelta(days=60)).sign(key, hashes.SHA256()).public_bytes(serialization.Encoding.DER))

    def run(group=None, offered=True, authenticated=True, probe=("unknown", None)):
        monkeypatch.setattr(tls_analyzer, "connect_public", lambda *_: socket.socket())
        monkeypatch.setattr(tls_analyzer, "handshake", lambda *_: {"version": "TLSv1.3", "cipher": ("TLS_AES_256_GCM_SHA384", "", 256), "certificate": der,
                                                                   "group": group, "offered": offered, "authenticated": authenticated})
        monkeypatch.setattr(tls_analyzer, "probe_pqc_group", lambda *_: probe)
        return tls_analyzer.analyze_domain("example.com")
    return run


def test_retry_request_alone_is_never_proof(pretend):
    r = pretend(offered=False, probe=("capable", "X25519MLKEM768"))
    assert r["pqc_key_exchange_status"] == "capable" and not r["pqc_handshake_verified"] and r["grade"] == "A"
    assert "our server's TLS library cannot complete" in r["quantum_explanation"]
    assert not any("ost-quantum" in s for s in r["strengths"])


def test_group_without_authentication_is_not_verified(pretend):
    assert pretend(group="X25519MLKEM768", authenticated=False, probe=("capable", "X25519MLKEM768"))["pqc_key_exchange_status"] == "capable"


def test_no_answer_claims_the_domain_is_quantum_safe(pretend):
    for r in (pretend(group="X25519MLKEM768"), pretend(probe=("capable", "X25519MLKEM768"))):
        assert not {"quantum_safe", "quantum_ready", "has_pqc_key_exchange"} & (r.keys() | r["grade_breakdown"].keys())
        assert "quantum-safe" not in str(r).lower() and "quantum safe" not in str(r).lower()


def test_older_reports_are_not_read_as_a_change_on_the_server(pretend):
    new = tls_report(pretend(group="X25519MLKEM768"))
    old = new | {"pqc_key_exchange_status": "supported"}
    assert compare(old, new)["changes"] == []
    weaker = tls_report(pretend(probe=("capable", "X25519MLKEM768")))
    assert compare(old, weaker)["changes"] == [] and {c["field"] for c in compare(new, weaker)["changes"]} == {"Grade", "Post-quantum key exchange"}


def test_health_says_whether_this_server_can_verify(client):
    assert client.get("/health").json()["pqc_handshake_check"].startswith("available" if tls_analyzer.can_verify() else "unavailable")
