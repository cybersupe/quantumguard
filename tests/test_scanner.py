"""Detection accuracy, PQC readiness, CBOM validity and TLS analysis."""

import json
import re
import shutil
import socket
import subprocess
import threading
import time

import pytest

from scanner import tls_analyzer
from scanner.cbom import generate_cbom
from scanner.dependency_scanner import scan_dependencies
from scanner.pqc_readiness import assess_pqc_readiness
from scanner.scan import calculate_score, scan_directory


def scan(tmp_path, files):
    for name, text in files.items():
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
    return scan_directory(str(tmp_path))


def names(findings):
    return {f["vulnerability"] for f in findings}


@pytest.mark.parametrize("file,code,expected", [
    ("a.py", "key = rsa.generate_private_key(65537, 3072)", {"RSA"}),
    ("a.py", "key = ec.generate_private_key(ec.SECP256R1())", {"ECC"}),
    ("a.py", "k = Ed25519PrivateKey.generate()", {"ECC_MODERN"}),
    ("a.py", "k = X25519PrivateKey.generate()", {"ECC_MODERN"}),
    ("a.go", "k, err := rsa.GenerateKey(rand.Reader, 3072)", {"RSA"}),
    ("a.go", "pub, priv, _ := ed25519.GenerateKey(rand.Reader)", {"ECC_MODERN"}),
    ("a.go", "h := md5.New()", {"MD5"}),
    ("a.rs", "let k = RsaPrivateKey::new(&mut rng, 3072);", {"RSA"}),
    ("a.c", "EC_KEY *k = EC_KEY_new_by_curve_name(415);", {"ECC"}),
    ("A.java", 'KeyPairGenerator.getInstance("RSA");', {"RSA"}),
    ("A.java", 'KeyPairGenerator.getInstance("Ed25519");', {"ECC_MODERN"}),
    ("a.js", "crypto.generateKeyPairSync('rsa', {})", {"RSA"}),
    ("a.js", "crypto.generateKeyPairSync('x25519')", {"ECC_MODERN"}),
    ("a.ts", "crypto.createHash('sha1')", {"SHA1"}),
    ("a.py", "h = hashlib.sha256(data)", set()),
    ("a.py", "c = AESGCM(key)", set()),
    ("a.py", "r = requests.get(url, verify=False)", {"WEAK_TLS"}),
])
def test_detection_reports_each_line_once(tmp_path, file, code, expected):
    findings = scan(tmp_path, {file: code + "\n"})
    assert names(findings) == expected and len(findings) == len(expected)


def test_rsa_2048_is_not_called_a_short_key(tmp_path):
    assert names(scan(tmp_path, {"a.py": "RSA.generate(2048)\n"})) == {"RSA"}
    assert "WEAK_KEY_SIZE" in names(scan(tmp_path, {"b.py": "RSA.generate(1024)\n"}))


def test_code_in_lib_folder_counts(tmp_path):
    assert calculate_score(scan(tmp_path, {"lib/auth.py": "key = RSA.generate(3072)\n"})) < 100


def test_x25519_with_ml_kem_is_treated_as_hybrid(tmp_path):
    finding, = scan(tmp_path, {"kex.py": "a = X25519PrivateKey.generate()\nb = MLKEM768PrivateKey.generate()\n"})
    assert finding["hybrid"] and finding["confidence"] == "LOW"
    finding, = scan(tmp_path / "x", {"kex.py": "# TODO: move to MLKEM768\na = X25519PrivateKey.generate()\n"})
    assert "hybrid" not in finding


def test_prose_is_not_a_finding_but_algorithm_literals_are(tmp_path):
    assert scan(tmp_path / "1", {"a.py": 'msg = "RC4 and 3DES are broken, use AES"\n',
                                 "a.js": 'const t = "ECDSA and ECDH are quantum-vulnerable";\n'}) == []
    assert names(scan(tmp_path / "2", {"a.js": "const k = new EC('secp256k1');\n", "a.py": 'use_cipher("RC4")\n'})) == {"ECC", "RC4"}


def test_ignore_file_is_honoured_and_reported(tmp_path):
    (tmp_path / ".quantumguardignore").write_text("# rules\nrules/*\n")
    (tmp_path / "rules").mkdir(), (tmp_path / "rules" / "a.py").write_text("RSA.generate(3072)\n")
    stats = {}
    assert scan_directory(str(tmp_path), stats) == [] and stats["files_ignored"] == 1
    (tmp_path / "rules" / "b.py").write_text("MLKEM768PrivateKey.generate()\n")
    assert assess_pqc_readiness(str(tmp_path), [])["algorithms"]["ML-KEM"]["evidence"] == []


def test_scan_limits_are_reported(tmp_path, monkeypatch):
    monkeypatch.setattr("scanner.scan.MAX_SCAN_SECONDS", -1)
    (tmp_path / "a.py").write_text("x")
    stats = {}
    scan_directory(str(tmp_path), stats)
    assert stats["timed_out"]


# ── Readiness ────────────────────────────────────────────────

def readiness(tmp_path, files):
    findings = scan(tmp_path, files)
    return assess_pqc_readiness(str(tmp_path), findings)


def test_readiness_states(tmp_path):
    status = lambda r: {k: v["status"] for k, v in r["algorithms"].items()}
    r = readiness(tmp_path / "1", {"a.py": "k = rsa.generate_private_key(65537, 3072)\n"})
    assert status(r) == {"ML-KEM": "migration_needed", "ML-DSA": "migration_needed", "SLH-DSA": "optional"}
    assert r["overall"] == "not_started"
    r = readiness(tmp_path / "2", {"a.py": "k = MLKEM768PrivateKey.generate()\ns = MLDSA65PrivateKey.generate()\n"})
    assert status(r)["ML-KEM"] == status(r)["ML-DSA"] == "in_use" and r["overall"] == "adopted"
    assert r["algorithms"]["ML-KEM"]["parameter_sets"] == [{"name": "ML-KEM-768", "nist_category": 3}]
    r = readiness(tmp_path / "3", {"a.py": "k = Kyber768.keygen()\n"})
    assert status(r)["ML-KEM"] == "draft_version"
    r = readiness(tmp_path / "4", {"a.py": "print('hello')\n"})
    assert r["overall"] == "no_public_key_crypto_detected"


def test_mentions_are_not_adoption(tmp_path):
    r = readiness(tmp_path, {"a.py": '# use ml_kem here\nmsg = "Plan to adopt ML-KEM soon"\n',
                             "tests/test_a.py": "MLKEM768PrivateKey.generate()\n"})
    assert r["algorithms"]["ML-KEM"]["evidence"] == []


# ── Dependencies ─────────────────────────────────────────────

def test_same_package_name_in_two_ecosystems(tmp_path):
    (tmp_path / "requirements.txt").write_text("rsa==4.9\n")
    assert scan_dependencies(str(tmp_path))["vulnerable_count"] == 1
    (tmp_path / "Cargo.toml").write_text('[dependencies]\nrsa = "0.9"\n')
    assert scan_dependencies(str(tmp_path))["vulnerable_count"] == 2


# ── CBOM ─────────────────────────────────────────────────────

def test_cbom_matches_the_official_cyclonedx_schema(tmp_path):
    from cyclonedx.schema import SchemaVersion
    from cyclonedx.validation.json import JsonStrictValidator
    files = {"a.py": "RSA.generate(1024)\nhashlib.md5(b'')\nk = X25519PrivateKey.generate()\nDES.new(key)\n"
                     "ssl.PROTOCOL_TLSv1\nSECRET_KEY = 'abcdefghijklmnopqrstuv'\nrandom.random() # token\n",
             "b.py": "MLKEM768PrivateKey.generate()\nMLDSA44PrivateKey.generate()\nslh_dsa_sign(m)\n"}
    findings = scan(tmp_path, files)
    cbom = generate_cbom(findings, "acme/app", 10, assess_pqc_readiness(str(tmp_path), findings))
    assert JsonStrictValidator(SchemaVersion.V1_6).validate_str(json.dumps(cbom)) is None
    assert {"RSA", "MD5", "ML-KEM-768", "ML-DSA-44", "SLH-DSA"} <= {c["name"] for c in cbom["components"]}
    assert "abcdefghijklmnop" not in json.dumps(cbom)


# ── TLS ──────────────────────────────────────────────────────

def serve_once(reply):
    listener = socket.create_server(("127.0.0.1", 0))

    def run():
        conn, _ = listener.accept()
        conn.recv(4096), conn.sendall(reply), conn.close()
    threading.Thread(target=run, daemon=True).start()
    return socket.create_connection(listener.getsockname())


def retry_request(group):
    body = b"\x03\x03" + tls_analyzer._HRR_RANDOM + b"\x00\x13\x01\x00"
    ext = b"\x00\x2b\x00\x02\x03\x04" + b"\x00\x33\x00\x02" + group.to_bytes(2, "big")
    body += len(ext).to_bytes(2, "big") + ext
    message = b"\x02" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x03" + len(message).to_bytes(2, "big") + message


@pytest.mark.parametrize("reply,expected", [
    (retry_request(0x11EC), ("capable", "X25519MLKEM768")),
    (retry_request(0x001D), ("unknown", None)),
    (b"\x15\x03\x03\x00\x02\x02\x28", ("not_supported", None)),
    (b"", ("unknown", None)), (b"\x16\x03\x03\x00\x05\x02\x00\x00\x01\x00", ("unknown", None)),
    (b"HTTP/1.1 400 Bad Request\r\n\r\n", ("unknown", None)),
])
def test_pqc_probe_replies(reply, expected):
    assert tls_analyzer.probe_pqc_group(serve_once(reply), "example.com") == expected


def node_with_pqc():
    node = shutil.which("node")
    if not node:
        return None
    version = subprocess.run([node, "-p", "process.versions.openssl"], capture_output=True, text=True).stdout
    return node if tuple(map(int, re.findall(r"\d+", version)[:2])) >= (3, 5) else None


@pytest.mark.skipif(not node_with_pqc(), reason="needs Node.js built with OpenSSL 3.5+")
@pytest.mark.parametrize("groups,expected", [("X25519MLKEM768:X25519", ("capable", "X25519MLKEM768")),
                                             ("X25519:P-256", ("not_supported", None))])
def test_pqc_probe_against_a_real_openssl_server(tmp_path, groups, expected):
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", tmp_path / "k", "-out",
                    tmp_path / "c", "-days", "1", "-subj", "/CN=example.com"], check=True, capture_output=True)
    script = ("const t=require('tls'),f=require('fs');const s=t.createServer({key:f.readFileSync(process.argv[1]),"
              "cert:f.readFileSync(process.argv[2]),ecdhCurve:process.argv[3]});s.on('tlsClientError',()=>{});"
              "s.listen(0,'127.0.0.1',()=>console.log(s.address().port))")
    server = subprocess.Popen([node_with_pqc(), "-e", script, tmp_path / "k", tmp_path / "c", groups],
                              stdout=subprocess.PIPE, text=True)
    try:
        port = int(server.stdout.readline())
        with socket.create_connection(("127.0.0.1", port)) as sock:
            assert tls_analyzer.probe_pqc_group(sock, "example.com") == expected
    finally:
        server.kill()


@pytest.mark.parametrize("version,cipher,bits,pqc,grade", [
    ("TLSv1.3", "TLS_AES_256_GCM_SHA384", 256, "negotiated", "A+"),
    ("TLSv1.3", "TLS_AES_256_GCM_SHA384", 256, "capable", "A"),
    ("TLSv1.3", "TLS_AES_256_GCM_SHA384", 256, "supported", "A"),
    ("TLSv1.3", "TLS_AES_256_GCM_SHA384", 256, "not_supported", "A"),
    ("TLSv1.2", "ECDHE-RSA-AES256-GCM-SHA384", 256, "not_supported", "B"),
    ("TLSv1.2", "AES128-SHA", 128, "not_supported", "D"),
    ("TLSv1.1", "ECDHE-RSA-AES256-SHA", 256, "not_supported", "F"),
])
def test_tls_grades(version, cipher, bits, pqc, grade):
    result = tls_analyzer.score_tls(version, cipher, bits, pqc)
    assert tls_analyzer.grade_tls(result["score"], pqc, version, result["issues"])[0] == grade


def test_unchecked_parts_are_left_out_of_the_unified_score():
    from scanner.unified_risk_engine import calculate_unified_quantum_risk
    result = calculate_unified_quantum_risk([], {"agility_score": 100}, None)
    assert result["quantum_risk_score"] == 100 and result["component_scores"]["tls_score"] is None
    result = calculate_unified_quantum_risk([], {"agility_score": 100}, {"tls_score": 0})
    assert result["quantum_risk_score"] == 70


def test_results_never_claim_safety():
    from scanner.scan import generate_score_explanation
    from scanner.unified_risk_engine import calculate_unified_quantum_risk
    finding = {"vulnerability": "SHA1", "severity": "HIGH", "confidence": "MEDIUM", "file": "a.py"}
    text = json.dumps([generate_score_explanation([], 100), generate_score_explanation([finding], 88),
                       calculate_unified_quantum_risk([], {"agility_score": 100}, None)]).lower()
    assert "quantum posture" not in text and "appears clean" not in text and "enterprise_pilot" not in text
