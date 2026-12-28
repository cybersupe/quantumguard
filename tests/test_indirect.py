"""QG-06: algorithms that are not named in the call itself."""

import pytest

from scanner import java_flow, script_flow
from scanner.scan import scan_directory


def scan(tmp_path, files):
    for name, code in files.items():
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(code)
    stats = {}
    return scan_directory(str(tmp_path), stats), stats


def kinds(findings):
    return {f["vulnerability"] for f in findings if f["confidence"] != "LOW"}


BODY = "class A {{ {members} void go(String unknown) throws Exception {{ {code} }} }}"
RSA_FORMS = {
    "constant": ('static final String ALG = "RSA";', "KeyPairGenerator.getInstance(ALG);"),
    "local alias": ("", 'String a = "RSA"; String b = a; Cipher.getInstance(b);'),
    "joined": ("", 'Cipher.getInstance("R" + "SA");'),
    "joined with a mode": ('static final String T = "RSA";', 'Cipher.getInstance(T + "/ECB/" + "PKCS1Padding");'),
    "builder": ("", 'StringBuilder s = new StringBuilder("R"); s.append("S").append("A"); Cipher.getInstance(s.toString());'),
    "format": ("", 'Cipher.getInstance(String.format("%s/%s/PKCS1Padding", "RSA", "ECB"));'),
    "case": ("", 'Cipher.getInstance("rsa".toUpperCase());'),
    "reversed": ("", 'Cipher.getInstance(new StringBuilder("ASR").reverse().toString());'),
    "characters": ("", 'char[] c = "RSA".toCharArray(); Cipher.getInstance(String.valueOf(c));'),
    "method": ('String name() { return "RSA"; }', "Cipher.getInstance(name());"),
    "wrapper": ("Cipher open(String n) throws Exception { return Cipher.getInstance(n); }", 'open("RSA");'),
    "two wrappers": ("Cipher open(String n) throws Exception { return Cipher.getInstance(n); } Cipher two(String n) throws Exception { return open(n); }", 'two("RSA");'),
    "either one": ("", 'String a = unknown.isEmpty() ? "RSA" : "AES/GCM/NoPadding"; Cipher.getInstance(a);'),
    "if": ("", 'String a = "AES/GCM/NoPadding"; if (unknown.isEmpty()) { a = "RSA"; } Cipher.getInstance(a);'),
    "switch": ("", 'String a; switch (unknown) { case "x": a = "RSA"; break; default: a = "AES/GCM/NoPadding"; } Cipher.getInstance(a);'),
    "array": ('static final String[] ALL = {"AES", "RSA"};', "Cipher.getInstance(ALL[1]);"),
    "map": ("", 'Map<String, String> m = new HashMap<>(); m.put("k", "RSA"); Cipher.getInstance(m.get("k"));'),
    "loop": ("", 'for (String a : new String[]{"RSA"}) { Cipher.getInstance(a); }'),
    "try": ("", 'String a = "RSA"; try { Cipher.getInstance(a); } catch (Exception e) { }'),
}


@pytest.mark.parametrize("form", RSA_FORMS)
def test_indirect_java_rsa_is_found(form, tmp_path):
    members, code = RSA_FORMS[form]
    found, _ = scan(tmp_path, {"src/A.java": BODY.format(members=members, code=code)})
    assert "RSA" in kinds(found), form
    assert any(f.get("resolved") and '"RSA' in f["resolved"] for f in found)


def test_java_name_from_another_class_enum_and_object(tmp_path):
    found, _ = scan(tmp_path, {
        "src/Names.java": 'class Names { static final String KEYS = "RSA"; }',
        "src/Kind.java": 'enum Kind { OLD("DES"), NEW("AES/GCM/NoPadding"); final String text; Kind(String t) { this.text = t; } String text() { return text; } }',
        "src/Box.java": 'class Box { private String a; Box(String a) { this.a = a; } void open() throws Exception { MessageDigest.getInstance(a); } }',
        "src/Use.java": 'class Use { void go() throws Exception { KeyFactory.getInstance(Names.KEYS); Cipher.getInstance(Kind.OLD.text()); new Box("MD5").open(); } }'})
    where = {(f["file"], f["vulnerability"]) for f in found}
    assert {("src/Use.java", "RSA"), ("src/Use.java", "DES"), ("src/Box.java", "MD5")} <= where


def test_corrected_java_is_not_reported(tmp_path):
    """The old name is written in the file but never reaches a crypto call."""
    found, stats = scan(tmp_path, {"src/A.java": BODY.format(members="", code='String a = "Blowfish"; a = "AES/GCM/NoPadding"; Cipher.getInstance(a);')})
    assert not kinds(found) and stats["unresolved"] == []


def test_old_name_still_counts_when_we_cannot_follow_everything(tmp_path):
    code = 'String a = "Blowfish"; library.use(a); String b = "AES/GCM/NoPadding"; Cipher.getInstance(b);'
    found, _ = scan(tmp_path, {"src/A.java": BODY.format(members="", code=code)})
    assert "BLOWFISH" in kinds(found)


def test_unknown_algorithm_is_listed_not_guessed(tmp_path):
    found, stats = scan(tmp_path, {"src/A.java": BODY.format(members="", code='Cipher.getInstance(System.getenv("ALG"));'),
                                   "a.py": "import hashlib, os\nhashlib.new(os.environ['A'])\n", "b.js": "const c = require('crypto');\nc.createHash(process.env.A);\n"})
    assert not found
    assert {(u["file"], u["line"]) for u in stats["unresolved"]} == {("src/A.java", 1), ("a.py", 2), ("b.js", 2)} and stats["unresolved_count"] == 3


PYTHON = {
    "module alias": ("import hashlib as h\nh.md5(b'')", "MD5"),
    "name alias": ("from hashlib import sha1 as quick\nquick(b'')", "SHA1"),
    "constant": ("import hashlib\nALG = 'md' + '5'\nhashlib.new(ALG)", "MD5"),
    "f-string": ("import hashlib\nn = 1\nhashlib.new(f'sha{n}')", "SHA1"),
    "getattr": ("import hashlib\ngetattr(hashlib, 'm' + 'd5')(b'')", "MD5"),
    "wrapper": ("import hashlib\ndef digest(name, data):\n    return hashlib.new(name, data)\ndigest('md5', b'')", "MD5"),
    "function alias": ("from cryptography.hazmat.primitives.asymmetric import rsa as r\nmake = r.generate_private_key\nmake(public_exponent=65537, key_size=4096)", "RSA"),
    "class alias": ("from Crypto.PublicKey import RSA as Keys\nKeys.generate(4096)", "RSA"),
    "attribute": ("import hashlib\nclass A:\n    alg = 'md5'\n    def go(self):\n        return hashlib.new(self.alg)", "MD5"),
    "dictionary": ("import hashlib\nT = {'old': 'md5'}\nhashlib.new(T['old'])", "MD5"),
}
SCRIPT = {
    "import alias": ("import { createHash as mk } from 'node:crypto';\nmk('md5');", "MD5"),
    "destructured": ("const { generateKeyPairSync: gen } = require('crypto');\ngen('rsa', { modulusLength: 4096 });", "RSA"),
    "constant": ("const crypto = require('crypto');\nconst ALG = 'm' + 'd5';\ncrypto.createHash(ALG);", "MD5"),
    "template": ("import * as c from 'crypto';\nconst k = 'sa';\nc.generateKeyPairSync(`r${k}`);", "RSA"),
    "wrapper": ("import * as c from 'crypto';\nconst digest = (name) => c.createHash(name);\ndigest('sha1');", "SHA1"),
    "object": ("import * as c from 'crypto';\nconst N = Object.freeze({ old: 'des-cbc' });\nc.createCipheriv(N.old, k, iv);", "DES"),
    "class field": ("import * as c from 'crypto';\nclass A { alg = 'md5'; go() { return c.createHash(this.alg); } }", "MD5"),
}


@pytest.mark.parametrize("form", PYTHON)
def test_indirect_python(form, tmp_path):
    code, kind = PYTHON[form]
    found, _ = scan(tmp_path, {"app.py": code})
    assert kind in {f["vulnerability"] for f in found}, form


@pytest.mark.parametrize("ending", ["js", "ts"])
@pytest.mark.parametrize("form", SCRIPT)
def test_indirect_javascript(form, ending, tmp_path):
    code, kind = SCRIPT[form]
    found, _ = scan(tmp_path, {f"app.{ending}": code})
    assert any(f["vulnerability"] == kind and f.get("resolved") for f in found), form


def test_constants_from_another_file(tmp_path):
    found, _ = scan(tmp_path, {"pkg/names.py": "ALG = 'md5'\n", "pkg/use.py": "import hashlib\nfrom .names import ALG\nhashlib.new(ALG)\n",
                               "web/names.ts": "export const ALG = 'sha1';", "web/use.ts": "import { createHash } from 'crypto';\nimport { ALG } from './names';\ncreateHash(ALG);"})
    assert {(f["file"], f["vulnerability"]) for f in found} == {("pkg/use.py", "MD5"), ("web/use.ts", "SHA1")}


def test_safe_choices_are_not_reported(tmp_path):
    found, _ = scan(tmp_path, {"a.py": "import hashlib as h\nA = 'sha256'\nh.new(A)\ndef digest(x):\n    return h.new(x)\ndigest('sha512')\n",
                               "b.ts": "import { createHash as c } from 'crypto';\nconst A = 'sha512';\nc(A);",
                               "A.java": BODY.format(members='static final String A = "AES/GCM/NoPadding";', code="Cipher.getInstance(A);")})
    assert not kinds(found)


@pytest.mark.parametrize("name,code", [("Loop.java", "class Loop { String a(String x) { return b(x); } String b(String x) { return a(x + \"R\"); } void go() throws Exception { while (true) { Cipher.getInstance(a(\"RSA\")); } } }"),
                                       ("Bad.java", "class Bad { void ( { Cipher.getInstance(x"), ("loop.py", "import hashlib\na = b\nb = a\nhashlib.new(a)\ndef f(x):\n    return f(x)\nhashlib.new(f('md5'))\n"),
                                       ("deep.py", "import hashlib\nx = " + "+".join(["'a'"] * 3000) + "\nhashlib.new(x)\n"), ("bad.ts", "const = createHash(((("),
                                       ("Deep.java", "class Deep { void go() throws Exception { Cipher.getInstance(" + "(" * 3000 + "a" + ")" * 3000 + "); } }")])
def test_hostile_code_neither_hangs_nor_stops_the_scan(name, code, tmp_path):
    _, stats = scan(tmp_path, {name: code, "ok.py": "import hashlib\nhashlib.md5(b'')\n"})
    assert stats["files_scanned"] == 2 and any(f["file"] == "ok.py" for f in _)
    assert stats["indirect_complete"] or name.startswith(("Deep", "deep", "Loop"))      # odd code is no reason to give up


def test_reaching_a_limit_is_said(tmp_path, monkeypatch):
    monkeypatch.setattr(java_flow, "MAX_STEPS", 5)
    _, stats = scan(tmp_path, {"A.java": BODY.format(members="", code='String a = "RSA"; String b = a; String c = b; Cipher.getInstance(c);')})
    assert stats["indirect_complete"] is False
    monkeypatch.setattr(script_flow, "MAX_SECONDS", -1)
    _, stats = scan(tmp_path, {"b.py": "import hashlib\nhashlib.new(X)\n"})
    assert stats["indirect_complete"] is False


@pytest.mark.parametrize("call,kind", [('Cipher.getInstance("RC2/CBC/PKCS5Padding")', "RC2"), ('KeyGenerator.getInstance("IDEA")', "IDEA"), ('MessageDigest.getInstance("MD2")', "MD2")])
def test_older_algorithms_have_rules(call, kind, tmp_path):
    found, _ = scan(tmp_path, {"A.java": BODY.format(members="", code=f"{call};")})
    assert kind in kinds(found)


def test_report_names_what_we_could_not_follow():
    from api import _finish
    stats = {"complete": True, "files_scanned": 1, "files_ignored": 0, "skipped": [], "skipped_count": 0, "folders_skipped": [], "timed_out": False, "file_limit_reached": False,
             "unresolved": [{"file": "a.py", "line": 2, "call": "hashlib.new"}], "unresolved_count": 1, "indirect_complete": True}
    result = _finish({}, stats)
    assert result["coverage"]["unresolved_count"] == 1 and "could not follow" in result["warning"]


def test_reports_never_hold_other_texts_from_the_code(tmp_path):
    """Saved reports may name algorithms, not keys or other values that happen to stand beside them."""
    from services.store import slim
    word = "hunter2" + "hunter2"
    found, _ = scan(tmp_path, {"a.js": f"const c = require('crypto');\nconst A = 'md5', K = '{word}';\nc.createHmac(A, K);\nc.createCipheriv('des-' + 'cbc', K, '{word}');\n",
                               "a.py": f"import hmac as h, jwt as j\nK = '{word}'\nh.new(K, b'', 'm' + 'd5')\nj.encode({{}}, K, algorithm='RS' + '256')\n",
                               "A.java": BODY.format(members=f'static final String K = "{word}", A = "DES";', code="Cipher.getInstance(A).init(1, K);")})
    assert {"MD5", "DES"} <= {f["vulnerability"] for f in found if f.get("resolved")}
    assert word not in str(slim(found)) and word not in str([f.get("resolved") for f in found])
