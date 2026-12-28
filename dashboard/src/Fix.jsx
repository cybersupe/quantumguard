import { INFO, nameOf } from "./lib.js";
import { CopyText } from "./ui.jsx";

/* What to write instead. We do not keep people's source code, so these are typical lines in the language of the
   finding, not the reader's own. A language without an example we have checked shows words only. */
const HASH = (old, size) => ({ to: "SHA-256", note: `The result is longer: 32 bytes, not ${size}. Check any place that stores it. For stored passwords use Argon2id, not a plain hash.`,
  code: { java: [`MessageDigest.getInstance("${old}")`, 'MessageDigest.getInstance("SHA-256")'], ...(old !== "MD2" && old !== "MD4" && { python: [`hashlib.${old.toLowerCase().replace("-", "")}(data)`, "hashlib.sha256(data)"], js: [`crypto.createHash("${old.toLowerCase().replace("-", "")}")`, 'crypto.createHash("sha256")'] }) } });
const CIPHER = (java, python, js) => ({ to: "AES-256-GCM", note: "Needs a 256-bit key and a new nonce for every message. Store the nonce and the tag with the data. Anything already encrypted has to be converted.",
  code: { java: java && [`Cipher.getInstance("${java}")`, 'Cipher.getInstance("AES/GCM/NoPadding")'], python: python && [python, "AES.new(key, AES.MODE_GCM)"], js: js && [js, 'crypto.createCipheriv("aes-256-gcm", key, nonce)'] } });
const KEYS = (java, js) => ({ to: "ML-KEM or ML-DSA", note: "ML-KEM is for key exchange and ML-DSA for signatures. The code around it changes too, because ML-KEM agrees on a key and does not encrypt data itself. The example is for key exchange. Needs Java 24 or Node.js 24.7, or newer.",
  code: { java: [`KeyPairGenerator.getInstance("${java}")`, 'KeyPairGenerator.getInstance("ML-KEM")'], js: js && [js, 'crypto.generateKeyPairSync("ml-kem-768")'] } });
const SIGN = (java, js) => ({ to: "ML-DSA", note: "Needs new keys, and Java 24 or Node.js 24.6, or newer. Signatures are larger, about 3,300 bytes for ML-DSA-65, so check size limits.",
  code: { java: [`Signature.getInstance("${java}")`, 'Signature.getInstance("ML-DSA")'], js: js && [js, "crypto.sign(null, data, mlDsaPrivateKey)"] } });

export const FIXES = {
  MD2: HASH("MD2", 16), MD4: HASH("MD4", 16), MD5: HASH("MD5", 16), SHA1: HASH("SHA-1", 20),
  ECB_MODE: CIPHER("AES/ECB/PKCS5Padding", "AES.new(key, AES.MODE_ECB)", 'crypto.createCipheriv("aes-256-ecb", key, null)'),
  DES: CIPHER("DESede/CBC/PKCS5Padding", "DES3.new(key, DES3.MODE_CBC)", 'crypto.createCipheriv("des-ede3-cbc", key, iv)'),
  RC4: CIPHER("RC4", "ARC4.new(key)", 'crypto.createCipheriv("rc4", key, null)'), BLOWFISH: CIPHER("Blowfish", "Blowfish.new(key, Blowfish.MODE_CBC)"), RC2: CIPHER("RC2", "ARC2.new(key, ARC2.MODE_CBC)"), IDEA: CIPHER(),
  RSA: KEYS("RSA", 'crypto.generateKeyPairSync("rsa", { modulusLength: 3072 })'), ECC: KEYS("EC", 'crypto.generateKeyPairSync("ec", { namedCurve: "P-256" })'),
  ECC_MODERN: { to: "a hybrid with ML-KEM", note: "Fine against ordinary computers. For key exchange, X25519MLKEM768 combines it with ML-KEM. For signatures, move to ML-DSA.", code: {} },
  DH: { ...KEYS("DH"), to: "ML-KEM" }, DSA: SIGN("SHA256withDSA"), SHA256_SIGNED: SIGN("SHA256withRSA", 'crypto.createSign("RSA-SHA256")'),
  WEAK_KEY_SIZE: { to: "a key of at least 3072 bits", note: "This closes today's gap only. RSA of any size still has to be replaced by the end of 2030.", code: { java: ["generator.initialize(1024)", "generator.initialize(3072)"], python: ["RSA.generate(1024)", "RSA.generate(3072)"], js: ['crypto.generateKeyPairSync("rsa", { modulusLength: 1024 })', 'crypto.generateKeyPairSync("rsa", { modulusLength: 3072 })'] } },
  WEAK_TLS: { title: "Turn on full TLS checks", note: "Allow TLS 1.2 and 1.3 only, and never switch off certificate checks.", code: { python: ["requests.get(url, verify=False)", "requests.get(url)"], js: ["{ rejectUnauthorized: false }", "{ rejectUnauthorized: true }"] } },
  HARDCODED_SECRET: { title: "Move the secret out of the code", note: "Replace the secret first, because the old one stays in the project's history.", code: { python: ['password = "the secret"', 'password = os.environ["DB_PASSWORD"]'], js: ['const password = "the secret"', "const password = process.env.DB_PASSWORD"], java: ['String password = "the secret";', 'String password = System.getenv("DB_PASSWORD");'] } },
  WEAK_RANDOM: { title: "Use a secure random source", note: "Only needed where the number protects something, such as a token or a key.", code: { python: ["random.random()", "secrets.token_hex(32)"], java: ["new Random()", "new SecureRandom()"] } },
  JWT_NONE_ALG: { title: "Check every token's signature", note: "Name the algorithm you expect, so a token cannot choose its own.", code: { python: ['jwt.decode(token, options={"verify_signature": False})', 'jwt.decode(token, key, algorithms=["HS256"])'], js: ["jwt.decode(token)", 'jwt.verify(token, key, { algorithms: ["HS256"] })'] } },
};
const LANG = { py: "python", java: "java", js: "js", jsx: "js", mjs: "js", cjs: "js", ts: "js", tsx: "js" }, LANG_NAME = { python: "Python", java: "Java", js: "JavaScript" };
export const languageOf = (id, files) => files.map((f) => LANG[f.split(".").pop().toLowerCase()]).find((l) => l && FIXES[id]?.code[l]);

export function FixPanel({ id, files, children, actions }) {
  const fix = FIXES[id], lang = languageOf(id, files), code = lang && fix.code[lang];
  return (<div className="fix" aria-live="polite">
    <h2>{fix?.title || (fix ? `Replace ${nameOf(id)} with ${fix.to}` : nameOf(id))}</h2><p>{INFO[id]?.[2]}</p>
    {code && <><div className="fix-label was">Typical {LANG_NAME[lang]} today</div><pre tabIndex={0} aria-label="Typical code today">{code[0]}</pre>
      <div className="fix-label new">Change to</div><pre tabIndex={0} aria-label="Change to">{code[1]}</pre></>}
    {fix && <p>{fix.note}</p>}{children}
    <div className="row noprint">{actions}{code && <CopyText key={id} text={code[1]} label="Copy the new line" />}</div></div>);
}

export function Pick({ items, value, onPick, title }) {
  return (<div className="pick"><h2>{title}</h2>{items.map((i) => <button key={i.id} type="button" aria-pressed={i.id === value} onClick={() => onPick(i.id)}><span>{nameOf(i.id)}</span><span className={i.now ? "when now" : "when"}>{i.when}</span></button>)}</div>);
}
