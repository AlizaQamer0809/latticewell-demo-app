// The 39-rule catalog. Copied from reference/rules.mjs (tested); keep the regexes identical.
// Check after any change: node reference/check-rules.mjs, and the same samples against this file (npm run check-rules).
import path from 'node:path';
const ext = (...e) => f => e.includes(path.extname(f).toLowerCase());
const base = re => f => re.test(path.basename(f));
const JS = ['.js', '.mjs', '.cjs', '.ts', '.tsx', '.jsx'];
const noMl = v => !/mlkem/i.test(v);
const ltMajor = n => v => parseInt(v, 10) < n;
const anyText = () => true;

export const RULES = [
  // ---- existing LW001–LW012 (unchanged ids) ----
  { id: 'LW001', sev: 'high', cat: 'code', lang: 'JS/TS', files: ext(...JS), re: /generateKeyPair(?:Sync)?\(\s*['"]rsa(?:-pss)?['"]/, fix: 'T2', title: 'RSA key generation' },
  { id: 'LW002', sev: 'high', cat: 'tokens', lang: 'JS/TS, Python', files: ext(...JS, '.py'), re: /['"]?\b(?:alg|algorithms?)['"]?\s*[:=]\s*\[?\s*['"]((?:RS|ES|PS)\d{3}|EdDSA)['"]/, fix: 'T3', title: 'Tokens signed with RSA, ECDSA or EdDSA (JWT)' },
  { id: 'LW003', sev: 'high', cat: 'tls', lang: 'JS/TS', files: ext(...JS), re: /ecdhCurve\s*:\s*['"]([^'"]+)['"]/, check: noMl, fix: 'T1', title: 'TLS pinned to classical-only curves' },
  { id: 'LW004', sev: 'high', cat: 'tls', lang: 'nginx', files: ext('.conf'), re: /^\s*ssl_ecdh_curve\s+([^;]+);/, check: noMl, fix: 'T1', title: 'nginx offers no post-quantum key exchange' },
  { id: 'LW005', sev: 'medium', cat: 'tls', lang: 'nginx', files: ext('.conf'), re: /^\s*ssl_protocols\s+([^;]+);/, check: v => v.split(/\s+/).some(t => t === 'TLSv1' || t === 'TLSv1.1' || t === 'SSLv3'), fix: 'T1', title: 'Old TLS versions enabled' },
  { id: 'LW006', sev: 'high', cat: 'code', lang: 'Python', files: ext('.py'), re: /rsa\.generate_private_key\(/, fix: 'T3', title: 'RSA key generation (Python)' },
  { id: 'LW007', sev: 'info', cat: 'code', lang: 'Python', files: ext('.py'), re: /ec\.SECP(256|384|521)R1|ec\.SECT\d+/, fix: 'T3', title: 'Elliptic-curve keys (Python)' },
  { id: 'LW008', sev: 'medium', cat: 'runtime', lang: 'Docker', files: base(/^Dockerfile/i), re: /^\s*FROM\s+(?:--platform=\S+\s+)?node:(\d+)/i, check: ltMajor(24), fix: 'T1', title: 'Container runs Node older than 24' },
  { id: 'LW009', sev: 'medium', cat: 'runtime', lang: 'Node', files: f => ['.nvmrc', '.node-version', 'package.json'].includes(path.basename(f)), re: /^\s*v?(\d+)(?:\.\d+)*\s*$|"node"\s*:\s*"[^0-9]*(\d+)/, check: (v, m) => parseInt(m[1] ?? m[2], 10) < 24, fix: 'T1', title: 'Node runtime older than 24' },
  { id: 'LW010', sev: 'medium', cat: 'ssh', lang: 'OpenSSH', files: base(/^sshd?_config/), re: /^\s*KexAlgorithms\s+(\S+)/, check: v => !/mlkem|sntrup/i.test(v), fix: 'T1', title: 'SSH key exchange is classical-only' },
  { id: 'LW011', sev: 'high', cat: 'code', lang: 'JS/TS (WebCrypto)', files: ext(...JS), re: /['"](RSASSA-PKCS1-v1_5|RSA-PSS|RSA-OAEP|ECDSA|ECDH|Ed25519|X25519)['"]/, fix: 'T2', title: 'WebCrypto RSA or elliptic-curve algorithm' },
  { id: 'LW012', sev: 'high', cat: 'secrets', lang: 'JS/TS, JSON', files: ext(...JS, '.json'), re: /['"]?\b([A-Za-z0-9_]*(?:encryption|secret|salt)[A-Za-z0-9_]*)['"]?\s*[:=]\s*['"]([^'"\s]{8,})['"]/i, mask: true, fix: 'T3', title: 'Hard-coded secret, encryption key or salt' },

  // ---- code: JS/TS ----
  { id: 'LW013', sev: 'high', cat: 'code', lang: 'JS/TS', files: ext(...JS), re: /generateKeyPair(?:Sync)?\(\s*['"](ec|ed25519|ed448|x25519|x448|dsa|dh)['"]/, fix: 'T2', title: 'Elliptic-curve, Ed25519 or DH key generation' },
  { id: 'LW014', sev: 'high', cat: 'code', lang: 'JS/TS', files: ext(...JS), re: /\bcreate(?:ECDH|DiffieHellman(?:Group)?)\(/, fix: 'T2', title: 'Classical key agreement (ECDH/DH)' },
  { id: 'LW015', sev: 'high', cat: 'code', lang: 'JS/TS', files: ext(...JS), re: /\b(?:publicEncrypt|privateDecrypt|privateEncrypt|publicDecrypt)\(/, fix: 'T3', title: 'RSA encryption' },
  { id: 'LW016', sev: 'high', cat: 'code', lang: 'JS/TS', files: ext(...JS), re: /new\s+(?:NodeRSA|JSEncrypt)\b|forge\.pki\.rsa|\bnew\s+EC\(\s*['"](?:secp256k1|p256|p384|ed25519|curve25519)['"]/, fix: 'T3', title: 'Classical crypto library in use (RSA/EC)' },
  { id: 'LW017', sev: 'medium', cat: 'deps', lang: 'npm', files: base(/^package\.json$/), re: /"(node-rsa|jsencrypt|node-forge|elliptic|tweetnacl|secp256k1|jsrsasign|eccrypto)"\s*:/, fix: 'T3', title: 'Dependency that only does classical public-key crypto' },
  { id: 'LW018', sev: 'medium', cat: 'tls', lang: 'JS/TS', files: ext(...JS), re: /(?:minVersion|secureProtocol)\s*:\s*['"](TLSv1(?:\.1)?|TLSv1_method|TLSv1_1_method|SSLv3_method)['"]/, fix: 'T1', title: 'Old TLS version allowed in code' },

  // ---- code: Python ----
  { id: 'LW019', sev: 'high', cat: 'code', lang: 'Python', files: ext('.py'), re: /\bec\.ECDH\(|\bdh\.generate_parameters\(|\bX(?:25519|448)PrivateKey\b/, fix: 'T3', title: 'Classical key agreement (Python)' },
  { id: 'LW020', sev: 'high', cat: 'code', lang: 'Python', files: ext('.py'), re: /\b(?:PKCS1_OAEP|PKCS1_v1_5|RSA\.generate|RSA\.import_key|DSA\.generate|ECC\.generate|Ed(?:25519|448)PrivateKey|paramiko\.RSAKey)\b/, fix: 'T3', title: 'RSA, DSA, ECC or Ed25519 in Python' },

  // ---- code: Go ----
  { id: 'LW021', sev: 'high', cat: 'code', lang: 'Go', files: ext('.go'), re: /\b(?:rsa\.(?:GenerateKey|EncryptOAEP|EncryptPKCS1v15|SignPKCS1v15|SignPSS)|ecdsa\.(?:GenerateKey|Sign\w*)|ed25519\.(?:GenerateKey|Sign)|ecdh\.(?:P256|P384|P521|X25519)\(\)|elliptic\.P(?:224|256|384|521)\(\))/, fix: 'T3', title: 'RSA, ECDSA, Ed25519 or ECDH in Go' },
  { id: 'LW022', sev: 'high', cat: 'tls', lang: 'Go', files: ext('.go'), re: /CurvePreferences\s*:\s*\[\]tls\.CurveID\{([^}]*)\}/, check: v => !/MLKEM/i.test(v), fix: 'T1', title: 'Go TLS pinned to classical-only curves' },
  { id: 'LW023', sev: 'medium', cat: 'runtime', lang: 'Go', files: base(/^go\.mod$/), re: /^go\s+1\.(\d+)/, check: ltMajor(24), fix: 'T1', title: 'Go older than 1.24 (no ML-KEM in TLS)' },

  // ---- code: JVM, .NET, Apple, PHP, Ruby ----
  { id: 'LW024', sev: 'high', cat: 'code', lang: 'Java/Kotlin', files: ext('.java', '.kt', '.kts', '.scala', '.groovy'), re: /KeyPairGenerator\.getInstance\(\s*"(RSA|EC|DSA|DH|Ed25519|EdDSA|X25519|XDH)"|Signature\.getInstance\(\s*"\w*with(?:RSA|ECDSA|DSA)|Cipher\.getInstance\(\s*"RSA|KeyAgreement\.getInstance\(\s*"(?:ECDH|DH|X25519|XDH)"/, fix: 'T3', title: 'RSA, EC, DSA or DH in Java/Kotlin' },
  { id: 'LW025', sev: 'high', cat: 'code', lang: 'C#', files: ext('.cs'), re: /\b(?:RSA\.Create|new\s+RSACryptoServiceProvider|new\s+RSACng|ECDsa\.Create|ECDiffieHellman\.Create|DSA\.Create)\b/, fix: 'T3', title: 'RSA, ECDSA, ECDH or DSA in .NET' },
  { id: 'LW026', sev: 'high', cat: 'code', lang: 'Swift/Obj-C', files: ext('.swift', '.m', '.mm'), re: /kSecAttrKeyType(?:RSA|EC|ECSECPrimeRandom)\b|\bP(?:256|384|521)\.(?:Signing|KeyAgreement)\b|\bCurve25519\.(?:Signing|KeyAgreement)\b/, fix: 'T3', title: 'RSA or elliptic-curve keys on Apple platforms' },
  { id: 'LW027', sev: 'high', cat: 'code', lang: 'PHP/Ruby', files: ext('.php', '.rb'), re: /\b(?:openssl_pkey_new|openssl_public_encrypt|openssl_private_decrypt|openssl_sign)\b|OpenSSL::PKey::(?:RSA|EC|DSA)/, fix: 'T3', title: 'RSA or EC in PHP/Ruby' },

  // ---- config ----
  { id: 'LW028', sev: 'high', cat: 'tls', lang: 'Apache', files: ext('.conf'), re: /^\s*SSLOpenSSLConfCmd\s+(?:Curves|Groups)\s+(\S+)/i, check: noMl, fix: 'T1', title: 'Apache offers no post-quantum key exchange' },
  { id: 'LW029', sev: 'high', cat: 'tls', lang: 'HAProxy', files: f => /haproxy/i.test(f) && /\.cfg$/.test(f), re: /\b(?:ssl-default-(?:bind|server)-curves|curves)\s+(\S+)/, check: noMl, fix: 'T1', title: 'HAProxy offers no post-quantum key exchange' },
  { id: 'LW030', sev: 'medium', cat: 'tls', lang: 'Terraform', files: ext('.tf'), re: /\bssl_policy\s*=\s*"([^"]+)"/, check: v => !/PQ/i.test(v), fix: 'T3', title: 'Load balancer TLS policy without post-quantum key exchange' },
  { id: 'LW031', sev: 'medium', cat: 'tls', lang: 'IaC', files: ext('.tf', '.bicep', '.yaml', '.yml'), re: /\bmin(?:imum)?_?tls_?version\s*[=:]\s*["']?(?:TLS)?1[._]?[01]\b/i, fix: 'T1', title: 'Cloud resource allows TLS 1.0/1.1' },
  { id: 'LW032', sev: 'medium', cat: 'tls', lang: 'Android', files: base(/^AndroidManifest\.xml$/), re: /android:usesCleartextTraffic\s*=\s*"true"/, fix: 'T3', title: 'App allows unencrypted HTTP' },
  { id: 'LW033', sev: 'medium', cat: 'tls', lang: 'iOS', files: base(/^Info\.plist$/), re: /<key>NSAllowsArbitraryLoads<\/key>\s*<true\s*\/>/, fix: 'T3', title: 'iOS app allows unencrypted HTTP everywhere' },

  // ---- keys & certs in the repo ----
  { id: 'LW034', sev: 'high', cat: 'secrets', lang: 'any', files: anyText, re: /-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----/, check: (v, m, line) => !/\.replace\(|\.split\(|\/-----BEGIN/.test(line), mask: true, fix: 'T3', title: 'Private key committed to the repo' },
  { id: 'LW035', sev: 'info', cat: 'certs', lang: 'any', files: ext('.pem', '.crt', '.cer'), re: /-----BEGIN CERTIFICATE-----/, fix: 'T3', title: 'RSA/EC certificate in repo: plan for post-quantum certificates' },

  // ---- runtimes & images ----
  { id: 'LW036', sev: 'medium', cat: 'runtime', lang: 'Docker', files: base(/^Dockerfile/i), re: /^\s*FROM\s+(?:--platform=\S+\s+)?(\S+)/i, check: v => !/^node:/i.test(v) && /(bullseye|buster|stretch|bookworm|ubuntu:(?:18|20|22|24)\.04|alpine:3\.(?:1\d|2[01])\b)/i.test(v), fix: 'T1', title: 'Base image ships OpenSSL older than 3.5' },

  // ---- symmetric & hashes (weakened, not broken, by quantum) ----
  { id: 'LW037', sev: 'info', cat: 'symmetric', lang: 'many', files: ext(...JS, '.py', '.go', '.java', '.kt', '.cs', '.swift', '.php', '.rb'), re: /createHash\(\s*['"](?:md5|sha1)['"]|hashlib\.(?:md5|sha1)\(|MessageDigest\.getInstance\(\s*"(?:MD5|SHA-?1)"|CryptoJS\.(?:MD5|SHA1|HmacSHA1|HmacMD5)\b|Hmac(?:MD5|SHA1)\(/, fix: 'T3', title: 'MD5 or SHA-1 in use' },
  { id: 'LW038', sev: 'info', cat: 'symmetric', lang: 'many', files: ext(...JS, '.py', '.go', '.java', '.kt', '.cs', '.swift', '.php', '.rb'), re: /['"]aes-128-(?:gcm|cbc|ctr)['"]|AES-128|AES\.new\([^)]*key_size\s*=\s*16/i, fix: 'T3', title: 'AES-128: use AES-256 for long-term data' },
  { id: 'LW039', sev: 'medium', cat: 'symmetric', lang: 'many', files: ext(...JS, '.py', '.go', '.java', '.kt', '.cs', '.swift', '.php', '.rb'), re: /['"](?:des-ede3(?:-cbc)?|DESede|rc4|RC4|aes-\d+-ecb)['"]|AES\/ECB|TripleDES|RC4\.new/, fix: 'T3', title: 'Broken cipher (3DES, RC4 or ECB mode)' },
];

// One plain-words sentence (shown in the UI) and a one-line post-quantum replacement (shown in the UI,
// the guard message and the PR) per rule. Keep quoted algorithm names out of these strings.
const INFO = {
  LW001: ['This code creates RSA keys, which a quantum computer can break.', "Signatures: ML-DSA-65, generateKeyPairSync('ml-dsa-65'). Encryption: ML-KEM-768."],
  LW002: ['Login tokens are signed with RSA, ECDSA or EdDSA, so a quantum computer could forge them.', 'Plan hybrid ML-DSA-65 token signing once your JWT library and every verifier support it.'],
  LW003: ['This server only offers elliptic-curve key exchange, which a quantum computer can break. Add X25519MLKEM768.', "ecdhCurve: 'X25519MLKEM768:X25519:prime256v1'"],
  LW004: ['Your web server only offers elliptic-curve key exchange. Traffic recorded today could be decrypted by a future quantum computer.', 'ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;  (needs OpenSSL 3.5+)'],
  LW005: ['TLS 1.0 and 1.1 are outdated and can never carry post-quantum key exchange.', 'ssl_protocols TLSv1.2 TLSv1.3;'],
  LW006: ['This Python code creates RSA keys, which a quantum computer can break.', 'ML-KEM-768 (hybrid HPKE) for encryption, ML-DSA-65 for signatures, via OpenSSL 3.5+ or liboqs.'],
  LW007: ['Elliptic-curve keys will be breakable by a quantum computer; plan the move now.', 'Plan ML-DSA-65 for signatures and ML-KEM-768 for key exchange.'],
  LW008: ['The container runs Node older than 24, which has no post-quantum TLS (it needs OpenSSL 3.5).', 'FROM node:24-slim'],
  LW009: ['This project runs on Node older than 24, which has no post-quantum TLS.', 'Set .nvmrc to 24 and engines.node to >=24 after testing the build.'],
  LW010: ['SSH key exchange is classical-only, so recorded SSH sessions could be decrypted later.', 'KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com,curve25519-sha256'],
  LW011: ['This WebCrypto algorithm uses RSA or elliptic curves, which a quantum computer can break.', 'Signing: ML-DSA-65 (Node 24+ WebCrypto or crypto.sign). Key agreement: ML-KEM-768 (crypto.encapsulate).'],
  LW012: ['A secret, encryption key or salt is written in the code, so anyone with the code or the app has it.', 'Rotate it, move it to a server-side secret store, and remove it from git history.'],
  LW013: ['This code creates elliptic-curve, Ed25519 or Diffie-Hellman keys, which a quantum computer can break.', "Signatures: ML-DSA-65, generateKeyPairSync('ml-dsa-65'). Key exchange: ML-KEM-768."],
  LW014: ['ECDH or Diffie-Hellman key agreement can be broken by a quantum computer, exposing recorded traffic.', 'ML-KEM-768: crypto.encapsulate(publicKey) and crypto.decapsulate(privateKey, ciphertext), hybrid with X25519.'],
  LW015: ['RSA encryption can be broken by a quantum computer; data encrypted today could be read later.', 'Hybrid ML-KEM-768 (HPKE with X25519MLKEM768), not RSA OAEP.'],
  LW016: ['This library only does classical RSA or elliptic-curve crypto.', 'Move to node:crypto ML-DSA-65 / ML-KEM-768 (Node 24+) or a library with post-quantum support.'],
  LW017: ['This dependency only does classical public-key crypto.', 'Replace it with node:crypto (ML-DSA-65, ML-KEM-768 on Node 24+).'],
  LW018: ['Old TLS versions are allowed, and they can never carry post-quantum key exchange.', "minVersion: 'TLSv1.2'"],
  LW019: ['Classical key agreement in Python can be broken by a quantum computer, exposing recorded traffic.', 'Hybrid ML-KEM-768 (X25519MLKEM768) via OpenSSL 3.5+ or liboqs.'],
  LW020: ['RSA, DSA, ECC or Ed25519 in Python will be breakable by a quantum computer.', 'ML-DSA-65 for signatures, ML-KEM-768 (hybrid HPKE) for encryption.'],
  LW021: ['RSA, ECDSA, Ed25519 or ECDH in Go will be breakable by a quantum computer.', 'Go 1.24+: crypto/mlkem for key exchange; ML-DSA via a vetted library such as cloudflare/circl.'],
  LW022: ['This Go TLS config only offers classical curves.', 'CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.CurveP256}'],
  LW023: ['Go older than 1.24 has no ML-KEM in TLS.', 'go 1.24'],
  LW024: ['RSA, EC, DSA or DH in Java/Kotlin will be breakable by a quantum computer.', 'JDK 24+: ML-DSA signatures and the ML-KEM KEM API, or Bouncy Castle.'],
  LW025: ['RSA, ECDSA, ECDH or DSA in .NET will be breakable by a quantum computer.', '.NET 10: the MLDsa and MLKem classes.'],
  LW026: ['RSA or elliptic-curve keys on Apple platforms will be breakable by a quantum computer.', 'CryptoKit on iOS/macOS 26: MLDSA65, MLKEM768 or the X-Wing hybrid KEM.'],
  LW027: ['RSA or elliptic-curve crypto in PHP/Ruby will be breakable by a quantum computer.', 'Use ML-KEM / ML-DSA through OpenSSL 3.5+, or move the crypto behind a service that supports them.'],
  LW028: ['Apache only offers classical key exchange.', 'SSLOpenSSLConfCmd Groups X25519MLKEM768:X25519:secp256r1'],
  LW029: ['HAProxy only offers classical key exchange.', 'curves X25519MLKEM768:X25519:P-256'],
  LW030: ['This load balancer TLS policy has no post-quantum key exchange.', "Pick your provider's post-quantum policy (on AWS, a TLS13 PQ policy)."],
  LW031: ['This cloud resource still accepts TLS 1.0 or 1.1.', 'Set the minimum TLS version to 1.2.'],
  LW032: ['The Android app allows plain HTTP, which has no encryption at all.', 'Turn cleartext traffic off; allow only debug hosts in network_security_config.xml.'],
  LW033: ['The iOS app allows plain HTTP to every host.', 'Remove NSAllowsArbitraryLoads; add exceptions only for hosts that need them.'],
  LW034: ['A private key is committed to the repo, so anyone with the code has it.', 'Revoke and replace the key, keep it in a secret manager, and purge it from git history.'],
  LW035: ['This certificate uses RSA or elliptic-curve keys; plan for post-quantum certificates.', 'Track its expiry; move to ML-DSA certificates when your CA offers them.'],
  LW036: ['This base image ships OpenSSL older than 3.5, which has no ML-KEM.', 'Use a base image with OpenSSL 3.5+, e.g. debian:trixie or alpine:3.22.'],
  LW037: ['MD5 and SHA-1 are already weak, and quantum attacks weaken them further.', 'Use SHA-256 or SHA-3 (HMAC-SHA256 for message authentication).'],
  LW038: ['A quantum computer halves the strength of 128-bit AES keys; long-lived data needs 256-bit keys.', 'Use 256-bit AES-GCM for data that must stay secret for years (plan the re-encryption).'],
  LW039: ['3DES, RC4 and ECB mode are already broken, with or without a quantum computer.', 'Use 256-bit AES-GCM or ChaCha20-Poly1305.'],
};
for (const r of RULES) [r.explanation, r.hint] = INFO[r.id];

// A finding is "fixable" when Latticewell changes it in the fix PR (tier T1; T2 once codemods exist).
// LW009 is only rewritten in .nvmrc / .node-version, never in package.json (SPEC §15). LW036 (base image) is
// report-only: picking a newer image needs a person to test it (SPEC §7, "if unsure, report only").
export const isFixable = (rule, file) => rule.fix === 'T1' && rule.id !== 'LW036'
  && !(rule.id === 'LW009' && path.basename(file) === 'package.json');
