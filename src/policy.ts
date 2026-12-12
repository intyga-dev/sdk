import crypto from "node:crypto"

// Off-platform zero-knowledge policy crypto. Run this on YOUR machine (CLI/CI) so Intyga never sees
// the plaintext or the private key — the strongest ZK posture (no trust in Intyga-served code).
// Blob formats are byte-compatible with the browser console (apps/web/lib/policy-crypto-client.ts),
// each part standard padded base64:
//   v1.<rsaWrappedAesKey>.<iv>.<ct+gcmTag>          RSA-OAEP(SHA-256) + AES-256-GCM
//   v2.<rsaOaepCt>.<mlkemCt>.<iv>.<ct+gcmTag>       hybrid RSA-OAEP + ML-KEM-768 (ADR 032 decision 6)
// v2: a random 32-byte s_rsa is RSA-OAEP-256 encrypted, ss comes from ML-KEM-768 encapsulation, and
// the AES-256-GCM key is HKDF-SHA256(ikm = ss ‖ s_rsa, salt = empty, info = "INTYGA-POLICY-V2" ‖
// mlkemCt ‖ rsaOaepCt, L = 32), with GCM AAD = ASCII "v2". ML-KEM needs node:crypto's ML-KEM support
// (Node ≥ 24.7); without it v2 is refused with a stated reason and v1 keeps working.
//
// Private key FILES come in two formats (decryptPolicy accepts both):
//   - legacy: bare base64 PKCS#8 RSA key — decrypts v1 only;
//   - v2: one line of JSON {"format":"intyga-org-key-v2","rsaPkcs8":"…","mlKem768Seed":"…"}, the
//     ML-KEM key held as its 64-byte FIPS 203 seed (d ‖ z). Decrypts v1 and v2.

const b64 = (b: Buffer) => b.toString("base64")
const unb64 = (s: string) => Buffer.from(s, "base64")

/** Generate an RSA-only org keypair (v1). Keep the private key OFF Intyga; upload only the public
 *  key. See generateHybridOrgKeypair for the v2 (RSA + ML-KEM-768) key set. */
export function generateOrgKeypair(): {
  publicKey: string
  privateKey: string
} {
  const { publicKey, privateKey } = crypto.generateKeyPairSync("rsa", {
    modulusLength: 2048,
  })
  return {
    publicKey: publicKey.export({ format: "der", type: "spki" }).toString("base64"),
    privateKey: privateKey.export({ format: "der", type: "pkcs8" }).toString("base64"),
  }
}

/** v1: encrypt a plaintext manifest with the org RSA public key (base64 SPKI). */
function encryptPolicyV1(publicKeySpkiB64: string, plaintext: string): string {
  const pub = crypto.createPublicKey({
    key: unb64(publicKeySpkiB64),
    format: "der",
    type: "spki",
  })
  const aesKey = crypto.randomBytes(32)
  const iv = crypto.randomBytes(12)
  const cipher = crypto.createCipheriv("aes-256-gcm", aesKey, iv, { authTagLength: 16 })
  const enc = Buffer.concat([cipher.update(plaintext, "utf8"), cipher.final()])
  const tag = cipher.getAuthTag()
  const ct = Buffer.concat([enc, tag]) // append tag (matches Web Crypto AES-GCM output)
  const wrapped = crypto.publicEncrypt(
    {
      key: pub,
      padding: crypto.constants.RSA_PKCS1_OAEP_PADDING,
      oaepHash: "sha256",
    },
    aesKey,
  )
  return `v1.${b64(wrapped)}.${b64(iv)}.${b64(ct)}`
}

const ML_KEM_768_PUBLIC_KEY_BYTES = 1184
const ML_KEM_768_CIPHERTEXT_BYTES = 1088
const ML_KEM_768_SEED_BYTES = 64
const ORG_KEY_FILE_FORMAT = "intyga-org-key-v2"
// DER framing for node:crypto: ML-KEM-768 SPKI around the raw 1184-byte key, and seed-only PKCS#8
// (FIPS 203 / draft-ietf-lamps-kyber-certificates `seed [0]` choice) around the 64-byte seed.
const ML_KEM_768_SPKI_PREFIX = Buffer.from("308204b2300b0609608648016503040402038204a100", "hex")
const ML_KEM_768_SEED_PKCS8_PREFIX = Buffer.from("3054020100300b060960864801650304040204428040", "hex")

type MlKemNode = {
  encapsulate: (key: crypto.KeyObject) => { sharedKey: Buffer; ciphertext: Buffer }
  decapsulate: (key: crypto.KeyObject, ciphertext: Buffer) => Buffer
}
/** node:crypto's ML-KEM functions, or null on a Node without them (added in 24.7). */
function mlKemNode(): MlKemNode | null {
  const c = crypto as unknown as Partial<MlKemNode>
  return typeof c.encapsulate === "function" && typeof c.decapsulate === "function"
    ? { encapsulate: c.encapsulate, decapsulate: c.decapsulate }
    : null
}
function requireMlKem(): MlKemNode {
  const m = mlKemNode()
  if (!m) {
    throw new Error(
      "v2 policy blobs need ML-KEM-768, which this Node runtime's crypto module does not provide (Node >= 24.7 required)",
    )
  }
  return m
}

/** A parsed org private key file. `mlKem768Seed` is null for a legacy RSA-only file. */
export interface OrgKeyFile {
  rsaPkcs8: string
  mlKem768Seed: string | null
}

/** Parse an org private key file (either format). Throws on anything else. */
export function parseOrgKeyFile(text: string): OrgKeyFile {
  const t = text.trim()
  if (!t) throw new Error("empty org key file")
  if (!t.startsWith("{")) return { rsaPkcs8: t, mlKem768Seed: null }
  let o: unknown
  try {
    o = JSON.parse(t)
  } catch {
    throw new Error("malformed org key file")
  }
  if (typeof o !== "object" || o === null || Array.isArray(o)) throw new Error("malformed org key file")
  const r = o as Record<string, unknown>
  if (
    Object.keys(r).sort().join(",") !== "format,mlKem768Seed,rsaPkcs8" ||
    r.format !== ORG_KEY_FILE_FORMAT ||
    typeof r.rsaPkcs8 !== "string" ||
    !r.rsaPkcs8 ||
    typeof r.mlKem768Seed !== "string" ||
    unb64(r.mlKem768Seed).length !== ML_KEM_768_SEED_BYTES
  ) {
    throw new Error("malformed org key file")
  }
  return { rsaPkcs8: r.rsaPkcs8, mlKem768Seed: r.mlKem768Seed }
}

function mlKemPrivateKey(seedB64: string): crypto.KeyObject {
  const seed = unb64(seedB64)
  if (seed.length !== ML_KEM_768_SEED_BYTES) throw new Error("the ML-KEM-768 seed must be 64 bytes")
  return crypto.createPrivateKey({
    key: Buffer.concat([ML_KEM_768_SEED_PKCS8_PREFIX, seed]),
    format: "der",
    type: "pkcs8",
  })
}

/**
 * Generate a hybrid org key set: RSA-2048 + ML-KEM-768. Upload `publicKey` and `pqPublicKey` (base64
 * raw 1184-byte encapsulation key); keep `privateKey` — a v2 key FILE holding both private keys —
 * off Intyga. Throws on a Node without ML-KEM.
 */
export function generateHybridOrgKeypair(): {
  publicKey: string
  pqPublicKey: string
  privateKey: string
} {
  requireMlKem()
  const rsa = generateOrgKeypair()
  const seed = crypto.randomBytes(ML_KEM_768_SEED_BYTES)
  const pub = crypto.createPublicKey(mlKemPrivateKey(b64(seed)))
  const raw = pub.export({ format: "der", type: "spki" }).subarray(ML_KEM_768_SPKI_PREFIX.length)
  return {
    publicKey: rsa.publicKey,
    pqPublicKey: b64(raw),
    privateKey: JSON.stringify({
      format: ORG_KEY_FILE_FORMAT,
      rsaPkcs8: rsa.privateKey,
      mlKem768Seed: b64(seed),
    }),
  }
}

/** HKDF-SHA256, empty salt, L = 32, written out over HMAC (RFC 5869). `crypto.hkdfSync` caps `info`
 *  at 1024 bytes and the v2 info (16 + 1088 + RSA modulus bytes) exceeds it. An empty salt is
 *  HashLen zero bytes (RFC 5869 §2.2), which HMAC treats identically to an empty key. */
function hkdfSha256(ikm: Buffer, info: Buffer): Buffer {
  const prk = crypto.createHmac("sha256", Buffer.alloc(32)).update(ikm).digest()
  return crypto
    .createHmac("sha256", prk)
    .update(info)
    .update(Buffer.from([1]))
    .digest()
}
function v2ContentKey(ss: Buffer, sRsa: Buffer, mlkemCt: Buffer, rsaCt: Buffer): Buffer {
  return hkdfSha256(
    Buffer.concat([ss, sRsa]),
    Buffer.concat([Buffer.from("INTYGA-POLICY-V2", "ascii"), mlkemCt, rsaCt]),
  )
}

/** Encrypt to the org public key(s). With `pqPublicKeyB64` (the org's ML-KEM-768 key) the blob is
 *  v2 — what the console writes once the org has one; without it, v1 as before. */
export function encryptPolicy(
  publicKeySpkiB64: string,
  plaintext: string,
  pqPublicKeyB64?: string | null,
): string {
  if (!pqPublicKeyB64) return encryptPolicyV1(publicKeySpkiB64, plaintext)
  const kem = requireMlKem()
  const ek = unb64(pqPublicKeyB64.trim())
  if (ek.length !== ML_KEM_768_PUBLIC_KEY_BYTES) throw new Error("not an ML-KEM-768 public key")
  const pqPub = crypto.createPublicKey({
    key: Buffer.concat([ML_KEM_768_SPKI_PREFIX, ek]),
    format: "der",
    type: "spki",
  })
  const rsaPub = crypto.createPublicKey({ key: unb64(publicKeySpkiB64.trim()), format: "der", type: "spki" })
  const { sharedKey: ss, ciphertext: mlkemCt } = kem.encapsulate(pqPub)
  const sRsa = crypto.randomBytes(32)
  const rsaCt = crypto.publicEncrypt(
    { key: rsaPub, padding: crypto.constants.RSA_PKCS1_OAEP_PADDING, oaepHash: "sha256" },
    sRsa,
  )
  const iv = crypto.randomBytes(12)
  const cipher = crypto.createCipheriv("aes-256-gcm", v2ContentKey(ss, sRsa, mlkemCt, rsaCt), iv, {
    authTagLength: 16,
  })
  cipher.setAAD(Buffer.from("v2", "ascii"))
  const ct = Buffer.concat([cipher.update(plaintext, "utf8"), cipher.final(), cipher.getAuthTag()])
  return `v2.${b64(rsaCt)}.${b64(mlkemCt)}.${b64(iv)}.${b64(ct)}`
}

function aesGcmOpen(key: Buffer, iv: Buffer, ctBuf: Buffer, aad: Buffer | null): string {
  if (iv.length !== 12 || ctBuf.length < 16) throw new Error("malformed policy blob")
  const tag = ctBuf.subarray(ctBuf.length - 16)
  const enc = ctBuf.subarray(0, ctBuf.length - 16)
  const decipher = crypto.createDecipheriv("aes-256-gcm", key, iv, { authTagLength: 16 })
  if (aad) decipher.setAAD(aad)
  decipher.setAuthTag(tag)
  return Buffer.concat([decipher.update(enc), decipher.final()]).toString("utf8")
}

/**
 * Decrypt a v1 or v2 blob with the org private key file (either format; a bare base64 PKCS#8 RSA
 * key is the legacy file). A v2 blob needs a v2 key file and a Node with ML-KEM; both refusals say
 * so. Any tampered component fails closed (GCM tag or RSA-OAEP), never yielding altered policy.
 */
export function decryptPolicy(privateKeyFile: string, blob: string): string {
  const parts = blob.split(".")
  if (parts[0] === "v1") {
    const [, wrapped, iv, ct] = parts
    if (parts.length !== 4 || !wrapped || !iv || !ct) throw new Error("malformed policy blob")
    const priv = rsaPrivateKey(parseOrgKeyFile(privateKeyFile).rsaPkcs8)
    const aesKey = crypto.privateDecrypt(
      { key: priv, padding: crypto.constants.RSA_PKCS1_OAEP_PADDING, oaepHash: "sha256" },
      unb64(wrapped),
    )
    return aesGcmOpen(aesKey, unb64(iv), unb64(ct), null)
  }
  if (parts[0] !== "v2") throw new Error("malformed policy blob")
  const [, rsaCtB64, mlkemCtB64, ivB64, ctB64] = parts
  if (parts.length !== 5 || !rsaCtB64 || !mlkemCtB64 || !ivB64 || !ctB64)
    throw new Error("malformed policy blob")
  const rsaCt = unb64(rsaCtB64)
  const mlkemCt = unb64(mlkemCtB64)
  if (mlkemCt.length !== ML_KEM_768_CIPHERTEXT_BYTES) throw new Error("malformed policy blob")
  const key = parseOrgKeyFile(privateKeyFile)
  if (!key.mlKem768Seed) {
    throw new Error(
      "this policy is a v2 (hybrid ML-KEM) blob — it needs the v2 org key file, which holds the ML-KEM key",
    )
  }
  const kem = requireMlKem()
  const sRsa = crypto.privateDecrypt(
    {
      key: rsaPrivateKey(key.rsaPkcs8),
      padding: crypto.constants.RSA_PKCS1_OAEP_PADDING,
      oaepHash: "sha256",
    },
    rsaCt,
  )
  if (sRsa.length !== 32) throw new Error("policy blob decryption failed")
  // Implicit rejection: a tampered mlkemCt yields a pseudorandom ss, caught by the GCM tag below.
  const ss = kem.decapsulate(mlKemPrivateKey(key.mlKem768Seed), mlkemCt)
  return aesGcmOpen(
    v2ContentKey(ss, sRsa, mlkemCt, rsaCt),
    unb64(ivB64),
    unb64(ctB64),
    Buffer.from("v2", "ascii"),
  )
}

function rsaPrivateKey(pkcs8B64: string): crypto.KeyObject {
  return crypto.createPrivateKey({ key: unb64(pkcs8B64.trim()), format: "der", type: "pkcs8" })
}

/** Canonical blobHash: SHA-256 hex of the blob string (matches the gateway + browser). */
export function blobHash(blob: string): string {
  return crypto.createHash("sha256").update(blob).digest("hex")
}
