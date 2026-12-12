// ADR 032 in the offline layer: dual offline keys, the seed-only ML-DSA PKCS#8 form, the trust
// bundle's ML-DSA-65 co-signature and its files. The shared behaviour is pinned by the
// offline-approval vectors; these tests cover the paths a vector cannot carry (PEM shapes, files).
import assert from "node:assert/strict"
import crypto from "node:crypto"
import type { webcrypto } from "node:crypto"
import fs from "node:fs"
import os from "node:os"
import path from "node:path"
import { describe, it } from "node:test"
import { canonicalOfflineIntentPayload, DUAL_SIG_ALG, verifyDualSignature } from "@intyga/verify"
import {
  decodeSignatureEnvelope,
  DUAL_KEY_PEM_REASON,
  generateDualOfflineKey,
  mlDsaSeedOnlyPem,
  offlineSigningKeyProof,
  signChallengeEnvelope,
} from "../dist/offline.js"
import {
  loadTrustBundle,
  PQ_SIGNATURE_MISSING_REASON,
  saveTrustBundle,
  verifyTrustBundle,
} from "../dist/trust-bundle.js"

const TENANT_ID = "11111111-1111-4111-8111-111111111111"
const NOW = new Date("2026-12-07T12:00:00.000Z")

function challengeEnvelope(): { envelope: string; payload: string } {
  const payload = canonicalOfflineIntentPayload({
    tenantId: TENANT_ID,
    target: "prod-db",
    actionType: "db.restart",
    display: "Restart",
    params: {},
    requester: { did: "did:intyga:service:oncall", attestation: null },
    requirement: {
      requiredApprovals: 1,
      requireHardwareKey: false,
      allowedAaguids: [],
      requesterCannotApprove: false,
      signerClass: "human",
    },
    nonce: "off_pq-test",
    challengedAt: NOW.toISOString(),
    expiresAt: new Date(NOW.getTime() + 15 * 60_000).toISOString(),
  })
  return { envelope: `DIV1:${Buffer.from(payload, "utf8").toString("base64url")}`, payload }
}

describe("dual offline keys (ADR 032)", () => {
  it("keeps `openssl ecparam -genkey` output (EC PARAMETERS + SEC1 key) on the ES256 path", () => {
    const sec1 = crypto
      .generateKeyPairSync("ec", { namedCurve: "P-256" })
      .privateKey.export({ format: "pem", type: "sec1" })
      .toString()
    const ecparam = `-----BEGIN EC PARAMETERS-----\nBggqhkjOPQMBBw==\n-----END EC PARAMETERS-----\n${sec1}`
    const { envelope } = challengeEnvelope()
    const r = signChallengeEnvelope(envelope, {
      privateKey: ecparam,
      signerDid: "did:intyga:alice",
      asOf: NOW,
    })
    assert.equal(r.ok, true, r.reason)
    assert.equal(decodeSignatureEnvelope(r.envelope ?? "").witness?.sigAlg, "ES256")
  })

  it("generates a two-block PEM whose ML-DSA block is seed-only, and signs a dual witness", () => {
    const { privatePem, publicKey } = generateDualOfflineKey()
    const blocks = privatePem.match(/-----BEGIN PRIVATE KEY-----[\s\S]*?-----END PRIVATE KEY-----/g) ?? [] // gitleaks:allow — PEM header pattern, no key material
    assert.equal(blocks.length, 2)
    // Node's own re-export form varies by version (24 writes seed+expanded, 26 writes seed-only);
    // what is pinned is the FILE: it must import, and hold the 54-byte seed-only form.
    assert.equal(crypto.createPrivateKey(blocks[1] as string).asymmetricKeyType, "ml-dsa-65")
    const fileDer = Buffer.from((blocks[1] as string).replace(/-----[A-Z ]+-----|\s/g, ""), "base64")
    assert.equal(fileDer.length, 54, "seed-only PKCS#8 (RFC 9881 seed [0])")
    assert.equal(Buffer.from(publicKey, "base64").length, 2065)

    const { envelope, payload } = challengeEnvelope()
    const did = "did:intyga:alice"
    const r = signChallengeEnvelope(envelope, { privateKey: privatePem, signerDid: did, asOf: NOW })
    assert.equal(r.ok, true, r.reason)
    const w = decodeSignatureEnvelope(r.envelope ?? "").witness
    assert.equal(w?.sigAlg, DUAL_SIG_ALG)
    assert.equal(w?.signerPublicKey, publicKey)
    assert.ok(verifyDualSignature(publicKey, payload, w?.signature ?? ""))
    // The file form read from bytes (what `intyga sign --key` passes) signs the same way.
    const fromBuffer = signChallengeEnvelope(envelope, {
      privateKey: Buffer.from(privatePem),
      signerDid: did,
      asOf: NOW,
    })
    assert.equal(decodeSignatureEnvelope(fromBuffer.envelope ?? "").witness?.sigAlg, DUAL_SIG_ALG)
  })

  it("refuses a dual PEM in the wrong order, with three blocks, or with a non-PKCS#8 block", () => {
    const { privatePem } = generateDualOfflineKey()
    const blocks = privatePem.match(/-----BEGIN PRIVATE KEY-----[\s\S]*?-----END PRIVATE KEY-----\n?/g) ?? []
    const { envelope } = challengeEnvelope()
    const sign = (pem: string) =>
      signChallengeEnvelope(envelope, { privateKey: pem, signerDid: "did:intyga:alice", asOf: NOW })
    assert.deepEqual(sign(`${blocks[1]}${blocks[0]}`), { ok: false, reason: DUAL_KEY_PEM_REASON })
    assert.deepEqual(sign(`${privatePem}${blocks[0]}`), { ok: false, reason: DUAL_KEY_PEM_REASON })
    const sec1 = crypto
      .generateKeyPairSync("ec", { namedCurve: "prime256v1" })
      .privateKey.export({ format: "pem", type: "sec1" }) as string
    assert.deepEqual(sign(`${sec1}${blocks[1]}`), { ok: false, reason: DUAL_KEY_PEM_REASON })
    // A single ML-DSA block is not an offline key at all.
    assert.equal(sign(blocks[1] as string).ok, false)
  })

  it("seed-only re-encoding round-trips to the same key", () => {
    const ml = crypto.generateKeyPairSync("ml-dsa-65")
    const reread = crypto.createPrivateKey(mlDsaSeedOnlyPem(ml.privateKey))
    const spki = (k: crypto.KeyObject) =>
      crypto
        .createPublicKey(k.export({ format: "pem", type: "pkcs8" }) as string)
        .export({ format: "der", type: "spki" })
    assert.ok(spki(reread).equals(ml.publicKey.export({ format: "der", type: "spki" })))
  })

  it("produces the registration proof of possession for dual and ES256 keys", () => {
    const did = "did:intyga:person:alice"
    const dual = generateDualOfflineKey()
    const proof = offlineSigningKeyProof(dual.privatePem, did)
    assert.equal(proof.algorithm, DUAL_SIG_ALG)
    assert.equal(proof.publicKey, dual.publicKey)
    assert.ok(verifyDualSignature(dual.publicKey, `intyga-offline-signing-key:v1:${did}`, proof.proof))
    const ec = crypto.generateKeyPairSync("ec", { namedCurve: "prime256v1" })
    const es = offlineSigningKeyProof(ec.privateKey.export({ format: "pem", type: "pkcs8" }) as string, did)
    assert.equal(es.algorithm, "ES256")
    assert.ok(
      crypto.verify(
        "sha256",
        Buffer.from(`intyga-offline-signing-key:v1:${did}`),
        { key: ec.publicKey, dsaEncoding: "der" },
        Buffer.from(es.proof, "base64"),
      ),
    )
  })
})

describe("trust bundle ML-DSA-65 co-signature files (ADR 032)", () => {
  const gateway = crypto.generateKeyPairSync("rsa", { modulusLength: 2048 })
  const gatewayJwk = gateway.publicKey.export({ format: "jwk" }) as webcrypto.JsonWebKey
  const pq = crypto.generateKeyPairSync("ml-dsa-65")
  const gatewayPqJwk = pq.publicKey.export({ format: "jwk" }) as webcrypto.JsonWebKey
  const b64u = (b: Buffer) => b.toString("base64url")
  const bundle = {
    v: 1,
    type: "div-trust-bundle-v1",
    tenantId: TENANT_ID,
    approvers: [{ did: "did:intyga:alice", publicKeys: ["k"] }],
    policy: [],
    unmatchedActionPolicy: "DENY",
    issuedAt: NOW.toISOString(),
    expiresAt: new Date(NOW.getTime() + 86_400_000).toISOString(),
  }
  const header = b64u(Buffer.from(JSON.stringify({ alg: "RS256" })))
  const body = b64u(Buffer.from(JSON.stringify(bundle)))
  const jws = `${header}.${body}.${b64u(
    crypto.sign("sha256", Buffer.from(`${header}.${body}`), {
      key: gateway.privateKey,
      padding: crypto.constants.RSA_PKCS1_PADDING,
    }),
  )}`
  const pqHeader = b64u(Buffer.from(JSON.stringify({ alg: "ML-DSA-65", kid: "pq" })))
  const pqSignature = `${pqHeader}.${body}.${b64u(crypto.sign(null, Buffer.from(`${pqHeader}.${body}`), pq.privateKey))}`

  it("verifies, saves and loads a co-signed bundle", () => {
    assert.equal(verifyTrustBundle(jws, gatewayJwk, { asOf: NOW, gatewayPqJwk, pqSignature }).ok, true)
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "intyga-pq-bundle-"))
    try {
      saveTrustBundle(dir, { jws, gatewayJwk, pqSignature, gatewayPqJwk })
      assert.equal(loadTrustBundle(dir, { asOf: NOW }).ok, true)
      // The pinned key without the co-signature file refuses; the co-signature alone is ignored.
      fs.rmSync(path.join(dir, "trust-bundle-pq.jws"))
      assert.deepEqual(loadTrustBundle(dir, { asOf: NOW }), {
        ok: false,
        reason: PQ_SIGNATURE_MISSING_REASON,
      })
      fs.rmSync(path.join(dir, "gateway-pq-key.jwk.json"))
      fs.writeFileSync(path.join(dir, "trust-bundle-pq.jws"), "garbage")
      assert.equal(loadTrustBundle(dir, { asOf: NOW }).ok, true)
    } finally {
      fs.rmSync(dir, { recursive: true, force: true })
    }
  })

  it("refuses a pinned key carrying private material", () => {
    const priv = pq.privateKey.export({ format: "jwk" }) as webcrypto.JsonWebKey
    const r = verifyTrustBundle(jws, gatewayJwk, { asOf: NOW, gatewayPqJwk: priv, pqSignature })
    assert.equal(r.ok, false)
  })
})
