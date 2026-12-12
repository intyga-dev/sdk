// Offline approval (docs/DIV.md §5a) — the relying-party half.
//
// When the gateway is unreachable, the relying party builds the challenge ITSELF, the humans review
// and sign it on a disconnected device, and the result is verified by the ordinary §5 procedure. The
// signing ceremony moves off the network; it does not move earlier in time.
//
// That distinction is the whole design. The rejected alternative — pre-signing approvals and holding
// them until needed — puts a bearer capability on disk (possessing the file is sufficient to act, and
// it cannot be revoked at an offline relying party) and captures a human judgment about a HYPOTHETICAL
// rather than about the incident in progress. Narrowing the action does not fix that, because the
// defect is in WHEN the human decided. See DIV §5a.1.
//
// Four properties are enforced structurally rather than by convention, because each is the kind of
// thing a reasonable-looking refactor would quietly remove:
//
//   1. IT ONLY APPLIES WHEN WE COULD NOT ASK. The fallback is reachable exclusively on a transport
//      failure. A DENIED or EXPIRED result means a human WAS reached and did not approve — falling
//      back there would let this override a person who said no, which is worse than having no gate.
//
//   2. IT RETURNS A DISTINCT STATUS. Offline approval never reports "APPROVED". The overwhelmingly
//      common caller guard is `if (r.status !== "APPROVED") throw`, so a distinct status means adding
//      offline capability to an existing service cannot silently start permitting things.
//
//   3. THE POLICY COMES FROM THE BUNDLE, NOT FROM HERE. The relying party builds the payload, so if it
//      also chose the quorum it would be setting its own policy. The requirement is read from the
//      signed trust bundle (§5a.4) and there is no local default to fall back on.
//
//   4. NOTHING PERSISTS THAT AUTHORIZES ANYTHING. What is written to disk is a record that an approval
//      HAPPENED (for reconciliation). No file produced by this module can authorize a future action.

import crypto from "node:crypto"
import fs from "node:fs"
import path from "node:path"
import { createPrivateMarker, ensurePrivateDir, writePrivateFile } from "./secure-files.js"
import {
  type ApprovalReceipt,
  type ApprovalRequirementAttestation,
  type ApprovalWitness,
  canonicalOfflineIntentPayload,
  DIV_OFFLINE_INTENT_TYPE,
  DUAL_SIG_ALG,
  dualSignatureMessage,
  encodeDualPublicKey,
  mlDsaSupported,
  MAX_OFFLINE_WINDOW_MINUTES,
  type RequesterIdentity,
  type RequirementFloor,
  requiresHardwareCredential,
  type VerifiedDelegation,
  parseRfc3339Ms,
  verificationCode,
  verifyApprovalReceipt,
  verifyDelegation,
} from "@intyga/verify"
import {
  approverAnchor,
  checkTrustBundleFreshness,
  loadTrustBundle,
  requirementFor,
  type TrustBundle,
} from "./trust-bundle.js"

/** Wire prefix for a challenge travelling OUT to the approvers. */
export const CHALLENGE_ENVELOPE_PREFIX = "DIV1:"
/** Wire prefix for a signature coming BACK from an approver. */
export const SIGNATURE_ENVELOPE_PREFIX = "SIG1:"

/**
 * Default validity window. Deliberately short: an offline approval is created and redeemed inside one
 * incident, and the window is the only bound on a proof that no one can revoke.
 */
export const DEFAULT_OFFLINE_WINDOW_MINUTES = 15

function b64url(buf: Buffer): string {
  return buf.toString("base64").replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "")
}
/**
 * Strict base64url (unpadded or padded). Node's decoder skips characters outside the alphabet, so a
 * paste with stray text in it would decode to something other than what was sent; the other SDKs
 * refuse such input, and so does this.
 */
function fromB64url(s: string): Buffer {
  if (!/^[A-Za-z0-9_-]*={0,2}$/.test(s)) throw new Error("not base64url")
  return Buffer.from(s.replace(/-/g, "+").replace(/_/g, "/"), "base64")
}

const isObject = (v: unknown): v is Record<string, unknown> =>
  typeof v === "object" && v !== null && !Array.isArray(v)

/** A locally generated offline challenge, ready to hand to the approvers. */
export interface OfflineChallenge {
  /** Opaque tenant identifier copied from the independently verified trust bundle and signed in v2. */
  tenantId: string
  /** Generated HERE, by the party that will redeem it (DIV §5a.2) — nobody else can enforce its use. */
  nonce: string
  /** The exact bytes the approvers will sign. */
  canonicalPayload: string
  /** Short code the approver MUST read back to the operator before signing (DIV §5a.8). */
  verificationCode: string
  /** `DIV1:<base64url>` — what travels to the approver, by QR or copy-paste. */
  envelope: string
  challengedAt: string
  expiresAt: string
  target: string
  actionType: string
  display: string
  params: Record<string, unknown>
  requester: RequesterIdentity
  requirement: ApprovalRequirementAttestation
  /** Which approvers are eligible, per the bundle policy that produced `requirement`. */
  approverDids: string[]
}

/**
 * Build an offline challenge for an action, taking the approval requirement from the trust bundle.
 *
 * The requirement is NOT a parameter. A relying party that supplied its own would be choosing the
 * quorum its own action must clear (DIV §5a.3), and the resulting signature would attest to nothing
 * beyond this host's configuration. When the bundle has no rule for the action, this REFUSES — there
 * is no implicit 1-of-1 fallback, because an unmatched action is an unconfigured one.
 */
export function createOfflineChallenge(input: {
  bundle: TrustBundle
  target: string
  actionType: string
  display: string
  params: Record<string, unknown>
  requester: RequesterIdentity
  windowMinutes?: number
  /** Overrides "now". For tests and deterministic replay. */
  asOf?: Date
  /**
   * Overrides the generated nonce, for conformance vectors and deterministic replay. Production callers
   * omit it. A supplied nonce is still this relying party's own (DIV §5a.2) and is still single-use
   * through the RedemptionStore; it must be a safe path segment.
   */
  nonce?: string
  /**
   * A verified delegation, when the ordinary approvers are unreachable too. Its `delegatedQuorum`
   * becomes the signed `requiredApprovals`, so the delegated operators sign the policy their
   * signatures are counted toward (DIV §5a.6 step 3).
   */
  delegation?: VerifiedDelegation
}): { ok: boolean; reason?: string; challenge?: OfflineChallenge } {
  // This is a public JavaScript boundary, so the TrustBundle type is not an enforcement mechanism.
  // Without this guard a raw JS caller could pass a legacy/malformed object with no tenantId and the
  // optional canonical-builder argument would silently emit v1 for a brand-new challenge.
  if (!input.bundle || typeof input.bundle.tenantId !== "string" || input.bundle.tenantId.length === 0)
    return { ok: false, reason: "trust bundle tenantId must be a non-empty string" }
  // DIV §3 Invariant 5 (Target Isolation): a blank target binds no execution environment, so the
  // approval would verify at every relying party that also asserts it.
  if (typeof input.target !== "string" || !input.target.trim())
    return { ok: false, reason: "target is required (DIV Target Isolation)" }
  const resolved = requirementFor(input.bundle, input.actionType, input.display, input.requester.did)
  if (!resolved)
    return {
      ok: false,
      reason: `the trust bundle has no approval rule matching "${input.actionType}" that can be selected unambiguously — configure the rule or export a fresh bundle with rule-selection metadata (DIV §5a.3)`,
    }

  // A hardware-key policy cannot be satisfied offline (DIV §5a.3 step 4). Refuse at CHALLENGE time as
  // well as at verification: sending approvers a payload nobody can produce a valid signature for
  // wastes the one resource an incident is short of, and the error here can explain why. A non-empty
  // authenticator-model allowlist is the same policy class — a bare offline key has no model.
  if (requiresHardwareCredential(resolved.requirement))
    return {
      ok: false,
      reason: `"${input.actionType}" requires a hardware-backed WebAuthn credential, which cannot be produced offline — this action cannot be approved out of band (DIV §5a.3)`,
    }
  // Same class of refusal: an offline key is never an enrolled approver device key (DIV §5a.3).
  if (resolved.requirement.requireEnrolledDevice === true)
    return {
      ok: false,
      reason: `"${input.actionType}" requires an enrolled approver device, which cannot sign offline — this action cannot be approved out of band (DIV §5a.3)`,
    }
  // ADR 032: requirePostQuantum is defined for ordinary intents only, so no offline payload can carry
  // it — and dropping it would sign a weaker policy than the rule's.
  if (resolved.requirement.requirePostQuantum === true)
    return {
      ok: false,
      reason: `"${input.actionType}" requires a post-quantum witness, which an offline approval cannot require — this action cannot be approved out of band (DIV §5a.3)`,
    }

  if (input.windowMinutes !== undefined && !Number.isSafeInteger(input.windowMinutes))
    return { ok: false, reason: "windowMinutes must be a whole number of minutes" }
  const windowMinutes = Math.min(
    MAX_OFFLINE_WINDOW_MINUTES,
    Math.max(1, input.windowMinutes ?? DEFAULT_OFFLINE_WINDOW_MINUTES),
  )
  const now = input.asOf ?? new Date()
  const challengedAt = now.toISOString()
  const expiresAt = new Date(now.getTime() + windowMinutes * 60_000).toISOString()
  const nonce = input.nonce ?? `off_${crypto.randomUUID()}`
  if (!isPathSafeNonce(nonce)) return { ok: false, reason: "nonce must be a safe path segment" }

  // "Narrows who may approve, never the policy" has to be enforced, not merely intended. DIV §5a.5:
  // a Delegation's requirement MUST be at least as strict as the ordinary requirement for the
  // delegated action — "delegating authority is never the cheaper path".
  //
  // Without this the swap below silently *lowers* the quorum. §5a.6 step 2 compares only target,
  // actionType and params, so `display` is free to differ between sealing and use — and `display` is
  // what requirementFor matches on. A delegation sealed against a permissive rule ("routine cache
  // restart" → 1-of-1) could then be presented against a strict one ("wire $1M" → 3-of-N), overwrite
  // its quorum with 1, and verify perfectly: the signed requiredApprovals equals delegatedQuorum,
  // exactly as §5a.6 step 3 requires. The gateway's max() at issuance checks the runbook's own label,
  // not the policy the relying party holds and is about to apply.
  if (input.delegation && input.delegation.delegatedQuorum < resolved.requirement.requiredApprovals) {
    return {
      ok: false,
      reason:
        `this delegation would lower the quorum for "${input.actionType}" from ` +
        `${resolved.requirement.requiredApprovals} to ${input.delegation.delegatedQuorum}. A delegation ` +
        `may narrow WHO approves, never HOW MANY (DIV §5a.5)`,
    }
  }
  if (input.delegation && input.delegation.tenantId !== input.bundle.tenantId) {
    return { ok: false, reason: "delegation and trust bundle belong to different tenants" }
  }

  // Under a delegation the eligible set and the quorum are the DELEGATED ones. Everything else in the
  // requirement still comes from the bundle: a delegation narrows who may approve, never the policy.
  const requirement: ApprovalRequirementAttestation = input.delegation
    ? { ...resolved.requirement, requiredApprovals: input.delegation.delegatedQuorum }
    : resolved.requirement
  const approverDids = input.delegation ? input.delegation.delegatedTo : resolved.approverDids

  // A refusal, never an exception (docs/OFFLINE-APPROVAL-SDK.md, "Capabilities"): params with a value
  // the verifiers cannot all serialize identically, or a malformed requester extension, are a property
  // of this action, and every port reports them the same way.
  let canonicalPayload: string
  try {
    canonicalPayload = canonicalOfflineIntentPayload({
      tenantId: input.bundle.tenantId,
      target: input.target,
      actionType: input.actionType,
      display: input.display,
      params: input.params,
      requester: input.requester,
      requirement,
      nonce,
      challengedAt,
      expiresAt,
    })
  } catch (err) {
    return { ok: false, reason: `the action cannot be canonicalized: ${(err as Error).message}` }
  }

  return {
    ok: true,
    challenge: {
      tenantId: input.bundle.tenantId,
      nonce,
      canonicalPayload,
      verificationCode: verificationCode(canonicalPayload),
      envelope: `${CHALLENGE_ENVELOPE_PREFIX}${b64url(Buffer.from(canonicalPayload, "utf8"))}`,
      challengedAt,
      expiresAt,
      target: input.target,
      actionType: input.actionType,
      display: input.display,
      params: input.params,
      requester: input.requester,
      requirement,
      approverDids,
    },
  }
}

/** What an approver's signing tool shows before asking for confirmation. */
export interface DecodedChallenge {
  /** Present on tenant-bound v2 challenges; absent on preserved legacy v1 envelopes. */
  tenantId?: string
  canonicalPayload: string
  verificationCode: string
  target: string
  actionType: string
  display: string
  params: Record<string, unknown>
  requester: RequesterIdentity
  requirement: ApprovalRequirementAttestation
  nonce: string
  challengedAt: string
  expiresAt: string
}

/**
 * Decode a `DIV1:` envelope for review by the signing tool.
 *
 * The type check matters even here: an approver's tool must not be usable to sign an ORDINARY intent
 * payload that someone pasted in, because that signature would then be a live approval produced
 * outside the gateway's single-use accounting.
 */
export function decodeChallengeEnvelope(envelope: string): {
  ok: boolean
  reason?: string
  challenge?: DecodedChallenge
} {
  const trimmed = envelope.trim()
  if (!trimmed.startsWith(CHALLENGE_ENVELOPE_PREFIX))
    return { ok: false, reason: `not a challenge envelope (expected a ${CHALLENGE_ENVELOPE_PREFIX} prefix)` }
  let canonicalPayload: string
  try {
    canonicalPayload = fromB64url(trimmed.slice(CHALLENGE_ENVELOPE_PREFIX.length)).toString("utf8")
  } catch {
    return { ok: false, reason: "challenge envelope is not valid base64url" }
  }
  let parsed: unknown
  try {
    parsed = JSON.parse(canonicalPayload)
  } catch {
    return { ok: false, reason: "challenge envelope does not contain a JSON payload (truncated paste?)" }
  }
  if (!isObject(parsed)) return { ok: false, reason: "challenge payload is not a JSON object" }
  if (parsed.type !== DIV_OFFLINE_INTENT_TYPE)
    return {
      ok: false,
      reason: `this is a ${String(parsed.type)} payload, not an offline approval challenge — refusing to sign it`,
    }
  // Shapes before bytes. Canonicalization alone would accept `"target": 5` whenever it re-serializes
  // identically, and the approver would then review — and sign — something no relying party builds.
  // Every SDK refuses the same shapes (docs/OFFLINE-APPROVAL-SDK.md, "Envelopes").
  const shapeProblem = challengeShapeProblem(parsed)
  if (shapeProblem) return { ok: false, reason: `challenge payload ${shapeProblem} — refusing to sign it` }
  const fields = parsed as unknown as DecodedChallenge
  const version = parsed.v
  // Re-serializing must reproduce the input byte-for-byte. If it does not, the envelope carries
  // non-canonical or mis-shaped JSON — hand-edited, truncated, or missing fields the review pane
  // would then render as "?" — and a signature over these bytes would not verify against the
  // payload the relying party reconstructs. Better to refuse than to produce a signature nobody
  // can use over a payload the approver could not faithfully read.
  let rebuilt: string
  try {
    rebuilt = canonicalOfflineIntentPayload({
      ...(version === 2 ? { tenantId: fields.tenantId } : {}),
      target: fields.target,
      actionType: fields.actionType,
      display: fields.display,
      params: fields.params,
      requester: fields.requester,
      requirement: fields.requirement,
      nonce: fields.nonce,
      challengedAt: fields.challengedAt,
      expiresAt: fields.expiresAt,
    })
  } catch {
    return {
      ok: false,
      reason: "challenge payload carries values that cannot be canonicalized — refusing to sign it",
    }
  }
  if (rebuilt !== canonicalPayload)
    return {
      ok: false,
      reason:
        "challenge payload is not canonical — re-serializing it produces different bytes, so a signature over it would verify nowhere",
    }
  return {
    ok: true,
    challenge: {
      canonicalPayload,
      verificationCode: verificationCode(canonicalPayload),
      ...(version === 2 ? { tenantId: fields.tenantId } : {}),
      target: fields.target,
      actionType: fields.actionType,
      display: fields.display,
      params: fields.params,
      requester: fields.requester,
      requirement: fields.requirement,
      nonce: fields.nonce,
      challengedAt: fields.challengedAt,
      expiresAt: fields.expiresAt,
    },
  }
}

/** Why a decoded challenge payload has the wrong shape, or null when every field is well-typed. */
function challengeShapeProblem(p: Record<string, unknown>): string | null {
  if (p.v !== 1 && p.v !== 2) return "has an unsupported DIV version"
  if (p.v === 2 && (typeof p.tenantId !== "string" || p.tenantId.length === 0))
    return "is missing a non-empty tenantId"
  if (p.v === 1 && p.tenantId !== undefined) return "carries tenantId under legacy DIV v1"
  for (const field of ["target", "actionType", "display", "nonce", "challengedAt", "expiresAt"])
    if (typeof p[field] !== "string") return `field ${field} is not a string`
  if (!(p.target as string).trim()) return "has a blank target"
  if (!isObject(p.params)) return "params is not a JSON object"
  if (!isObject(p.requester) || typeof p.requester.did !== "string") return "requester is not an identity"
  if (!isObject(p.requirement)) return "requirement is not a JSON object"
  // DIV §4.3.2 types, not merely bytes that re-serialize: `requiredApprovals: 1.5` canonicalizes to
  // itself, yet no verifier would count toward it and no relying party builds it.
  const r = p.requirement
  if (
    !Number.isSafeInteger(r.requiredApprovals) ||
    Number(r.requiredApprovals) < 1 ||
    typeof r.requireHardwareKey !== "boolean" ||
    typeof r.requesterCannotApprove !== "boolean" ||
    !Array.isArray(r.allowedAaguids) ||
    !r.allowedAaguids.every((a) => typeof a === "string") ||
    typeof r.signerClass !== "string"
  )
    return "requirement is not a valid approval requirement"
  return null
}

/** Encode one approver's signature for the trip back to the relying party. */
export function encodeSignatureEnvelope(witness: ApprovalWitness): string {
  const compact = {
    did: witness.signerDid,
    key: witness.signerPublicKey,
    sig: witness.signature,
    alg: witness.sigAlg ?? "ES256",
  }
  return `${SIGNATURE_ENVELOPE_PREFIX}${b64url(Buffer.from(JSON.stringify(compact), "utf8"))}`
}

/** Decode a `SIG1:` envelope back into a witness. */
export function decodeSignatureEnvelope(envelope: string): {
  ok: boolean
  reason?: string
  witness?: ApprovalWitness
} {
  const trimmed = envelope.trim()
  if (!trimmed.startsWith(SIGNATURE_ENVELOPE_PREFIX))
    return { ok: false, reason: `not a signature envelope (expected a ${SIGNATURE_ENVELOPE_PREFIX} prefix)` }
  let compact: unknown
  try {
    compact = JSON.parse(fromB64url(trimmed.slice(SIGNATURE_ENVELOPE_PREFIX.length)).toString("utf8"))
  } catch {
    return { ok: false, reason: "signature envelope is not valid base64url JSON (truncated paste?)" }
  }
  // A pasted `null` or array used to throw a TypeError here, which aborted the whole ceremony over
  // one bad paste instead of discarding that envelope.
  if (!isObject(compact)) return { ok: false, reason: "signature envelope is not a JSON object" }
  const nonEmpty = (v: unknown): v is string => typeof v === "string" && v.length > 0
  if (!nonEmpty(compact.did) || !nonEmpty(compact.key) || !nonEmpty(compact.sig))
    return { ok: false, reason: "signature envelope is missing did, key or sig" }
  if (compact.alg !== undefined && !nonEmpty(compact.alg))
    return { ok: false, reason: "signature envelope alg must be a string" }
  return {
    ok: true,
    witness: {
      signerDid: compact.did,
      signerPublicKey: compact.key,
      signature: compact.sig,
      sigAlg: typeof compact.alg === "string" ? compact.alg : "ES256",
    },
  }
}

/**
 * Sign a `DIV1:` challenge as an approver — the library half of `intyga sign`.
 *
 * Decodes first, so only a canonical `div-offline-intent` is ever signed (an ordinary intent signed
 * here would be a live approval outside the gateway's single-use accounting), and refuses a challenge
 * whose `expiresAt` is unreadable or already past. It shows nothing: the caller MUST have shown the
 * decoded challenge to the approver and had them confirm the verification code with the operator
 * before calling this (DIV §5a.8) — an approver who signs an opaque blob has approved nothing.
 *
 * The key is the approver's offline signing key: a P-256 private key as a PEM string, DER PKCS#8
 * bytes, or a KeyObject. The signature is ES256 over the canonical payload's UTF-8 bytes, in IEEE
 * P1363 (r||s) form, as every verifier expects.
 *
 * A DUAL offline key (ADR 032) — a PEM holding exactly two PKCS#8 `PRIVATE KEY` blocks, P-256 first
 * and ML-DSA-65 second (what `intyga keygen --offline --pq` writes), or a `DualPrivateKey` — signs
 * an `ES256+ML-DSA-65` dual witness instead, and never plain ES256 with its P-256 half.
 */
export function signChallengeEnvelope(
  envelope: string,
  opts: {
    privateKey: crypto.KeyObject | Buffer | string | DualPrivateKey
    signerDid: string
    asOf?: Date
  },
): { ok: boolean; reason?: string; envelope?: string; challenge?: DecodedChallenge } {
  const decoded = decodeChallengeEnvelope(envelope)
  if (!decoded.ok || !decoded.challenge) return { ok: false, reason: decoded.reason }
  const challenge = decoded.challenge
  // v1 remains decodable for archived evidence, but every NEW signature must be tenant-bound.
  if (typeof challenge.tenantId !== "string" || challenge.tenantId.length === 0)
    return { ok: false, reason: "legacy DIV v1 challenges are archival-only and cannot be signed" }
  // A timestamp we cannot read is not one we can say is still valid. `NaN <= 0` is false, so an
  // unparseable expiresAt would otherwise sail past the expiry check (DIV §6.2).
  const expiryMs = parseRfc3339Ms(challenge.expiresAt)
  if (!Number.isFinite(expiryMs))
    return { ok: false, reason: "expiresAt is not a valid RFC3339 timestamp — refusing to sign" }
  if (expiryMs <= (opts.asOf ?? new Date()).getTime())
    return { ok: false, reason: "this challenge has already expired — ask for a fresh one" }
  if (!opts.signerDid?.startsWith("did:")) return { ok: false, reason: "signerDid must be a DID" }

  const dualKey = readDualPrivateKey(opts.privateKey)
  if (dualKey !== null) {
    if (typeof dualKey === "string") return { ok: false, reason: dualKey }
    return {
      ok: true,
      challenge,
      envelope: encodeSignatureEnvelope({
        signerDid: opts.signerDid,
        signerPublicKey: dualKey.publicKey,
        signature: signDualMessage(challenge.canonicalPayload, dualKey),
        sigAlg: DUAL_SIG_ALG,
      }),
    }
  }

  let privateKey: crypto.KeyObject
  try {
    const key = opts.privateKey as crypto.KeyObject | Buffer | string
    privateKey =
      key instanceof crypto.KeyObject
        ? key
        : typeof key === "string" || key.includes("-----BEGIN")
          ? crypto.createPrivateKey(key.toString())
          : crypto.createPrivateKey({ key, format: "der", type: "pkcs8" })
  } catch (err) {
    return { ok: false, reason: `could not read the private key: ${(err as Error).message}` }
  }
  if (privateKey.type !== "private" || privateKey.asymmetricKeyDetails?.namedCurve !== "prime256v1")
    return { ok: false, reason: "the signing key must be a P-256 (prime256v1) private key" }

  const signature = crypto
    .sign("sha256", Buffer.from(challenge.canonicalPayload, "utf8"), {
      key: privateKey,
      dsaEncoding: "ieee-p1363",
    })
    .toString("base64")
  // Derived via PEM rather than by passing the private KeyObject straight in: createPublicKey
  // accepts one at runtime, but @types/node does not declare that overload.
  const signerPublicKey = crypto
    .createPublicKey(privateKey.export({ format: "pem", type: "pkcs8" }) as string)
    .export({ format: "der", type: "spki" })
    .toString("base64")
  return {
    ok: true,
    challenge,
    envelope: encodeSignatureEnvelope({
      signerDid: opts.signerDid,
      signerPublicKey,
      signature,
      sigAlg: "ES256",
    }),
  }
}

/** A dual offline signing key (ADR 032): a P-256 key and an ML-DSA-65 key generated for the pair. */
export interface DualPrivateKey {
  p256: crypto.KeyObject
  mlDsa: crypto.KeyObject
}

/** Refusal texts for dual offline keys. Identical in every SDK. */
export const DUAL_KEY_PEM_REASON =
  "a dual offline key file must hold exactly two PRIVATE KEY (PKCS#8) blocks: the P-256 key, then the ML-DSA-65 key"
export const DUAL_KEY_UNSUPPORTED_REASON =
  "this is a dual ES256+ML-DSA-65 key, but this runtime has no ML-DSA-65 support — refusing rather than signing with one half"

const PEM_BLOCK = /-----BEGIN ([A-Z0-9 ]+)-----([\s\S]*?)-----END \1-----/g

interface LoadedDualKey extends DualPrivateKey {
  publicKey: string
}

/**
 * Recognise a dual private key: a `DualPrivateKey`, or PEM text with more than one block. Returns
 * null for a single-key input (the ES256 path), the loaded key, or a refusal reason.
 */
function readDualPrivateKey(input: unknown): LoadedDualKey | string | null {
  let pair: DualPrivateKey
  if (
    input &&
    typeof input === "object" &&
    !(input instanceof crypto.KeyObject) &&
    !Buffer.isBuffer(input) &&
    "p256" in input &&
    "mlDsa" in input
  ) {
    pair = input as DualPrivateKey
    if (!(pair.p256 instanceof crypto.KeyObject) || !(pair.mlDsa instanceof crypto.KeyObject))
      return DUAL_KEY_PEM_REASON
  } else {
    const text = typeof input === "string" ? input : Buffer.isBuffer(input) ? input.toString("utf8") : null
    if (text === null || !text.includes("-----BEGIN")) return null
    // Only key blocks count: `openssl ecparam -genkey` writes an `EC PARAMETERS` block before the one
    // `EC PRIVATE KEY`, and that ordinary single-key file must keep taking the ES256 path.
    const blocks = [...text.matchAll(PEM_BLOCK)].filter((b) => (b[1] ?? "").endsWith("PRIVATE KEY"))
    if (blocks.length <= 1) return null
    if (blocks.length !== 2 || blocks.some((b) => b[1] !== "PRIVATE KEY")) return DUAL_KEY_PEM_REASON
    if (!mlDsaSupported()) return DUAL_KEY_UNSUPPORTED_REASON
    try {
      pair = {
        p256: crypto.createPrivateKey((blocks[0] as RegExpMatchArray)[0]),
        mlDsa: crypto.createPrivateKey((blocks[1] as RegExpMatchArray)[0]),
      }
    } catch {
      return DUAL_KEY_PEM_REASON
    }
  }
  if (!mlDsaSupported()) return DUAL_KEY_UNSUPPORTED_REASON
  if (
    pair.p256.type !== "private" ||
    pair.p256.asymmetricKeyDetails?.namedCurve !== "prime256v1" ||
    pair.mlDsa.type !== "private" ||
    pair.mlDsa.asymmetricKeyType !== "ml-dsa-65"
  )
    return DUAL_KEY_PEM_REASON
  // Derived via PEM, as below: @types/node does not declare createPublicKey(privateKeyObject).
  const pub = (k: crypto.KeyObject) =>
    crypto.createPublicKey(k.export({ format: "pem", type: "pkcs8" }) as string)
  return { ...pair, publicKey: encodeDualPublicKey(pub(pair.p256), pub(pair.mlDsa)) }
}

/** The DIV §4.4.2a dual signature over `payload`: ES256 (P1363) ‖ ML-DSA-65 (pure, empty context). */
function signDualMessage(payload: string, key: DualPrivateKey): string {
  const message = dualSignatureMessage(payload)
  return Buffer.concat([
    crypto.sign("sha256", message, { key: key.p256, dsaEncoding: "ieee-p1363" }),
    crypto.sign(null, message, key.mlDsa),
  ]).toString("base64")
}

/** The proof-of-possession message an offline signing key signs at registration. */
export function offlineSigningKeyProofMessage(did: string): string {
  return `intyga-offline-signing-key:v1:${did}`
}

/**
 * Generate a dual offline signing key (ADR 032) for `intyga keygen --offline --pq`. The private PEM
 * holds two PKCS#8 blocks, P-256 first; the ML-DSA-65 block is the SEED-ONLY form (RFC 9881
 * `seed [0]`), which every port's reader accepts. The public key is the 2065-byte dual encoding.
 */
export function generateDualOfflineKey(): { privatePem: string; publicKey: string } {
  if (!mlDsaSupported()) throw new Error(DUAL_KEY_UNSUPPORTED_REASON)
  const ec = crypto.generateKeyPairSync("ec", { namedCurve: "prime256v1" })
  const ml = crypto.generateKeyPairSync("ml-dsa-65")
  const ecPem = ec.privateKey.export({ format: "pem", type: "pkcs8" }) as string
  const mlPem = mlDsaSeedOnlyPem(ml.privateKey)
  return { privatePem: `${ecPem}${mlPem}`, publicKey: encodeDualPublicKey(ec.publicKey, ml.publicKey) }
}

/**
 * Re-encode an ML-DSA-65 private key as a seed-only PKCS#8 PEM. Node exports the "both" form
 * (seed ‖ expanded key); the 32-byte seed alone determines the key (FIPS 204 KeyGen_internal), and
 * the round trip is checked before the PEM is returned.
 */
export function mlDsaSeedOnlyPem(privateKey: crypto.KeyObject): string {
  const der = privateKey.export({ format: "der", type: "pkcs8" })
  // PrivateKeyInfo { version, AlgorithmIdentifier(ML-DSA-65), OCTET STRING { ML-DSA-PrivateKey } }
  const algorithm = Buffer.from("300b0609608648016503040312", "hex")
  const at = der.indexOf(algorithm)
  if (at < 0) throw new Error("not an ML-DSA-65 PKCS#8 key")
  const inner = der.subarray(at + algorithm.length)
  // OCTET STRING header (04, long-form length), then the CHOICE.
  if (inner[0] !== 0x04) throw new Error("unexpected ML-DSA-65 PKCS#8 layout")
  const lenBytes = (inner[1] as number) & 0x80 ? (inner[1] as number) & 0x7f : 0
  const choice = inner.subarray(2 + lenBytes)
  let seed: Buffer
  if (choice[0] === 0x80 && choice[1] === 0x20) seed = choice.subarray(2, 34)
  else if (choice[0] === 0x30) {
    // both: SEQUENCE { OCTET STRING seed, OCTET STRING expandedKey }
    const seqLenBytes = (choice[1] as number) & 0x80 ? (choice[1] as number) & 0x7f : 0
    const first = choice.subarray(2 + seqLenBytes)
    if (first[0] !== 0x04 || first[1] !== 0x20) throw new Error("unexpected ML-DSA-65 PKCS#8 layout")
    seed = first.subarray(2, 34)
  } else throw new Error("ML-DSA-65 key carries no seed")
  const seedOnly = Buffer.concat([
    Buffer.from("3034020100", "hex"),
    algorithm,
    Buffer.from("04228020", "hex"),
    seed,
  ])
  const reread = crypto.createPrivateKey({ key: seedOnly, format: "der", type: "pkcs8" })
  const spkiOf = (k: crypto.KeyObject) =>
    crypto
      .createPublicKey(k.export({ format: "pem", type: "pkcs8" }) as string)
      .export({ format: "der", type: "spki" })
  if (!spkiOf(reread).equals(spkiOf(privateKey))) throw new Error("ML-DSA-65 seed round trip failed")
  const body = seedOnly.toString("base64").replace(/(.{64})/g, "$1\n")
  return `-----BEGIN PRIVATE KEY-----\n${body}${body.endsWith("\n") ? "" : "\n"}-----END PRIVATE KEY-----\n`
}

/**
 * The registration proof of possession for an offline signing key (DIV §5a, ADR 032): for a dual key
 * the base64 dual signature over the §4.4.2a-tagged proof message, for a P-256 key a base64 DER ES256
 * signature (what `openssl dgst -sha256 -sign` prints).
 */
export function offlineSigningKeyProof(
  privateKey: string | DualPrivateKey,
  did: string,
): { publicKey: string; proof: string; algorithm: "ES256" | typeof DUAL_SIG_ALG } {
  const message = offlineSigningKeyProofMessage(did)
  const dual = readDualPrivateKey(privateKey)
  if (typeof dual === "string") throw new Error(dual)
  if (dual)
    return { publicKey: dual.publicKey, proof: signDualMessage(message, dual), algorithm: DUAL_SIG_ALG }
  const key = crypto.createPrivateKey(privateKey as string)
  if (key.asymmetricKeyDetails?.namedCurve !== "prime256v1")
    throw new Error("the signing key must be a P-256 (prime256v1) private key")
  return {
    publicKey: crypto
      .createPublicKey(key.export({ format: "pem", type: "pkcs8" }) as string)
      .export({ format: "der", type: "spki" })
      .toString("base64"),
    proof: crypto
      .sign("sha256", Buffer.from(message, "utf8"), { key, dsaEncoding: "der" })
      .toString("base64"),
    algorithm: "ES256",
  }
}

/** Assemble the collected witnesses into a receipt the ordinary verifier can check. */
export function assembleOfflineReceipt(
  challenge: OfflineChallenge,
  witnesses: ApprovalWitness[],
): ApprovalReceipt {
  return {
    canonicalPayload: challenge.canonicalPayload,
    target: challenge.target,
    actionType: challenge.actionType,
    actionDescription: challenge.display,
    params: challenge.params,
    signatures: witnesses,
    requester: challenge.requester,
    verificationCode: challenge.verificationCode,
  }
}

/**
 * Records which offline nonces this relying party has already redeemed.
 *
 * Single-use is inherently stateful and LOCAL (DIV §5, steps 9-10). Because the relying party
 * generates its own nonce here, single use within this relying party is fully enforceable — unlike a
 * pre-signed token, where two relying parties could each redeem the same artifact unaware.
 */
export interface RedemptionStore {
  /** Claim `nonce`. MUST be atomic and MUST return false if it was already claimed. */
  redeem(nonce: string): boolean
}

/**
 * Nonces are generated locally, but they become path segments in the redemption store and the
 * reconciliation buffer — refuse anything that could traverse out of those directories rather than
 * trusting the upstream shape.
 */
function isPathSafeNonce(nonce: string): boolean {
  return /^[A-Za-z0-9._-]{1,200}$/.test(nonce)
}

/**
 * Default store: one file per redeemed nonce, created with the exclusive-create flag.
 *
 * `wx` is atomic on POSIX and on Windows — the OS refuses the open if the path exists, so two
 * processes racing the same nonce cannot both succeed. A read-then-write check would lose that race,
 * which is the whole point of the store.
 */
export class FileRedemptionStore implements RedemptionStore {
  constructor(private readonly dir: string) {
    ensurePrivateDir(dir)
  }

  redeem(nonce: string): boolean {
    if (!isPathSafeNonce(nonce)) return false
    try {
      return createPrivateMarker(path.join(this.dir, `${nonce}.used`), new Date().toISOString())
    } catch {
      return false
    }
  }
}

export interface OfflineApprovalOptions {
  /** Directory holding the signed trust bundle and the pinned gateway key (see `saveTrustBundle`). */
  bundleDir: string
  /** This workload's own identity, bound into the signed bytes so approvers see who is asking. */
  requesterDid: string
  /**
   * How the operator gets the challenge to the approvers and the signatures back. Returns raw `SIG1:`
   * strings.
   *
   * This is a seam, not a default: transporting the envelope is a human, site-specific act (a terminal
   * prompt, a QR on a console, a phone read out over a bridge line), and inventing one here would
   * either not fit or quietly assume connectivity.
   */
  collectSignatures: (challenge: OfflineChallenge) => Promise<string[]>
  /** Directory of pre-signed delegation files (`*.json`), for when the approvers are unreachable too. */
  delegationDir?: string
  /** Where redeemed nonces are recorded. Defaults to `<bundleDir>/.redeemed`. */
  store?: RedemptionStore
  /** Where approvals are buffered for reconciliation. Defaults to `<bundleDir>/.pending`. */
  bufferDir?: string
  /** Validity window in minutes. Capped at MAX_OFFLINE_WINDOW_MINUTES. */
  windowMinutes?: number
  /** Override the warning sink. Defaults to `console.error` — this must never be quiet. */
  warn?: (message: string) => void
  /** Overrides "now", for tests and deterministic replay. */
  asOf?: Date
}

export interface OfflineApprovalResult {
  ok: boolean
  reason?: string
  receipt?: ApprovalReceipt
  nonce?: string
  /** Who actually signed, as verified against the trust bundle. */
  signers?: string[]
  /** Set when a delegation supplied the approver set. */
  viaDelegation?: string
}

/**
 * Run a full offline approval: build the challenge, collect signatures out of band, verify, redeem.
 *
 * Verification is delegated to `@intyga/verify` with `allowOffline: true`, so every ordinary control
 * still applies unchanged — target isolation, exact parameter binding, the signed quorum, four-eyes,
 * the trusted signer set, expiry, and the window cap. This widens WHEN an approval may be obtained,
 * never WHAT it authorizes.
 *
 * The nonce is redeemed BEFORE returning ok. A proof that verifies but cannot be claimed has already
 * been used here, and is refused.
 */
export async function useOfflineApproval(
  expected: { target: string; actionType: string; display: string; params: Record<string, unknown> },
  opts: OfflineApprovalOptions,
): Promise<OfflineApprovalResult> {
  const warn = opts.warn ?? ((m: string) => console.error(m))

  const loaded = loadTrustBundle(opts.bundleDir, { asOf: opts.asOf })
  if (!loaded.ok || !loaded.bundle) return { ok: false, reason: loaded.reason }
  const bundle = loaded.bundle

  // A delegation is the TIER-3 path: only consulted when one is actually present on disk. It is
  // verified against the bundle's ORDINARY approver set — the people entitled to approve this action
  // are the ones who must have signed away that entitlement.
  let delegation: VerifiedDelegation | undefined
  if (opts.delegationDir) {
    const found = findDelegation(opts.delegationDir, bundle, expected, opts.requesterDid, opts.asOf)
    if (found.reason) warn(`⚠ OFFLINE APPROVAL: ${found.reason}`)
    delegation = found.delegation
  }

  const built = createOfflineChallenge({
    bundle,
    target: expected.target,
    actionType: expected.actionType,
    display: expected.display,
    params: expected.params,
    requester: { did: opts.requesterDid, attestation: null },
    windowMinutes: opts.windowMinutes,
    asOf: opts.asOf,
    delegation,
  })
  if (!built.ok || !built.challenge) return { ok: false, reason: built.reason }
  const challenge = built.challenge

  const raw = await opts.collectSignatures(challenge)
  const freshness = checkTrustBundleFreshness(bundle, { asOf: opts.asOf })
  if (!freshness.ok) return freshness
  if (!raw || raw.length === 0)
    return { ok: false, reason: "no signatures were collected — the action is not approved" }

  const witnesses: ApprovalWitness[] = []
  const rejected: string[] = []
  for (const envelope of raw) {
    const decoded = decodeSignatureEnvelope(envelope)
    if (!decoded.ok || !decoded.witness) {
      rejected.push(decoded.reason ?? "unreadable signature envelope")
      continue
    }
    witnesses.push(decoded.witness)
  }
  if (witnesses.length === 0) return { ok: false, reason: `no usable signatures (${rejected.join("; ")})` }

  const receipt = assembleOfflineReceipt(challenge, witnesses)
  // DIV §5 step 3d. The signed requirement is the signers' own statement, so it is held to the
  // bundle's ORDINARY rule, re-resolved here rather than read back from the challenge. Under a
  // delegation that is still the right floor: createOfflineChallenge refused any delegatedQuorum
  // below the ordinary quorum (DIV §5a.5), and the rest of the requirement is copied from the rule.
  const ordinary = requirementFor(bundle, expected.actionType, expected.display, opts.requesterDid)
  if (!ordinary) return { ok: false, reason: "no unambiguous approval rule applies to this action" }
  const result = verifyApprovalReceipt(
    receipt,
    {
      target: expected.target,
      tenantId: bundle.tenantId,
      actionType: expected.actionType,
      params: expected.params,
      nonce: challenge.nonce,
      requesterDid: opts.requesterDid,
      // Restricted to the approvers eligible for THIS action, so a valid signature from someone
      // outside the rule's approver list does not count toward its quorum. The one place offline
      // signing keys count: this receipt is a div-offline-intent.
      approvers: approverAnchor(
        bundle,
        challenge.approverDids,
        "offline-intent",
        excludedDidsFor(ordinary.requirement, opts.requesterDid, challenge.requester.credentialIssuerDid),
      ),
      requirement: requirementFloorOf(ordinary.requirement),
    },
    { allowOffline: true, delegation, asOf: opts.asOf },
  )
  if (!result.ok) {
    const detail = rejected.length > 0 ? ` (also discarded: ${rejected.join("; ")})` : ""
    return { ok: false, reason: `${result.reason}${detail}` }
  }

  const store = opts.store ?? new FileRedemptionStore(path.join(opts.bundleDir, ".redeemed"))
  // Buffer BEFORE redeeming: a crash between the two steps must leave a pending record behind. A
  // spurious record reconciles harmlessly (the gateway sees an approval that was never executed);
  // the old order left a redeemed, executed approval invisible to reconciliation forever.
  try {
    bufferForReconciliation(challenge, receipt, delegation, opts)
  } catch {
    return { ok: false, reason: "could not buffer offline approval for reconciliation" }
  }
  if (!store.redeem(challenge.nonce)) {
    clearPendingApproval(challenge.nonce, opts)
    return { ok: false, reason: `nonce ${challenge.nonce} has already been redeemed here` }
  }
  warn(
    `⚠ OFFLINE APPROVAL USED — "${expected.display}" (${expected.actionType} on ${expected.target}). ` +
      `Approved out of band by ${result.signers?.join(", ") ?? "(unknown)"} because Intyga was unreachable` +
      `${delegation ? `, under delegation ${delegation.nonce}` : ""}. ` +
      `Nonce ${challenge.nonce} is buffered for reconciliation; report it when connectivity returns.`,
  )
  return {
    ok: true,
    receipt,
    nonce: challenge.nonce,
    signers: result.signers,
    viaDelegation: delegation?.nonce,
  }
}

/**
 * Find and verify a delegation covering this exact action.
 *
 * A file that fails to verify is REPORTED, not silently skipped: a delegation the operator believes
 * they hold but which does not apply is exactly the thing they need told during an incident.
 */
function findDelegation(
  dir: string,
  bundle: TrustBundle,
  expected: { target: string; actionType: string; display: string; params: Record<string, unknown> },
  requesterDid: string,
  asOf?: Date,
): { delegation?: VerifiedDelegation; reason?: string } {
  const resolved = requirementFor(bundle, expected.actionType, expected.display, requesterDid)
  if (!resolved)
    return {
      reason:
        "no unambiguous ordinary approval rule applies to this delegation — export a fresh trust bundle",
    }
  let files: string[]
  try {
    // Name order, so every port tries the same delegation first when several apply.
    files = fs
      .readdirSync(dir)
      .filter((f) => f.endsWith(".json"))
      .sort()
      .map((f) => path.join(dir, f))
  } catch {
    return {}
  }
  const rejected: string[] = []
  for (const file of files) {
    let receipt: ApprovalReceipt
    try {
      const artifact: unknown = JSON.parse(fs.readFileSync(file, "utf8"))
      const candidate = isObject(artifact) && "receipt" in artifact ? artifact.receipt : artifact
      if (!isObject(candidate)) throw new Error("delegation receipt must be an object")
      receipt = candidate as unknown as ApprovalReceipt
    } catch {
      rejected.push(`${path.basename(file)}: unreadable`)
      continue
    }
    const res = verifyDelegation(
      receipt,
      {
        // The ORDINARY approver set — not the delegates. Whoever may approve this action is who must
        // have delegated it. Ordinary keys only: an offline signing key must never seal a delegation.
        approvers: approverAnchor(
          bundle,
          resolved.approverDids,
          "ordinary",
          excludedDidsFor(resolved.requirement, requesterDid, receipt.requester?.credentialIssuerDid),
        ),
        tenantId: bundle.tenantId,
        requesterDid,
        target: expected.target,
        actionType: expected.actionType,
        params: expected.params,
        // DIV §5 step 3d / §5a.5: the sealing requirement may not be weaker than the ordinary rule.
        // The AAGUID comparison below stays, because the floor does not cover allowedAaguids.
        requirement: requirementFloorOf(resolved.requirement),
      },
      { asOf, expectedOrigin: bundle.webauthn?.origin, expectedRpId: bundle.webauthn?.rpId },
    )
    if (!res.ok || !res.delegation) {
      rejected.push(`${path.basename(file)}: ${res.reason}`)
      continue
    }
    // The preceding verification binds this requirement to the seal's signatures. Incident quorum
    // alone is insufficient: an eligible person must not seal a 3-of-N delegation with a 1-of-N
    // ceremony, nor omit an ordinary four-eyes/hardware restriction (DIV §5a.5).
    const { requirement: sealed } = JSON.parse(receipt.canonicalPayload) as {
      requirement: ApprovalRequirementAttestation
    }
    const ordinary = resolved.requirement
    const weakerAaguids =
      ordinary.allowedAaguids.length > 0 &&
      (sealed.allowedAaguids.length === 0 ||
        sealed.allowedAaguids.some((aaguid) => !ordinary.allowedAaguids.includes(aaguid)))
    if (
      sealed.requiredApprovals < ordinary.requiredApprovals ||
      (ordinary.requireHardwareKey && !sealed.requireHardwareKey) ||
      // A delegation can never carry requireEnrolledDevice (DIV §4.3.2), so it can never be as
      // strict as an ordinary rule that demands an enrolled device.
      ordinary.requireEnrolledDevice === true ||
      // Nor requirePostQuantum (ADR 032), for the same reason.
      ordinary.requirePostQuantum === true ||
      (ordinary.requesterCannotApprove && !sealed.requesterCannotApprove) ||
      (ordinary.excludedSignerDids !== undefined &&
        (sealed.excludedSignerDids === undefined ||
          !ordinary.excludedSignerDids.every((did) => sealed.excludedSignerDids?.includes(did)))) ||
      weakerAaguids
    ) {
      rejected.push(
        `${path.basename(file)}: delegation sealing requirement is weaker than the ordinary approval rule`,
      )
      continue
    }
    return { delegation: res.delegation }
  }
  return rejected.length > 0 ? { reason: `no delegation applies (${rejected.join("; ")})` } : {}
}

function excludedDidsFor(
  requirement: ApprovalRequirementAttestation,
  requesterDid: string,
  issuerDid?: string,
): string[] {
  return [
    ...new Set([
      ...(requirement.excludedSignerDids ?? []),
      ...(requirement.requesterCannotApprove ? [requesterDid, ...(issuerDid ? [issuerDid] : [])] : []),
    ]),
  ]
}

/** The DIV §5 step 3d floor a bundle rule imposes on a signed requirement. */
function requirementFloorOf(rule: ApprovalRequirementAttestation): RequirementFloor {
  return {
    requiredApprovals: rule.requiredApprovals,
    requesterCannotApprove: rule.requesterCannotApprove,
    requireHardwareKey: rule.requireHardwareKey,
    ...(rule.requireEnrolledDevice === true ? { requireEnrolledDevice: true } : {}),
    ...(rule.requirePostQuantum === true ? { requirePostQuantum: true } : {}),
    ...(rule.excludedSignerDids !== undefined ? { excludedSignerDids: rule.excludedSignerDids } : {}),
  }
}

/** A buffered offline approval awaiting reconciliation. */
export interface PendingApproval {
  nonce: string
  target: string
  actionType: string
  display: string
  usedAt: string
  /** The full receipt, so the gateway can re-verify the approval rather than take our word for it. */
  receipt: ApprovalReceipt
  /** The delegation nonce, when one supplied the approver set. */
  delegationNonce?: string
}

/**
 * Record the approval so it can be reported when the gateway is reachable again.
 *
 * Failure propagates before redemption: an action without its reconciliation record is refused.
 */
function bufferForReconciliation(
  challenge: OfflineChallenge,
  receipt: ApprovalReceipt,
  delegation: VerifiedDelegation | undefined,
  opts: OfflineApprovalOptions,
): void {
  const dir = opts.bufferDir ?? path.join(opts.bundleDir, ".pending")
  const record: PendingApproval = {
    nonce: challenge.nonce,
    target: challenge.target,
    actionType: challenge.actionType,
    display: challenge.display,
    usedAt: new Date().toISOString(),
    receipt,
    delegationNonce: delegation?.nonce,
  }
  if (!isPathSafeNonce(challenge.nonce)) throw new Error("nonce is not a safe path segment")
  ensurePrivateDir(dir)
  writePrivateFile(path.join(dir, `${challenge.nonce}.json`), `${JSON.stringify(record, null, 2)}\n`)
}

/**
 * Read the buffered records, and name the files that could not be read.
 *
 * One unreadable record must not hide the rest: reading them all in one expression used to turn a
 * single corrupt file into "nothing pending", which is exactly the silence reconciliation exists to
 * prevent (found porting this to Go, 2026-10-06).
 */
export function readPendingApprovals(opts: { bundleDir: string; bufferDir?: string }): {
  records: PendingApproval[]
  unreadable: string[]
} {
  const dir = opts.bufferDir ?? path.join(opts.bundleDir, ".pending")
  let names: string[]
  try {
    names = fs
      .readdirSync(dir)
      .filter((f) => f.endsWith(".json"))
      .sort()
  } catch {
    return { records: [], unreadable: [] }
  }
  const records: PendingApproval[] = []
  const unreadable: string[] = []
  for (const name of names) {
    try {
      const record = JSON.parse(fs.readFileSync(path.join(dir, name), "utf8")) as PendingApproval
      if (!record || typeof record.nonce !== "string") throw new Error("not a pending approval")
      records.push(record)
    } catch {
      unreadable.push(name)
    }
  }
  return { records, unreadable }
}

/** Read the offline approvals buffered by `useOfflineApproval` but not yet reported. */
export function pendingApprovals(opts: { bundleDir: string; bufferDir?: string }): PendingApproval[] {
  return readPendingApprovals(opts).records
}

/**
 * Clear a buffered approval once the gateway has acknowledged it.
 *
 * Only call this on a definite acknowledgement. Dropping the record on a network error would turn a
 * retryable report into a permanently unreported approval — exactly the state reconciliation exists to
 * make impossible.
 */
export function clearPendingApproval(nonce: string, opts: { bundleDir: string; bufferDir?: string }): void {
  // Callers may feed this a nonce echoed back by the gateway during reconciliation — never let it
  // name a path outside the buffer directory.
  if (!isPathSafeNonce(nonce)) return
  const dir = opts.bufferDir ?? path.join(opts.bundleDir, ".pending")
  try {
    fs.unlinkSync(path.join(dir, `${nonce}.json`))
  } catch {
    // Already gone. Nothing to do.
  }
}
