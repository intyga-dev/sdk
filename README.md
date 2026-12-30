# @intyga/sdk — Universal Governance for Automated Operations

[![Release gated by INTYGA](https://www.intyga.com/badges/release-gated-by-intyga.svg)](https://www.intyga.com/use-cases/package-publishing)

One SDK for every INTYGA use case. INTYGA is agent-agnostic: the primitive is uniform — **request a challenge → a human approves with a passkey or security key → poll until resolved** — so the same client works for scripts, pipelines, and AI agents. Plus off-platform **zero-knowledge** policy encryption.

This TypeScript package is the reference client. The same primitive is also available for **Go**, **Rust**, **Java** and **Python** backends (see [Other languages](#other-languages-go-rust-java--python)), and offline receipt verification ships in **five** languages (see [Multi-language offline verifiers](#multi-language-offline-verifiers)).

## Require a human approval before a high-risk action

Verification needs approver keys, a WebAuthn origin and an RP ID. All of them can come from one file, the
**trust anchor**. An administrator exports it in the INTYGA console: open **Governance → Approval Rules**, expand
**Export trust anchor for independent verification** and select **Download**
([direct link](https://app.intyga.com/approvals?open=trust-anchor)). Review it and ship it with your
deployment; never take these values from a receipt.

```ts
import { IntygaClient } from "@intyga/sdk";

const intyga = new IntygaClient({
  gatewayUrl: "https://api.intyga.com",
  clientId: process.env.INTYGA_CLIENT_ID!,      // a human or agent API key
  clientSecret: process.env.INTYGA_CLIENT_SECRET!,
});

// Blocks until the human approves with their passkey / security key (or times out).
// `target` is required — it names THIS execution environment, so the approval cannot be
// replayed against a different service (DIV Target Isolation).
const action = { target: "prod-db-cluster-01", actionType: "wipe_production" };
const r = await intyga.requireApproval("Delete production database", action);
if (r.status !== "APPROVED") throw new Error("not authorized");

// Redeem it exactly once, immediately before the action runs — the same action object, so the
// gateway re-binds the approval to what is about to execute. Skip this and the challenge stays
// APPROVED, redeemable again for the rest of its TTL.
const spent = await intyga.consume(r.nonce!, action);
if (!spent.ok) throw new Error(`could not consume the approval: ${spent.reason ?? ""}`);
// …safe to proceed; r.signatureHash is your non-repudiable receipt.
```

A refused `consume` never throws. `reason` is a closed code (`AUTHORIZATION_REFUSALS`):
`already_used` and `action_mismatch` are the caller's own (the second leaves the approval usable),
`expired`, `withdrawn` and `standing_lost` (an approver left the workspace, or the key they signed
with was revoked, after signing) need a new challenge. Anything the gateway did not name reads as
`undefined`.

`authorize` and `status` both return `expiresAt`, the exact value the approver signs. It limits signing,
`consume` and offline verification alike. Pass `timeout` (seconds, 1 to 86,400; 120 on the hosted service when
omitted) if you act later than that; an AI agent's request is held to 300.

If your own pre-execution check says no after the person signed, stand the approval down by its
nonce instead of leaving it redeemable until it expires:

```ts
await intyga.withdraw(nonce, { reason: "execution_refused" }); // or "not_needed" | "superseded"
```

The challenge becomes `WITHDRAWN`, the gateway refuses any later `consume`, and the ledger records
who withdrew it and why. This records what the requester said. It is not the approver changing
their mind, and it does not reach a receipt already fetched: that still verifies offline until its
signed expiry, so a service that verifies offline keeps its own used-nonce record.

Works identically whether the token is a **human key** (backend/service) or an **agent key**. This
is INTYGA as a general zero-trust gate for *any* backend action, not just agents.

Tokens are re-exchanged automatically before the `expires_in` the gateway reports, so a long-lived
client needs no token management of its own; an explicit `token` is yours to refresh.

`gatewayUrl` must be `https://` (every client and the CLI refuse plain `http://` at construction except
to a loopback host — `localhost`, `127.0.0.0/8`, `::1` — for local development), and requests never
follow redirects.

## Verify a witnessed document/policy

```ts
const w = await intyga.verify(sha256Hex);   // { verified, signerDid, signedAt, ... }
```

## Zero-knowledge policy (off-platform)

Encrypt policies on **your** machine so INTYGA never sees plaintext or your private key — the
strongest ZK posture (no trust in INTYGA-served code):

```bash
intyga keygen --out org                       # → org.public.key (upload) + org.private.key (keep!)
intyga policy-encrypt policy.json --pubkey org.public.key --out blob.json
# publish blob.json (encryptedBlob + blobHash); INTYGA stores only ciphertext + hash
```

```ts
import { policy } from "@intyga/sdk";
const blob = policy.encryptPolicy(orgPublicKey, JSON.stringify(manifest));
const hash = policy.blobHash(blob);          // matches the gateway's check
```

Since 2.4.0 `intyga keygen --out org` writes a hybrid org key set (ADR 032): `org.public.key` (RSA),
`org.pq-public.key` (ML-KEM-768) and a v2 `org.private.key` holding both private keys. Pass
`--pq-pubkey org.pq-public.key` to `policy-encrypt` (or the ML-KEM key as `encryptPolicy`'s third
argument) to write a v2 blob, which combines RSA-OAEP with ML-KEM-768; without it the blob is v1, as
before. `decryptPolicy` reads v1 and v2. ML-KEM needs Node 24.7 or later; on an older runtime v2 is
refused with a stated reason and v1 keeps working.

## Post-quantum witnesses and offline keys (ADR 032)

Receipt verification comes from `@intyga/verify` (hybrid `ES256+ML-DSA-65` witnesses,
`requirePostQuantum`, `ML-DSA-65` anchors). On the offline-approval side, trust bundle version 3
carries rules that set `requirePostQuantum` (such an action cannot be approved offline), a bundle
exported with an ML-DSA-65 co-signature is checked against a pinned gateway ML-DSA-65 key
(`gateway-pq-key.jwk.json`, `trust-bundle-pq.jws`), and `intyga keygen --offline --pq` writes a dual
ES256+ML-DSA-65 offline signing key. ML-DSA-65 needs Node 24.8 or later; without it these inputs are
refused with a stated reason, never accepted.

## CLI

```
intyga keygen [--out <prefix>]
intyga policy-encrypt <manifest.json> --pubkey <public.key> [--out <blob.json>]
intyga login --did <did> [--gateway <url>]
intyga authorize "<action>" --gateway <url> --target <target> --type <actionType> [--tenant <tenantId>] (--token <t> | --client-id <> --client-secret <>) [--params <json>] [--timeout <s>] [--web <appUrl>] [--no-wait] [--no-open] [--consume] [--allow-auto-approved] [--required-approvals <n>] [--request-id] [--evidence <file>]
intyga await <nonce> --gateway <url> --target <target> --type <actionType> [--tenant <tenantId>] [--params <json>] [--timeout <s>] [--consume] [--allow-auto-approved] [--required-approvals <n>] [--evidence <file>]
intyga notify --url <approvalUrl> --context "<text>" [--slack <webhook>] [--teams <webhook>] [--code <code>]
intyga sign <DIV1:...> --key <private.pem|private.der> --did <your-did> [--yes]
intyga trust-bundle export --tenant <uuid> [--dir <dir>] [--gateway <url>]   # INTYGA_INTERNAL_TOKEN | --token-file | --token-stdin
intyga trust-bundle show [--dir <dir>]
intyga verify <documentHash> --gateway <url>
intyga audit-verify <bundle.json> [--root <hex> | --roots <roots.jsonl>] [--trusted-issuer <a,b>] [--anchor-keys <keys.json>] [--require-anchors <n>] [--rekor-key <pem>] [--rekor-issuer <issuer>] [--tsa-trust <tsa-trust.json>] [--evidence-sources <sources.json>] [--require-execution-confirmed] [--execution-at <iso>] [--evidence-skew <seconds>] [--max-evidence-window <seconds>] [--json]
```

The flags are the fields of `POST /authorize` under shorter names. The SDK options and the GitHub Action
use the longer ones:

| CLI | REST field and SDK option | GitHub Action input |
| :--- | :--- | :--- |
| `"<action>"`, the first argument | `actionDescription` | `action-description` |
| `--type` (required) | `actionType` | `action-type` |
| `--target` (required) | `target` | `target` |
| `--params` | `params` | `params` |
| `--timeout` | `timeout` | `timeout` |

`--required-approvals <n>` (or `INTYGA_REQUIRED_APPROVALS`) is the minimum number of independent human
approvals **your** policy demands. The verifier refuses a receipt whose own signed requirement is weaker,
so the requirement cannot be lowered by whoever composed the signed bytes (DIV §5 step 3d). Set it
whenever you know the rule the action must meet. `--request-id` (on `authorize`) adds a fresh random
`approvalRequestId` to the signed params so one run's approval cannot be reused by another; it is
printed with `--no-wait` and must reach the `await` step unchanged. `--evidence <file>` writes the
receipt, what was expected, the trust anchor and the verification result as JSON (mode 0600), before
consumption and again with `consumed: true` afterwards.

Authentication uses an explicit token first, then supplied client ID and secret. A saved
`intyga login` is used only when neither is supplied. An incomplete or rejected client-credential
pair fails without falling back to your saved login, so it cannot silently change the requester
or workspace. The CLI applies this order to flags and their `INTYGA_*` environment variables too.

`audit-verify --roots` passes each roots-file line to the verifier as a trusted checkpoint record, not
just its root: an evidence-bundle checkpoint that contradicts its line fails, and anchors are held to
the line's chain-verified range, chain hash and time (DEWP §5.3). For a single inclusion proof the
covering line is the only checkpoint time available, so with `--root` alone Rekor/TSA anchors do not
count toward quorum; a `--root` that differs from the covering line is refused.

`audit-verify --tsa-trust` reads a caller-owned JSON map from RFC 3161 issuer URL to its OpenSSL
trust configuration (`caPem`, `signerCertificateSha256`, explicit `revocation`, and optional
`crlPem`, `untrustedPem`, `verificationTime`, or `opensslPath`). Trust is never accepted from the
bundle. Combine it with `--trusted-issuer` and `--require-anchors`; `--rekor-key` may be supplied at
the same time for a mixed Rekor/TSA quorum.
When more than one issuer is trusted, `--rekor-issuer` is required with `--rekor-key`; this binds
the global Rekor log key to the one issuer it represents and prevents one valid SET from being
relabelled as several independent witnesses. A legacy unscoped Rekor key is accepted only when the
policy names exactly one trusted issuer.

`--target` and `--type` are not optional on `authorize`/`await`: the first names the relying party the
approval is bound to (DIV Target Isolation), the second the action ID the approver signs. The CLI exits
non-zero without either.

Tenant-bound DIV v2 receipts require a caller-trusted tenant expectation. Pass `--tenant`, set
`INTYGA_TENANT_ID`, or use an `intyga-trust-anchor` file whose optional `tenantId` names the workspace.
An explicit value that disagrees with the anchor is refused. The CLI never reads its expectation from
the receipt. Legacy v1 receipts are accepted only when no tenant expectation is supplied.

Invoke it as `npx @intyga/sdk <command>`, or `npm i -g @intyga/sdk` and then `intyga <command>`.
(`npx intyga` resolves to an unrelated package — the binary is `intyga`, but it ships inside this package.)

**Headless / CI:** split the flow so the approver is pinged where they already are —
`authorize --no-wait` returns the deep-link immediately, `notify` posts an interactive Approve
button to Slack/Teams, and `await <nonce> --consume` blocks until signed, verifies the receipt, and
exits non-zero on failure. Both halves are separate invocations, so both need the same `--gateway`
and `--target`. See [`examples/ci-cd-github-action`](https://github.com/intyga-dev/require-approval).

**Offline approval (DIV §5a):** when the gateway is unreachable, `intyga trust-bundle export` stages
the approver keys ahead of time, `intyga sign` lets an approver sign a `DIV1:` challenge envelope
with no network at all, and the client-side `useOfflineApproval` / `createOfflineChallenge` helpers
assemble the result into an `OFFLINE_APPROVED` receipt — a status deliberately distinct from
`APPROVED`, so adding the fallback cannot silently widen an existing `if (status !== "APPROVED")`
guard. Call `intyga.reconcileOfflineApprovals()` on reconnect: until an offline approval is
reported it exists only on your disk. See the [DIV specification](https://www.intyga.com/specs/div) §5a.
New offline challenges and delegations are v2 and bind the tenant from the verified trust bundle.
When building an `offline-intent` anchor directly, pass the action's explicit eligible DID list;
`approverAnchor` throws if that restriction is omitted. Ordinary anchors may remain unrestricted.

Update the gateway and SDK together, then re-export trust bundles used with overlapping approval
rules. New exports carry signed rule-selection metadata; older bundles with multiple matching rules
are refused because their governing approver set cannot be selected reliably.

Node ≥18 (global `fetch` + `node:crypto`); the only npm dependency is [`@intyga/verify`](https://github.com/intyga-dev/verify). Optional RFC 3161 verification also requires OpenSSL 3.

## Execution evidence (DEWP §4.7)

An approval proves a person approved exact bytes, not that the action took effect. After a consumed
approval, report the dispatch; an evidence source independent of your service then signs what it
observed, and you relay that statement. `confirmed` means a source you trust signed an in-window
observation. It is not proof of what physically happened.

```ts
import { buildExecutionEvidence, signExecutionEvidence } from "@intyga/sdk"

// Your service, after the approved action was sent:
await intyga.reportDispatched(nonce, { evidenceWithinSeconds: 600 })

// The evidence source (a protection relay, a meter, a measured-boot attester), on its own key:
const statement = buildExecutionEvidence({
  approvalPayload: receipt.canonicalPayload,
  nonce,
  source: "did:example:relay-7",
  verdict: "confirmed",
  observation: { breaker: "open", currentA: 0, previousCurrentA: 412 },
  sequence: nextCounter(), // the source's own gapless, durable counter for this log
  sampledAt, // when the measurement was taken; defaults to now
})
await intyga.submitEvidence(nonce, { statement, signature: signExecutionEvidence(statement, sourceKey) })
```

Offline, load the sources you trust from an `intyga-evidence-sources` file — the same format every
INTYGA SDK reads — and verify an exported bundle under it:

```ts
import fs from "node:fs"
import { evidencePolicyFromFile, parseEvidenceSourcesFile } from "@intyga/sdk"
import { verifyEvidenceBundle } from "@intyga/verify"

const evidencePolicy = evidencePolicyFromFile(parseEvidenceSourcesFile(fs.readFileSync("sources.json", "utf8")))
const result = verifyEvidenceBundle(bundle, { trustedRoots, evidencePolicy, requireExecutionConfirmed: true })
```

A key in that file may carry `notBefore` / `notAfter`; it then counts only at the record's anchored
time, so supply anchors and an anchor policy. A key object with any other member is refused at load.
`requireExecutionConfirmed` also fails on conflicting dispatch records, gaps in a source's counter, and
a contradiction the status could not count. The CLI equivalent is `intyga audit-verify
--evidence-sources`.

## Verify approvals independently

Every APPROVED result carries a **receipt**. Confirm — in your own code, with no INTYGA secret — that a
human signed off on the *exact* instruction you're about to run:

The example below is for a human or `SERVICE` key. An `AI_AGENT` key must also send
`agentContext` (reversibility, decimal amount, configuration digest, delegation receipt hash and
session state) and use `verifyAgentForExecution` with a live configuration and its own locked
`AgentSessionState`. Persist the returned head and reserve a global budget atomically with nonce
redemption before the action. `configDigest` is an RP claim, not an agent integrity attestation;
raw prompts and personal data must not enter the new receipt fields. See DIV §4.3.6.

```ts
import { verifyApprovalReceipt } from "@intyga/sdk"; // re-exported from @intyga/verify

// One action object, used for BOTH the request and the verification — re-deriving the payload
// from the same values is what makes a one-byte swap detectable.
const action = {
  target: "prod-payments-eu",     // THIS execution environment (DIV Target Isolation)
  actionType: "wipe_production",
  params: { database: "prod-db-1" },
};

const r = await intyga.requireApproval("Delete production database prod-db-1", action);
if (r.status !== "APPROVED") throw new Error("not authorized");
// `nonce` names the challenge you are redeeming — required, so you can enforce single-use yourself.
const ok = verifyApprovalReceipt(r.receipt!, {
  ...action,
  tenantId: process.env.INTYGA_TENANT_ID!, // independently configured workspace; never from receipt
  nonce: r.nonce!,
  // REQUIRED: the approver keys YOU trust, from your own config/directory. Verification never uses
  // the key inside the receipt — that would let a receipt vouch for its own signer. Do NOT fetch
  // these from the gateway: a compromised gateway would then supply both the receipt and the key
  // that validates it. See @intyga/verify's "Whose key?" section.
  approvers: { dids: ["did:intyga:cfo-alice"], resolveKey: (did) => APPROVER_KEYS[did] ?? null },
}, {
  // REQUIRED for passkey receipts (the normal flow): the approval console's exact origin and RP ID,
  // from the trust-anchor file exported in the console (its `webauthn` block — see
  // `parseTrustAnchorFile`). Without them the verifier refuses a passkey receipt outright.
  expectedOrigin: process.env.INTYGA_WEBAUTHN_ORIGIN!,
  expectedRpId: process.env.INTYGA_WEBAUTHN_RP_ID!,
});
if (!ok.ok) throw new Error(`refusing to proceed: ${ok.reason}`);

// Verifying is not redeeming. Consume re-binds the same target/params gateway-side and marks the
// challenge single-use; without it the approval stays live for the rest of its TTL.
const spent = await intyga.consume(r.nonce!, action);
if (!spent.ok) throw new Error(`could not consume the approval: ${spent.reason ?? ""}`);
```

## Other languages (Go, Rust, Java & Python)

The same **request → approve → poll** primitive is available for Go, Rust and Java backends — the languages that run most payments, ledger, and infrastructure services — and for Python, where the agent frameworks live. Each of those SDKs brings its language's offline verifier with it, so you can verify the receipt in the same process without a second dependency.

### Go — [`github.com/intyga-dev/sdk-go/v2`](https://github.com/intyga-dev/sdk-go)

```go
import (
	"context"

	intyga "github.com/intyga-dev/sdk-go/v2"
	verify "github.com/intyga-dev/sdk-go/v2/verify"
)

client, err := intyga.NewClient(intyga.ClientOptions{
	GatewayURL:   "https://api.intyga.com",
	ClientID:     os.Getenv("INTYGA_CLIENT_ID"),
	ClientSecret: os.Getenv("INTYGA_CLIENT_SECRET"),
})
if err != nil {
	log.Fatal(err) // GatewayURL must be https:// (http:// only to a loopback host)
}

// Blocks until the human approves with their passkey / security key (or times out).
// Target is required — it names THIS execution environment (DIV Target Isolation), and the
// SAME target/actionType/params are re-asserted at verification below.
params := map[string]interface{}{"database": "prod-db-1"}
r, err := client.RequireApproval(context.Background(), "Delete production database",
	intyga.RequireApprovalOptions{
		AuthorizeOptions: intyga.AuthorizeOptions{
			Target:     "prod-payments-eu",
			ActionType: "wipe_production",
			Params:     params,
		},
	})
if err != nil || r.Status != intyga.StatusApproved {
	log.Fatal("not authorized")
}

// Verify before executing, using the workspace and keys from YOUR trust configuration.
tenantID := os.Getenv("INTYGA_TENANT_ID")
if tenantID == "" {
	log.Fatal("INTYGA_TENANT_ID must name the expected workspace")
}
res := verify.VerifyApprovalReceipt(*r.Receipt, verify.Expected{
	TenantID: &tenantID,
	Nonce: r.Nonce, ActionType: "wipe_production", Target: "prod-payments-eu",
	Params:    params,
	Approvers: verify.ApproverTrustAnchor{PublicKeys: []string{alicePubB64}},
}, verify.VerifyOptions{
	// REQUIRED for passkey receipts (the normal flow): the approval console's exact origin and
	// RP ID, from the trust-anchor file exported in the console (its `webauthn` block).
	ExpectedOrigin: os.Getenv("INTYGA_WEBAUTHN_ORIGIN"),
	ExpectedRpID:   os.Getenv("INTYGA_WEBAUTHN_RP_ID"),
})
if !res.OK {
	log.Fatalf("refusing to proceed: %s", res.Reason)
}
```

> **Quorum caveat.** In `PublicKeys` mode the identity IS the key, so an M-of-N quorum counts credentials, not people — one approver whose two credentials are both listed satisfies a 2-of-N alone. For `requiredApprovals` > 1 use the DID/identity form (DIV §4.4.6).

### Rust — [`intyga-sdk`](https://github.com/intyga-dev/sdk-rust)

```rust
use intyga_sdk::{
    verify_approval_receipt_with_options, ApprovalStatus, ApproverTrustAnchor, AuthorizeOptions,
    Client, ClientOptions, Expected, RequireApprovalOptions, VerifyOptions,
};
use serde_json::json;

let mut client = Client::new(ClientOptions {
    gateway_url: "https://api.intyga.com".into(),
    client_id: std::env::var("INTYGA_CLIENT_ID").ok(),
    client_secret: std::env::var("INTYGA_CLIENT_SECRET").ok(),
    ..Default::default()
})?; // Err unless gateway_url is https:// (http:// only to a loopback host)

// Blocks until the human approves with their passkey / security key (or times out).
// `target` is required — it names THIS execution environment (DIV Target Isolation), and the
// SAME target/actionType/params are re-asserted at verification below.
let r = client.require_approval("Delete production database", &RequireApprovalOptions {
    authorize: AuthorizeOptions {
        target: Some("prod-payments-eu".into()),
        action_type: Some("wipe_production".into()),
        params: Some(json!({ "database": "prod-db-1" })),
        ..Default::default()
    },
    ..Default::default()
})?;
if r.status != ApprovalStatus::Approved {
    return Err("not authorized".into());
}

// Optional hard binding before executing — no INTYGA secret involved. `approvers` is REQUIRED:
// verification uses keys YOU resolved, never the one inside the receipt.
let expected = Expected {
    target: "prod-payments-eu".into(),
    nonce: r.nonce.clone().unwrap(),
    action_type: "wipe_production".into(),
    params: json!({ "database": "prod-db-1" }),
    approvers: ApproverTrustAnchor::PublicKeys(vec![alice_pub_b64]),
};
// REQUIRED for passkey receipts (the normal flow): the approval console's exact origin and RP ID,
// from the trust-anchor file exported in the console (its `webauthn` block).
let opts = VerifyOptions {
    expected_origin: std::env::var("INTYGA_WEBAUTHN_ORIGIN").ok(),
    expected_rp_id: std::env::var("INTYGA_WEBAUTHN_RP_ID").ok(),
    ..Default::default()
};
verify_approval_receipt_with_options(&r.receipt.unwrap(), &expected, &opts)?;
```

The Rust client is generic over a pluggable `Transport` (default: a built-in blocking `ureq` transport), so you can supply your own async/instrumented HTTP client.

### Java — [`com.intyga:intyga-sdk`](https://github.com/intyga-dev/sdk-java)

The same client (`requireApproval` / `consume`, blocking, `target` required) for JVM backends, plus a one-line `requireApprovalOrThrow` gate for Spring/Quarkus handlers and LangChain4j tool methods. It bundles the Java verifier, so a receipt can be verified in the same process. See [`sdk-java`](https://github.com/intyga-dev/sdk-java) and [`examples/`](https://github.com/intyga-dev/examples) for Spring Boot, Quarkus and LangChain4j examples.

### Python — [`intyga-sdk`](https://github.com/intyga-dev/sdk-python)

The same client (`authorize` / `status` / `require_approval` / `consume`, async) plus the offline
verifier, and — because agent frameworks reduce a tool to a plain callable — a
`require_human_approval` decorator that covers LangChain and CrewAI in one line:

```python
import os
from intyga_sdk import IntygaClient, require_human_approval

intyga = IntygaClient(
    gateway_url=os.environ["INTYGA_GATEWAY_URL"],
    client_id=os.environ["INTYGA_CLIENT_ID"],
    client_secret=os.environ["INTYGA_CLIENT_SECRET"],
    target="agent-payments-prod",
)

# Keyword arguments only: the approver signs each parameter by name, and a refusal raises
# ApprovalRefused rather than returning a value a framework could mistake for a tool result.
@require_human_approval(intyga, description="Send a wire transfer")
def wire_transfer(*, to: str, amount: int, currency: str) -> str:
    return execute_transfer(to, amount, currency)
```

## Multi-language offline verifiers

Every APPROVED result carries a **receipt** you can verify in your own process, with no INTYGA secret and no network — against approver keys **you** resolve, never one read out of the receipt. The verifier is available in five languages; all five verify both **ES256** (service-key) and **WebAuthn** (passkey) receipts, and are held byte-identical by shared cross-language test vectors.

| Language | Package | Dependencies |
| :--- | :--- | :--- |
| TypeScript | [`@intyga/verify`](https://github.com/intyga-dev/verify) | none (Node built-in `crypto`) |
| Python | [`intyga-sdk`](https://github.com/intyga-dev/sdk-python) (PyPI) | `cryptography` |
| Go | [`github.com/intyga-dev/verify-go/v2`](https://github.com/intyga-dev/verify-go) | none (standard library) |
| Rust | [`intyga-verify`](https://github.com/intyga-dev/verify-rust) | 6 crates: `serde`, `serde_json`, `p256`, `ecdsa`, `base64`, `sha2` |
| Java | [`com.intyga:intyga-verify`](https://github.com/intyga-dev/verify-java) | `jackson-databind` (JDK crypto) |

TypeScript implements the broadest surface; Python, Go, Rust and Java implement the DEWP **Core Profile** — each README states its own remaining limits precisely.

For **WebAuthn** receipts, verification requires you to pin the expected origin and RP ID (a passkey assertion harvested at any relying party would otherwise verify) — pass them via the verifier's options (`VerifyReceiptOptions` in TS, `VerifyOptions` in Go/Rust/Java, `expected_origin`/`expected_rp_id` in Python). ES256 receipts need no such context.

## Start here
- **Quickstart**: [Request and verify your first approval](https://www.intyga.com/docs#quickstart)
- **Runnable examples**: [`examples/gate-prod-delete`](https://github.com/intyga-dev/examples/tree/main/gate-prod-delete), [`require-approval` GitHub Action](https://github.com/intyga-dev/require-approval)
- **Independent verification library**: [`@intyga/verify`](https://github.com/intyga-dev/verify) (TypeScript) · also [Go](https://github.com/intyga-dev/verify-go), [Rust](https://github.com/intyga-dev/verify-rust), [Python](https://github.com/intyga-dev/sdk-python), [Java](https://github.com/intyga-dev/verify-java)

## License

Apache-2.0 — see [`LICENSE`](./LICENSE).

### Audit verification with passkey signatures

```sh
intyga audit-verify proof.json --roots roots.jsonl \
  --approvers-file trusted-approvers.json --require-signatures \
  --trusted-issuer https://rekor.sigstore.dev,https://timestamp.digicert.com \
  --require-anchors 2 --rekor-key rekor.pem --rekor-issuer https://rekor.sigstore.dev \
  --tsa-trust tsa-trust.json --json
```

`trusted-approvers.json` is your independently provisioned `intyga-trust-anchor` file with explicit
`publicKeys` for each DID. It supplies WebAuthn `origin` and `rpId`; `--webauthn-origin` /
`--webauthn-rp-id` (or the corresponding `INTYGA_WEBAUTHN_ORIGIN` / `INTYGA_WEBAUTHN_RP_ID` variables)
can override them. No key or expected origin is adopted from the proof. The audit command requires
DID-scoped keys, not a flat `--approver-key` list or keyless self-certifying entries.

JSON exposes `signature: {status, reason, trusted}` for one proof and per-entry `signatures.checks`
for bulk evidence. Status is `verified`, `invalid`, `not_checked` or `not_applicable`. Text output
shows the reason and uses an incomplete-verification summary when a signature or anchor check was
skipped. Legacy embedded ES256 keys alone do not establish signer identity.

`--require-signatures` returns a nonzero exit code unless **every selected event** has a valid
signature under caller-trusted keys. This includes refusing unsigned/system and redacted entries;
select signed events for this gate. Without that flag, exit status describes the requested ledger
and anchor checks; inspect signature results separately. Even a verified audit signature does not
establish approval quorum, expected deploy parameters or hardware attestation — verify the full
approval receipt for authorization. Audit verification does not consume approval or prove execution.
