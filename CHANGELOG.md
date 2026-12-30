# Changelog

All notable changes to `@intyga/sdk` are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versions follow [SemVer](https://semver.org/).

## [2.6.0]

- **The approval's signed expiry is exposed.** `authorize` and `status` return `expiresAt`, the exact value
  the approver signs, and `requireApproval` keeps it on every result that came from a challenge, a locally
  expired wait included. It limits signing, redemption and offline verification alike. Absent against a
  gateway that does not send it.
  `authorize` now returns the exported type `AuthorizeResult`.
- The `timeout` documentation now states the range (1 to 86,400 seconds), the hosted default (120) and
  the 300-second ceiling for an AI agent's request.
- **CLI: `authorize` and `await` exit locally without `--type`**, naming the REST field `actionType`. The gateway
  refuses an empty one, so leaving it out already failed, but with a remote `400`. The usage text now shows
  the flag as required, and the README maps the CLI flags to the REST fields and the GitHub Action inputs.
- The CLI help, its "no trusted approver configured" error and the README say where the console exports the
  trust-anchor file, with a direct link.
- Requires `@intyga/verify` 2.6.1, whose README carries the `receipt.params` warning. No change to
  verification.

## [2.5.0]

- `intyga audit-verify` names a **late confirmation** (DEWP 1.3.0 §4.7.4) beside the nonce it
  belongs to: a trusted source saw the effect after the evidence window. It does not count as
  confirmed, and `--require-execution-confirmed` still fails on a nonce that has nothing else.
- Requires `@intyga/verify` 2.6.0, which reports the finding.

## [2.4.0]

- **Refused redemption now names its cause.** `consume` returns `{ ok: false, reason }` where
  `reason` is the closed code the gateway sends in the `x-intyga-refusal` response header
  (`AUTHORIZATION_REFUSALS`: `already_used`, `action_mismatch`, `expired`, `standing_lost`,
  `withdrawn`, …). Before this, a refusal returned `ok: undefined` and no reason: the 409 body is the
  public error envelope and never carried one. A header value outside the list, or a header sent
  more than once, reads as no reason. `ok` is `true` only for an explicit `ok: true` in a 2xx.
- **`withdraw(nonce, { reason })`** — the requester takes a `PENDING` or `APPROVED` challenge back
  before it is redeemed (`not_needed`, `execution_refused` or `superseded`). The gateway refuses any
  later `consume` and the ledger records the withdrawal. It is the requester's statement, not the
  approver changing their mind, and it does not reach a receipt already fetched: that still verifies
  offline until its signed expiry. Non-throwing, like `consume`.
- `ApprovalStatus` gains `WITHDRAWN`: terminal, never authorizing, and without a receipt.
- Contract shared with the Python, Go, Rust and Java SDKs:
  `packages/mcp-schemas/vectors/authorization-refusal-vectors.json`.
- ADR 032 on the offline-approval surface (DIV 1.4.0 §5a), pinned by the post-quantum cases of
  `offline-approval-vectors.json`:
  - Trust bundle version 3, exactly when some policy entry carries `requirePostQuantum: true` (only
    in v3, only as `true`, never with a hardware requirement); version 3 also admits
    `requireEnrolledDevice`. `requirementFor` and the step-3d floor carry the flag;
    `createOfflineChallenge` refuses such a rule ("… requires a post-quantum witness, which an
    offline approval cannot require …") and a delegation never satisfies it. The offline-vs-ordinary
    key split compares keys by alias identity.
  - Optional ML-DSA-65 co-signature on the bundle export (`pqSignature`): with a pinned gateway
    ML-DSA-65 key (AKP JWK, `gateway-pq-key.jwk.json`) the co-signature (`trust-bundle-pq.jws`) is
    required and verified after RS256; without a pinned key behaviour is unchanged. `PQ_*` refusal
    texts. `intyga trust-bundle export` saves both when the gateway offers them.
  - Dual offline signing keys: a `DualPrivateKey` or a PEM with exactly two PKCS#8 `PRIVATE KEY`
    blocks (P-256, then ML-DSA-65) signs an `ES256+ML-DSA-65` witness, never plain ES256.
    `generateDualOfflineKey`, `mlDsaSeedOnlyPem`, `offlineSigningKeyProof(Message)`,
    `DUAL_KEY_PEM_REASON`, `DUAL_KEY_UNSUPPORTED_REASON`; CLI `intyga keygen --offline [--pq]
    [--did <did>]`. Only key blocks are counted, so an `openssl ecparam -genkey` file
    (`EC PARAMETERS` + `EC PRIVATE KEY`) keeps signing ES256.
- Policy blob v2 (ADR 032 decision 6): `policy.encryptPolicy(publicKey, plaintext, pqPublicKey)`
  writes `v2` blobs (RSA-OAEP combined with ML-KEM-768 through HKDF-SHA256) when the org's ML-KEM-768
  key is given and v1 otherwise; `decryptPolicy` reads both and accepts the v2 org key file
  (`{"format":"intyga-org-key-v2",…}`) or the legacy RSA key file; `generateHybridOrgKeypair` and
  `parseOrgKeyFile` are new. `intyga keygen --out <prefix>` now writes the hybrid set
  (`.public.key`, `.pq-public.key`, a v2 `.private.key`) and `policy-encrypt` takes
  `--pq-pubkey`. ML-KEM needs Node 24.7 or later: on an older runtime `keygen` and v2 are refused
  with a stated reason, and v1 blobs keep working.
- ML-DSA-65 needs Node 24.8 or later; without it dual keys and a pinned PQ bundle key are refused
  with a stated reason, never accepted.
- Requires `@intyga/verify` 2.5.0 (the published range is derived from the verifier's version at
  pack time), which verifies `ES256+ML-DSA-65` witnesses, `requirePostQuantum` and `ML-DSA-65`
  anchors.

## [2.3.1]

- Raise the published `@intyga/verify` dependency floor to `^2.4.0` for the verifier audit fixes.
  The standalone build derives this range from the verifier manifest; changing that published
  manifest requires a new SDK version even when the SDK API is unchanged.

## [2.3.0]

- DIV 1.3.0 enrolled approver devices (ADR 027). Trust Bundle version 2 (§5a.4): `v` is 2 exactly
  when a policy entry carries `requireEnrolledDevice: true`, so an older reader refuses such a bundle
  instead of reading the rule as weaker. `requirementFor` carries the field; `createOfflineChallenge`
  refuses it ("… requires an enrolled approver device, which cannot sign offline …"), and the
  step-3d floor derived from a bundle rule keeps demanding it.
- Trust-anchor files may list `enrolledDeviceKeys` (online anchors only, each also pinned under an
  approver); `trustAnchorEnrolledDeviceKeys(file)` returns them for `expected.enrolledDeviceKeys`.
- CLI: an `--approvers-file` anchor's enrolled device keys are passed to verification;
  `--require-enrolled-device` (or `INTYGA_REQUIRE_ENROLLED_DEVICE=1`) adds the requirement to the
  floor.

## [2.2.0]

- `decodeChallengeEnvelope` (and so `signChallengeEnvelope`) refuses a challenge whose requirement
  lacks its DIV §4.3.2 types — e.g. `requiredApprovals: 1.5` or `"2"`, which re-canonicalize to
  themselves — with "challenge payload requirement is not a valid approval requirement — refusing to
  sign it". The stricter of the ports' behaviours; no relying party builds such a challenge.
- `createOfflineChallenge` returns a refusal ("the action cannot be canonicalized: …") instead of
  throwing when the action's params or requester cannot be canonicalized portably, as the other four
  SDKs already did and docs/OFFLINE-APPROVAL-SDK.md requires.
- `requirementFor` returns `null` for a `requesterCannotApprove` rule when no `requesterDid` is
  given, exactly as when the requester has no signed `requesterControllers` entry (DIV §5a.4). It
  used to return the rule's own exclusions alone, the requester-only fallback the spec rules out. No
  in-repo caller is affected: `createOfflineChallenge`, `useOfflineApproval` and the delegation search
  always pass the requester.
- `verifyTrustBundle` decodes the JWS parts as strict base64url: a character outside the alphabet is
  refused (header and payload as "not JSON", signature as not verifying) instead of being skipped by
  Node's decoder, which let a stray character in the signature part still verify. The other SDKs
  already refused such input. A JSON array as the header or payload is now "invalid trust bundle
  header" / "invalid trust bundle payload" rather than being read as an object with no fields.
- `offline-approval-vectors.json` refusal cases carry the reference refusal text (`reason`, or
  `reasonPrefix` where it embeds a library message), and new `order-…` cases pin validation order for
  trust bundles, challenge creation and approver signing; every port asserts them.
- Agent execution now requires explicit RP-owned tenant binding and requirement floor, and cannot
  enable the verifier's forensic expired-receipt override on the live execution path.

## [2.1.0]

- **DEWP 1.1 §4.7 execution evidence.** `IntygaClient.reportDispatched` and `submitEvidence`
  (non-throwing, like `consume`), and an `execution` block on `status()` for a consumed approval.
  `buildExecutionEvidence` / `signExecutionEvidence` for the evidence source's side.
- CLI `audit-verify`: `--evidence-sources <file>` (an `intyga-evidence-sources` trust file, separate
  from the approver trust anchor), `--require-execution-confirmed` and `--execution-at`.
- **Pre-publication review of DEWP §4.7.** `buildExecutionEvidence` takes the source's per-log
  gapless `sequence` (required) and `sampledAt` (when the measurement was taken; defaults to
  `observedAt`); the gateway refuses a different statement under a sequence the source already used.
  An `intyga-evidence-sources` entry may be `{ key, notBefore?, notAfter? }` — a validity interval the
  verifier checks at the record's anchored time; an entry with any other member (a misspelt bound) is
  refused at load, so it can never read as "no bound". `audit-verify` gains `--evidence-skew <seconds>`
  (default 30) and `--max-evidence-window <seconds>` (default 86 400), and prints dispatch conflicts,
  late contradictions, capped windows and per-source counter gaps. `status().execution.evidence[]`
  carries `sampledAt`, `sequence` and `late`.

## [2.0.0]

- The `require-approval` GitHub Action v2 pins SDK/verifier 2.0.0; callers using its v1 major
  must explicitly upgrade before the gateway cutover.

- Bind delegation verification to the independently expected requester; a workload cannot reuse
  another workload's otherwise valid delegation.

- **Breaking: tenant-bound DIV v2 approvals.** Requests and offline approvals carry the tenant
  established by authenticated credentials or a verified trust bundle. Receipt verification requires
  an independently trusted tenant; a receipt cannot choose its own verification context.
- Trust bundles require a nonempty signed `tenantId`; trust-anchor files may pin the expected tenant.
  Offline-intent anchors require an explicit eligible-DID restriction, so delegate keys cannot
  broaden a selected rule's approver set. Ordinary anchors keep their existing behavior.
- Includes the matched 2.0.0 verifier and shared tenant-binding and offline-approval vectors.
  Historical v1 receipts remain verifiable without a tenant expectation; new tenant-bound execution
  refuses them. Publish the full matched set and upgrade consumers before the gateway cutover.
- Explicit client credentials take precedence over a stored CLI login; incomplete or rejected
  explicit credentials fail closed. Explicit access tokens retain first priority.

## [1.2.0]

- **Offline signing keys are their own list in the trust bundle.** `BundleApprover.offlinePublicKeys`
  holds an approver's offline signing keys (DIV §5a.4). `approverAnchor(bundle, dids, purpose)` admits
  them only for `"offline-intent"`; the default, `"ordinary"`, never does, so an offline key cannot seal
  a delegation. A bundle listing one key in both lists is refused.
- **Trust-anchor files carry `purpose`.** `parseTrustAnchorFile(text, { purpose })` refuses a file
  exported for the other kind of verification; the default is `"online"`, and a file without the field
  reads as online. An offline anchor must pin a key for every approver.
- **`signChallengeEnvelope`.** The approver's signing step as a library function; `intyga sign` uses it.
  It now also refuses a key that is not P-256.
- `createOfflineChallenge` accepts an optional `nonce`, for deterministic replay and conformance vectors;
  an empty one is refused, as is a `windowMinutes` that is not a whole number.
- **`requireApproval` falls back offline only when the gateway could not be asked.** A transport failure
  is now the typed `GatewayUnreachable`; it and a 5xx `GatewayRefused` are the only routes to the offline
  path. A local error (a blank target, missing credentials) used to route offline too, and started a
  ceremony that bound the faulty input. Without the `offline` option the typed error is thrown. A
  polling streak that includes a refusal throws it rather than falling back.
- **Reconciliation no longer goes silent over one corrupt record.** `readPendingApprovals` returns the
  readable records and names the unreadable files; `reconcileOfflineApprovals` counts each as failed and
  keeps it. `pendingApprovals` returns the readable ones instead of nothing.
- Envelope decoding is strict base64url and refuses a non-object payload instead of throwing; delegation
  files are tried in name order; the pinned trust-bundle key must be RSA, and bundle timestamps follow the
  strict RFC 3339 grammar (DIV §6.2).
- Shared conformance vectors for the offline-approval layer:
  `packages/mcp-schemas/vectors/offline-approval-vectors.json`, specified in
  `docs/OFFLINE-APPROVAL-SDK.md`.

## [1.1.0]

- **CLI: `--required-approvals <n>` (or `INTYGA_REQUIRED_APPROVALS`) on `authorize` and `await`.** The
  minimum number of independent human approvals your policy demands, passed to the verifier as the
  requirement floor (DIV §5 step 3d). A receipt whose own signed requirement is weaker is refused, so the
  requirement cannot be lowered by whoever composed the signed bytes.
- **CLI: `--request-id` on `authorize`.** Adds a fresh random `approvalRequestId` to the signed params so
  one run's approval cannot be reused by another. Supplying `approvalRequestId` yourself is refused. The
  exact signed params are printed (`--no-wait`) and exported as the `params` output for the `await` step.
- **CLI: `--evidence <file>` on `authorize` and `await`.** Writes the receipt, what was expected, the
  trust anchor and the verification result as JSON (mode 0600), before consumption and again with
  `consumed: true` afterwards.
- The `require-approval` GitHub Action gains `approvers-json` (a trust anchor naming people),
  `required-approvals`, `request-id` and `evidence-file`, installs `@intyga/sdk` **and** `@intyga/verify` at
  exact pinned versions (the SDK only declares the verifier as a caret range), and runs on Node 24 with a
  commit-pinned `actions/setup-node`.

## [1.0.0]

- Verify profile-carried WebAuthn audit signatures with caller-trusted signer keys, origin and RP ID.
  Report explicit per-event signature status and key trust; add strict signature acceptance for
  single and bulk evidence. Audit signature checks do not replace full approval-receipt verification.

- **Security (L21, I11):** `IntygaPlatformClient` and the `intyga` CLI (`login`, `trust-bundle
  export`, the Slack/Teams notifications) no longer follow redirects — a followed 307 re-sent the
  POST body, including the `private_key_jwt` client assertion, to whatever origin the `Location`
  named. Every gateway request now uses `redirect: "manual"` and a 30 s timeout, and a 3xx is
  reported as a refusal that names the fix. `IntygaClient`, `IntygaPlatformClient` and the CLI's
  gateway commands refuse a non-`https://` gateway URL at construction, except loopback hosts
  (`localhost`, `127.0.0.0/8`, `::1`) for local development. New exports: `assertGatewayUrl`,
  `isLoopbackHost`, `isRedirect`, `redirectHint`, `GATEWAY_TIMEOUT_MS`.

- `useOfflineApproval` and delegation discovery now pass the trust bundle's ordinary rule as the DIV
  §5 step 3d requirement floor to `@intyga/verify`, so a signed requirement weaker than the bundle
  rule is refused by the verifier itself. Re-export `RequirementFloor` and
  `WEAKER_REQUIREMENT_REASON`.
- `audit-verify --roots` now passes each roots-file line to the verifier as a trusted checkpoint
  record rather than only its root: evidence-bundle checkpoints that contradict their line fail and
  anchors are held to the line's chain-verified time and chain hash (DEWP §5.3); a single proof's
  covering line is passed as its `trustedCheckpoint`, so with `--root` alone Rekor/TSA anchors no
  longer count.
- `audit-verify` adds `--max-anchor-lag <seconds>` (default one day) and `--rekor-submitter-key <pem>`,
  prints each external witness time, and labels a supplied root as caller-supplied with the flag or
  roots file it came from — never "from the external anchor", which cannot supply a root.
- `createOfflineChallenge` refuses a rule with a non-empty `allowedAaguids`, like `requireHardwareKey`.

- `audit-verify` accepts caller-owned RFC 3161 issuer trust through `--tsa-trust <json-file>` and
  can combine TSA and Rekor evidence in one anchor quorum. Malformed, empty, or missing trust fails
  closed; no trust configuration is read from the bundle. Multi-issuer policies bind the global
  Rekor key to one issuer through `--rekor-issuer`, preventing issuer relabelling from satisfying
  multiple quorum slots.

- Refuse approvals received after the caller's monotonic wait deadline; include challenge creation
  in the wait window and cap polling sleeps to its remaining duration.

- Preserve challenge-issued agent context through approval polling for DIV continuity checks.
- Public witness lookups require no credentials and refuse non-success HTTP responses.
- Default HTTP transports use finite request timeouts and refuse redirects; caller-supplied
  transports remain the caller's responsibility.

- Packaging: source maps are off in the published build, which ships `dist` only — the maps resolved
  to `../src/*.ts` files the tarball does not contain. The tarball is 22 files / 63.9 kB packed
  (was 31 / 82.1 kB).
- Packaging: `gatewayJwk` is typed as `webcrypto.JsonWebKey` (from `node:crypto`) rather than the
  DOM global `JsonWebKey`. The two are field-identical, so calling code is unaffected — but the DOM
  name was EMITTED into `dist/trust-bundle.d.ts` as a bare global, and any consumer without `DOM` in
  their own `lib` got TS2304 from inside this package. The `DOM` lib is now out of the build
  entirely (here and in the published tree), so the compiler refuses the next such leak instead of
  shipping it.
- `authorize()` exposes the gateway's issuer-completed v1 `agentContext`; `requireApproval()` retains
  it so the RP can verify against its request-time context independently of the receipt.
- The first public exact-action bundles use `div-trust-bundle-v1` and sign `unmatchedActionPolicy` (`DENY` or
  `BASELINE`). Offline selection ignores display text, requires a tenant baseline and refuses an
  exception that weakens it. Earlier pre-release v2 bundles are refused; export fresh v1 bundles
  after activating the exact-action policy on the tenant.

- The v1 offline profile is the only accepted trust-bundle format.
  Unsupported requester-attestation, escalation and auto-approval controls remain refused offline;
  historical receipt verification remains independent of bundle generation.

- Rebuilt against the DIV Intent Payload's new REQUIRED `evidence` field (DIV §4.3.4), which is
  `null` in this version. No API change; receipts carry the field inside `canonicalPayload` only.

- Offline delegation seals must satisfy the action's ordinary eligible approvers and sealing
  requirement, including quorum and four-eyes restrictions. Recheck the trust bundle's freshness
  after collecting signatures; delegated approvals also recheck the delegation's expiry at use.
- Pre-release staging bundle selection rechecks all matching constraints rather than trusting
  ranking metadata alone. Ambiguous or incomplete policy metadata is refused.
- **Tokens are refreshed automatically.** `IntygaClient` now reads `expires_in` from the
  client-credentials exchange and re-exchanges `min(60s, expires_in / 10)` before expiry, so a
  long-lived client (or a `requireApproval` wait longer than the token's life) no longer fails
  every call once the token has expired. A 401 on an exchanged token is retried exactly once with a
  fresh exchange. A response without `expires_in` is cached for the life of the process, as before.
- An explicit `token` is never re-exchanged. A credential saved by `intyga login` is offered until
  its `exp` (read from the JWT as a hint, not verified — the gateway decides) and then, or on a 401,
  refused with `StoredCredentialExpired` (a `GatewayRefused` with status 401, new export) saying to
  run `intyga login` again: there is no client secret behind it, so logging in again is the only
  refresh path, by design.
- A refused token exchange now throws `GatewayRefused` carrying the HTTP status instead of a bare
  `Error` (message unchanged), so a key revoked mid-wait is handled as the verdict it is and never
  routes `requireApproval` into the offline-approval path.


Initial public release.

- One client for every caller — AI agents, humans, backend services: `authorize` / `status` /
  `consume` / `requireApproval`, differing only in which API key or token you hold.
- `target` is required on every approval request (DIV Target Isolation) — there is no `"global"`
  default.
- Offline approval fallback (DIV §5a) with `reconcileOfflineApprovals`, plus trust-bundle
  load/verify helpers.
- Zero-knowledge policy tooling and CLI: `keygen`, `policy-encrypt`, `login`, `authorize`, `await`,
  `notify`, `verify`, `audit-verify`.
- Re-exports the zero-dependency `@intyga/verify` receipt verifier.
