# Changelog

All notable changes to this project are documented here.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and
this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

While the major version is `0`, the on-disk format and the wire formats may
change between minor versions. What will **not** change silently: the CLI exit
codes, and any golden test vector in `testdata/vectors/`.

## [Unreleased]

## [0.7.0-alpha] — 2026-12-23

### What this version is

**The policy now has a fingerprint, so the counterparty can check it is the right one**
([ADR-036](docs/adr/ADR-036-huella-de-la-politica.md), PROTOCOL **0.10-draft** §3.4). The
protocol always required the policy to arrive through an authenticated channel; now there is a
practical one: 64 hex digits the issuer puts in a contract annex signed with their electronic
signature, and the counterparty pins in their verifier. With a pinned fingerprint that does not
match, a receipt is not valid, even if every signature verifies. Go, TypeScript, PHP and the
web page compute it byte for byte the same. No block, leaf, checkpoint, receipt or policy
changes a byte.

**And the PHP SDK's `Sealer` works on Linux and macOS with PHP 8.1 and 8.2**: since
v0.2.0-alpha every operation there threw an error although the record had been sealed (see
Fixed). It was found by running the PHP suite on the minimum version in CI, not by any review.
The PHP SDK now says, and CI checks, that it needs PHP 8.1.

**Three external review rounds covered this work**: one on 2026-12-07, cut short by its model
provider, whose one lead was confirmed and fixed (each verification now takes one immutable
snapshot of the policy, G71), and two on 2026-12-09
([A](docs/revision-externa-modelo-2026-12-09-a.md), [B](docs/revision-externa-modelo-2026-12-09-b.md)),
whose findings —two flaws of the verification page, JCS escapes missing from the vectors, a
recipe that hashed the label alone for an invalid policy, and smaller differences between the
CLI and the SDKs— are all fixed below. Sprints 45 to 50.

### Upgrading from 0.6.0-alpha

**Nothing to migrate: not the ledger, the vault, the witness memory or the policy.** Rehearsed
with the published v0.6.0-alpha binary (sha256 `6da0f62f…`, its `checksums.txt` verified with
cosign before downloading it) and the code of this version, with
[`scripts/ensayo-actualizacion.sh`](scripts/ensayo-actualizacion.sh), which now starts from
v0.6.0-alpha by default: a ledger, a witness memory and a policy made with v0.6.0-alpha open
with this version —`status` gives `verified`, `verify --full` passes, sealing and `sync` against
the same witness memory continue—, an erasure is authorized and reconciled, the old receipt gives
`logMLDSA: "verified"` with `nucleo verify-receipt`, and an invoice the old binary sealed is
voided and reconciled under `voided`. Six receipts —old, new, after the erasure, the erasure
event, the invoice and its void— verify with `@nucleoledger/verify@0.6.0-alpha.0` and with
0.7.0-alpha.0, both the HEAD's build and the package from the registry. The same rehearsal from
v0.5.0-alpha, and `scripts/ensayo-anulacion-compat.sh`, are green too.

What you may notice:

- **Your policy has a fingerprint now**: `nucleo policy fingerprint --policy-file P`. Nothing
  forces you to use it, but it is the way to give the counterparty a policy it can check.
- **`sync --json` and `reconcile --json` gain `policy_fingerprint`** (and `sync`,
  `policy_file_fingerprint` when its proposal differs from your file), and `verify-receipt`
  gains `policyFingerprint`; the PHP SDK and the example's contract ignore unknown fields, as
  `docs/CLI-JSON.md` requires.
- **PHP SDK: PHP 8.1 is the minimum**, which the code already needed since v0.2.0-alpha, and the
  properties of `Nucleo\Policy` are `readonly` (see Changed). On Linux or macOS with PHP 8.1 or
  8.2, **update**: see the first entry of Fixed.
- **TypeScript SDK: a policy cannot be changed after reading it** (see Changed). Receipts and
  policies verify exactly as with 0.6.0-alpha.0, which also verifies every receipt of this
  version; to use the fingerprint you need 0.7.0-alpha.0.


### Added

- **The policy fingerprint** ([ADR-036](docs/adr/ADR-036-huella-de-la-politica.md), PROTOCOL
  0.10-draft §3.4). The protocol always required the policy to reach the counterparty through
  an authenticated channel; now there is a practical way to check that the policy received is
  the right one. The fingerprint is `SHA-256("nucleoledger.com/policy-fingerprint@v1\n" ‖
  JCS(policy))` over the policy as validated by the strict reader —so whitespace and member
  order do not matter—, 64 hex digits shown in eight groups of eight. The issuer puts it in an
  annex of the contract signed with their electronic signature (the same `.p12` they sign their
  SRI documents with); the counterparty compares. No wire format changes: every policy and
  receipt valid before is valid now and means the same.
  - `nucleo policy fingerprint --policy-file P [--json]` and `nucleo policy canonical`, with no
    ledger, passphrase or network.
  - `sync` prints the fingerprint of the policy it proposes (`policy_fingerprint`) and, when that
    is not the policy of your file —it adds `signerKey` or `logMLDSAKey`—, the file's too
    (`policy_file_fingerprint`) and why. `reconcile` prints `policy_fingerprint`.
  - `verify-receipt` prints `policyFingerprint` and takes `--expect-fingerprint H`: if the policy
    does not have that fingerprint the receipt is **not valid** (exit 2, reason
    `policy_fingerprint_mismatch`), even if every signature verifies under it. A typed
    fingerprint may carry spaces, tabs, line breaks and no-break spaces, as copied from a PDF;
    anything else is a usage error (exit 1).
  - **SDK `@nucleoledger/verify`**: `policyFingerprint(text)`, `normalizeFingerprint`,
    `groupFingerprint`, `policyCanonical`, the `policyFingerprint` field of the result and the
    `expectedPolicyFingerprint` option of `verifyReceipt`, with the same reason. **SDK
    0.7.0-alpha.0, already published** (tag `vsdk-0.7.0-alpha.0`, commit `e5177d5`, with npm
    provenance; rebuilt byte for byte from the tag, sha1 `d89d1c11…`): a minor version, new
    exports and a new result field, nothing removed.
  - **PHP SDK**: `Policy::fingerprint`, `Policy::normalizeFingerprint`, the field in `Result`
    and the same option in `Verifier::verify`.
  - **The verification page** shows the fingerprint next to the verdict, also when the receipt
    is not valid, and has an «expected fingerprint» field that fills itself from `#huella=<hex>`
    in the link —the counterparty bookmarks that link once—, with a large «coincide» / «NO
    coincide». It stores nothing. A tampered page can lie; for that, a copy kept on disk, or the
    CLI or an SDK.
  - The three verifiers compute it from the JCS their strict reader kept, never by
    re-serializing their model; the differential compares it byte for byte (5,393 policies and
    4,880 receipts, zero differences), against vectors computed outside the code.
  - **The fingerprint a verifier reports is always that of the policy it verified with**
    (ADR-036, amendment of 2026-12-09; GARANTIAS G71): each verification takes one validated,
    immutable snapshot of the policy —in TypeScript synchronously, before the first `await`—,
    and both the verdict and the fingerprint come from it; nothing reads the caller's object
    again. Changing a policy object after reading it, or while `verifyReceipt` is waiting,
    cannot make a receipt valid under another policy's fingerprint.
  - **What the fingerprint does not say** (ADR-036, amendment of 2026-12-10, from the reviews of
    2026-12-09): with an invalid policy there is no fingerprint, so there is no
    `policy_fingerprint_mismatch` either —the receipt is not valid because of the policy, with
    its reason—; `verify-receipt` reports a mismatch (exit 2) even when the policy also lacks
    `signerKey`; `f05812c5…`, the SHA-256 of the label alone, is rejected as an expected
    fingerprint, because it is what a calculation whose JCS failed gives, never a policy's; and
    the PHP SDK rejects a typed fingerprint that is not valid UTF-8. The recipe without Núcleo
    now fails when the JCS fails: `c=$(nucleo policy canonical --policy-file P) && printf
    'nucleoledger.com/policy-fingerprint@v1\n%s' "$c" | sha256sum`. The vectors cover the
    characters the JCS escapes (51 fingerprint cases, 27 normalization cases).
  - **The verification page**, again: only an empty field means «no expected fingerprint» —an
    em space or a BOM alone is «not a fingerprint»—, and changing the link or any input clears
    the verdict on screen, so a «coincide» never stays next to inputs it was not computed from.

### Changed

- **PROTOCOL §5 no longer prescribes a VRF commitment**, and ADR-012 (the VRF library) is
  **rejected** (2026-12-16): a VRF gives third-party verifiability, not privacy —whoever holds
  the proof can test candidate values, and a cédula is guessed in minutes (L15)—. The commitment
  is HMAC-SHA-256 with a per-tenant key, as it always was in the code; the VRF was never
  implemented, so no format changes.
- **SDK `@nucleoledger/verify`: policies are immutable.** The `Policy` returned by
  `parsePolicyText` and `validatePolicy` is deep-frozen (the object, `witnesses` and
  `retiredErasureKeys`), and the `Policy` interface has `readonly` properties: assigning to one
  no longer compiles, and at run time it throws `TypeError` in strict-mode code (and is silently
  ignored in sloppy code). An object literal still type-checks as a `Policy`; to change a
  policy, make a new one (`{...p, quorum: 2}`), which has its own fingerprint.
- **PHP SDK: the properties of `Nucleo\Policy` are `readonly`.** Writing any of them, or
  appending to `$policy->witnesses`, throws `Error`. Read another policy instead.
- **SDK `@nucleoledger/verify` 0.7.0-alpha.0 is compiled with TypeScript 7** (7.0.2, the native
  compiler; 0.6.0-alpha.0 was compiled with 5.7.3). Nothing in the package changes because of
  it: `tsc -p tsconfig.json` with 5.7.3 and with 7.0.2 gives a byte-identical `dist/`, all 22
  files, JavaScript and `.d.ts`. The browser bundle (`web/verify/nucleo-verify.js`) is now built
  with esbuild 0.28.2, which declares the `s` field of the two internal readers the way `tsc`
  already did; same behaviour.

### Fixed

- **PHP SDK: on Linux and macOS with PHP 8.1 or 8.2, every `Sealer` operation threw, although
  the CLI had answered and the record was sealed.** `Sealer` waited with `proc_get_status()` and
  then took the exit code from `proc_close()`; on POSIX before PHP 8.3 the status call that sees
  the process exit already reaps it, and `proc_close()` returns -1, which the SDK read as a
  failure (`SealError` «el sellado falló sin decir por qué»). PHP 8.3 caches that status (php-src
  PR #10250), and Windows is not affected, which is why it was never seen: CI only ran 8.3. The
  loop exists since **v0.2.0-alpha** (`46d00ac`, the first PHP SDK). If you got that error, the
  record **was** written: retrying with the same idempotency key returns it (ADR-020 §D) instead
  of sealing it again. The exit code now comes from the status call; a binary killed by a
  signal is a `SealEnvironmentError` that says so. CI now runs the PHP suite on 8.1, end to end
  with the binary (job `sdk-php-minima`).
- **PHP SDK: `Policy::fromArray()` rejected a witness named `"0"`**, which `fromText()` and the
  TypeScript SDK accept: `json_encode` wrote `['0' => K]` as a list. It fails closed —no wrong
  fingerprint, no wrong verdict—. Since v0.2.0-alpha.
- **The PHP SDK said «PHP 8.0+», but has needed PHP 8.1 since v0.2.0-alpha.** `Nucleo\Contract`
  calls `array_is_list()`, which only exists since 8.1, so on 8.0 these public methods die with
  «Call to undefined function»: since v0.2.0-alpha, `Contract::intListField()` with the field
  present, and through it `SealResult::fromCliJson()` / `fromObject()` and `Sealer::seal()` /
  `sealBytes()` whenever the output carries `duplicate_of`; since v0.4.0-alpha, every
  `Sealer::seal()` and `Sealer::sealBytes()` (each `seal` output carries `erasure_alert`, read
  by `Contract::erasureAlert()`), and, with an `onErasure` hook, also `status()`, `sync()`,
  `alertStatus()` and `alertAck()` when their output carries it. The verifier (`Verifier`,
  `Policy`) never called it. The minimum is now 8.1 everywhere it is stated, and CI runs the PHP
  suite on 8.1 as well (job `sdk-php-minima`).

## [0.6.0-alpha] — 2026-11-25

### What this version is

**An issued invoice can be voided** —the SRI marked it «ANULADO»— **without touching it**
([ADR-035](docs/adr/ADR-035-anulacion-de-facturas.md)). `nucleo void --block N` seals a
`nucleo.void.v1` event that points at the invoice by index and `payload_hash`; the invoice block
stays in the chain and its receipt keeps verifying, and `reconcile` lists it under `voided` in
every run and **keeps reconciling it**: a void excuses nothing, so a voided invoice the ERP
deleted is still missing. It is the issuer's declaration, not the SRI's state
([L24](docs/GARANTIAS.md#2-límites-lo-que-núcleo-no-garantiza)). And **base64 has one canonical
rule in the three verifiers** (G66), after a fuzzer finding that turned out to reach no complete
receipt. Sprints 36 to 41. [PROTOCOL](docs/PROTOCOL.md) moves to **0.9-draft**: the void event
and its rules R1–R6 (§5.2), and a reconciliation rule for every reader —a block under `nucleo.`
the reader does not implement is an integrity finding, never ignored—; §3.1 spells out canonical
base64. No block, leaf, checkpoint, receipt or policy changes a byte.

**One external review round covered this work**, on 2026-11-25
([report](docs/revision-externa-modelo-2026-11-25.md)): it found that two concurrent
`nucleo void` could seal two voids of the same record (H1, fixed below, together with the same
pattern in `erase`), and no way to make `reconcile` accept a void that breaks R1–R6. The 0.5
work —erasure-key rotation, regularization, the ML-DSA-44 check— has still had no round.

### Upgrading from 0.5.0-alpha

**Nothing to migrate: not the ledger, the vault, the witness memory or the policy.** Rehearsed
with the published v0.5.0-alpha binary (sha256 `37a7c5b6…`, its `checksums.txt` verified with
cosign before downloading it) and the final code of this version, with
[`scripts/ensayo-actualizacion.sh`](scripts/ensayo-actualizacion.sh), which now starts from
v0.5.0-alpha by default: a ledger, a witness memory and a policy made with v0.5.0-alpha open
with this version —`status` gives `verified`, `verify --full` passes, sealing and `sync` against
the same witness memory continue—, an erasure of a block sealed by v0.5.0-alpha is authorized
and reconciled, the receipt it issued gives `logMLDSA: "verified"` with `nucleo verify-receipt`
and `logMLDSAKey` pinned, and **an invoice it sealed is voided with `nucleo void --block 1`**:
`reconcile` lists it under `voided`, exit 0, and a third party checks the void with the two
receipts ([`scripts/tercero-anulacion.sh`](scripts/tercero-anulacion.sh)). Six receipts —the old
one, a new one, after the erasure, the erasure event, the invoice and its void— verify with
`@nucleoledger/verify@0.5.0-alpha.0` and with 0.6.0-alpha.0, the HEAD's build and the package
from the registry.

What you may notice:

- **Do not reconcile a ledger with a void using v0.5.0-alpha or earlier** (see Breaking): it
  fails closed, but under the wrong name.
- **`reconcile --json` gains `voided`** —always an array— and three finding states; the PHP
  SDK and the example's contract ignore unknown fields, as `docs/CLI-JSON.md` requires.
- **`void` and `erase` refuse a decision that went stale while unlocking the vault**: with
  another process sealing the same content at the same time, `erase` may now answer with a usage
  error (exit 1) and erase nothing, and `void` and `erase` may answer `already_voided` /
  `already_erased` instead of sealing a second event (see Fixed).
- **The SDK's `fromBase64` is strict** if you call it directly (see Breaking).

### Added

- **`nucleo void --block N | --payload F`: voiding an issued record** —an invoice the SRI marked
  «ANULADO»— ([ADR-035](docs/adr/ADR-035-anulacion-de-facturas.md), PROTOCOL **0.9-draft**
  §5.2). It seals a `nucleo.void.v1` event whose payload is the JCS of
  `{"voided_index":"<i>","voided_payload_hash":"<h>"}` and whose `payload_cid` is
  `nucleo-void@v1:<i>`; the voided block is not touched and its receipt keeps verifying. The
  passphrase is enough: a void excuses no finding. `--block` is the main path (the ERP already
  keeps the index, because `reconcile --source` requires it); `--payload` looks the block up by
  the SHA-256 of the file and refuses when none or several blocks sealed it. A second void of the
  same record answers `already_voided: true` and seals nothing. **Voiding is not erasing**, and
  it is the issuer's declaration, not the SRI's state ([L24](docs/GARANTIAS.md#2-límites-lo-que-núcleo-no-garantiza)).
- **`reconcile` applies the void rules R1–R6**: voided blocks under `voided` —always an array,
  also empty—, which does not change the exit code; a voided invoice the live system deleted is
  still `"faltante"`. New finding states: `"anulación inválida"` (R1–R5) and `"anulación
  repetida"` (R6), with `rule`, `reason` and, for a repeated void, `first_void`; and
  `"evento de Núcleo desconocido"` for any block under the reserved `nucleo.` prefix this
  version does not implement. No `nucleo.*` block is reported as `"faltante"`.
- `internal/void`, with the payload, the strict `payload_cid` parser and the rules, and the
  fuzzer `FuzzCidAnulacion`. Vectors in `testdata/vectors/void/` (computed outside the code),
  `testdata/vectors/receipt/valido-anulacion.json` (a void event's receipt, which Go, TypeScript,
  PHP, the web page and the v0.4.0-alpha Go verifier all accept unchanged) and
  `testdata/vectors/cli-json/valido-void.json`.
- `docs/OPERACION.md` §6, «Anular una factura»: the ERP flow.
- `scripts/tercero-anulacion.sh`: a third party checks a void with the two receipts, `printf` and
  `sha256sum`, without Núcleo and without network (PROTOCOL §5.2); in the gate and in CI.
- **SDK `@nucleoledger/verify` 0.6.0-alpha.0, already published** (tag `vsdk-0.6.0-alpha.0`,
  commit `e28156d`, with npm provenance; `latest` and `alpha`; rebuilt byte for byte from the
  tag, sha1 `a5061161…`): **`base64Canonical(s)`**, exported, decodes standard base64 only if
  `s` is exactly the canonical encoding of what it decodes (alphabet, length a multiple of 4,
  padding, zero padding bits, no whitespace) and returns `null` otherwise. It is the rule the
  verifier applies to every base64 field of a receipt (G66). The example
  ([`examples/erp-node`](examples/erp-node)) pins it.
- `scripts/ensayo-actualizacion.sh` starts from v0.5.0-alpha and voids an invoice the old
  binary sealed; `scripts/ensayo-anulacion-compat.sh` rehearses a ledger with a void in front of
  the published v0.5.0-alpha (both in the RELEASING ritual: they need the network).

### Breaking

- **A ledger with a void event is not reconciled correctly by a binary ≤ 0.5.0-alpha**: it does
  not know `nucleo.void.v1` and reports the event as `"faltante"`, exit code 2. It fails closed,
  under the wrong name; after voiding with this version, reconcile with this version.
  Rehearsed with the published v0.5.0-alpha binary (`checksums.txt` verified with cosign first)
  by `scripts/ensayo-anulacion-compat.sh`; the receipts of the invoice and of the void stay
  `valid: true` for `@nucleoledger/verify@0.5.0-alpha.0` and the v0.5.0-alpha PHP SDK.
- `reconcile --json` gains the `voided` field and three finding states; the SDKs tolerate new
  fields, as the contract requires. Receipts, policies and every other wire format are
  unchanged.
- **SDK `@nucleoledger/verify` 0.6.0-alpha.0: `fromBase64` is strict**, for whoever calls it
  directly: it throws «base64 no canónico» on input that is not canonical base64 —whitespace
  inside, missing padding, non-zero padding bits— instead of accepting what `atob` accepts. The
  verifier itself never depended on the lax behaviour. Use `base64Canonical` to get `null`
  instead of an exception.

### Fixed

- **Two concurrent `nucleo void --block N` could seal two voids of the same record** (H1 of the
  adversarial review of 2026-11-25, [`docs/revision-externa-modelo-2026-11-25.md`](docs/revision-externa-modelo-2026-11-25.md)).
  R6 was checked before unlocking the vault (Argon2id) and not again when sealing, so two
  commands that both passed the check left a second void forever in the chain, and `reconcile`
  would report it as `"anulación repetida"`, exit 2. R6 is now checked again inside the sealing
  retry, after reading the last block; `AppendRecord` rejects a stale `prev` inside its
  transaction, which makes the check and the insert atomic. Fifty real two-process races: one
  event each, the other command answers `already_voided: true` (without the fix, two events in
  all fifty). v0.5.0-alpha has no `void`, so no released ledger is affected.
- **The same pattern in `erase`** (Sprint 40 audit): if another process sealed between `erase`'s
  checks and its seal, `erase` could (a) delete the shared encrypted copy of content that had
  just been sealed again, under an authorization that does not cover the new block —what it
  refuses when run in sequence—, (b) seal a second erasure event for the same content, or (c)
  regularize an unauthorized erasure event it had not announced (ADR-033, decision 4). The three
  are checked again inside the sealing retry: (a) and (c) refuse without writing, (b) answers
  `already_erased: true`. This affects v0.5.0-alpha and earlier only with two processes running
  `erase` or `seal` on the same content at the same time.
- **Canonical base64, one rule in the three verifiers** (fuzzer finding, CI run #104). Go's
  `base64.StdEncoding.Strict()` skips `\r` and `\n` (documented) and `atob` skips all ASCII
  whitespace; `FuzzParseProof` found that Go's tlog-proof parser, on its own, accepted a proof
  node with a `\r` inside and re-serialized it differently. Now every base64 a verifier reads
  —proof nodes, block signature, issuer signature, checkpoint root, every signature line of the
  note (checked before `note.Open`) and the witness's `add-checkpoint` nodes— goes through one
  decoder: standard alphabet, length a multiple of 4, padding in place, zero padding bits, no
  whitespace of any kind, and re-encoding equal to the input. `checkpoint.DecodeBase64Canonical`
  in Go, `base64Canonical` in TypeScript and the page (instead of bare `atob`),
  `Bytes::base64Canonical` in PHP (unchanged: it already did this). PROTOCOL 0.9-draft §3.1
  spells the rule out; it is a clarification, not a format change.
  **Impact on v0.5.0-alpha and earlier: no verdict changes, no malleable receipt, no divergence.**
  A complete receipt with whitespace or non-zero padding bits inside its base64 was already
  rejected by Go, TypeScript and PHP: Go compares the received receipt with its
  re-serialization and x/mod's note parser refuses control characters; TypeScript and PHP
  re-encode each field and compare. Checked by running the 20 new vectors and the 690 new
  differential mutations through the verifiers as they were before the fix (none accepted,
  0 divergences), and the v0.4.0-alpha Go verifier through all of them (none accepted). What
  changes is the reason given for the rejection, now the same in the three: TypeScript leaked
  `atob`'s «The string to be decoded is not correctly encoded.» for a `\n`, and Go said x/mod's
  `malformed note` where TypeScript and PHP say «la nota contiene caracteres de control» or
  «base64 no canónico».
- Vectors: `testdata/vectors/receipt/invalido-b64-*` (20, computed outside the code by
  `generar.py`): a `\r`, a `\n`, a space or a tab in the middle of a proof node, the block
  signature, the issuer signature and the log's signature line of the note, and those four
  lines with non-zero padding bits; invalid in Go, TypeScript, PHP and the page with the same
  `reason`. The differential inserts `\r`, `\n`, space, tab and `\f` in the middle of every
  base64 line of every receipt.

## [0.5.0-alpha] — 2026-11-17

### What this version is

The two things v0.4.0-alpha left written as limits get code. **The erasure key can be
rotated** without the erasures it already authorized ceasing to count, and an unauthorized
erasure can be **regularized** —ratified— by a later authorized one
([ADR-033](docs/adr/ADR-033-rotacion-de-la-clave-de-supresion.md)). And **the log's ML-DSA-44
signature is checked, by one verifier**: `sync` prints the log's ML-DSA-44 public key in the
policy as `logMLDSAKey`, and with it pinned the Go verifier —the new `nucleo verify-receipt`,
and the self-check of `nucleo receipt`— verifies the signature and rejects a receipt without it
([ADR-034](docs/adr/ADR-034-verificar-mldsa44-del-log.md)). The TypeScript and PHP SDKs and the
web page **do not verify it**: with the key pinned they require the line and its 2420 bytes and
say `"present-unverified"`, never `"verified"` (option B of ADR-034; [L23](docs/GARANTIAS.md#2-límites-lo-que-núcleo-no-garantiza)).
Sprints 25 to 34. [PROTOCOL](docs/PROTOCOL.md) moves to **0.8-draft**: the policy members
`retiredErasureKeys` and `logMLDSAKey` (§3.2), the ML-DSA-44 rule (§3.3), retired keys and
regularization in the erasure authorization (§5.1); §7 (segments) is declared deferred and not
normative in 0.x, with no normative change elsewhere.

**No external review round has covered this work yet**: the fourteen rounds counted in the
README end with v0.4.0-alpha.

### Upgrading from 0.4.0-alpha

**Nothing to migrate in the ledger, the vault or the witness memory. The policy is the step
that needs care** (see Breaking). Rehearsed with the published v0.4.0-alpha binary (sha256
`9a52a4e7…`, its `checksums.txt` verified with cosign before downloading it) and the final
code of this version, with [`scripts/ensayo-actualizacion.sh`](scripts/ensayo-actualizacion.sh):
a ledger, a witness memory and a policy made with v0.4.0-alpha open with this version
—`status` gives `verified`, `verify --full` passes, sealing and `sync` against the same witness
memory continue—, an erasure of a block sealed by v0.4.0-alpha is authorized and reconciled,
and `sync --json` now carries `logMLDSAKey`. A receipt **issued by v0.4.0-alpha** gives
`logMLDSA: "verified"` with `nucleo verify-receipt` and that key pinned, and
`"present-unverified"` without it (exit 0 both times); with its ML-DSA-44 signature altered and
the key pinned, exit 2, and the reason names the post-quantum signature. The old receipt, a new
one, one issued after the erasure and the erasure event's own receipt verify with the published
`@nucleoledger/verify@0.4.0-alpha.0` and the old policy, and with 0.5.0-alpha.0 —the HEAD's
build and the package from the registry— and the new one; 0.4.0-alpha.0 rejects the policy with
`logMLDSAKey` (exit 3), as stated below. A third party checked the erasure with `sha256sum` and
`openssl` ([`scripts/tercero-supresion.sh`](scripts/tercero-supresion.sh), which now also
rotates the erasure key and regularizes).

What you may notice:

- **`sync` always prints `logMLDSAKey`** in the policy it proposes, and with `--policy-file`
  whose policy lacks it, the human output gives the line to add. See Breaking for the 0.4 SDK.
- **The commands that open the identity —`seal`, `sync`, `receipt`, `erase`— reject a policy
  whose `logMLDSAKey` is not the log's** (usage error, exit 1, before sealing or talking to the
  witness). `status`, `verify` and `reconcile` do not open the identity and do not check it.
- **`--json` gains fields**, all additive: `erasure_rotation` in `sync`; `regularized`, and
  `authorized_by`, `erasure_key` and `cutoff` in each `erased` entry, in `reconcile`;
  `regularizes` in `erase` (only when there is one); `log_mldsa` in `receipt`. The PHP SDK and
  the example's contract ignore unknown fields, as `docs/CLI-JSON.md` requires.
- **`reconcile` may now exit 0 where it exited 2**: an unauthorized erasure followed by a later
  authorized erasure of the same content (whose `through` covers every earlier copy) is
  **regularized** —it is reported, in every reconciliation, as «⚠ supresión no autorizada en el
  bloque E, regularizada en el evento R», and it is no longer a finding (ADR-033, decision 4,
  and its amendment of §C: this changes a verdict even without `retiredErasureKeys`).
- **`erase` warns before sealing** when the event it is about to seal regularizes something:
  «esto REGULARIZA la supresión no autorizada del evento N (…); regularizar es ratificar ese
  borrado» —in the typed confirmation, or on stderr with `--assume-confirmed`—.
- **`erasure-key authorize` refuses a retired key**: if the cards rebuild a key listed in the
  policy's `retiredErasureKeys`, it does not sign, and says which cards to use instead.
- **Do not go back to v0.4.0-alpha with a policy that has `logMLDSAKey` or
  `retiredErasureKeys`**: its strict policy reader rejects both members as unknown.

### Breaking

- **The 0.5 binary always prints `logMLDSAKey` in the policy `nucleo sync` proposes**
  (ADR-034, decision 9; PROTOCOL 0.8-draft §3.2), and the 0.4 SDK
  (`@nucleoledger/verify` 0.4.0-alpha.0, and the PHP SDK of the 0.4 tag) **rejects that
  policy** as an unknown member. That is why the 0.5 SDK went out first: it is published
  (below). A counterparty that stays on the 0.4 SDK has two ways out: update, or delete
  `logMLDSAKey` from its copy of the policy and go on verifying as before, without the
  post-quantum check ([`docs/OPERACION.md`](docs/OPERACION.md) §2, «Contrapartes en el SDK
  0.4», has the command). The TypeScript and PHP SDKs 0.5.0-alpha.0 read both 0.8-draft members
  (`logMLDSAKey`, `retiredErasureKeys`) with the Go grammar —same verdict, same reason— and,
  with `logMLDSAKey`, require the log's ML-DSA-44 line and its 2420-byte length without
  verifying the signature: `logMLDSA` is `"present-unverified"`, never `"verified"` (ADR-034,
  decision 5, option B). Only `nucleo verify-receipt` verifies it.

### Added

- **Rotating the erasure key** ([ADR-033](docs/adr/ADR-033-rotacion-de-la-clave-de-supresion.md);
  PROTOCOL 0.8-draft §3.2, §5.1). The policy may carry `retiredErasureKeys`: each retired key
  with its **cutoff**, the index of the last erasure event it authorized. An erasure counts if
  its authorization verifies with the current `erasureKey`, or with a retired key whose cutoff
  is ≥ the event's index; one signed with a retired key after its cutoff is an unauthorized
  erasure, and the reason says so. `nucleo sync --policy-file F`, with `erasureKey` and a
  verified attestation, prints the fragment the new policy needs —the current key with its
  cutoff, computed within the checkpoint that `sync` just attested, plus the keys `F` already
  retired— and `erasure_rotation` in `--json`. `reconcile` warns on stderr about a cutoff that
  leaves a window (cutoff > the last index). `docs/OPERACION.md` §3 walks through it with real
  outputs.
- **Regularization** (ADR-033, decision 4; PROTOCOL 0.8-draft §5.1): an unauthorized erasure is
  regularized by the first later authorized erasure of the same content whose `through` covers
  every earlier copy. `reconcile` reports it in `regularized` (always an array), with the event
  that regularizes it and the key that authorized it; `erase` announces it before sealing and
  lists it in `regularizes`. Regularizing is ratifying: `docs/OPERACION.md`, «Regularizar», says
  when to do it and when not.
- **`nucleo verify-receipt --receipt F --policy-file P [--json]`**: verifies a receipt someone
  handed you, offline, without opening a ledger or asking for a passphrase. Exit 0 if valid, 2
  if not —and then stdout is still one object, the result—, 1 for a usage error. Its `--json`
  uses the SDKs' result names (`valid`, `reasons`, `logMLDSA`, …; `docs/CLI-JSON.md`).
- **The Go verifier checks the log's ML-DSA-44 signature** when the policy pins `logMLDSAKey`
  ([ADR-034](docs/adr/ADR-034-verificar-mldsa44-del-log.md); PROTOCOL 0.8-draft §3.3): a receipt
  without a line of that key, or with one that does not verify, is invalid, and the reason says
  it is the post-quantum signature. `logMLDSA` is `"verified"`, `"present-unverified"` (a line of
  ML-DSA-44 size under the log's name, and the policy does not pin the key) or `"absent"`. The
  self-check of `nucleo receipt` verifies it with the identity's key before writing the receipt
  (`log_mldsa`, always `"verified"`). The key is derived from the identity in the commands that
  open it; it is not stored in clear.
- **`nucleo version`**: the version, commit, commit date and Go version of the binary, in one
  line, or with `--json` as `{"ok", "version", "commit", "date", "go", "modified"}`
  (docs/CLI-JSON.md). Release builds get the three values from the `-X` flags that
  `.goreleaser.yaml` and the RELEASING rebuild recipe already passed; until now they had no
  variable to land in, and the linker ignores an `-X` it cannot find. A plain `go build`
  takes them from Go's build information (`vcs.revision`, `vcs.time`, `vcs.modified`), or
  says `(devel)`.
- **The SDKs, 0.5.0-alpha.0** (`@nucleoledger/verify` and the PHP SDK). **`@nucleoledger/verify`
  0.5.0-alpha.0 is already published**: from its own tag `vsdk-0.5.0-alpha.0` on `a4ca446`, on
  2026-11-17 (registry time 2026-11-18T02:46Z), with `latest` and `alpha` on it, `npm audit
  signatures` reporting a verified registry signature and a verified attestation, and the
  tarball rebuilt from the tag byte for byte (sha1 `767ac56e…`; docs/RELEASING.md). New API,
  the same in both:
  - **the two PROTOCOL 0.8-draft policy members**, read with the Go grammar and kept on the
    policy: `retiredErasureKeys` (TypeScript: `Record<string, number>`, cutoffs exact up to
    `MAX_CUTOFF` = 2^53 − 1; PHP: `Policy::$retiredErasureKeys`, a list of
    `{key, cutoff}` in document order) — read, never used: neither SDK implements erasure —
    and `logMLDSAKey` (`Policy::$logMLDSAKey` in PHP);
  - **the reason a policy is rejected**, the same code the Go verifier gives on every shared
    policy vector: `PolicyError.reason` (TypeScript, a new exported class) and
    `VerifyError::$reason` (PHP);
  - **`logMLDSA`** on the result —`"present-unverified"`, `"absent"`, or `null` when the
    receipt is not valid; never `"verified"`, because neither SDK implements ML-DSA-44— and
    **`logMLDSANote`**, the reason for `"present-unverified"` when the policy pins the key:
    `NO_IMPLEMENTA_MLDSA` (TypeScript export; `Receipt::NO_IMPLEMENTA_MLDSA` in PHP),
    «este verificador no implementa ML-DSA-44». PHP's `Result::toArray()` carries
    `logMLDSA` as `log_mldsa`;
  - **`mldsaKeyId(origin, publicKey)`** (TypeScript; `Receipt::mldsaKeyId` in PHP): the key ID
    of the log's ML-DSA-44 line, `SHA-256(origin ‖ "\n" ‖ 0xff ‖
    "nucleoledger.com/sig/ml-dsa-44@v1" ‖ "\n" ‖ key)[:4]`.

  With `logMLDSAKey` pinned, a receipt is invalid without a line of that key, or with one that
  is not 2420 bytes long (see Breaking).
- **The web page shows the three states** of the log's post-quantum signature: present and
  **not** verified —«este verificador no implementa ML-DSA-44; para verificarla, `nucleo
  verify-receipt`», with no ✔—, absent, or the rejection among the reasons.
- **The differential compares the seven 0.8-draft receipts** across Go, TypeScript and PHP, with
  one declared divergence: an altered 2420-byte ML-DSA-44 signature with the key pinned is
  rejected by Go and accepted, as `"present-unverified"`, by TypeScript, PHP and the page
  (GARANTIAS G57). The ML-DSA vectors and receipts are checked against OpenSSL 3.5.9 and the
  ACVP in CI and in `scripts/compuerta.sh` (`scripts/instala-openssl.sh` builds it, with its
  sha256 and PGP signature checked).

### Changed

- **The Node example** pins the published `@nucleoledger/verify@0.5.0-alpha.0` (exact version
  and lockfile integrity) and saves the policy `sync` returns **whole**, with `logMLDSAKey`;
  its demo shows `logMLDSA: "present-unverified"` with its reason. During the 0.5 cycle it had
  to delete that member, because the published SDK was still 0.4.
- **`scripts/ensayo-actualizacion.sh`** rehearses from v0.4.0-alpha with the 0.4.0-alpha.0 SDK
  by default, and checks the ML-DSA-44 signature of the old binary's receipt; it is still not
  in the gate, because it needs the network.

## [0.4.0-alpha] — 2026-10-17

### What this version is

The witness becomes software a third party can operate —no third party operates one yet:
it is rehearsed in CI, with the mutual witness and the operator kit—, the system has a map
that CI keeps honest, and erasure gets a command. Sprints 15 to 19. The erasure command was found to be a
way to hide tampering **before** it was ever published —whoever compromised the ERP server
could turn a deleted sale from «missing» into «erased»—, and it took **two rounds** to close:

1. Sprint 18 made `erase` require two SLIP-0039 cards instead of the passphrase. **That did not
   separate anything**: the cards rebuild the KEK, the same key the passphrase derives, and
   `reconcile` accepted any erasure event signed by the tenant key —which the passphrase opens—
   whether or not it came through `erase`. The fix closed a door of the command, not the key.
2. Sprint 19 ([ADR-032](docs/adr/ADR-032-autoridad-de-supresion.md)) moved the decision out of
   the server: an erasure counts only if it carries an authorization by the **erasure key**, a
   separate key whose public half is pinned in the policy (`erasureKey`) and whose private half
   is not on the server and cannot be derived from the passphrase or the vault cards.

Every erasure still opens an alarm ([ADR-031](docs/adr/ADR-031-supresion.md) amendment).
[PROTOCOL](docs/PROTOCOL.md) moves to **0.7-draft**: the erasure event and the reserved
`nucleo.` type prefix (registered as 0.6-draft during this cycle), the policy member
`erasureKey` (§3.2) and the erasure authorization (§5.1). No erasure event was ever published,
so there is no compatibility to keep.

### Upgrading from 0.3.1-alpha

**Nothing to migrate.** Rehearsed with the published v0.3.1-alpha binary (sha256 `ebfeb36b…`)
and the final code of this version, with
[`scripts/ensayo-actualizacion.sh`](scripts/ensayo-actualizacion.sh) —which first verifies the
signature of `checksums.txt` with cosign, only then downloads the binary and checks it against
that authenticated `checksums.txt`, before running it, and is now a step of the release ritual
(`docs/RELEASING.md`)—: a ledger, a witness memory and a policy made
with v0.3.1-alpha open with this version —`status` gives `verified`, `verify --full` passes,
sealing and `sync` against the same witness memory continue—. Adding `erasureKey` to that
policy keeps it `verified`; an erasure of a block sealed by v0.3.1-alpha, authorized with the
command `erase` prints and two erasure cards, makes `reconcile` report it as erased (0) with
the new policy and as a finding (2) with the old one. A receipt issued by v0.3.1-alpha, one
issued by this version, one issued after the erasure and the erasure event's own receipt all
verify with the published `@nucleoledger/verify@0.3.0-alpha.0` and the old policy, and with
0.4.0-alpha.0 —the HEAD's build and the package from the registry— and the new one; 0.3.0-alpha.0 rejects the new policy, as stated below. A third
party checked the erasure from the two receipts with `sha256sum` and `openssl`
([`scripts/tercero-supresion.sh`](scripts/tercero-supresion.sh)).

What you may notice:

- **`--json` gains fields**: `erasure_alert` in every command that publishes `alert`, `erased`
  in `reconcile`, `erasures_acked`/`erasures` in `alert ack`, and in `reconcile` a finding
  status `"supresión no autorizada"` with a `reason`. Additive: the PHP SDK and the example's
  contract ignore unknown fields, as `docs/CLI-JSON.md` requires of every consumer.
- **The policy may carry `erasureKey`, and then updating the TypeScript SDK is mandatory.**
  `@nucleoledger/verify@0.3.0-alpha.0` rejects that member as unknown —the policy is a strict
  wire format— so a policy with `erasureKey` makes it reject every receipt. **Whoever adds
  `erasureKey` to their policy needs `@nucleoledger/verify@0.4.0-alpha.0`** on every verifier
  that reads it, and so do their counterparties: there is one policy for everyone, and a third
  party needs `erasureKey` to check an erasure (ADR-032 §E). The CLI, the PHP SDK and the static
  page of `web/verify/` already accept it. A policy without `erasureKey` keeps working with
  0.3.0-alpha.0.
- **`alert status --exit-code`** also exits 3 while an erasure is unacknowledged.
- **The PHP `Sealer`** takes an optional seventh argument, `onErasure`; existing calls work
  unchanged.
- **`@nucleoledger/verify` 0.4.0-alpha.0**: the same receipt verification, and the policy grammar
  with `erasureKey` (its README has the migration note). **Already published**, on 2026-10-15,
  from its own tag `vsdk-0.4.0-alpha.0` on `ec21632`, with `latest` and `alpha` on it and
  `npm audit signatures` reporting a verified registry signature and a verified attestation.
- **The Node example uses one policy**: it pins the published 0.4.0-alpha.0, adds `erasureKey`
  to its only policy before erasing, and verifies the customer's receipt with that same policy.
- **The published binary refuses to start if `NUCLEO_TEST_CARDS` is set**, like every other
  test hook.
- **Do not go back to v0.3.1-alpha after an erasure.** It opens the ledger and verifies it, but
  it does not know erasure events: its `reconcile` reports the erased record as missing (exit
  2), and its `seal` accepts the reserved `nucleo.` types. Both checked with the published
  binary.

### Added: the witness as software a third party can operate (Sprint 15)

- **One witness, many logs** ([ADR-030](docs/adr/ADR-030-testigo-de-varios-logs.md)).
  `nucleo witness serve --config testigo.json` serves every log listed in the file —read with
  the same strict grammar as the policy, now shared in `internal/estricto` without changing a
  single policy message—. Logs can be **retired**: they are no longer cosigned (a 404 with
  the body «log retirado», which the CLI turns into «the witness stopped cosigning this log»),
  but their memory is kept and still published, which is what the ADR-029 amendment asks for
  a stolen key. Adding and removing logs is editing the file and restarting; memory lives in
  the database. Two logs never share memory, with a test. `--log-origin`/`--log-key` work as
  before.
- **Mutual witnessing**, rehearsed end to end with two `witness serve` processes in
  `scripts/ensayo-testigo-mutuo.sh`, which the CI runs on every push: each company is attested
  by the other's witness, and when one restores an old backup the other's witness detects the
  rollback. What it does **not** guarantee —two companies colluding— is in
  [`docs/OPERACION.md`](docs/OPERACION.md) §1.
- **The witness operator kit**, [`deploy/witness/`](deploy/witness/): systemd unit, Caddyfile,
  example configuration and a guide for whoever operates the witness —what to back up, what
  to watch, what to do if the key is lost—, validated in CI (`systemd-analyze verify` failing
  on any warning, since verify exits 0 on a misspelled directive; `caddy validate`; the
  example configuration actually served).

### Added: the system map, and a test that keeps it honest (Sprint 16)

- [`docs/ARQUITECTURA.md`](docs/ARQUITECTURA.md): every component and the real import graph
  (from `go list`), each flow step by step with file and function, the trust boundaries and
  every persistent table, with Mermaid diagrams that import into Excalidraw.
- [`docs/GARANTIAS.md`](docs/GARANTIAS.md): each guarantee with the ADR that decides it and the
  test that pins it, and each limit with where it is documented; what has no test says so.
- `cmd/nucleo/mapa_test.go` fails CI if either document cites a file, function, test or ADR
  that does not exist, and proves it bites with invented citations of every kind.
- **A retired log's key is now checked** (ADR-030 amendment): if the witness remembers that log,
  its memory must be signed by that key, or `witness serve` refuses to start.

### Added: erasure has a command, and the map's review is closed (Sprint 17)

- **`nucleo erase --block N`** ([ADR-031](docs/adr/ADR-031-supresion.md)): erases a
  record's stored content —its encrypted copy and its commitments, for every block that sealed
  the same content— after a typed confirmation (`--assume-confirmed` required with `--json`),
  with the **authorization of the erasure key** (Sprint 19, below).
  In the same transaction it seals an erasure event, type `nucleo.erasure.v1`, whose content
  is only `{"erased_payload_hash": …}`: nothing that was not already in the chain. The chain,
  the receipts already issued and new receipts keep verifying. The database now opens with
  `secure_delete`, and the WAL is emptied after an erasure, so the erased bytes are not left on
  disk. `nucleo.*` types are reserved: `seal` rejects them.
- **`reconcile --json` gains `erased`** (always an array): blocks the live system no longer has
  because their content was erased, with the event that says so. They are not findings and do
  not change the exit code; without a later **authorized** event (Sprint 19), a missing record
  is still a finding.
- **`scripts/compuerta.sh`**: the whole gate in one command —gofmt, vet, lint, race tests with
  and without `testhooks`, the TypeScript SDK, the PHP suite, the three-verifier differential,
  the demo and witness scripts, the integration example and the Mermaid blocks—; it runs every
  step, shows what failed and exits non-zero. It replaces `Taskfile.yml`, which covered four of
  those steps and nobody used.
- **The Mermaid blocks of `docs/ARQUITECTURA.md` are validated in CI** (job `mermaid`), with the
  validator isolated in `tools/mermaid/` and its own lockfile.

### Security: erasing cannot be used to hide tampering — first round (ADR-031 amendment, Sprint 18)

Kept as it happened, because the second round exists to say it was not enough.

- **`erase` required two SLIP-0039 cards typed at a console, and rejected the passphrase.**
  Before this amendment —never published— whoever compromised the ERP server had the
  passphrase file (ADR-029 accepts `0640 root:www-data`), could delete a sale from the live
  system and run `erase --passphrase-file … --json --assume-confirmed`, and `reconcile` went
  from «missing» (exit 2) to «erased» (exit 0). Reproduced with that exact flow, then
  inverted into a test.
- **Every erasure opens an alarm** with the ADR-028 mechanism: `erasure_alert` travels in the
  JSON of every command, reaches the new `onErasure` hooks of the PHP `Sealer` and of the Node
  example, and only `alert ack` closes it. It is derived from the erasure events in the chain:
  deleting its acknowledgement reopens it. **This part stays.**
- **Why the cards did not separate anything.** They rebuild the KEK; the passphrase derives the
  same KEK; the KEK opens the DEK and the DEK the signing key. And `reconcile` decided whether
  an erasure counted by the tenant signature on the event, so whoever holds that key —the
  server— could seal an event with the internal pieces without going through `erase` at all.

### Security: an erasure counts only with the erasure key's authorization (ADR-032, Sprint 19)

- **Reproduced first**: `internal/reconcile/supresion_test.go#TestSupresionSinAutorizacionNoCuenta`
  builds, with the internal pieces, an erasure event signed only by the tenant key for a record
  missing from the live system; with the Sprint 18 code `reconcile` reported it as erased (0).
  `cmd/nucleo/ataque_supresion_test.go#TestLaClaveDelServidorNoSuprime` does the same through the
  attacker's door: the ledger and the passphrase file, nothing else.
- **The erasure key**: a separate Ed25519 key. `nucleo erasure-key init` generates it at random
  on the custodian's machine —it opens no ledger and writes nothing to disk— and splits it into
  its own SLIP-0039 cards. Its public half goes in the policy as **`erasureKey`**, optional,
  with the ADR-018 wire format in the three parsers and vectors from the independent generator;
  it must differ from every other key of the policy, and from the block-signing key on open.
- **The authorization**: `nucleo erasure-key authorize` signs `origin`, the erased hash and
  `through` (the last block it covers, so an old authorization cannot erase a copy sealed
  later). It travels in the event's **`payload_cid`** —in the header, so in every receipt—,
  and the event payload stays deterministic. Vectors computed outside the code with Python's
  `cryptography` and checked with OpenSSL.
- **`reconcile`**: an event counts only if its authorization verifies with the policy's
  `erasureKey`; otherwise the record stays **missing** and the event is a finding,
  `"supresión no autorizada"`, exit 2. Without a policy carrying `erasureKey`, no erasure
  counts.
- **`erase`** requires that policy and `--authorization`, checks it **before** touching
  anything, and goes back to the passphrase like `seal`: the vault cards are no longer asked
  for, because they never were a boundary. Without `--authorization` it prints the exact
  command the custodian has to run, and a test runs that command verbatim.
- **A third party can check an erasure without Núcleo**: the event's receipt, the erased
  block's receipt and the policy, with `sha256sum` and an Ed25519 verification (PROTOCOL §5.1
  gives the `openssl` recipe).
- **`alert ack` stays unsigned**, on purpose: an unauthorized erasure is a finding on every
  `reconcile`, and no acknowledgement in `log_state` closes it.
- Limits, rewritten (`docs/GARANTIAS.md` L20, L21): whoever holds the erasure key can erase
  —sealed, attested, alarmed—; if the same hands hold those cards and the server, it separates
  nothing; and the policy decides which erasures count for whoever uses it.

### Fixed

- **`reconcile --json` always emits a single object.** When the exhaustive verification failed
  and there were no findings, it printed its report —which already carries `full_verify` and
  `ok: false`— followed by an error object: two JSON values on stdout, against the contract of
  `docs/CLI-JSON.md`. The exit code stays `2`. The test harness now requires exactly one object
  on stdout from every `--json` invocation in the suite. Found by an AI model's review
  ([report](docs/revision-externa-modelo-20261011.md), versioned verbatim, with where each
  finding was closed).
- **On Windows, the commands the CLI prints are for PowerShell.** The command `erase` gives
  the custodian, the cron recipe `sync` prints and the ones in `init`, `backup`, `restore` and
  the wrong-passphrase message quoted paths with double quotes on Windows, inside which
  PowerShell expands `$HOME` and `` `n `` and `cmd.exe` expands `%USERNAME%`: pasted, the path
  could change. Now they always use single quotes, with single quotes —straight or
  typographic— doubled and a directory's trailing `\` removed (PowerShell 5.1 broke the
  argument on it); a root, which cannot lose it (`\\server\share\`), gets a `.` after it,
  which names the same directory —the real-console test caught a UNC root with a space
  breaking the argument (H10 of the review of 2026-10-14)—. `cmd.exe` is **not** promised: pasted there, the command fails visibly,
  because the path does not exist. On Windows, the cron recipe is now for a scheduled task and
  no longer mentions `chmod`. A test runs every printed command in the real console
  (`powershell.exe` and `pwsh` on Windows, `sh` elsewhere) and checks the exact argv. Found by
  the same review (H2, H3).
- **The upgrade rehearsal requires the signature.** Without `cosign`,
  `scripts/ensayo-actualizacion.sh` warned and went on to run the downloaded binary, checked
  only against a `checksums.txt` fetched from the same place. Now it exits 2 before downloading
  anything; `NUCLEO_ENSAYO_SIN_FIRMA=1` lets it go on, and then it ends in «ENSAYO EN VERDE —
  SIN FIRMA VERIFICADA», which does not count for the release ritual. Same review (H4). And
  it authenticates `checksums.txt` **before** using it: signature first, then the tarball and
  its hash against the authenticated manifest; it used to check the hash against a manifest
  not yet verified (H8 of the review of 2026-10-14,
  [report](docs/revision-externa-modelo-20261014.md)). `scripts/test-ensayo-orden.sh` pins the
  order, and H4, without network, in the gate and in CI.
- **The third party's check of an erasure is automated** (G45): the `sha256sum` and `openssl`
  recipe of PROTOCOL §5.1 is [`scripts/tercero-supresion.sh`](scripts/tercero-supresion.sh),
  which builds HEAD, makes a ledger with an authorized erasure —witness on 127.0.0.1—, checks
  the two receipts as a third party and checks that the check bites. The gate, CI and the
  upgrade rehearsal run it. Same review. Its `comprueba` mode needs neither Núcleo nor
  network; the full mode builds with `GOPROXY=off` and needs only the Go modules in the cache
  —if they are missing it says to run `go mod download` separately—, or takes a built binary
  in `NUCLEO_BIN` (H9 of the review of 2026-10-14).
- **Shell scripts pass shellcheck**, pinned at v0.11.0 with its checksum verified, in a new
  CI job `scripts` that also requires every `scripts/*.sh` to be executable in the index.
- **`receipt --out` no longer leaves on disk a receipt that failed its own verification**: it
  verifies first and then writes atomically. Found by an AI model's review of the map
  ([report](docs/revision-externa-modelo-20261010.md), versioned verbatim, with where each
  finding was closed).

### Changed

- **PROTOCOL 0.7-draft**. During this cycle 0.6-draft registered the erasure event
  `nucleo.erasure.v1` in §5.1 —payload, test vector computed with `sha256sum`— and §5 named its
  one exception to the random-field rule; 0.7-draft adds `erasureKey` to the policy (§3.2) and
  the erasure authorization, with the rule for when an event counts (§5.1). Every block, root,
  checkpoint, receipt and policy of 0.5-draft stays valid.
- **CONCEPTO amended** again: there is no Taskfile; the gate is `scripts/compuerta.sh`.
- **PROTOCOL §3, §6 and §9 and ADR-005 amended in plain sight** with what is and is not
  implemented: no daemon and no OpenAPI, no importable Go module (everything is under
  `internal/`), one signing key per vault rather than per tenant, no identity rotation, no QR
  codes and no `tlog-tiles`. No normative change, so no version bump.
- **Go is pinned** in `go.mod` (`toolchain go1.27.2`) and every workflow reads it
  (`go-version-file`); the lint job and `release.yml` check that the installed Go is exactly
  that one. `stable` had already broken the lint once. Raising it is now a deliberate commit
  (`docs/RELEASING.md`, «La versión de Go»). Builds stay byte-for-byte reproducible.
- **CONCEPTO amended in plain sight**: there is no `nucleod` (ADR-005), and VRF commitments do
  not go in the ledger (ADR-003 amendment).

## [0.3.1-alpha] — 2026-10-07

### What this version is

A patch release after a review of v0.3.0-alpha's passphrase change by an AI model
([report](docs/revision-externa-modelo-20261003.md), recovered from the session it was
written in and versioned verbatim). It found no way to leave a vault unopenable. Its
three findings are closed, and the first one led to an amendment that matters more than
the finding: **`restore --new-passphrase` is for a forgotten passphrase, not a stolen
one** ([ADR-029](docs/adr/ADR-029-restore-fija-passphrase-nueva.md), amendment of
2026-10-07).

### Upgrading from 0.3.0-alpha

Nothing to migrate: no format, ledger or `--json` change, and the SDKs are unchanged
(`@nucleoledger/verify@0.3.0-alpha.0` stays current). Two visible differences: `restore`
ends with one more warning paragraph when it sets a passphrase, and `nucleo -h` has a new
section. The
published binary also refuses to start if `NUCLEO_TEST_PAUSE_AT` is set, like every other
test hook.

### Security: a forgotten passphrase is not a stolen one (ADR-029 amendment)

- **Setting a new passphrase changes the lock, not what is inside.** The data key and the
  signing keys do not change, so whoever had the passphrase *and a copy of the ledger*
  could already take them. `nucleo -h` («PASSPHRASE OLVIDADA O ROBADA»), `restore`'s own
  output and flags, the tutorial and [`docs/OPERACION.md`](docs/OPERACION.md) §3 («Si te la
  robaron») now say what to do in each case: forgotten → `restore --new-passphrase`;
  leaked with a possible copy of the ledger → a new log with another origin, the old one's
  `tree_size` published as the end of what is yours, and the witness no longer serving it
  — rehearsed with the binary. Key rotation within a log is in PROTOCOL.md §6 and not
  implemented.
- **A `seal` already unlocked when `restore` commits finishes, and its block is valid**
  (MEDIUM finding). Kept, not blocked, and pinned by a test that pauses a `seal` right
  after unlocking (`NUCLEO_TEST_PAUSE_AT`, test builds only), runs `restore`, and lets it
  continue: the block verifies, and a new `seal` with the old passphrase fails. Why a lock
  would buy nothing is in the amendment, §E.

### Fixed

- **Secrets are wiped from memory as soon as they are no longer needed** (LOW finding).
  `vault.CheckKEK` tells whether a KEK is this vault's without returning the data key;
  `vault.Wipe` zeroes the KEK from the cards, the new passphrase, `init`'s and `backup`'s
  passphrase and KEK, and every command's passphrase once the vault is open; a passphrase
  read from a file no longer goes through a `string`. The limit is written down: Go cannot
  promise there are no other copies.
- **The tutorial repeats that a copy of the ledger made before the change still opens with
  the old cards** (LOW, documentation), with a test that keeps it there.

### Build

- **The CI lint job uses golangci-lint v2.14.0.** With Go 1.27.2 —what `go-version:
  'stable'` resolves to since early October— v2.13.2 failed in typecheck («export data
  version 5 is greater than maximum supported version 4»); nothing in the code was wrong.
  **`scripts/lint.sh`** now runs the CI's own golangci-lint and Go locally, read from
  `ci.yml`, so a green local lint means what a green CI lint means.

## [0.3.0-alpha] — 2026-09-28

### What this version is

Three sprints after `v0.2.0-alpha`, all of them about operating Núcleo without calling
anyone, and none of them about the wire format:

- **Losing the passphrase is no longer losing the vault** (Sprint 14,
  [ADR-029](docs/adr/ADR-029-restore-fija-passphrase-nueva.md)). Two SLIP-0039 cards set a
  new one with `nucleo restore --new-passphrase`, which issues new cards in the same act.
- **One policy file for everything** (Sprint 14). `sync` accepts the clients' policy with
  several witnesses and picks one with `--witness-name`; replacing a witness no longer
  needs a second policy file for the cron.
- **The freshness alarm is stored in the ledger** and reaches the integrator through a hook,
  not through a stderr nobody reads (Sprint 12, [ADR-028](docs/adr/ADR-028-alarma-de-frescura-durable.md)),
  and **[`docs/OPERACION.md`](docs/OPERACION.md)** explains how to run all of it, with every
  instruction executed.
- **Security hygiene** (Sprint 13): the 18 CodeQL alerts, fixed with tests or dismissed with
  the reason written down; `NOTICE` and `AUTHORS` inside the release archives.

### Upgrading from 0.2.0-alpha

Nothing to migrate. Checked with the **published** `v0.2.0-alpha` linux/amd64 binary (sha256
`771ab28a…c3c4`): a ledger it created opens with this version —`status` verified,
`verify --full`, `seal`, `sync`, `receipt`, and a passphrase change with `restore`— and the
old binary keeps working on that same ledger afterwards, with the new passphrase. Receipts
are still `nucleo.org/receipt@v2`: `@nucleoledger/verify@0.2.0-alpha.0` verifies the ones
this version issues, and `0.3.0-alpha.0` differs from it only in its package metadata.

What does change, and may matter to your code:

- **`--json` gains fields**, which the contract allows (ADR-025 §B): `alert` in the
  commands that judge freshness (Sprint 12), and `passphrase_changed`, `new_shares` and
  `threshold` in `restore` when it sets a passphrase. `restore`'s `shares` is still the
  number of cards read.
- **`sync --json` returns the whole policy** it was opened with when given
  `--policy-file` —all its witnesses and its quorum— instead of a one-witness policy.
  With a one-witness file the result is the same as before.
- **`sync` with a policy of several witnesses** used to fail («exactamente un testigo»);
  now it asks for `--witness-name`. PHP: `Sealer::sync($url, $witnessName)`.
- **The PHP `Sealer` accepts a passphrase file in `0640`** with a read-only group
  (`root:www-data`), which it used to reject; it still rejects anything readable by others
  or writable by the group.
- **After `restore --new-passphrase`, the old cards are worthless** for that vault. A copy of
  the ledger made before the change still opens with them.

### Added: a new passphrase from two cards, and one policy for `sync` (Sprint 14)

**`nucleo restore --new-passphrase[-file]`
([ADR-029](docs/adr/ADR-029-restore-fija-passphrase-nueva.md)).** The cards rebuild the KEK,
unwrap this vault's DEK —which proves they are this vault's—, and the same DEK is rewrapped
under a KEK derived from the new passphrase with the stored Argon2id parameters and a new
salt. New cards are shown and confirmed by typing a word, as in `init`, **before** anything is
written; if the word does not match, nothing changes. Salt and wrapped DEK are replaced in
one SQLite transaction that also checks they are still what was read. The DEK does not change,
so identity, blobs and the chain are untouched, and so is the protocol (PROTOCOL.md §6).

Tested by **killing the process** (`os.Exit`, no deferred code) at six points —cards
checked, new cards shown, confirmed, after each write inside the transaction, after the
`COMMIT`—: the vault is always either the old one or the new one, never unopenable. Without
the transaction, dying after the first write leaves a vault that opens with nothing, and the
test catches it.

**`sync --policy-file P --witness-name N`.** After replacing a witness, the verification
policy keeps the old one and the new one forever; `sync` now uses that same file and talks to
`N`, including the first time, since trust in the new key comes from the policy.
[`docs/OPERACION.md`](docs/OPERACION.md) §1 and §3 are rewritten accordingly, with outputs of
the binary.

### Security: the 18 CodeQL alerts, and provenance (Sprint 13)

Every open code-scanning alert ended **fixed with a test** or **dismissed in GitHub with the
reason written down**; none was dismissed silently.

- **Fixed (7).** Tree sizes that arrive from outside —a checkpoint note, a witness's
  answer— were converted from `uint64` to `int`/`int64` without a range check
  (`witness.go`, `store/checkpoints.go`, `logsync/adapter.go`). Reproduced at the limit
  before fixing: the witness *accepted and remembered* a first checkpoint of size 2^63,
  locking that log out of it, and the store saved it under a negative key. Now
  `ledger.SizeToInt`/`SizeToInt64` reject it. The cosigned message had no size limit of its
  own: `witness.MaxNoteBody` (64 KiB) is now checked before allocating.
- **Workflow permissions (6).** `ci.yml` declares `contents: read` and no job widens it.
  Reviewing the two workflows CodeQL does not flag found a real one: `publish-npm.yml`'s job
  declared only `id-token: write`, and job permissions *replace* the workflow's, so it ran
  with `contents: none`; it now says `contents: read` explicitly.
- **Dismissed as false positives (5).** `checkpoint/mldsa.go` hashes the signed-note key ID
  —the public origin line and the public key—; CodeQL took the origin for a password because
  the identity comes out of the vault. `examples/erp-node/bin/setup.js` prints the *path* of
  the passphrase file, never the passphrase nor the backup cards; the CI `ejemplo` job now
  fails if the setup output contains either.

**Provenance and legal.** The release archives now include `NOTICE` and `AUTHORS`. The
copyright notice carries the holder's full legal name. The RFC 6962 test vectors are
recorded as the Certificate Transparency test data in `transparency-dev/merkle`, compared
value by value at a pinned commit and recomputed from RFC 9162. GitHub private vulnerability
reporting is enabled.

### Added: the freshness alarm no longer depends on stderr, and an operations guide (Sprint 12)

**The alarm ([ADR-028](docs/adr/ADR-028-alarma-de-frescura-durable.md)).** Since Sprint 7 a
stale attestation was announced on stderr, on the theory that a cron sends stderr to
someone's mail. On real hosting the cron line ends in `> /dev/null 2>&1` and the ERP calls
`seal` from PHP and throws stderr away. Now:

- `seal` **always seals** by default: a record that is not sealed is lost, a late
  attestation is recovered by the next `sync`. `--fail-on-stale` (exit 3, transient, nothing
  written) is there for whoever has a queue and can retry.
- Every command that judges freshness —`seal`, `status`, `verify`, `reconcile`, `sync`,
  also when `sync` **fails**— records the alarm in the ledger (`stale_since`,
  `alert_emitted_at`, `alert_acked_at`) and publishes it as `alert` in `--json`, including
  in the error object of a failed `sync`. `nucleo alert status [--exit-code] | ack [--by]`.
- An **`onStale` hook** in the PHP SDK and the Node example, called on every operation until
  someone acknowledges, and documented as an **integration requirement**: the integrator
  picks the channel, Núcleo guarantees they find out. The PHP `Sealer` also gains `sync()`,
  `alertStatus()`, `alertAck()` and `failOnStale`.

**[`docs/OPERACION.md`](docs/OPERACION.md)**: how to operate Núcleo without calling anyone
—the witness (a systemd unit, TLS with Caddy, backup of its key *and* memory, and recovering
from losing it without breaking the receipts already delivered), the policy (publishing it
and anchoring its hash), the passphrase, hosting requirements and the alarm. **Every
instruction was executed** and says how; what could not be run here —root, a public domain,
a physical memory limit— says so. The PHP SDK README now opens with the hosting requirements
and what to do when one is missing.

**Checking every instruction found five things that were wrong**, all fixed with tests:

- Under **~800 MiB of virtual memory** the Go runtime dies on startup with exit code **2** and
  no JSON — and 2 means «verification failed». The PHP SDK turned it into a
  `SealIntegrityError`; the Node example called it a contract violation. The rule is now in
  `docs/CLI-JSON.md`: a non-zero code **without** the CLI's JSON is not a verdict, it is the
  environment.
- A witness TLS certificate the machine did not trust reached the user raw, classed
  `transient`, and any other wording fell into «check the firewall». Now it is `environment`
  and says what to do.
- The product promised that `nucleo restore` recovers a vault whose passphrase was lost. It
  does not: it proves the cards belong to the vault and cannot set a new passphrase. The
  message, `restore`'s own output and the tutorial now say what is true. *(Sprint 14 then
  made the promise true: `restore --new-passphrase`, above.)*
- The witness printed «Ctrl-C to stop» into the systemd journal.
- `alert ack` did not accept `--policy-file`, which the SDKs pass on every call.

Also: the two «external audit» reports were reviews by AI models and are now named
`docs/revision-externa-modelo-*.md`, with their citations updated. The reports themselves
are untouched.

## [0.2.0-alpha] — 2026-09-25

### What this version is

Sixteen days after `v0.1.0-alpha`, most of it spent trying to break the first one. In
short:

- **Two breaking changes to the wire format, each made once and on purpose.** The
  Merkle leaf is now `hash ‖ signature` (`leaf/v2`, [ADR-014](docs/adr/ADR-014-hoja-y-firma.md)),
  so a cosigned root pins every block signature and the issuer signs the whole receipt,
  recipient included ([ADR-015](docs/adr/ADR-015-destinatario.md)); receipts become
  `nucleo.org/receipt@v2`. And signed time has **one-second resolution**
  ([ADR-019](docs/adr/ADR-019-resolucion-temporal.md)), after an external audit showed a
  genuine receipt rejected by two of three verifiers whenever the clock did not land on a
  whole second. PROTOCOL.md went from 0.1-draft to 0.5-draft, and the leaf rule is now a
  versioned concept so the next change of this kind has a migration path.
- **Fourteen decisions recorded, [ADR-014](docs/adr/ADR-014-hoja-y-firma.md) to
  [ADR-027](docs/adr/ADR-027-clase-del-error-en-json.md)**: attestation on open, the policy
  as the single trust root and as a wire format, one-second time, idempotent and atomic
  sealing, the PHP SDK, "a comparison that cannot be made is not a verdict",
  `payload_hash` enumerability, the borrowed ML-DSA material, the `--json` output as a
  wire format, the integration example, and the error class.
- **Five adversarial rounds**, three internal and two external, **with every executed
  exploit kept as a regression test** — including the one that made a fabricated
  checkpoint count as attestation, and the one where anyone could crash the Go verifier
  with a receipt carrying a short `signer_pubkey`.
- **An operations rehearsal that found four failures no code audit had seen**: two ERP
  workers losing a third of their seals, a clock jump leaving a ledger unable to seal for
  a year, three distinct write failures collapsing into one mute message, and a detected
  rollback whose alarm evaporated so `status` said `✔`. All four fixed with regression
  tests; the three hardest were power-proved by removing the fix and watching the test
  fail.
- **Three verifiers in the differential** — Go, TypeScript and a PHP verifier written from
  the spec rather than ported — that must agree on every mutation in the catalogue, with
  the golden receipts produced by an independent Python oracle.
- **An integration example that boots in CI**: a small Node.js ERP that seals invoices,
  hands out receipts and catches a tampered record, run end to end on every push. Writing
  it found four frictions in the `--json` contract, fixed here.
- **The SDK published with provenance**: `@nucleoledger/verify@0.2.0-alpha.0`, built by
  `publish-npm.yml` through npm trusted publishing, with a SLSA attestation
  (`npm audit signatures` verifies it). The example depends on that published version,
  pinned by hash, so CI checks what a third party gets.

What has **not** happened: an audit by a professional security firm. Every review above
was adversarial review by AI models, internal and external to the project, and the README
says so in its first lines.

### What it costs if you had v0.1.0-alpha

`v0.1.0-alpha` shipped with no known deployments, so there is no migration tool — but
this is what changes if you tried it:

- **Ledgers created by v0.1.0-alpha do not open.** Checked against a real one built from
  the `v0.1.0-alpha` tag: this binary refuses it with *"el log usa otra regla de hoja …
  es de "leaf/v1"; este binario implementa "leaf/v2""* (exit code `1`, `error_class:
  environment`). Keep the old binary to read it, or start a new ledger.
- **`@v1` receipts are rejected** by the CLI, the SDK and the static page, each saying it
  is a `@v1` receipt rather than failing on a missing field. Receipts issued by this
  version are `@v2` and ~220 bytes larger.
- **`nucleo receipt` asks for the passphrase**, because it now signs.
- **Policies are stricter.** `quorum` and `witnesses` are required, hex must be
  lower-case, duplicated or case-variant members are rejected, and **`signerKey` is
  required to verify a receipt**. `nucleo sync --json` prints a policy that satisfies all
  of it.
- **`@nucleoledger/verify` 0.1 → 0.2 is two code changes**: read the policy with
  `parsePolicyText` instead of building the object, and make sure it carries `signerKey`.
  Without them every receipt comes back `valid: false`. The package README has an
  "Upgrading from 0.1.0-alpha.0" section.
- **Scripts that parse `--json`** keep working: fields were only added
  (`attested_head`, `rollback`, `replay_suspect`, `error_class`), `findings` is now always
  an array, and a finding on block 0 now carries `"index": 0`. The contract is normative
  in [docs/CLI-JSON.md](docs/CLI-JSON.md) ([ADR-025](docs/adr/ADR-025-json-como-formato-de-cable.md)).
- **Exit codes are unchanged**: `0`, `1`, `2`, `3`, as promised above.

### Added: the error object says what kind of problem it is (ADR-027)

Every JSON error object now carries **`error_class`**: `usage`, `transient`, `environment`
or `integrity`. Closed set, **orthogonal to the exit code**, and that is where its value
is — the code says *what* went wrong, the class says *what to do about it*:

- a code `1` can be `usage` (a flag is wrong) or `transient` — asking for the receipt of a
  block no witness has covered yet is not a bad call, it is just early;
- a code `3` can be `transient` (the witness is down and will come back) or `environment`
  (the witness answered and its key is not the one in the policy, which no amount of
  retrying will fix);
- a code `2` is always `integrity`.

Until now the only way to tell those apart was reading the Spanish prose of the message,
which is exactly what a wire format must not ask of a program. The class is decided in one
place, reusing the error sentinels `internal/store` already had, and it does **not** appear
in the output meant for people.

Consumers read it as **optional**, falling back to the exit code (`1 → usage`,
`2 → integrity`, `3 → transient`) when an older binary does not send it — so nothing
regresses. A value outside the four is a contract error: something that cannot be
understood is not interpreted downwards. Both external consumers read it: the PHP SDK
(`SealError::$errorClass`, `esReintentable()`) and the Node example, which no longer has to
explain on its error page that code 1 means two things.

Came out of the integration example (finding H6 of Sprint 11), decided the next day.

### Added: the integration example, and the four contract frictions it found (Sprint 11)

[`examples/erp-node`](examples/erp-node) — a small but real ERP in Node.js (invoices,
not a hello-world) that seals each invoice on issue with an idempotency key, runs `sync`
from cron, hands the customer a receipt, verifies a pasted one with
`@nucleoledger/verify`, and shows a tampered record caught by `reconcile`: the v1 success
criterion, inside an application. It reimplements nothing, wraps the protocol in no
abstractions of its own, and every screen shows the command it ran. Two commands to run
it, its own README, and its own CI job (`ejemplo`) so it cannot rot. Where it lives and
what it depends on is [ADR-026](docs/adr/ADR-026-ejemplo-de-integracion.md); the full
report, with the timed measurement, is in
[`docs/ejemplo-de-integracion-20260923.md`](docs/ejemplo-de-integracion-20260923.md).

Writing it was also the point: it is a **second, independent consumer of the `--json`
contract** (ADR-025), in another language, written from `docs/CLI-JSON.md` without
looking at the PHP wrapper. Four frictions came out of that, and are fixed here:

- **`findings` was `null` in the good case.** The contract promises an array; a nil slice
  in Go marshals as `null`, so a reconciliation that finds *nothing* broke the strict
  consumer ADR-025 asks for. Fixed in the emitter — an empty array is an array — with a
  regression test that fails if the nil slice comes back.
- **A finding on block 0 came without its index.** `omitempty` on a `uint64` hides the
  zero, and block 0 is the first invoice of everyone who integrates Núcleo.
- **`replay_suspect` was in `sync`'s output and not in its table.** Documented.
- **`full_verify` is not "only with `--full`".** In `reconcile`, `--full` defaults to
  `true`: the check re-verifies every historical signature unless you pass `--full=false`.

And one that came from operating it rather than from the contract: the witness's key
permission check told you to run a `chmod` that does nothing on a filesystem which does
not keep POSIX modes (`/mnt/c` under WSL, a network share), so a witness started **once**
— the run that created its key — and never again. The refusal stays: a private key other
users can read attests nothing. The diagnosis now says what is actually wrong and tells
you to move the witness's memory with `--db`. Same fix for the policy's permission
warning, which the example was printing on every single command.

**The timed measurement CONCEPTO §18 asked for**, which nobody had done: from a clean
clone to a verified receipt, **≈15 s of machine time warm, ≈35 s cold**; sealing an
invoice, **88–97 ms** on ext4 (508–623 ms on `/mnt/c`, which is what an `fsync` costs
there); the example's receipt verified by **the same bundle `web/verify/` serves** — the
bytes a phone would run — in **13 ms**. What that measurement cannot cover is stated
plainly in the report: the *comprehension* time of a developer who has not seen the
project cannot be clocked by whoever wrote the example.

### Fixed: an operations rehearsal, not a code audit (Sprint 10)

A deployment set up the way a small business would have it, and then **operated**: a
month of daily sealing and hourly syncing compressed into 1.200 seals and 720 syncs,
the cron broken for three days, nine ways for a witness to misbehave, a week-old
backup restored, permissions and locks and a full disk, two ERP workers at once, the
clock jumping, and a receipt archived and verified "a year later". The full report,
with the exact sequence for each one, is in
[`docs/ensayo-de-operacion-20260923.md`](docs/ensayo-de-operacion-20260923.md).

What held up, because it is also a result: growth is linear and boring (**1.173 bytes
per block**; 720 syncs leave 31 checkpoint rows, because the table is keyed by tree
size), nothing degrades except `verify --full` (0,1 ms per block, as it should),
**zero warnings in 1.200 seals** with a policy in place, integrity survived two
concurrent workers and a process killed mid-write, and **an archived receipt verified
in two independent implementations with the witness switched off and no network**.

What broke, and is fixed here with regressions:

- **Two ERP workers lost a third of their seals.** 19 of 60, with two errors that share
  one cause — the block is built and signed *outside* the transaction. SQLite in WAL
  returns BUSY immediately when a deferred transaction tries to write after another one
  committed, and `busy_timeout` does not retry that; and even with the lock, a signed
  block stops following the tip when someone else commits in between. Transactions now
  open in `immediate` mode and the seal retries a lost race: 60 of 60.
- **A clock jump could leave a ledger unable to seal for a year.** With the clock a year
  ahead the seal *works*, leaving a future-dated block that blocks sealing until that
  date — explained by `ledger: timestamp anterior al del bloque previo`, which tells an
  operator nothing. Now a backwards clock is explained with both times, NTP and what
  happens if the odd one is the block; and a jump of more than a day **warns before
  writing**, while it can still be stopped.
- **Three different failures, one mute message.** A read-only ledger, a read-only
  directory and another process writing all said `error interno de la base de datos`.
  The worst of them bricked the deployment: SQLite creates `nucleo.db-wal` and
  `nucleo.db-shm` next to the database and they inherit its permissions, so a `chmod`
  on the database leaves the `-shm` read-only even after the database is fixed. Each
  class now carries its action — and names the two sidecar files nobody guesses.
- **A detected rollback was forgotten.** Restoring a week-old backup is caught by `sync`
  with exit 2 and exact numbers — and the next `status` said `✔ historia atestiguada
  hasta 1322 de 1322`. The first place someone looks after restoring said everything was
  fine. It is now recorded in the ledger: `status` and `seal` say it on every
  invocation, `verify` exits 2 while it stands, and only a sync that adds up clears it.
- **The nine witness failures spoke Go, not Spanish**, and the commonest typo — a URL
  without `http://` — came out as a sync incident (exit 3) instead of a usage error.
- Smaller, and it still matters: the wrong passphrase answered
  `chacha20poly1305: message authentication failed`; an attestation that verified but did
  **not** cover the head of the ledger printed a `✔` (and `attested` stayed `true` for
  monitors — hence the new `attested_head`); `sync` printed a cron recipe that fails in a
  cron, because it left out `--passphrase-file`; and "hace 1 minutos".

### Security: second external audit, and the PHP SDK's first real bug (Sprint 9)

The same external reviewer read the tree again at `ffd5cf1`. Both reports —reviews by an AI
model, not professional audits— are now **in the repository** — [2026-09-13](docs/revision-externa-modelo-20260913.md), recovered
verbatim from the session that produced it, and
[2026-09-19](docs/revision-externa-modelo-20260919.md) — so the ADRs that cite them point at
something a reader can check. One of those citations turned out to be false and is
amended in place, which is the whole argument for versioning the source.

- **HIGH — the PHP sealer accepted a policy and never passed it to the binary.** The
  constructor stored `$policyFile`; `seal()` and `status()` built their arguments without
  `--policy-file`. An ERP could configure the trust root of
  [ADR-017](docs/adr/ADR-017-politica-raiz-de-confianza.md) and seal without it for
  months: attestation, freshness and signer identity came back unverified and nothing said
  so. A parameter that *appears* to configure something and does not is worse than not
  offering it. Fixed in the common path, plus the two tests the auditor asked for — one
  reads the command line through a **fake binary**, the other proves with the real one
  that `signer.verified` flips to `true` and that a foreign policy exits 2. Removing the
  fix again fails 9 assertions. A sweep of every property and parameter in the SDK found
  no other stored-and-unused value.
- **MEDIUM — the `--json` output is a wire format, and now gets that treatment**
  ([ADR-025](docs/adr/ADR-025-json-como-formato-de-cable.md)). `SealResult::fromJSON` read
  the CLI with casts and defaults: measured against this release's invalid vectors, the
  old reader **accepted 25 of 29**. The two worst were not theoretical — `attestation:
  "none"` with `attested: true` read as attested, and a missing `freshness` object read as
  `stale: false`, which is what a cron looks at to stay quiet. Now: a strict reader
  (`Nucleo\Contract`), a typed `SealContractError`, and
  `testdata/vectors/cli-json/` — 8 valid vectors emitted by the real CLI (including the
  fully attested state, with a witness cosigning) and 29 invalid ones written by hand. The
  Go side regenerates and **compares** them, so a change in the CLI's output fails there
  instead of in an integrator's cron. `docs/CLI-JSON.md` is normative.
- **LOW — `sas.acta.v1` was announced in "What works today" and is not wired into the
  CLI.** Corrected in the README, and the reason is written down: an acta's payload comes
  from the public commercial registry, so it is the enumerable document
  [ADR-023](docs/adr/ADR-023-payload-hash-y-enumeracion.md) §C addresses — wiring it needs
  a random member the profile does not yet have. A test now pins the exposed profile list,
  because nothing did, which is how the docs got ahead of the code unnoticed.
- **Reproducibility.** The auditor could not run PHP, so they reproduced two verifiers out
  of three and said so. `CONTRIBUTING.md` now carries the recipe — `ext-sodium` per
  platform, the readiness check, and `NUCLEO_DIFERENCIAL_EXIGE_PHP=1`, which turns a
  missing PHP from a printed warning into a failed run.

### Added: the PHP SDK, and sealing that survives a retry (Sprint 8)

The external audit's product findings, and the ERP that seals from PHP.

- **A PHP SDK, split by role** ([ADR-021](docs/adr/ADR-021-sdk-php.md)): `Nucleo\Verifier`
  is **native**, written from `PROTOCOL.md` rather than ported, because whoever verifies is
  the counterparty and asking them to run the issuer's binary to check the issuer's receipt
  is asking them to trust what they are checking. `Nucleo\Sealer` **wraps the Go binary**,
  because the ledger must have exactly one writer: the writer holds invariants that are not
  in the format, and what it writes is append-only in a customer's file. No composer, no
  dependencies beyond `ext-sodium` and `ext-json`. It joined the differential as the third
  verifier on day one and agreed with Go on **3.314 receipt mutations and 9.929 policy
  documents, zero verdict divergences** on the first full run — both clocks, the index, the
  recipient, the signer key, which witnesses counted, which signatures were ignored.
- **Sealing the same payload twice used to be four different behaviours**
  ([ADR-020](docs/adr/ADR-020-idempotencia-y-atomicidad-del-sellado.md), H8). Encrypted: exit
  1 with a raw `UNIQUE constraint failed: blobs.payload_hash (1555)`. With `--no-encrypt`: a
  new block, silently. After a failure between the blob and the block: an orphan that made
  that document **impossible to seal ever again** in that ledger — worse than reported. From
  another tenant: the same dump. Now: re-sealing is a legitimate new block **that says which
  block it duplicates**, the blob and the block and the commitments and the idempotency key
  go in **one transaction**, a second tenant's identical content is refused with the reason
  (its ciphertext is bound to its tenant by the AAD), and `--idempotency-key` makes a retry
  after a timeout write nothing and answer what the original seal answered.
- **No internal database error reaches the user**, and the rule is checkable: `store`
  classifies driver errors by SQLite result code — never by message text — and a test walks
  the failure paths, with and without `--json`, failing if any message mentions `sqlite`,
  `constraint`, `SQL logic` or a result code in parentheses.
- **A comparison that cannot be made is not a verdict**
  ([ADR-022](docs/adr/ADR-022-comparacion-imposible-no-es-veredicto.md), H7). Identity
  comparison was skipped when `vault_meta` lacked the rows to compare against, and skipping
  it returned success — the pattern [ADR-016](docs/adr/ADR-016-atestacion-en-la-apertura.md)
  closed for attestation, in another place. `vault_meta` is mutable by design, so deleting
  two rows disabled both checks and a substituted ledger opened clean under the victim's
  policy. Verified by removing the fix and watching the exploit work again.
- **`payload_hash` confirms a guess of the whole document, and the field-level commitments
  do not cover that** ([ADR-023](docs/adr/ADR-023-payload-hash-y-enumeracion.md), H10).
  Reproduced: a four-value template document recovered from the header on the first try.
  The hash stays a bare SHA-256, because it is the only thing that lets a counterparty tie
  **their** document to the record with no keys and no PKI; PROTOCOL 0.5-draft §5 now states
  the limit normatively and puts the entropy where it belongs — inside the payload, added by
  whoever authors it, never by Núcleo, which must hash the exact bytes it was handed.
- **The last golden vector Go authored is gone**
  ([ADR-024](docs/adr/ADR-024-material-mldsa-de-los-vectores.md)). The Python oracle now
  builds all eighteen receipt vectors and borrows only the 3.732 bytes of ML-DSA-44 key and
  signature that no verifier checks — recomputing even that line's key ID from the spec, and
  refusing stale material whose signature is over a different note body. The oracle's vector
  came out byte-for-byte identical to the one Go used to write.
- The replay warning got its own threshold: **15 minutes**, not the 72-hour freshness one. A
  cosignature replayed ten minutes ago used to trigger nothing, and ten minutes is all a
  replay needs while the log does not grow.

### Security: fourth adversarial audit — the first external one (Sprint 7f)

A model with no access to this repository's history read the public tree at `1c53e1c` and
reported six findings and six published claims it judged false or too broad. The claims
turned out to matter more than the code.

- **CRITICAL — a genuine receipt was rejected by the SDK and the page.** Reproduced end to
  end with the production binary: `ledger.NewHeader` signed `RFC3339Nano`, the Go renderer
  printed the declared time **without** its fractional second, and TypeScript re-printed
  the header's literal. Go accepted the receipt; the SDK and the page rejected it. It
  happened whenever the clock did not land on a whole second — nearly always.
  [ADR-019](docs/adr/ADR-019-resolucion-temporal.md) fixes the signed resolution at one
  second and makes every implementation carry the header's literal instead of reformatting
  it (PROTOCOL 0.4-draft). Receipts re-issued from a fractional block now verify in all
  three; receipt **files** already delivered with the truncated line are rejected by all
  three instead of by two.
- **HIGH — the attested root was not always checked.** The open path only compared the
  attested note's root with the tree when its size differed from the last note's, inferring
  "same note" from "same tree_size". With the table rebuilt (the threat model allows a
  writable file) and a log that signed a fork, the open granted `verified` without ever
  looking at the root behind the shortcut. Now it always checks.
- **HIGH — a crash any third party could trigger.** `Parse` on a receipt whose
  `signer_pubkey` was shorter than 16 characters panicked on a fixed-length slice in an
  error message. A server accepting receipts fell over on demand. All five such slices are
  now bounded, with regressions that do not recover the panic.
- **MEDIUM — a replayed exchange passes for current contact.** With the ledger parked,
  replaying a genuine older GET and POST makes `sync` succeed without the witness being
  contacted. The cosignature is real; what it cannot do is get younger, so `sync` now warns
  and reports `replay_suspect` where it happens instead of leaving it to the next `status`.
- **MEDIUM — TypeScript checked key order, not canonical JCS.** Duplicate members,
  whitespace and alternative escapes passed there and were rejected by Go. And Go did not
  compare the proof's index with the header's, which TypeScript did.
- **LOW — a witness named `__proto__` vanished** from the TypeScript policy map, silently
  turning a two-witness policy into one.
- **LOW — freshness mixed up two questions.** With a log that has no new blocks, `status`
  said the cron had been broken for days while it ran hourly, because the stored note is
  the *first* of its size. Freshness now measures the last verified contact and the JSON
  publishes `first_attested_at` for "since when it is on record"; a receipt's provable time
  is still the minimum.

#### The claim that mattered most

*"Every golden value is computed outside the code under test"* was **false** exactly where
the project stakes its credibility. The receipt vectors were generated by
`internal/receipt` and rewritten by its own test suite on every run. They now come from
[`testdata/vectors/receipt/generar.py`](testdata/vectors/receipt/generar.py), an oracle
built from the specification that imports no Go; the Go suite only reads them, and a
`TestMain` fingerprint fails the run if anything rewrote them. First comparison: sixteen of
seventeen vectors byte-identical, and the seventeenth exposed a real defect in the Go
exporter. Five more claims — bare hashes, the network adversary, freshness, the out-of-band
exchange, and deletion rights — are corrected in place, where they were published.

#### Oracle, not counters

The receipt fuzzer had been running with a policy that made `Parse` reject everything at
line one, so its acceptance branch and round-trip property had never executed. And the
differential compared one boolean. It now compares the whole verdict — both times, index,
recipient, signer key, counted witnesses, ignored signatures, checkpoint — whenever both
accept, and on its first run it found a real asymmetry: TypeScript separated the log's own
ML-DSA-44 signature from "keys you do not know" and Go still counted it as ignored.

### Security: third adversarial audit (Sprint 7e)

The third pass found nothing new in the receipt bytes — 2,269 CI mutations and 132
more of its own, zero divergences — and everything next to them: the policy file and
the note's signature block, which Go and TypeScript read differently. The sprint's
thesis is [ADR-018](docs/adr/ADR-018-politica-formato-de-cable.md): **the policy is a
wire format** and gets the same treatment as the others — a strict grammar in
PROTOCOL.md, shared vectors, and a differential.

- **HIGH — a duplicated cosignature line met the quorum in TypeScript and on the page.**
  An issuer with one colluding witness duplicated its line, re-signed the receipt and
  passed a 2-of-2 policy (`cosigners: ["w1","w1"]`); Go rejected it, because x/mod drops
  repeated signatures. A witness now counts once. The class is closed with a **second
  differential catalog of mutations re-signed by the issuer** — duplicate, reorder, graft
  and remove note lines, then `receipt.Sign` — which found **38 more divergences** on its
  first run: the TS note parser skipped malformed lines Go rejected. Both now apply
  PROTOCOL.md §3.3 line by line, and both reject non-canonical base64 in a signature
  line, which *both* had accepted.
- **HIGH — the fail-stale alarm could be silenced with `--policy-file`.** Delete the
  checkpoints and insert a fresh local record: attestation fell to `none`, freshness fell
  to the forged record, and `status`, `seal` and `verify` stayed quiet with exit 0. With a
  policy, the local record never feeds freshness now (`stale: true`, `source: "none"`,
  `policy: true`, warning on stderr). The docs/CLI-JSON.md sentence the audit falsified
  is amended in place.
- **MEDIUM — `seal` and `sync` never compared the chain signer with the vault key.** On a
  chain rewritten with another key, `seal` appended a legitimate block and said `ok`,
  and a first `sync` got the witness to cosign the foreign history. Both refuse now
  (exit 2) before writing or contacting the witness, and with a `signerKey` the open
  error names the first **intruding** block instead of the legitimate one.
- **MEDIUM — one policy file, two `signerKey`s.** `{"signerKey": A, "signerkey": B}` gave B
  to the CLI (case-insensitive matching, last wins) and A to the page. Policies are now
  read by a strict parser of our own in both languages: exact members, no duplicates or
  case variants, lower-case hex, integer-literal `quorum`, nothing after the object, no
  lone surrogates. 64 hand-written vectors in `testdata/vectors/policy/`, and a **third
  differential catalog** of 9,929 policy mutations, 0 divergences.
- **MEDIUM — a policy with no witnesses gave "✔ Recibo válido"** in Go, TS and the page.
  Receipt policies require at least one witness and `quorum ≥ 1`.
- **LOW** — two genuine cosignatures of one witness: Go took the first line, TS the
  earliest; the earliest verifying one now counts in both (PROTOCOL.md §3.3), with a
  vector. The same key under two witness names is a policy error. `--policy-file ""` is
  a usage error, a policy file with permissions other than 0600/0644 warns, and the open
  checks the policy's `origin`. `freshness.attested_ever` is true only with a verified
  attestation.
- **INFO** — `help --json` emits JSON; `init --json` requires an explicit
  `--assume-confirmed`; the page recognizes the log's own ML-DSA-44 signature instead of
  listing it under "keys you do not know"; two code comments that contradicted ADR-015
  and ADR-017 corrected.

#### ⚠ Breaking for verifiers: PROTOCOL 0.3-draft

What an issuer emits does not change; every receipt the CLI produces still verifies.
What a verifier **accepts** does: policies without `quorum`, with `quorum: 0`, without
witnesses, with upper-case hex, with duplicated or case-variant members, or with trailing
data are rejected; `Policy.quorum` and `witnesses` are required in the TypeScript type;
and a note signature block that 0.2-draft verifiers read leniently is invalid.

#### Performance

- The signer-continuity cost measured in 7d is recovered. `signer_pubkey` is read from
  the canonical header bytes instead of `json.Unmarshal`, backed by golden vectors
  computed in Python: **1.72–1.78 µs → 0.35–0.37 µs per block, 0 allocations**; opening
  10⁵ attested blocks **643–729 ms → 478–575 ms** (alternating runs, same machine).
- `scripts/bench-readme.sh` refuses a dirty tree and reports the median and range of N
  samples; the README table is regenerated with it from a clean checkout of the commit
  it cites.

### Security: second adversarial audit (Sprint 7d)

A second adversarial pass, run against the tree after Sprint 7c, looked for what the
first one had not: the block signer, the policy's edges, the freshness record, the
page, and the receipt vectors. Every finding below has its exploit as a regression
test; the differential and the two new exploit tests run in CI.

- **HIGH — nothing pinned the block signer.** Blocks 1–4 re-signed with the attacker's
  own key — self-consistent signatures, `signer_pubkey` pointing at that key — passed
  `verify --full`. [ADR-017](docs/adr/ADR-017-politica-raiz-de-confianza.md) makes
  the policy the single trust root: signer **continuity** (one key for the whole chain)
  is enforced on every open, policy or not; signer **identity** is checked against the
  policy's `signerKey`, which is required in receipt policies and optional when opening
  a ledger. Continuity has a measured price: the signer is read from every stored
  header, 1.9 µs per block, which is ~190 ms on a 10⁵-block open and makes the
  attested fast path ~35 % slower (alternating runs: 443–504 ms at the end of 7c,
  627–658 ms after). `status`/`verify` gain `firmante : ✔ verificado` / `◐ NO verificada`, and
  `--json` a `signer` object (`state`, `verified`, `pubkey`). The README sentence
  "`verify --full` catches it" is amended in place; it did not.
- **HIGH — an empty policy verified a forged ledger.** `OpenWithWitnesses(path,
  WitnessPolicy{})` and quorum 0 returned `verified` and took the fast path. A policy
  that cannot verify anything — no witnesses, quorum 0 or above the witness count, a
  bad key — is now rejected with `ErrPolicy` before the file is opened.
- **MEDIUM — freshness trusted a local record.** An `INSERT` into `log_state` with an
  invented witness and a fresh date made `status` print `frescura : ✔`. Freshness is now
  subordinated to the attestation: with a verified attestation it is the cosignature's
  own timestamp and the local record is not read; otherwise every sentence that leans
  on the record says so on the same line — "registro local, NO verificado" — and
  `--json` carries `freshness.verified` and `freshness.source` (`attestation` |
  `local_record` | `none`). `seal --json` and `reconcile --json` now expose
  `attestation`, `attested`, `attested_size`, `signer` and `freshness` with the same
  semantics as `status`.
- **MEDIUM — the page showed ✔ rows under a ✘ verdict.** No row is an unqualified ✔
  when `valid` is false; rows that are only *locally* true — a signature that checks
  against some key — are qualified as such.
- **MEDIUM — a policy file with another ledger's log key opened a fresh ledger.** The
  check lived only on the stored-checkpoint path. It now runs at the start of every
  open, with or without checkpoints.

#### Added

- **`--policy-file`** on `status`, `verify`, `seal`, `receipt`, `reconcile` and `sync`:
  one JSON file — `{origin, logKey, signerKey, witnesses, quorum}` — in exactly the
  format the TypeScript SDK and the static page already consume. `--signer-key` joins
  the loose flags. File and flags together is a usage error, not a merge; a repeated
  flag keeps its last value (standard `flag` semantics) and is documented as such.
- **`sync` prints the policy ready to save** after a verified attestation, and emits it
  as `policy` in `--json`. The test saves it verbatim and reopens with attestation *and*
  signer verified.
- **`docs/CLI-JSON.md`**: the contract of every `--json` output — conventions, shared
  objects (`signer`, `attestation`, `freshness`, `policy`) and fields per subcommand.
- **`scripts/bench-readme.sh`** regenerates the README benchmark table with date, commit
  and CPU. The table was refreshed with it; the old "~1 KB receipt" figure was for the
  proof section alone — a full receipt with legal notice and both signatures is ~5 KB.
- Receipt golden vectors at tree sizes 1, 2, 4, 8 and 9 (first and last index), plus a
  recipient that imitates a signature line; the differential iterates all of them.

#### Documentation

- `docs/TUTORIAL-es.md` re-executed end to end with the current binary. Step 5 is now
  built around the policy file `sync` prints; Step 7's policy carries `signerKey` (the
  old one is rejected by the page and the SDK); the "no keys to distribute" paragraph
  is replaced by why a counterparty needs your policy.
- `status` without a policy pointed to `--witness-name`/`--witness-key` for the
  attestation and to `--policy-file` for the signer on the same screen. Both now point
  to `--policy-file` first.

### Security: adversarial audit of 0.2-draft (Sprint 7c)

A fourth-model adversarial audit, run against the public repository the day after
0.2-draft landed, found one critical and one high finding — both in code written for
0.2-draft, both with executed exploits. Fixed in order, each as its own commit:

- **CRITICAL — the open path trusted unverified checkpoints.** See the amendment under
  "Breaking" below and [ADR-016](docs/adr/ADR-016-atestacion-en-la-apertura.md).
  `status`, `verify`, `seal` and `reconcile` gain `--witness-name`/`--witness-key`;
  without them the ledger opens but reports `attestation: "unverified"` and recomputes
  every signature (~8 s at 10⁵ blocks instead of 0.45 s — the price of not lying).
- **HIGH — receipt malleability and a Go/TS divergence.** Go verified the issuer
  signature over a clean *re-render*, TypeScript over the *received bytes*; a `\r`
  appended to base64 lines was accepted by Go and rejected by TS. `receipt.Parse` now
  requires the received machine section to be byte-identical to its re-serialization,
  and TS requires every base64 line to be canonical. A new CI job runs 212 mutations
  of the golden receipt through both verifiers and fails on any verdict divergence —
  it caught one more on its first run.
- **MEDIUM** — the static page labelled a recipient "(firmado por el emisor)" even when
  that signature had just failed. Now conditional, with a visible "NO VERIFICADO"
  mark on the same row.
- **MEDIUM/LOW** — `seal --tenant $'ACME\nS.A.'` produced a receipt no verifier could
  read while reporting success. Tenants must fit on one line.
- A test now pins the 76-vs-64-byte length check that stops a witness cosignature
  from being pasted in as the issuer signature.

### ⚠ Breaking: the Merkle leaf and the receipt format changed (PROTOCOL 0.2-draft)

**Every root, checkpoint and receipt produced before this release is incompatible, and
there is no migration path because there is nobody to migrate: `v0.1.0-alpha` shipped
one day earlier with no known deployments and no third-party receipts.**

Two accepted ADRs, implemented together on purpose so the break happens once:

- **[ADR-014](docs/adr/ADR-014-hoja-y-firma.md) — `leaf/v2`.** A Merkle leaf is now
  `hash ‖ signature` (32+64 raw bytes, no separator: both fields are fixed length) and
  not the block hash alone. Under `leaf/v1` a cosigned root said nothing about the
  `signature` column, so an adversary with write access could garble every signature
  and the fast open path still reported the history as attested. `verify --full` caught
  it, and as the external review put it: "`verify --full` is not mitigation if nobody
  runs it". Now the check that already happens on open covers the signatures, with no
  extra Ed25519 verification — what detects the tampering is the tree.

  The residual gap is documented and has its own test: `leaf/v2` guarantees the
  signature *bytes* are the ones present when the root was cosigned, not that they were
  a valid signature. A dishonest issuer can write garbage, compute the root over it and
  have a witness cosign that — witnesses do not verify block signatures, it is not
  their job and they do not hold the keys. `verify --full` remains the route that
  catches it, naming the block.

  > **Amended 2026-09-12 after the adversarial audit.** The paragraph above framed the
  > residual gap as requiring "a dishonest issuer from the start, not an attacker who
  > comes later". **That framing was wrong**, and it was shown wrong by an executed
  > exploit: an attacker with write access, no keys and no witness rewrote a block,
  > recomputed its hash, fabricated a checkpoint over the new root with a 76-byte
  > signature blob of invented bytes, and `Open` reported `Attested=true`. The open
  > path never verified the log signature on stored checkpoints — it accepted them on
  > shape. Fixed by [ADR-016](docs/adr/ADR-016-atestacion-en-la-apertura.md): a
  > checkpoint counts as attestation only when *verified*, with the same machinery a
  > receipt uses, and the witness policy must come from outside the file. Without it,
  > `status` says "checkpoint present, NOT verified" and the open path takes no
  > shortcut. The exploit is now a regression test. The paragraph is kept because this
  > project records when a measurement contradicts a claim.

- **[ADR-015](docs/adr/ADR-015-destinatario.md) — the issuer signs the receipt.** The
  issuer's Ed25519 signature now covers the **whole receipt**, recipient included, so
  rewriting the recipient invalidates the document. The label
  `(anotado por el emisor, no firmado)` is replaced by `(firmado por el emisor)`.

  This only became cheap *because* ADR-014 landed first: the verifying key is
  `header.signer_pubkey`, the header is inside the leaf, and the leaf is under a root
  witnesses cosign — so **a counterparty verifies with nothing but the receipt and its
  policy. No key directory, no out-of-band exchange, no new PKI.** What the signature
  does not establish, stated wherever it is shown: delivery, or that the issuer did not
  issue another receipt for the same record to somebody else.

**The leaf rule is now a first-class, versioned concept** (PROTOCOL §2.1), which is the
part meant to outlive this change: a log records its rule at creation and refuses to
open under a different one; the receipt magic carries it (`@v1` → `@v2`); a segment may
never contain two rules, and a future migration closes the current segment and opens
the next one under the new rule (ADR-006), chained by RFC 9162 §2.1.4 consistency
proofs. That route did not exist for v1→v2, which is precisely what made this change a
one-time opportunity rather than routine maintenance.

Practical consequences for anyone who had a working setup:

- `nucleo receipt` now asks for the passphrase, because it signs.
- A receipt is ~220 bytes larger (4740 → 4962 in the tutorial's example).
- A `@v1` receipt is recognised and rejected with a message that says so, in Go, in
  TypeScript and on the static page — not with a confusing error about a missing field.
- `status` publishes `leaf_rule`, and the RFC 6962 vectors are untouched: they test the
  tree algorithm with arbitrary leaf data, and `merkle.go` did not change.

### Receipts

- Receipts carry a **legal notice in Spanish**, inside the human-readable text and
  therefore covered by the byte-for-byte equality that `Parse` enforces: a receipt
  with the notice stripped or softened no longer verifies. It says what the document
  is (technical evidence of integrity and time) and what it is not (a public act, a
  notarial certification, a ruling by any authority), and that its evidentiary weight
  is for an expert witness or a judge to determine. The static verifier shows the same
  wording, with its own style rather than grey fine print.
- The recipient line now carries the label **"(anotado por el emisor, no firmado)"**,
  on the same line as the name so a careless copy-paste cannot separate them. The
  verifier returns the clean name; the static page re-adds the label. Issuing a receipt
  whose recipient *contains* that label is refused, because it would print the label
  twice and ambiguity on that line is the thing the label removes. The full option —the
  issuer signing the whole receipt— is evaluated in
  [ADR-015](docs/adr/ADR-015-destinatario.md) and **not implemented**: without a
  published issuer key it would be a signature nobody can check.

### Operation

- **Fail-stale policy.** `status`, `seal` and `verify` warn on **stderr** — in `--json`
  mode too, where the verdict is also in the `freshness` object — when the last
  *verified* attestation is older than a configurable threshold (`--stale-after`,
  72h by default), or when there has never been one. None of the three fails because
  of it: integrity and freshness are different questions, and `sync` is the command
  that exits 3 when it genuinely could not do its job.

  The comparison uses the timestamp **the witness asserted** in its cosignature, read
  only after verifying it against the witness key — not the local clock, which is the
  clock someone would move to keep the alarm quiet. A clock so far off that the
  attestation looks like it came from the future is reported as skew rather than
  silently treated as fresh.

  stderr is the point: a cron line that sends stdout to a file sends stderr to the
  administrator's mail, so the alarm rings without anyone having to wire it up. The
  failure mode this addresses is not an attack — it is a cron job that quietly stopped
  running, which nothing in the system used to notice.
- **`init --kdf-profile {default,constrained}`**, measured rather than guessed. The
  default (t=3, p=4, m=64 MiB) is exactly RFC 9106 §4's second recommended option;
  `constrained` (t=2, p=1, m=19 MiB) is the OWASP Password Storage minimum — below a
  standards recommendation, and labelled as such in the CLI's own output. On a Ryzen 7
  5700U, unlocking costs **51 ms / 67 MB** against **25 ms / 20 MB**; with 8 GiB an
  attacker goes from ~2,400 to ~16,700 guesses per second, a factor of **7**.

  It exists because ADR-005 chose a CLI precisely for shared hosting, where 64 MiB × 4
  lanes is what LVE/CageFS kills first — so the real alternative to the weaker profile
  is not a stronger one, it is no encryption at all. Parameters are stored in the vault
  and `Unlock` uses the stored ones, with a test that proves it by substituting them and
  requiring the unlock to fail.

### Testing

- **Fuzzers for every wire format**, not just JCS: the checkpoint body, the signed note
  (parse and verify paths), the `tlog-cosignature@v1` signature blob, the `tlog-proof`
  receipt, the full receipt with its human-readable wrapper, and the body of the witness
  `add-checkpoint` request — the one that arrives over HTTP from anyone who can reach
  the port, before anything is verified.

  Two invariants, and the second is the one that found something: no panic, and **a
  rejection leaves no half-state** — when a parser returns an error, the value it
  returns must be the zero value. A parser that fills in half a struct *and* returns an
  error invites the caller to use that half.

  The accepted inputs are also required to round-trip to identical bytes. That caught a
  real defect in the witness protocol: `UnmarshalAddCheckpoint` decoded proof nodes with
  a non-strict base64 decoder, so `"00000000001="` and `"00000000000="` produced the
  same request. Every other parser in the project already used `.Strict()` for the same
  construct; this one was the outlier. Fixed, with the failing input kept as a corpus seed.

## [0.1.0-alpha] — 2026-09-09

First tagged version. The success criterion of the project
(`docs/CONCEPTO-v1.2-es.md` §18) runs end to end and is automated in
`scripts/demo-criterio-exito.sh`.

### Core ledger

- Signed block headers: RFC 8785 (JCS) canonical form, SHA-256 digest, Ed25519
  signature, hash-chained. Chain verification enforces the expected signer.
- RFC 6962 Merkle tree with inclusion proofs (RFC 9162 §2.1.3) and consistency
  proofs (§2.1.4), verified against the official RFC test vectors.
- Native RFC 8785 canonicalization, passing the official vectors, with fuzzing.

### Storage

- SQLite append-only store (pure-Go driver, no cgo): WAL, `synchronous=FULL`,
  triggers rejecting UPDATE and DELETE on the ledger tables.
- Integrity verification on open. A cosigned checkpoint lets the fast path skip
  Ed25519 verification below it; `VerifyFull` recomputes everything.
- `OpenResult` reports whether the history is **attested**, because "the file
  opened cleanly" and "the history is complete" are different claims.
- Durable anti-rollback lock: a signed checkpoint is persisted before it leaves
  the process, so a crash between signing and cosigning cannot make the log
  contradict itself after a restart.

### C2SP interoperability

- Signed checkpoints (`c2sp.org/tlog-checkpoint`) over `x/mod/sumdb/note`.
- Witness cosignatures (`c2sp.org/tlog-cosignature@v1`, algorithm byte `0x04`).
- Full HTTP witness protocol (`c2sp.org/tlog-witness`): `add-checkpoint` with the
  complete status-code table, and the monitoring endpoint. The exact spec commit
  and its SHA-256 are pinned in ADR-011.
- Witness state persisted in its own SQLite database, with the consistency check,
  the signature and the write inside a single immediate transaction — the
  race the specification describes in detail.
- Offline-verifiable receipts (`c2sp.org/tlog-proof`).
- ML-DSA-44 (FIPS 204) as an additional log signature, via the `0xff` extension
  mechanism of `signed-note` with a Núcleo identifier. Verifiers that only know
  the Ed25519 key keep working unchanged.

### Keys, privacy and deletion

- Argon2id (t=3, m=64 MiB, p=4) → KEK → per-vault random DEK, wrapped with
  XChaCha20-Poly1305 and AAD bound to the vault identifier.
- Payload blobs encrypted with AAD = `tenant ‖ payload_hash`, fixed-length so the
  concatenation is unambiguous.
- **Erasable payloads**: deleting a blob satisfies data-deletion rights while the
  chain stays verifiable and previously issued receipts stay valid.
- SLIP-0039 backup of the KEK (2-of-3 by default), verified by round-trip before
  the cards are shown, across every share so a single mis-printed card cannot
  slip through.
- HMAC-SHA-256 commitments with a per-tenant subkey derived from the DEK via
  HKDF, for values too guessable to travel as a bare hash.

### Witness synchronization

- `logsync` returns success only when it holds a verified cosignature covering
  the current local size and root. There is no shortcut, which is what stops a
  replayed but genuine old checkpoint from silencing a truncated ledger.
- Rollback detection with both sizes reported, so the operator learns how many
  blocks are missing rather than a status code.

### Reconciliation

- Compares the live system against what was sealed, reporting verified,
  altered, missing and never-sealed records, with the sealed hash and the
  declared sealing time of each finding.
- `IncludeFullVerify` runs the exhaustive ledger verification as part of the
  sweep — the scheduled execution promised by the ADR-009 amendment.

### Receipts

- Human-readable header derived from the proof, with declared and provable time
  labelled apart. Parsing re-derives it and requires a byte-for-byte match, so a
  receipt whose visible text contradicts its bytes is rejected.
- Provable time counts only cosignatures that verify under the caller's policy.

### CLI (`cmd/nucleo`)

- `init`, `seal`, `status`, `verify`, `receipt`, `reconcile`, `sync`,
  `witness serve`, `witness key`, `backup`, `restore`.
- Passphrase read from the terminal without echo, or from a file. Never from an
  argument: arguments are visible in the process list.
- Documented exit codes: `0` success, `1` usage, `2` verification failed,
  `3` witness sync failed.
- `--json` on every command, with no prose mixed into the stream.

### Ecuador profile (`profiles/ecuador`)

- `ecuador.sri.factura.v1`: módulo-11 access-key validation, field extraction,
  and classification of which fields must travel as commitments.
- `ecuador.sas.acta.v1`: shareholder-meeting minutes, one commitment per
  attendee.
- The XML is sealed byte-for-byte and never re-serialized, so its XAdES
  signature survives.

### TypeScript verifier (`sdk/ts`)

- `@nucleoledger/verify`: parses signed notes, checkpoints, tlog-proofs and
  receipts; verifies Ed25519 and SHA-256 through WebCrypto, the RFC 9162
  inclusion path, cosignatures against a policy, and the receipt header.
- **Zero runtime dependencies.**
- Reads the same `testdata/vectors/` files as the Go suite.
- `0.1.0-alpha.0` was published to npm **by hand and without provenance**
  (`--provenance=false`): provenance needs an OIDC token that only CI holds, and
  npm's trusted-publisher configuration cannot be created before the package
  exists. Releases from `.github/workflows/publish-npm.yml` carry it.

### Static verifier (`web/verify`)

- One HTML page, no network, no framework. Paste or drop a receipt and a policy
  and see the verdict, both clocks, and the reasons for a rejection.

### Documentation

- `docs/PROTOCOL.md` (normative), twelve ADRs including the amendments where a
  measurement contradicted an earlier assumption, `docs/TUTORIAL-es.md`,
  `docs/RELEASING.md`.

### Known limitations

- No external security audit has been performed.
- A block's signature is not inside its Merkle leaf, so a cosigned root does not
  pin it; `verify --full` is the check that does.
- A receipt's recipient is not covered by any signature.
- A network adversary can prevent detection, though noisily; it cannot forge
  attestation.
- Witness cosignatures are Ed25519, not ML-DSA-44, which `tlog-witness` states as
  a SHOULD.

[Unreleased]: https://github.com/nucleoledger/nucleo/compare/v0.7.0-alpha...HEAD
[0.7.0-alpha]: https://github.com/nucleoledger/nucleo/compare/v0.6.0-alpha...v0.7.0-alpha
[0.6.0-alpha]: https://github.com/nucleoledger/nucleo/compare/v0.5.0-alpha...v0.6.0-alpha
[0.5.0-alpha]: https://github.com/nucleoledger/nucleo/compare/v0.4.0-alpha...v0.5.0-alpha
[0.4.0-alpha]: https://github.com/nucleoledger/nucleo/compare/v0.3.1-alpha...v0.4.0-alpha
[0.3.1-alpha]: https://github.com/nucleoledger/nucleo/compare/v0.3.0-alpha...v0.3.1-alpha
[0.3.0-alpha]: https://github.com/nucleoledger/nucleo/compare/v0.2.0-alpha...v0.3.0-alpha
[0.2.0-alpha]: https://github.com/nucleoledger/nucleo/compare/v0.1.0-alpha...v0.2.0-alpha
[0.1.0-alpha]: https://github.com/nucleoledger/nucleo/releases/tag/v0.1.0-alpha
