# Núcleo

**A cryptographic integrity layer for software.** Núcleo lets any application seal its important records at the moment they happen — hashed, chained, signed, and encrypted — so that no later rewrite of the past is possible without leaving detectable, provable evidence.

Núcleo is **not** a blockchain, not a new database, and not a cloud service. It is a local, C2SP-compatible transparency log plus thin client SDKs that sit **beside** the system you already have. It reconciles live data against sealed data, and issues signed receipts to interested parties that survive even if the original system is destroyed.

> *To anyone who tampers with a record, one question remains unanswerable: explain why the seal does not match.*

## How it works

Núcleo sits **beside** the system you already have. It does not replace your database: it seals what your application writes, gets a third party to cosign the history, and hands out receipts that anyone can verify without trusting you.

```mermaid
flowchart LR
  subgraph S["Your server · the issuer"]
    ERP["ERP / billing app<br/>with its own database"]
    N["Núcleo<br/>signed, chained ledger<br/>+ encrypted vault"]
    ERP -- "① seal each record<br/>as it happens" --> N
    N -. "④ reconcile:<br/>live data vs sealed" .-> ERP
  end
  subgraph T["Independent third party"]
    W["Witness<br/>remembers every tree head it cosigned"]
  end
  subgraph C["Counterparties · customer, auditor, regulator"]
    R["Receipt + policy"]
    V["Any verifier, offline:<br/>browser page · TS SDK<br/>PHP SDK · nucleo verify-receipt"]
    R --> V
  end
  N -- "② sync: tree head" --> W
  W -- "cosignature<br/>= provable time" --> N
  N -- "③ receipt for one record" --> R
  P["Policy · JSON<br/>which key signs · which witnesses · quorum"] -. "policy + fingerprint,<br/>confirmed in a signed annex" .-> R
```

### One invoice, end to end

A bakery issues an invoice for $25.30. The commands and flags are the real ones; the data — the invoice, block 42, the times — is illustrative, and the arrows summarize each command's effect rather than quoting its output.

```mermaid
sequenceDiagram
  autonumber
  participant ERP as Bakery ERP
  participant SRI as SRI
  participant N as Núcleo (same server)
  participant W as Witness (third party)
  participant C as Customer
  ERP->>SRI: invoice 001-001-000000123 · $25.30
  SRI-->>ERP: AUTORIZADO
  ERP->>N: nucleo seal --profile ecuador.sri.factura --xml factura.xml
  N-->>ERP: block 42 · chained to 41 · signed · declared time 10:03
  ERP->>N: nucleo sync --witness https://w1.example (cron)
  N->>W: tree head: 43 blocks, root R
  W-->>N: cosignature at 10:05
  Note over W: will never cosign another root for size 43
  ERP->>N: nucleo receipt --block 42 --recipient customer
  N-->>C: factura-42.receipt (block + inclusion proof + cosigned head)
  C->>C: verify offline with the issuer's policy → valid, existed by 10:05
```

### What happens if…

| someone… | what catches it |
|---|---|
| edits the total in the database ($25.30 → $2.53) | `reconcile` reports block 42 as `discrepancia`, exit 2 |
| deletes the invoice row | `reconcile` reports block 42 as `faltante`, exit 2 |
| rewrites Núcleo's history too, with the server and the passphrase in hand | the witness refuses a second root for a size it already cosigned; receipts already handed out keep proving the original |
| destroys the server | receipts already handed out still verify, offline |
| voids the invoice at the SRI, legitimately | `nucleo void --block 42`: listed under `voided` in every `reconcile`; nothing is deleted and the receipt still verifies; exit 0 |

What this does **not** cover is listed, with numbers, in [GARANTIAS](docs/GARANTIAS.md): a witness the issuer controls, or one that colludes with it, can cosign anything (L2); whoever controls the keys, the ledger and every witness, with no receipts in anyone else's hands, can rewrite without a trace (L3); and the policy has to reach the counterparty over an authenticated channel other than the ledger ([PROTOCOL §3.2](docs/PROTOCOL.md)). The code-level architecture, module by module, is in [ARQUITECTURA](docs/ARQUITECTURA.md).

## Status

**v0.7.0-alpha.** Alpha software: **no professional security audit has been performed,
and nobody runs it in production.** Every review listed below was an adversarial review by
AI models — seventeen rounds, counted under [Security & audits](#security--audits) — not by a
security firm.

What this alpha has behind it, each item checked rather than claimed:

- **Seventeen adversarial rounds; three of them executed exploits** (the audits of 0.2-draft),
  **and every one of those exploits is kept as a regression test** — the last to get one, the
  receipt of a block signed by a foreign key under the real checkpoint
  ([ADR-017](docs/adr/ADR-017-politica-raiz-de-confianza.md)), is a shared vector that Go,
  TypeScript, PHP and the web page reject, and each of those tests fails if the signer check is
  switched off. The
  findings and the decisions they forced are in the table under
  [Security & audits](#security--audits) and in [`docs/adr/`](docs/adr/).
- **An operations rehearsal**: a deployment run the way a small business would run it —
  a compressed month, a broken cron, a misbehaving witness, a restored backup, two
  workers, a jumping clock. It found four failures no code review had seen, all fixed
  ([report](docs/ensayo-de-operacion-20260923.md)).
- **Three verifiers that must agree**: Go, TypeScript, and a PHP verifier written from
  the specification rather than ported, compared on thousands of mutated receipts in CI,
  against golden receipts produced by an independent Python oracle.
- **An integration example that boots in CI**: a small Node.js ERP
  ([`examples/erp-node`](examples/erp-node)) that seals invoices, hands out receipts and
  catches a tampered record, using the **published** verifier, pinned by hash.
- **Artifacts you can check**: releases signed keyless with cosign, with a SLSA
  provenance attestation; `@nucleoledger/verify` published from CI with npm provenance
  (`npm audit signatures`); and the published linux/amd64 binary of every release up to
  `v0.6.0-alpha` rebuilt from its tag **byte for byte**
  ([how, and the table](docs/RELEASING.md#compilar-desde-el-código)).

What is still missing: that audit, any production use, a witness operated by someone other
than the issuer, an adversarial round on the 0.5 work —the erasure-key rotation, regularization
and the ML-DSA-44 check; the fifteenth round, on 2026-11-25, covered the 0.6 work, the void
event and canonical base64, and the sixteenth and seventeenth, on 2026-12-09, the 0.7 work, the
policy fingerprint—, and the other half of the success
criterion below — a developer from outside the project, timed. The mechanical path, from
a clean clone to a verified receipt, measures about half a minute; the comprehension part
cannot be clocked by whoever wrote the example.

The project defines its own bar in [`docs/CONCEPTO-v1.2-es.md`](docs/CONCEPTO-v1.2-es.md) §18: *a developer who knows no cryptography integrates Núcleo in under an hour, seals records, deliberately alters one, and reconciliation catches it and explains it.* That demo is automated and it passes:

```bash
./scripts/demo-criterio-exito.sh
```

Seven steps, thirty assertions, exit 0 or it fails loudly. It includes the cross-language check: a receipt produced by the Go implementation verifying byte-for-byte in the TypeScript verifier.

## Quick start

```bash
go build -o nucleo ./cmd/nucleo

./nucleo --dir ./my-company init --origin example.com/my-company
./nucleo --dir ./my-company seal --tenant 1790012345001 \
         --type invoice.v1 --payload ./invoice.xml
./nucleo --dir ./my-company status
```

The full walkthrough — including the witness, receipts and reconciliation — is [`docs/TUTORIAL-es.md`](docs/TUTORIAL-es.md) (Spanish; every command in it was executed and its output pasted verbatim).

Integrating from an application? [`examples/erp-node`](examples/erp-node) is a small but
real ERP in Node.js — invoices, not a hello-world — that seals each invoice on issue with
an idempotency key, runs `sync` from cron, hands the customer a receipt, verifies a pasted
one with `@nucleoledger/verify`, and shows a tampered record caught by `reconcile`. Two
commands to run it, and every screen shows the command it ran.

## The CLI

One binary, no daemon, no external database. It runs per invocation so it works on the shared hosting where most of the target market lives.

| command | what it does |
|---|---|
| `init` | creates vault and ledger, prints SLIP-0039 backup cards, requires typed confirmation |
| `seal` | seals a record; `--profile` interprets the document and commits sensitive fields |
| `erase` | erases a record's stored content on request (LOPDP) and seals an erasure event; the chain and issued receipts keep verifying, and `reconcile` reports it as erased, not missing. An erasure counts only with an authorization by the **erasure key** — a separate key that is not on the server, created with `erasure-key init` and pinned in the policy as `erasureKey` —; without it the record stays *missing* and the event is an integrity finding. Every erasure opens an alarm until someone runs `alert ack` ([ADR-031](docs/adr/ADR-031-supresion.md), [ADR-032](docs/adr/ADR-032-autoridad-de-supresion.md)). Since 0.5.0-alpha the erasure key can be **rotated** without past erasures ceasing to count: `sync` prints the `retiredErasureKeys` fragment for the new policy, the old key with its **cutoff**, the index of the last event it authorized; and an unauthorized erasure can be **regularized** —ratified— by a later authorized erasure of the same content, which `erase` announces before sealing ([ADR-033](docs/adr/ADR-033-rotacion-de-la-clave-de-supresion.md)). **Erasing is not voiding an invoice**: voiding has to keep the issuance verifiable, and that is `void` ([L18](docs/GARANTIAS.md#2-límites-lo-que-núcleo-no-garantiza)) |
| `void` | *(since 0.6.0-alpha, PROTOCOL 0.9-draft)* voids an issued record —an invoice the SRI marked «ANULADO»— by sealing a `nucleo.void.v1` event that points at it by index and `payload_hash`; the invoice block is **not touched** and its receipt keeps verifying. `reconcile` lists it under `voided` in every run and keeps reconciling it: a voided invoice the ERP deleted is still *missing*, because a void **excuses nothing**. So the passphrase is enough —no cards, no erasure key—, and a second void of the same record seals nothing (`already_voided`). It is **the issuer's declaration, not the SRI's state** ([ADR-035](docs/adr/ADR-035-anulacion-de-facturas.md), [L24](docs/GARANTIAS.md#2-límites-lo-que-núcleo-no-garantiza)). **Voiding is not erasing**: nothing is deleted |
| `erasure-key init` · `erasure-key authorize` | creates the erasure key and its cards, off the server; with the cards typed in, signs the authorization for one erasure. The cards of a key the policy has retired are refused before anything is signed |
| `status` | tree size, root, and **whether the history is attested** |
| `verify` | integrity check; `--full` recomputes every signature |
| `receipt` | issues an offline-verifiable receipt for a recipient, and verifies it before writing it |
| `verify-receipt` | verifies a receipt someone handed you, against your policy: exit 0 if it is valid, 2 if not. It is the Go verifier, the only one that checks the log's ML-DSA-44 signature, when the policy pins `logMLDSAKey` (since 0.5.0-alpha, [ADR-034](docs/adr/ADR-034-verificar-mldsa44-del-log.md)) |
| `reconcile` | compares the live system against what was sealed |
| `sync` | obtains attestation from a witness |
| `witness serve` · `witness key` | runs a witness —one process for many logs with `--config`, [ADR-030](docs/adr/ADR-030-testigo-de-varios-logs.md); operator kit in [`deploy/witness/`](deploy/witness/)—; prints its public key |
| `backup` · `restore` | re-issues the SLIP-0039 cards; with two cards, `restore --new-passphrase` sets a new passphrase and issues new cards — for a *forgotten* passphrase, not a stolen one ([ADR-029](docs/adr/ADR-029-restore-fija-passphrase-nueva.md) and its amendment) |

**Exit codes are contract** — scripts read them, so they will not change silently:

| code | meaning |
|---:|---|
| 0 | success |
| 1 | usage or input error |
| 2 | **verification failed** — an alteration or a discrepancy |
| 3 | **witness sync failed** — an operational incident if it repeats |

`--json` on any command produces machine output with no prose mixed in.

## What works today

**Core.** RFC 8785 (JCS) canonicalization with official vectors · signed block headers (Ed25519 over SHA-256) with chain verification · RFC 6962 Merkle tree with inclusion and consistency proofs (RFC 9162 §2.1.3/§2.1.4), official vectors · SQLite append-only store with integrity verification on open.

**C2SP.** Signed checkpoints (`tlog-checkpoint`) · witness cosignatures (`tlog-cosignature@v1`) · **the full HTTP witness protocol** (`tlog-witness`: `add-checkpoint` and the monitoring endpoint, with the spec version pinned in [ADR-011](docs/adr/ADR-011-witness-http.md)) · offline-verifiable receipts (`tlog-proof`).

**Keys and privacy.** Argon2id → KEK → per-vault DEK · XChaCha20-Poly1305 blobs with AAD bound to the commitment · **erasable payloads**: deleting a blob removes the content while the chain and its receipts stay valid — which is the technical half of a deletion right, not a legal opinion that one has been satisfied (see the limits) · SLIP-0039 backup with round-trip verification before the cards are ever shown · **ML-DSA-44 (FIPS 204) as an *additional* signature on the log's own checkpoint note**, carried in the `0xff` extension of `signed-note` under a Núcleo identifier ([ADR-007](docs/adr/ADR-007-mldsa44-adicional.md)) and backward-compatible by construction: a standard C2SP verifier ignores it. **Since 0.5.0-alpha it is checked, by one verifier** ([ADR-034](docs/adr/ADR-034-verificar-mldsa44-del-log.md), PROTOCOL 0.8-draft): `sync` prints the log's ML-DSA-44 public key in the policy as `logMLDSAKey`, and with that key pinned the **Go verifier verifies the signature** —`nucleo verify-receipt` for a receipt someone handed you, and the self-check `receipt` runs before writing one— and rejects a receipt whose line is missing or does not verify. **The TypeScript and PHP verifiers and the web page do not verify it**: with the key pinned they require the line and its 2,420 bytes, and report `logMLDSA: "present-unverified"` — never "verified" ([L23](docs/GARANTIAS.md#2-límites-lo-que-núcleo-no-garantiza)). Without `logMLDSAKey` no verifier checks it. Witness cosignatures, block signatures and the issuer's signature are Ed25519 only ([L14](docs/GARANTIAS.md#2-límites-lo-que-núcleo-no-garantiza)), so a receipt is not post-quantum as a whole: what the check adds is that a log checkpoint forged without the log's ML-DSA-44 key is rejected by the Go verifier.

**Ecuador profile.** `sri.factura.v1` with módulo-11 access-key validation, wired into `seal --profile ecuador.sri.factura`. It declares which fields are guessable and must travel as HMAC commitments rather than bare hashes.

`sas.acta.v1` is **modelled in the `profiles/ecuador` package and not wired into the CLI**: `ParseActa` and its commitments exist and are tested, and `seal --profile` exposes exactly one profile today. Wiring it is not just a `case` in a switch — an acta's payload (company name, meeting date, minute type, the list of attending partners) comes from the public commercial registry, so it is precisely the enumerable document that [ADR-023](docs/adr/ADR-023-payload-hash-y-enumeracion.md) §C addresses: a profile Núcleo authors must require entropy inside the payload, and deciding that member is a format decision the profile does not yet have. Until then, saying "it works today" would be a claim about a command that does not exist (corrected 2026-09-22 after the external audit of 2026-09-19).

**Operating it.** One witness process for many logs, with a strict configuration file and
retired logs ([ADR-030](docs/adr/ADR-030-testigo-de-varios-logs.md)), and an operator kit in
[`deploy/witness/`](deploy/witness/) that CI validates (`scripts/valida-kit-testigo.sh`) · a
**mutual witness** between two installations, each attested by the other's witness, rehearsed
end to end in CI with a restored old backup caught (`scripts/ensayo-testigo-mutuo.sh`) — a
rehearsal, not a witness anyone outside the project operates · erasure with an **independent
authority**: an erasure counts only with the erasure key's authorization
([ADR-032](docs/adr/ADR-032-autoridad-de-supresion.md)), and a third party can check one with
two receipts, the policy, `sha256sum` and `openssl` (`scripts/tercero-supresion.sh`), also
after the key has been rotated: the script rotates it with the fragment `sync` prints and
checks that an erasure before the cutoff still counts, one after it does not, and a later
erasure with the new key regularizes it ([ADR-033](docs/adr/ADR-033-rotacion-de-la-clave-de-supresion.md);
how to do it, and when not to regularize, in [`docs/OPERACION.md`](docs/OPERACION.md) §3) · on
Windows, the commands `nucleo` prints for you to paste are for **PowerShell**, and a test runs
them in `powershell.exe` and `pwsh`.

**Verification anywhere.** [`@nucleoledger/verify`](sdk/ts) — a TypeScript verifier with **zero runtime dependencies** (Ed25519 and SHA-256 from WebCrypto) · [`web/verify/`](web/verify) — a single static HTML page that uses no network and verifies a receipt offline · [`sdk/php`](sdk/php) — a PHP verifier with no composer and no dependencies beyond `ext-sodium`, **written from the spec rather than ported**, plus a thin sealer that wraps the Go binary for the ERP that seals in the same request ([ADR-021](docs/adr/ADR-021-sdk-php.md)).

Three independent verifiers, one writer. That asymmetry is deliberate: independence pays
off where a counterparty forms a verdict, and costs where a ledger gets written. To
reproduce that claim you need PHP with `ext-sodium` and one environment variable that
turns a missing PHP from a warning into a failure — the recipe is in
[`CONTRIBUTING.md`](CONTRIBUTING.md#the-php-verifier-and-the-three-verifier-claim), and it
is there because the external audit of 2026-09-19 could only reproduce two of the three.
All three are held to the same shared vectors and to a differential that compares the whole
verdict — both clocks, the index, the recipient, the signer key, which witnesses counted
— across 3.984 receipt mutations and 26.759 policy documents. They admit one declared
divergence: with `logMLDSAKey` pinned, a 2,420-byte ML-DSA-44 line that does not verify is
rejected by Go and accepted as `"present-unverified"` by TypeScript and PHP, and the harness
checks the length on its own ([G57](docs/GARANTIAS.md)).

## Two clocks, never confused

A receipt shows both and labels them apart, because they are not the same thing:

- **Declared time** comes from the issuer's own clock. It can lie. It is shown because it is useful, not because it proves anything.
- **Provable time** is the earliest timestamp among witness cosignatures that verify under *your* policy. A third party stated it saw that tree at that moment.

With no accepted witness, the receipt says `SIN TIEMPO DEMOSTRABLE` in full. Staying silent and showing only the declared time would present it as proof.

## Benchmarks

Measured with Go 1.27.1 on linux/amd64. Every figure below comes from one run of
[`scripts/bench-readme.sh`](scripts/bench-readme.sh), pasted verbatim: the date, the
commit and the CPU are in the table's own footer, because a number without them is a
memory, not a measurement. Each time is the **median of five samples with the range
beside it** — two runs of the same code on the same machine have differed by a third —
and the script refuses to run on a tree with uncommitted changes, so the commit it
cites is exactly the code it measured.

<!-- generado por scripts/bench-readme.sh · 2026-12-17 · commit 048d468 (árbol limpio) · AMD Ryzen 7 5700U with Radeon Graphics · go1.27.2 · n=5 -->
| what | figure (median, range) | how it was measured |
|---|---|---|
| block sealing (JCS + SHA-256 + Ed25519), in memory | **27,019** (26,957–27,395, n=5) blocks/s | `BenchmarkSeal`, 1 s per sample |
| durable append (`synchronous=FULL`, one fsync each) | **520** (415–536, n=5) blocks/s | `BenchmarkAppendBlock`, 1 s per sample |
| open, 10⁵ blocks, attestation **verified** (fast path) | **633 ms** (434 ms–1.34 s, n=5) | `BenchmarkOpen`, policy supplied, 1 open per sample |
| open, 10⁵ blocks, no policy (every signature recomputed) | **8.66 s** (8.06 s–8.76 s, n=5) | `BenchmarkOpenUnattested`, 1 open per sample |
| `verify --full`, 10⁵ blocks | **7.90 s** (7.71 s–8.73 s, n=5) | `BenchmarkVerifyFull`, 1 run per sample |
| Merkle root, 10⁵ leaves | **167 ms** (107 ms–188 ms, n=5) | `BenchmarkRoot`, 1 s per sample |
| unlock the vault, `default` KDF profile (64 MiB) | **56 ms** (54 ms–64 ms, n=5) | `BenchmarkUnlockDefault`, 10 unlocks per sample |
| unlock the vault, `constrained` KDF profile (19 MiB) | **24 ms** (24 ms–25 ms, n=5) | `BenchmarkUnlockConstrained`, 10 unlocks per sample |
| one receipt, 1 witness, 1-block log: legal notice, block and issuer signatures, the log's Ed25519 and ML-DSA-44 signatures | **4907 bytes** | emitted by the CLI and measured with `wc -c` (deterministic) |
| inclusion proof section alone (`tlog-proof`), 10⁵-entry log | **1,124** (1,124–1,124, n=5) bytes | `BenchmarkReceipt`; the proof grows with log₂(n), the rest of the receipt does not |

Measured 2026-12-17 on commit `048d468`, clean tree (AMD Ryzen 7 5700U with Radeon Graphics, go1.27.2). Each time is the median of 5 samples with the range beside it. Regenerate with `./scripts/bench-readme.sh`; it refuses to run on a dirty tree.

**About the sealing figure.** It moves with the laptop more than with the code: 24,339
blocks/s in the table of 2026-09-13 (commit `7b367b1`), 18,599 in the one of 2026-09-25
(`6893b4a`), 27,019 now, with ranges that do not overlap. When the second table came out lower,
`BenchmarkSeal` was run on those first two commits **interleaved** — old, new, old, new, three
samples each, on the same machine minutes apart — and they came out the same, 38–41 µs per
block for both. That comparison was not repeated for this table, so do not read the rise as an
improvement: it is the "a third between two runs" warning above, happening.

**The receipt is about 5 KB, not "~1 KB".** An earlier version of this table reported
1,124 bytes for a 10⁵-entry log and called it the receipt; that was the `tlog-proof`
section alone. A receipt the CLI actually issues also carries the human-readable text,
the legal notice, the recipient, the block's and the issuer's Ed25519 signatures, and
the checkpoint note with the log's **ML-DSA-44** signature — 2,420 bytes, some 3.2 KB in
base64, which is most of the total (ADR-007). That signature is an additional one; since
0.5.0-alpha the Go verifier checks it when the policy pins `logMLDSAKey`, and the TypeScript
and PHP verifiers only check that it is there and 2,420 bytes long ([L23](docs/GARANTIAS.md#2-límites-lo-que-núcleo-no-garantiza)). Only the proof grows with the log — logarithmically —
so a hundred-thousand-entry log adds about a kilobyte to the one-block figure. Still an
email attachment or a PDF page, not a QR code.

The durable rate, not the in-memory one, is what sizes a real deployment. Opening a
ledger whose attestation **verifies** under your policy is ~14× faster than opening it
without one (medians), because signatures below a cosigned checkpoint are already vouched for;
without a policy there is no shortcut, by design (ADR-016). The trade-off is written
down in the [ADR-009 amendment](docs/adr/ADR-009-store-schema.md).

## Trust model, in one paragraph

A locally sealed chain detects edits. Signed receipts held by counterparties survive destruction of the system. Witnesses cosign tree heads, which is what makes a full-history rewrite detectable — **a file cannot testify about its own completeness**, because whoever controls it controls any proof living inside it. Local timestamps are declared time; witness cosignature timestamps establish provable time. The ledger holds **HMAC commitments instead of bare hashes for the fields a profile declares guessable** — a national ID, an amount — and the payload itself lives in an erasable encrypted blob. What the header does publish in clear is `payload_hash`, the SHA-256 of the whole sealed document: if someone can guess the document byte for byte, that hash confirms the guess. That is the price of being able to prove what was sealed without keeping the document, and it is a different statement from "never bare hashes of guessable values", which is what this paragraph used to claim (corrected 2026-09-13 after the fourth audit). **And the field-level commitments do not save you there**: guessing the whole document confirms every field in it, committed ones included, so per-field protection never raises the bar above the entropy of the document as a whole. The header travels inside every receipt, so this is what a counterparty holds, not something about your local file. The remedy is entropy inside the payload — sixteen random bytes in a template document are enough, and a verifier does not notice, because it verifies with the document rather than with the space of possible documents. Núcleo will not add them for you: hashing anything but the exact bytes you handed over would mean sealing a document you never sent ([ADR-023](docs/adr/ADR-023-payload-hash-y-enumeracion.md), added 2026-09-18 after the external audit).

## Security & audits

This is a security product, so the process that built it is part of what you are trusting.

**Several AI models reviewed the work adversarially.** These are AI reviews, not independent human audits. The record names the model wherever it was kept: [ADR-013](docs/adr/ADR-013-auditoria-pre-publica.md) for the four pre-publication rounds, and the preamble of each report in `docs/revision-externa-*`, except the one of 2026-09-19; the audits recorded in ADR-014 to ADR-018 do not name theirs. In the pre-publication rounds the reviewer had the primary specifications in front of it rather than the implementation's own claims (ADR-013). Each finding is recorded with how it was closed: in an ADR, or in the closure table of its report, with the commit.

**Findings that were found and closed**, with the reasoning preserved:

| finding | severity | where it is recorded |
|---|---|---|
| Cosignature key ID used the wrong algorithm byte (0x01 instead of 0x04) | high | [PROTOCOL §3](docs/PROTOCOL.md), goldens computed with `sha256sum` |
| A file cannot detect its own truncation; `Open` reported success regardless | high | [ADR-009](docs/adr/ADR-009-store-schema.md) — `OpenResult.Attested` |
| The witness client accepted any well-formed cosignature, including from unknown keys | high | [ADR-011](docs/adr/ADR-011-witness-http.md) |
| A replayed but genuine old checkpoint silenced rollback detection | high | [ADR-011](docs/adr/ADR-011-witness-http.md) |
| AAD `tenant ‖ payload_hash` was ambiguous without a fixed-length suffix | medium | fixed-length `payload_hash` enforced |
| Provable time was computed from signature *shape*, not verified signatures | medium | verification now requires a policy |
| 422/409 status codes did not match `tlog-witness` | medium | [ADR-011](docs/adr/ADR-011-witness-http.md) |
| Test hooks were compiled into the production binary | high | [ADR-013](docs/adr/ADR-013-auditoria-pre-publica.md) |
| The Ecuador profile did not cross-check the access key against the XML | medium | [ADR-013](docs/adr/ADR-013-auditoria-pre-publica.md) |
| The TypeScript verifier truncated indices to 32 bits | medium | [ADR-013](docs/adr/ADR-013-auditoria-pre-publica.md) |
| A compiled `nucleo.exe` was committed to the tree — 17.6 MiB, 99% of the repo | high | removed; history left intact because the `v0.1.0-alpha` signature pins it |
| The witness `add-checkpoint` parser decoded base64 non-strictly, so two different request bodies produced the same request | medium | found by the new wire-format fuzzer; every other parser already used `.Strict()` |
| A receipt said nothing about what it is worth in front of a judge | medium | legal notice inside the receipt, covered by the byte-for-byte text check |
| The recipient line read as proof of delivery | medium | labelled in-line, and since [ADR-015](docs/adr/ADR-015-destinatario.md) the issuer signs the whole receipt, recipient included |
| Stale attestation was nobody's incident: "nobody looks at `status`" | medium | fail-stale policy — `status`, `seal` and `verify` warn on stderr unprompted |
| Argon2id at 64 MiB × 4 lanes contradicts the shared-hosting target ADR-005 chose | medium | measured `--kdf-profile constrained`; the cost to an attacker is stated, not hidden |
| Process docs had drifted: PLAN.md still promised SQLite "next sprint" | low | PLAN/CLAUDE/AGENTS/TODO rewritten to the real state |
| **The open path trusted checkpoints nobody verified**: a hand-written cosigned note bought the fast path and "atestiguada" | **critical** | [ADR-016](docs/adr/ADR-016-atestacion-en-la-apertura.md) — attestation is `none`/`unverified`/`verified`; the exploit is a regression test |
| Receipt malleability and a Go/TS divergence: Go verified a clean re-render, TS the received bytes | high | byte-canonical machine section in both; a Go↔TS differential (2,269 mutations) runs in CI |
| **Nothing pinned the block signer**: blocks 1–4 re-signed with the attacker's key passed `verify --full` | **high** | [ADR-017](docs/adr/ADR-017-politica-raiz-de-confianza.md) — signer continuity on every open, identity against the policy's `signerKey` |
| An empty `WitnessPolicy{}` (or quorum 0) reported "verified" on a forged ledger | high | a policy that cannot verify anything is rejected before the file is opened |
| `status` read freshness from a local record anyone with the file can write, and said ✔ | medium | freshness is derived from the *verified* cosignature, or labelled "registro local, NO verificado" — in text and in `--json` (`freshness.verified`, `freshness.source`) |
| The static page showed ✔ rows under a ✘ verdict | medium | no unqualified ✔ when `valid == false` |
| A policy file with another ledger's log key opened a freshly created ledger without complaint | medium | the log key is checked against `vault_meta` on every open, with or without stored checkpoints |
| **TS and the page counted a duplicated cosignature line twice**: one real witness met a 2-of-2 quorum (Go rejected) | **high** | a witness counts once; a shared vector; and a second differential catalog of mutations **re-signed by the issuer**, which found 38 more parser divergences on its first run — [ADR-018](docs/adr/ADR-018-politica-formato-de-cable.md) |
| **The fail-stale alarm could be silenced with `--policy-file`**: delete the checkpoints, insert a fresh local record | **high** | with a policy, the local record never feeds freshness |
| `seal` and `sync` held the legitimate key and never compared it to the chain: `sync` got a witness to cosign a history rewritten with another key | medium | both check the chain signer against the vault key before writing or asking; the error names the intruding block |
| One policy file gave the CLI and the page two different `signerKey`s (`"signerKey"` + `"signerkey"`) | medium | the policy is a wire format: a strict parser in Go and TS, 64 hand-written vectors, and a third differential catalog (9,929 mutations) — [ADR-018](docs/adr/ADR-018-politica-formato-de-cable.md) |
| A policy with no witnesses gave "✔ Recibo válido" in all three verifiers | medium | receipt policies require at least one witness and `quorum ≥ 1` |

**Anti-circularity is a project rule.** Every golden value — hashes, key IDs, signatures, canonical bytes, and the receipt vectors — is computed *outside* the code under test: `sha256sum`, `openssl`, an independent Python implementation, a C program linked against the reference Argon2 library. A test that verifies a function using that same function verifies nothing, and this project learned that the hard way.

> **Amended 2026-09-13 after the fourth adversarial audit — the first external one.**
> This sentence was **false where it mattered most**. The primitive vectors (RFC 6962,
> RFC 8785, SLIP-0039, Argon2) were and are external, but the **receipt** vectors were
> generated by `internal/receipt` — the package they are supposed to judge — and a test
> in that package rewrote them on every run. A golden produced by the code under test
> reproduces its bugs and adapts to its changes; it judges nothing. The claim was the
> project's own epistemological rule, and it did not hold.
>
> Since Sprint 7f the receipt vectors come from
> [`testdata/vectors/receipt/generar.py`](testdata/vectors/receipt/generar.py), an oracle
> that implements the formats from the specification and imports no Go, and the Go suite
> no longer writes them: `TestMain` takes a fingerprint of the directory before and after
> and fails if anything changed. When the two implementations were first compared, they
> agreed byte for byte on sixteen of seventeen vectors; the seventeenth exposed a field
> Go was copying into an invalid vector. The single exception was
> `valido-firma-mldsa-del-log`, which carries an ML-DSA-44 signature the oracle's toolchain
> could not produce. It is no longer one: since 2026-09-18 the oracle builds that vector too
> ([ADR-024](docs/adr/ADR-024-material-mldsa-de-los-vectores.md)), and since 2026-10-24 every
> ML-DSA-44 signature in the receipt vectors comes from OpenSSL 3.5.9, an independent
> implementation, which signs exactly the bytes Go used to lend.

**Limits we document rather than hide:**

- **"Attested" is only ever a *verified* claim, and verification needs a key from
  outside the file.** A stored checkpoint counts as attestation only if its log
  signature and its witness cosignatures verify under a policy you supply
  (`--witness-name`/`--witness-key`). Without it, `status` says "checkpoint present,
  NOT verified" and the fast open path is off. An adversarial audit fabricated a
  checkpoint that the old open path accepted on shape alone; the exploit is a
  regression test. ([ADR-016](docs/adr/ADR-016-atestacion-en-la-apertura.md))
- An adversary who **also controls the witness your policy accepts** can still have
  garbage cosigned: witnesses do not verify block signatures. A witness the issuer
  does not control is the real defense, and it is still product work.
  ([ADR-014](docs/adr/ADR-014-hoja-y-firma.md))

  > **Amended 2026-09-12 after the second adversarial audit.** This bullet used to
  > end with *"`verify --full` catches it"*. **It did not.** The audit rewrote blocks
  > 1–4 signed with its own key — self-consistent signatures, `signer_pubkey` pointing
  > at that key — and `verify --full` reported "verificación EXHAUSTIVA superada".
  > Nothing pinned the block signer: not the chain, not the policy. What actually
  > catches a rewrite is **the witness's memory on the next `sync`** (same height,
  > different root → 422) and **receipts already in other people's hands**. Since
  > [ADR-017](docs/adr/ADR-017-politica-raiz-de-confianza.md), signer continuity is
  > enforced on every open — a partial re-signing is rejected always — and the policy
  > carries `signerKey`, so a total self-consistent rewrite is rejected whenever a
  > policy is supplied and reported as "signer NOT verified" when it is not.
- **Freshness is only as good as its source.** With a policy and a verified attestation,
  "hace cuánto vio un tercero esta historia" comes from the witness's cosignature
  timestamp. Without a policy, the only thing available is the record the last `sync`
  left *in the same file* — the second audit inserted one by hand with an invented
  witness — so the CLI labels it "registro local, NO verificado" on the same line, and
  `--json` carries `freshness.verified` and `freshness.source`. A cron that reads `stale`
  without reading `verified` is trusting the disk. **With** a policy, the local record
  is never used: no verified attestation means `stale: true` and a warning — the third
  audit silenced the alarm by deleting the checkpoints until that was so.
  ([docs/CLI-JSON.md](docs/CLI-JSON.md))
- **The policy is the single trust root, and it has to be supplied.** `origin`, `logKey`,
  `signerKey`, `witnesses`, `quorum` —and, optional, `erasureKey`, `retiredErasureKeys` and
  `logMLDSAKey`— one JSON file, shared verbatim by the CLI
  (`--policy-file`), the TypeScript SDK and the static page. `status` publishes the
  keys the file *declares* so you can compare them against your policy, not copy them
  from there. A policy that cannot verify anything, or that names another ledger's
  origin or log key, is rejected — in the CLI, the SDK and the page alike, because
  since [ADR-018](docs/adr/ADR-018-politica-formato-de-cable.md) the policy is a wire
  format with one strict grammar, shared vectors and its own differential.
  ([ADR-017](docs/adr/ADR-017-politica-raiz-de-confianza.md))
- The issuer's signature on a receipt proves who produced *this* document for *this*
  recipient. It does not prove delivery, and it does not stop the issuer from issuing
  another receipt for the same record to someone else.
  ([ADR-015](docs/adr/ADR-015-destinatario.md))
- A network adversary cannot **forge** attestation (integrity), but "it is noisy" was too
  broad. While the log has no new blocks, replaying a genuine older exchange — the GET and
  the POST — makes `sync` succeed without the witness being contacted at all: the
  cosignature is real and still covers the current tree. What it cannot do is produce a
  **new** timestamp, so the only tell is that the attestation does not get any younger.
  Since the fourth audit, `sync` says so where it happens (it warns, and `--json` carries
  `replay_suspect`) instead of leaving it to the next `status`; and the moment a block is
  sealed, the replay stops verifying.
  ([ADR-011](docs/adr/ADR-011-witness-http.md), and the regression in `internal/logsync`)
- VRF commitments give third-party verifiability, **not** privacy: publishing a proof makes a low-entropy field brute-forceable. The ledger commitment is and stays HMAC. ([ADR-003](docs/adr/ADR-003-compromisos-vrf-hmac.md), [ADR-012](docs/adr/ADR-012-vrf-library.md))

**A fifth round came from outside the project**, after `v0.1.0-alpha` was published: a
model with no internal context, working only from what is public. Its most useful
findings were not cryptographic — they were about the product around the theorem: who
witnesses for a small business, how a PHP ERP seals in the same transaction, what the
receipt says in front of a judge, and what happens when somebody restores yesterday's
backup. Two of its findings became ADRs, both accepted and implemented in
PROTOCOL 0.2-draft: [ADR-014](docs/adr/ADR-014-hoja-y-firma.md) (the block signature
goes inside the Merkle leaf, `leaf/v2`) and [ADR-015](docs/adr/ADR-015-destinatario.md)
(the issuer signs the whole receipt).

**Then three adversarial audits of 0.2-draft itself**, each run with executed exploits
against the tree as it stood. The first found that the open path trusted checkpoints
nobody verified ([ADR-016](docs/adr/ADR-016-atestacion-en-la-apertura.md)) and a Go/TS
receipt divergence; the second, that nothing pinned the block signer and that an empty
policy "verified" a forged ledger ([ADR-017](docs/adr/ADR-017-politica-raiz-de-confianza.md));
the third found nothing new in the receipt bytes and everything *next to* them — the
policy file and the note's signature block, read differently by Go and TypeScript
([ADR-018](docs/adr/ADR-018-politica-formato-de-cable.md), PROTOCOL 0.3-draft). All are
in the findings table above, and every exploit is now a regression test — the receipt of a
block signed by a foreign key (ADR-017) included, as a shared vector rejected by Go,
TypeScript, PHP and the web page.

The record of the pre-publication rounds is in
[ADR-013](docs/adr/ADR-013-auditoria-pre-publica.md); the post-publication audits are in
ADR-016, ADR-017 and ADR-018 and in the CHANGELOG.

**Then nine reviews from outside the project, and an operations rehearsal.** A model with no
access to the repository's history read the public tree and found, among others, a genuine
receipt that two of the three verifiers rejected whenever the clock did not land on a whole
second ([ADR-019](docs/adr/ADR-019-resolucion-temporal.md)), and receipt vectors generated
by the very code they judged — the anti-circularity amendment above
([report](docs/revision-externa-modelo-20260913.md)). A second external review found the PHP
SDK's first real bug, lax casts over the CLI's `--json` output, which made that output a
wire format with its own vectors ([ADR-025](docs/adr/ADR-025-json-como-formato-de-cable.md),
[report](docs/revision-externa-modelo-20260919.md)). A third one, on v0.3.0-alpha's
passphrase change, found no way to leave a vault unopenable, and its main observation led
to saying plainly what that change is for: a *forgotten* passphrase, not a stolen one
([ADR-029](docs/adr/ADR-029-restore-fija-passphrase-nueva.md) amendment,
[report](docs/revision-externa-modelo-20261003.md)). Three more reviewed the v0.4.0-alpha
work: one checked [`docs/GARANTIAS.md`](docs/GARANTIAS.md) and
[`docs/ARQUITECTURA.md`](docs/ARQUITECTURA.md) against the code and found that `receipt --out`
wrote the receipt before verifying it ([report](docs/revision-externa-modelo-20261010.md));
two reviewed everything changed since v0.3.1-alpha, the erasure authority first
([report](docs/revision-externa-modelo-20261011.md),
[report](docs/revision-externa-modelo-20261014.md)). A seventh reviewed the v0.6.0-alpha work —the
void event of [ADR-035](docs/adr/ADR-035-anulacion-de-facturas.md) and canonical base64— and
found that two concurrent `nucleo void` could seal two voids of the same record; the fix
checks again inside the sealing retry, and the same pattern was fixed in `erase`
([report](docs/revision-externa-modelo-2026-11-25.md)). Three more reviewed the policy fingerprint
of [ADR-036](docs/adr/ADR-036-huella-de-la-politica.md) before v0.7.0-alpha. The first, on
2026-12-07, was cut short by its model provider; its one partial lead —policy objects could be
changed after reading them— was confirmed and fixed with a second variant found while preparing
the fix ([report](docs/revision-externa-modelo-2026-12-07.md)); being incomplete, it is not counted as a round. The other two, on 2026-12-09,
found two flaws of the verification page, missing JCS escapes in the vectors, a recipe that
hashed the label alone when the policy was invalid, and smaller differences between the CLI and
the SDKs ([report A](docs/revision-externa-modelo-2026-12-09-a.md),
[report B](docs/revision-externa-modelo-2026-12-09-b.md); B is from the same model family as the
implementer, so less independent). Each report says where every finding was
closed, with its commit and its test. One more, on 2026-10-17, read only the documentation
changed before the v0.4.0-alpha tag and found nothing blocking
([report](docs/revision-externa-modelo-20261017.md)); it is not counted as a round.

**How the seventeen rounds are counted:** four before the first release
([ADR-013](docs/adr/ADR-013-auditoria-pre-publica.md), its table); the review after
`v0.1.0-alpha` that led to ADR-014 and ADR-015; the three audits of 0.2-draft (ADR-016,
ADR-017, ADR-018); and the nine reviews of the code with a report in `docs/revision-externa-*` (the incomplete one of 2026-12-07 is not counted).

The operations rehearsal and the
integration example are in the [status](#status) above and in the CHANGELOG.

**No professional security audit has been performed.** The reviews above — internal and
external alike — were adversarial reviews by AI models, thorough and with executed
exploits, but they are not a substitute for a professional audit, and this software has
not been used in production by anyone. Treat it accordingly.

To report a vulnerability privately, see [`SECURITY.md`](SECURITY.md).

## Design

The protocol and every design decision, with sources:

- [`docs/PROTOCOL.md`](docs/PROTOCOL.md) — normative specification
- [`docs/adr/`](docs/adr/) — architecture decision records, including the amendments where a measurement contradicted an earlier assumption
- [`docs/TUTORIAL-es.md`](docs/TUTORIAL-es.md) — integration guide (Spanish)
- [`docs/OPERACION.md`](docs/OPERACION.md) — operating it without calling anyone: the witness (systemd, TLS, backup, loss), the policy and counterparties still on the 0.4 SDK, the passphrase, the erasure key —its rotation, and when to regularize—, hosting requirements and the freshness alarm, every instruction checked (Spanish)
- [`examples/erp-node`](examples/erp-node) — the integration example, with its own CI job so it cannot rot ([ADR-026](docs/adr/ADR-026-ejemplo-de-integracion.md))
- [`docs/RELEASING.md`](docs/RELEASING.md) — how releases are built, signed and verified
- [`docs/CONCEPTO-v1.2-es.md`](docs/CONCEPTO-v1.2-es.md) — concept document (Spanish)

Foundations: [C2SP](https://c2sp.org) (tlog-checkpoint, tlog-cosignature, tlog-witness, tlog-proof), RFC 6962/9162, RFC 8785, RFC 9381, Ed25519 (everywhere) + ML-DSA-44 (FIPS 204, one extra log signature, verified by the Go verifier when the policy pins `logMLDSAKey`, since 0.5.0-alpha), XChaCha20-Poly1305, Argon2id, SLIP-0039.

## Language

Core, protocol and technical documentation in **English**. Profiles, guides, receipts and user-facing output in **Spanish**, Ecuador first. That split is deliberate: the people who read a receipt are not the people who read a spec.

## Contributing

See [`CONTRIBUTING.md`](CONTRIBUTING.md). Short version: issues are more useful than pull requests right now, `go test ./... -race` must stay green, and shared test vectors are ground truth — if a vector fails, the code is wrong, not the vector.

## License

Copyright (C) 2026 Sergio Iván Ullaguari Alvarado — see [`AUTHORS`](AUTHORS).

AGPL-3.0-or-later for the core (see [`LICENSE`](LICENSE)). As the sole copyright holder, the author can also grant licenses outside the AGPL (dual licensing); there is no standard commercial license text yet. To ask, write to the copyright holder at the address in [`AUTHORS`](AUTHORS).
