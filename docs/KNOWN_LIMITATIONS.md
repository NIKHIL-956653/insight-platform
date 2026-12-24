# Known limitations

Recorded honestly, as they stand. Nothing here is hidden from Pro Tech.

---

## 1. R1 gate criterion 3 is not certified

**Status:** deferred, tracked, not dropped.

The citation-grounding gate requires at least 95% of factual and financial claims to resolve
to the correct source document and page, with zero fabricated citations.

The evaluator is **built and running**. The pipeline that produces the citations is built. The
score is produced on every run. What is deferred is *certification against a frontier model*.

Local 7B-class models fabricate citations. That is their characteristic failure mode, and it
is exactly what this gate measures. A local score is therefore real information about the
retrieval pipeline but is **not** a pass on this criterion, and will not be reported as one.

**To certify:** change the generation model in the LiteLLM gateway configuration and re-run
the Grounding Evaluator. Roughly $150. No code changes, no rebuild.

**Current local score:** not yet measured — INS-31 has not been built.

| Gate criterion | Passes on free stack? |
|---|---|
| 1 — hard tenant isolation | Yes |
| 2 — audit chain integrity | Yes |
| 3 — citation grounding | Built and scored; certification deferred |
| 4 — zero-loss reconnection | Yes |

---

## 2. Row-level security covers four tables, not all tables

As of INS-11, `workspaces`, `memberships`, `users`, `refresh_tokens`, `audit_events` and
`audit_keys` have policies. Tables added later (documents, chunks, briefs, meetings) must add
theirs in the migration that creates them via `insight.db.rls.enable_tenant_rls`.
Until INS-18 adds the "every workspace_id column has RLS" assertion to CI,
this is enforced by review, not automation.

---

## 2a. The audit chain is tamper-evident, not tamper-proof

The hash chain (INS-11/12) makes any edit, deletion or reordering of a historical audit row
detectable by `verify_chain()`. It does not make such edits impossible: the database owner
role can still perform them. What it guarantees is that they cannot be performed *silently*.

Two consequences:

- The owner role's credentials are the trust boundary. They belong to migrations and
  operators, never to the running application, which uses the app role (read-only on audit
  tables) and the audit role (append-only).
- Deleting the newest rows leaves a shorter chain that still verifies. Catching that needs
  the head hash recorded somewhere the owner role cannot reach - see the backlog note.

Crypto-shredding (INS-13) is irreversible by design. Once a subject's key is deleted the
sealed fields are unrecoverable by anyone, including with the master key. The master key
itself must be in a secret store in production: losing it loses every sealed field at once.

---

## 2b. Authorization is enforced in SpiceDB; Postgres still carries a role column

INS-10 makes SpiceDB the decision point for "may this user do X": the `/v1/audit/verify`
guard asks `workspace#manage`, not `memberships.role`. The role column stays because it is
how memberships are *stored* and synced into SpiceDB. Two places that look like the same
fact is a known trade-off, bounded by `sync_membership()` being the only writer of workspace
relations.

A guarded route answers **503** when SpiceDB cannot be reached. That is deliberate: an
authorizer that is down must never be mistaken for one that said yes.

The default model is restrictive on purpose: workspace membership alone shows no document
and no meeting. Admins and owners see everything in their workspace; everyone else sees
what was shared with them. If the client wants "all members see all board packs", that is
one line in `schema.zed` (`permission view = viewer + editor + workspace->view`), one line in
`backend.py`, and three expected values in `tests/authz_cases.py`.

---

## 3. Embedding model choice is not a configuration swap

This is the one architectural decision on the project that cannot be reversed cheaply.

Development uses Ollama `nomic-embed-text` at 768 dimensions. If production uses a different
embedding model, the vector space and dimensionality differ and **the entire corpus must be
re-indexed**. Swapping the generation model is a config line; swapping the embedding model is
a re-index.

**Mitigation in place:** the embedding model name and dimension are stored alongside every
vector, so a mismatch is detected rather than silently returning meaningless results.

**Open question for Pro Tech:** which embedding model does production use? This should be
answered before indexing at scale.

---

## 4. Local generation quality is below production

Prompts tuned against a local model may not transfer cleanly to the production model. Brief
quality, adversarial simulator personas and judge-then-generate behaviour will all need
re-tuning once production inference is available.

This is a known cost of developing without production model access, not a defect.

---

## 5. Three items depend on Pro Tech's infrastructure

These were never within Thretrix's gift at any budget. They are blocked on client
provisioning, not on money or effort:

| Item | Needs |
|---|---|
| In-tenancy inference and storage | Pro Tech's Azure or AWS tenancy, their ZDR agreements |
| Production SSO | Pro Tech's real Entra or Okta tenant. Keycloak proves the integration; their tenant completes it |
| R3 managed speech vendor | Pro Tech's contract with Deepgram or Azure AI Speech, per locked decision 6 |

---

## 6. Compliance obligations are unanswered

Whether Pro Tech requires SOC 2 or ISO 27001 alignment has been asked across four messages
and not answered. This affects R1 design decisions, not only the R4 handover — control
evidence is far cheaper to produce as you build than to retrofit.

Currently proceeding without a compliance framework assumption.
