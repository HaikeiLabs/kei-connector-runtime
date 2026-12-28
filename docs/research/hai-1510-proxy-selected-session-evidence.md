# HAI-1510: proxy-selected sender-session evidence (design input)

**Status: design input only; not an approved wire contract or implementation authorization.** This note records the minimum evidence the trusted runtime would need to select and preserve for a sender-session request, the owner-selected ordering/freshness decision, and decisions that remain for HAI-1511/owners. It does not propose a route, wire encoding, issuer implementation, or authorization rule.

## Source and limits

Merged design discussion: [PR #1479](https://github.com/HaikeiLabs/kei-connector-runtime/pull/1479). This worktree starts at local commit `120cff3557419c5207c635a7c99bb64d6323c82e`, tree `83bbab6cf520b57b308c159d5c0487c4f6b7d342`. Coordinator verification reports remote `main` at `c1d726af` with that same tree. These are distinct commit IDs and histories; this worktree does **not** claim `120cff3` is a descendant of or identical in history to `c1d726af`.

At this tree, `pkg/pdp/session.go` has a private `selectSnapshot` that copies selected fields while holding lifecycle and entry locks. It excludes `Token` and `Enrollment`, and the selection is active-lifecycle-only. It can return `StatusUnlinked` or other non-revoked status. Its result does not prove human eligibility, sender provenance, or authorization. The current `Subject`/`idSession` have no trusted root/delegated provenance, parent, or authority deadline. `Create`/`CreatePinned` accept ordinary `Subject` values and do not distinguish trusted session origins. Service principals are represented by `SubjectKind == "service_principal"`; this is not a human identity and must never be relabeled as one.

The root/delegated provenance, workspace-bound human evidence, issuer-owned parent/deadline, and same-generation binding below are **requirements for a future trusted flow**, not capabilities established by runtime #509 or by its returned snapshot. In particular, #509 does not establish consistency between a session-pinned `AgentID` and the authenticated installation's assignment; that is a required future cross-boundary check, not a fact conveyed by the snapshot.

## Logical evidence to preserve (not field names or wire format)

A future proxy-selected immutable value would need to bind, as one selection from one session generation:

- **Exact human principal:** the human identity and workspace proven by issuer-verifiable subject-token claims, not a source label, external sender ID, email alone, or caller-provided user ID. A service principal is a distinct principal kind and is ineligible for a human sender proof.
- **Session-pinned sender agent:** the non-empty agent ID already selected, validated, and stored for that session, plus consistency with the authenticated runtime installation's assignment. Do not fall back to the installation default when the named session is missing or its stored agent is empty. (This is distinct from the runtime session's `pinned` lifecycle flag, which controls idle expiry.)
- **Authenticated sender installation:** derived from the runtime credential/authenticated runtime identity at the trusted boundary. It is not accepted from request data. This is an installation-bound proxy assertion, not independent Pod/process attestation.
- **Explicit provenance kind:** exactly root or delegated. Unknown/missing provenance is not root and cannot be upgraded based on absent parent fields, current linkage, or old sessions.
- **Issuer-owned ancestry and bound:** root has no parent and no inherited delegated deadline; delegated carries the exact issuer-recognized parent reference and inherited authority deadline associated with the verified receiver activation. The issuer, not the proxy request, remains authoritative for parent status and deadline. Runtime cannot invent, replace, or extend either.
- **Selection context:** enough internal/session-generation context to ensure the selected subject, agent, and provenance came from the same active session record. This is an internal consistency requirement, not a requirement for a portable session ID, epoch, new proof, or any particular selected wire mechanism. The local session ID may be a correlation reference, but is not portable proof and does not identify a session to the issuer.

These are semantic requirements only. Whether/how the session record stores provenance, which issuer evidence is retained locally, snapshot serialization, and any request identifier/digest remain unapproved.

## Safe boundary and ordering

The only safe role for the existing selector is to return a detached lifecycle snapshot from an active record. It is not an eligibility filter, a credential verifier, or a policy decision. The current implementation's lifecycle locks order snapshot selection against session end/replacement/expiry, and its entry lock orders against in-place revocation; a successful selection means only that selection won at its local linearization point. It does not guarantee the session remains live at a later issuer commit.

**Owner decision — snapshot wins:** if active-session selection linearizes first, its immutable evidence may proceed even if the local session ends before issuer commit; if session end/invalidation wins first, selection yields no evidence. This is a bounded snapshot assertion, not a claim that the issuer observes local session liveness at commit.

**Provisional owner-selected bound:** allow 60 seconds from active proxy selection to the final protected issuance write, evaluated after the relevant issuer locks are acquired. The issuance transaction/commit may finish after that write and after the 60-second interval. A failed or unknown final write/commit is not success and must not be reported as an issued delegation. This records the decision and its boundary; it does not define a clock source, timestamp representation, skew allowance, equality/rounding rule, retry/recovery semantics, or implementation.

## Required rejection invariants

- No caller-selectable human, agent, installation, provenance kind, parent, or deadline may override proxy-selected/issuer-owned values.
- Missing or mismatched human/install/workspace/agent binding, unknown provenance, wrong principal kind, wrong or substituted parent, or a deadline that is absent/inconsistent/extended must fail closed.
- A delegated failure must not retry as root; a missing parent must not be interpreted as root.
- An active or linked session alone is insufficient. Installation binding alone is insufficient. A valid subject token alone is insufficient. Trace IDs, audit lineage, and local session IDs are not ancestry proof.
- This trusted-proxy model makes no independent process-attestation claim. Per-Pod delivery and workload-to-installation evidence remain a separate boundary.
- Existing connector credential-release and PDP behavior must remain unchanged until the approved protocol and security review authorize a separate implementation.

## Protocol decisions still open

1. Which trusted session-creation paths can establish root provenance, and which authenticated receiver-verification/activation path can establish delegated provenance? What happens to existing `Unknown` sessions?
2. What exact issuer-verifiable human/workspace evidence is carried or referenced, and how does issuer verification bind it to the authenticated installation and selected agent without confusing service principals with humans?
3. Which issuer-owned parent identifier and authority-deadline semantics are returned to the runtime on successful delegated activation? How are parent revocation and descendants handled?
4. How is the provisional 60-second selection-to-final-write interval represented and checked: trusted clock/source, skew, timestamp authenticity, and exact boundary/equality behavior? What request/snapshot binding, retry, replay/idempotency, and uncertain-commit recovery semantics are accepted?
5. How is the owner-selected snapshot-wins ordering implemented across runtime session end/expiry/revocation and issuer locks/write? What does explicit cancellation do before/after the protected write, and which issuer checks remain authoritative at that write? The decision is snapshot-wins; its implementation is not yet specified.
6. Which acceptance tests and independent security review establish no substitution, root downgrade, cross-installation reuse, stale evidence, or service-principal confusion?

Until these decisions are resolved and reviewed, `selectSnapshot` must remain unwired for delegation, and its output must not authorize anything.
