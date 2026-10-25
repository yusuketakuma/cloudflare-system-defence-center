# R0 dispatch and reconciliation design

This is a new implementation baseline. It does not reproduce a missing predecessor.

All additions use a primary SQLite/D1 transaction: after external preflight reads and asynchronous comment hashing, compare-and-swap a planned lease using the current durable policy epoch, source permission, account/list scope, deadline, and reserved/unknown capacity. Insert an ADD intent and audit in the same transaction. That commit is the authorization linearization point. A synchronous deadline check immediately precedes invoking the provider mutation.

Only the transaction winner may send. A persisted dispatch intent survives response loss and database failure; dispatching/unknown records are reconciliation-only, never automatically POSTed again. API acceptance is submitted, not confirmed. Cancellation committed after admission marks the in-flight lease for reconciliation and removal, preserving its intent.

Removal runs before telemetry in a separate failure boundary. ADD and DELETE have separate durable receipts. Removal requires matching account/list, normalized IP, and exact owner comment. An incomplete enumeration cannot prove absence. Final absence requires both an ADD terminal barrier and an authoritative complete observation after that barrier. An owned item observation or DELETE success is not an ADD terminal proof. Unknown ADDs remain tracked and consume capacity. Uncertain DELETEs cannot be resubmitted under a new attempt ID merely because the same item remains visible.

Cancellation has a monotonic independent `remove_requested` field; delayed replies cannot erase it. Automatic mutations require a provider model with exclusive writer scope, authoritative absence, and stable item IDs. The live Cloudflare adapter deliberately does not claim those guarantees and cannot be enabled by MODE or WRITES_ACCEPTED. R0 therefore remains synthetic/observe-only; real write capability is a later R7 acceptance decision. Full enumeration avoids Cloudflare's textual-prefix IP search omissions, but pagination completion alone does not establish snapshot consistency.

Initial scope: a single configured account/list and source scopes. No live enforcement is accepted or enabled. Mocked tests must cover cancellation on both sides of admission, concurrent dispatch, audit failure rollback, post-accept database failure, late ADD, ownership drift, IPv6 equivalence, and incomplete pagination. External provider idempotency is not assumed, and exactly-once side effects are not claimed.
