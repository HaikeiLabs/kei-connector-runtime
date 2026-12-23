### Changed: a refusal because the session is gone has its own span ID

When a call names a session that is gone (`session_not_found` or
`session_revalidation_required`), kei-proxy records the refusal under a new
span ID. The caller's `span_id` stays with the decision on the call itself,
also when the caller opens a new session and sends the call again. Such a call
shows as two records, the refusal and the decision, so counts of denied calls
include the refusal.
