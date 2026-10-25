# R1 Fleet protocol — local implementation candidate

R1 is self tenant / self installation / one active device. Ingest and console are separate Workers with a dedicated primary D1 binding. Only ingest holds the KEK. There are no command, update, WAF, arbitrary upload or download APIs.

## Transaction boundary

After bounded strict JSON parsing and Web Crypto verification, every mutation uses one primary D1 batch. A request-commit row is inserted by a conditional SELECT over current device, credential and policy epoch (or current Access issuer/sub membership). Every subsequent write, nonce, receipt and audit is conditional on this row. An absent row is never an ACK. Revocation committed first therefore prevents ingress; ingress committed first may remain as history. Request IDs are generated server-side and cannot authorize another request. Conditional business predicates include token ownership, expiry, enrollment confirmations, sequence and rotation state. Failed audit or nonce inserts roll back the whole batch.

## Enrollment and rotation

A 32-byte registration token is stored only as SHA-256, expires after 15 minutes, and is consumed by a claim. A repeated claim must match claim ID and the full key fingerprint; the displayed fingerprint is only the first 16 hex. A pending credential expires in 24 hours. Console approval precedes a separately signed device confirmation. Encryption uses AES-256-GCM and 96-bit random IV, with tenant/device/key/environment AAD. Console has no decryption path.

Rotation prepare is authorized by the active key. Only the prepared new key can commit. Commit atomically makes the new key active and the old key retiring for at most 24 hours. Retiring keys can submit heartbeats and query rotation status, but cannot prepare, commit or change registration. A repeated rotation cannot extend the old key deadline. A suspended or revoked device cannot resume.

## Observations and limits

The permanent highest sequence survives 24-hour receipt expiry. Duplicates do not refresh observation time. Contact time is server time; observations over five minutes future, over 24 hours old, clock-untrusted or older than the current snapshot cannot replace it. Only the fixed non-PHI DTO is accepted.

Console validates RS256 Access JWT signature, issuer, audience, expiry and not-before, then current primary membership. CSRF tokens bind issuer/sub and expire; POST additionally requires exact Origin. Unknown hosts, query strings and previews are rejected. All responses are no-store. Real D1, Access, Mac, operational quotas and live deployment acceptance remain separate gates.

## Admission limits

R1 has exactly one tenant, so the global and tenant Fleet counters are the same resource. A primary `request_limits` row is required; absence fails closed. Successful claim and authenticated receive/status/rotation admissions increment day/month counters atomically with their request commit. Each device has a day counter. Synthetic defaults are 1,000 Fleet/day, 1,000 device/day and 10,000 Fleet/month; production values require an approved cost estimate. Suspension and revocation bypass these optional-work limits. These counters do not cap unauthenticated request charges or provider spending; exact-route edge rate limits, account cost alerts and approved monthly ceilings remain deployment prerequisites.

## Review clarifications

Both Workers must bind the same physical primary D1 database ID. The guard evaluates expiry and signature freshness using database `unixepoch()`, and saves that time once in request_commits.created_at. `$TIME` write tokens read this accepted timestamp; client/Worker timestamps cannot extend an expired token or key during DB wait. Required business conditions are in the initial guard; subsequent writes execute in the same serial transaction. Guard IDs are freshly generated per execution, never a client retry ID.

Exact duplicate heartbeat does not refresh contact, observation, watermark or receipt expiry. Retiring keys can acknowledge the current stored exact heartbeat and query rotation only; new observations require the active key. This preserves the specified permanent device sequence without old-key watermark poisoning. Key fingerprints cannot be reused across any past generation. Immutable snapshot comparisons use current DB values.

GET never changes business state. Authorized console reads append only a fixed CONSOLE_VIEWED audit receipt, including device lists; this is the normal safe-method access-logging side effect, with no registration/key/permission transition. The enrollment UI escapes generated values too. Registration status is bound to the original enrollment key; rotation status is separate. See the Fleet contract for clock-status diagnosis from authenticated server time and the internal claimed/admin_approved pending substates.
