# R1 Mac delta and focused recovery review

Claude, 2026-10-22T12:02:30Z: candidate 2 tree 4efec573ec8abe5610493ce9555a5533c84171210361c747e456c823f8d4d28a, all 17 hashes unchanged. M1/L1-L3 resolved. A remaining local guard prevented interrupted rotation while tick was disabled; reviewer proposed allowing rotation for active registration, relying on current server authorization.

Claude, 2026-10-22T12:07:27Z: candidate 4 tree 602f325a2ea2637dd2c3350bbf53cdd89fc4ace6e613f3fef11a38e9db1d5389, all 17 hashes unchanged. Confirmed old-key 401/403 fallback to saved candidate key for the same rotation; server suspension/revocation still denies both, commit uses the new key, and enabled remains false until explicit resume. No new blocking security issue found.

Final low finding: explicit offline disconnect must not be reversed via pending rotation. Parent applied the exact proposed disconnected marker and denies rotation/resume/tick when set. One synthetic regression proves no network call and no re-enable after disconnect. This narrow final guard was not sent for another review cycle. Candidate 5 and the final 77-pass suite contain this fix; do not attribute candidate-5 hash verification to Claude.

Real launchd/TLS/Access/D1/Mac/FileVault/load/cleanup and full MCS/Hermes SDK suites remain unverified. Live checkout was not changed.
