# R1 Mac initial independent review

Claude, 2026-10-22T11:57:38Z, read only, one pass. Candidate 1 tree `e2ea64f9704d9efb1435470af0bfd5848b5ddc0430c9a649e0b07f737db43aca`; all 17 hashes unchanged at start/end. Live MCS HEAD remained e8851aad.

No major secret-storage/TLS/HMAC/DTO flaw found. M1: temporary 401 must not force new device registration. L1: git observation must disable optional index locks and fsmonitor. L2: expired prepared candidate needs a fresh key and rotation ID while preserving the active credential. L3: busy lock after job retirement must explicitly explain the required retry. All addressed in candidate 2 with three focused regression cases.

Reviewer did not rerun tests or inspect each assertion. Endpoint provisioning, live launchd/Keychain/TLS/Mac, actual Hermes label and existing service-file permissions remain real-environment gates. No live checkout changes.
