# Implementation checklist

## First session — everyone
- [x] Set the same `GROUP` value in `treasury/config.py`.
- [x] Create and activate a virtual environment; install requirements.
- [x] Run the baseline server and member in two terminals.
- [x] Confirm `runtime/logs/server.log` and `runtime/logs/M1.log` are created.
- [x] Initialize a private GitHub repository and ensure every student commits their own work.

## Milestone 1 — secure channel and login
- [x] Founder and program P-256 key generation and private-key storage.
- [x] Founder-signed certificates; verify signature, group, expected name and expiry.
- [x] Signed ephemeral ECDH handshake; reject invalid/missing signatures.
- [x] HKDF-SHA256 directional keys and AES-256-GCM framing with monotonic counters.
- [x] Login-secret registration and interactive proof-of-knowledge login.
- [x] Signed requests with strictly increasing sequence numbers.
- [x] Mandatory A1: implement `--weak unsigned-handshake`; demonstrate the MITM proxy and secure rejection.
- [x] Optional: choose from A2, A3, A4. Non-interactive login is only needed for A4. (A4 implemented.)

## Milestone 2 — treasury key
- [x] General Shamir sharing for configurable `t` and `n`.
- [x] Signed public commitments and member-side share verification.
- [x] Encrypted vault file and erasure of founder's temporary secret values.
- [x] Decryption shares with equality-of-discrete-logs proofs.
- [x] Lagrange combination using any valid threshold-sized subset.
- [x] Mandatory A5: implement `--weak no-proof`; show invalid share damage and proof-based rejection.
- [x] Optional bonus A6: implement `--weak no-share-check`.

## Milestone 3 — private spending vote
- [x] Signed spending request and unique vote number.
- [x] Encrypted yes/no ballot and ballot signature.
- [x] Aggregate ciphertext without exposing individual votes.
- [x] Threshold decryption of the aggregate and recovery of total yes votes.
- [x] Optional bonus A7: implement `--weak unsigned-ballots`. (Also bonus `no-range-proof`.)

## Evaluation and submission
- [x] Write test cases for normal behavior, invalid inputs and replay attempts. (73 tests, all pass.)
- [ ] For every test, record expected result, actual result, and a short explanation.
- [x] Capture the Milestone 1 Wireshark traces listed in the handout.
- [x] Keep the logs from each matching run with its capture. (Each capture in `captures/<name>/` with its `.pcapng` and the run's logs.)
- [x] README contains exact run commands.
- [ ] Design sheet is no more than four pages. (Prose trimmed and LaTeX removed; confirm the final PDF export is <= 4 pages.)
- [x] Screen-record each required attack; keep each recording at or below three minutes.
