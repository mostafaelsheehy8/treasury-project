# Attack recordings

Screen recordings of each required attack (weak vs. secure), each under three minutes.
Produced with the narrated demo scripts in `../demos/`.

| File | Attack | What it shows |
|------|--------|---------------|
| `attack_A1_mitm.mp4` | A1 — unsigned-handshake MITM | WEAK: Mallory (proxy on port 6000) reads M1's whole login and tampers the amount, but the signed request is rejected. SECURE: the server signs the handshake, so M1 rejects the proxy ("server signature INVALID"). |
| `attack_A4_replay.mp4` | A4 — replayed login | WEAK: a captured login frame is replayed and accepted. SECURE: the replayed frame is caught by the nonce counter and the connection is closed. |
| `attack_A5_cheating_member.mp4` | A5 — cheating member (no proof) | WEAK: a member submits a wrong decryption share with no proof and it is accepted. SECURE: the Chaum–Pedersen proof fails, so the share is rejected. |

To reproduce:

```powershell
powershell -ExecutionPolicy Bypass -File demos\rec_a1.ps1
powershell -ExecutionPolicy Bypass -File demos\rec_a4.ps1
powershell -ExecutionPolicy Bypass -File demos\rec_a5.ps1
```
