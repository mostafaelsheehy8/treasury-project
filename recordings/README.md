# Attack recordings

Screen recordings of each required attack (weak vs. secure), each under three minutes.
Produced with the narrated demo scripts in `../demos/`.

| File | Attack | What it shows |
|------|--------|---------------|
| `attack_A1_mitm.mp4` | A1 — unsigned-handshake MITM | WEAK: Mallory (proxy on port 6000) reads M1's whole login and tampers the amount, but the signed request is rejected. SECURE: the server signs the handshake, so M1 rejects the proxy ("server signature INVALID"). |
| `attack_A4_replay.mp4` | A4 — replayed login | WEAK: a captured login frame is replayed and accepted. SECURE: the replayed frame is caught by the nonce counter and the connection is closed. |
| `vote_M3_and_attack_A7.mp4` | M3 vote + A7 — unsigned ballots (+ bonus range proof) | VOTE: five signed, encrypted ballots (each with an OR proof that v is 0/1), aggregated, then 3 members decrypt only the total (YES=3 NO=2). A7 WEAK: M1 stuffs a ballot as M2 and it counts. A7 SECURE: rejected, the ballot must carry M2's signature. BONUS: with `no-range-proof` a member encrypting v=3 outvotes everyone; secure, the OR proof fails and the ballot is refused. |
| `attack_A5_cheating_member.mp4` | A5 — cheating member (no proof) | WEAK: a member submits a wrong decryption share with no proof and it is accepted. SECURE: the Chaum–Pedersen proof fails, so the share is rejected. |

To reproduce:

```powershell
powershell -ExecutionPolicy Bypass -File demos\rec_a1.ps1
powershell -ExecutionPolicy Bypass -File demos\rec_a4.ps1
powershell -ExecutionPolicy Bypass -File demos\rec_a5.ps1
powershell -ExecutionPolicy Bypass -File demos\rec_vote_a7.ps1
```

`vote_M3_and_attack_A7.mp4` was recorded from the Linux twin `demos/rec_vote_a7.sh`
(same steps), after a fresh start (`keys` for all six programs + `founder`).
