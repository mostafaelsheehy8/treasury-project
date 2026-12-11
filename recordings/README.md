# Attack recordings

Screen recordings of each required attack (weak vs. secure), each under three minutes.
Produced with the narrated demo scripts in `../demos/`.

| File | Attack | What it shows |
|------|--------|---------------|
| `attack_A1_mitm.mp4` | A1 — unsigned-handshake MITM | WEAK: Mallory (proxy on port 6000) reads M1's whole login and tampers the amount, but the signed request is rejected. SECURE: the server signs the handshake, so M1 rejects the proxy ("server signature INVALID"). |
| `attack_A4_replay.mp4` | A4 — replayed login | WEAK: a captured login frame is replayed and accepted. SECURE: the replayed frame is caught by the nonce counter and the connection is closed. |
| `vote_M3_and_attack_A7.mp4` | M3 vote + A7 — changed ballot (+ bonus range proof) | VOTE: M1's signed spend request opens vote #k, five signed encrypted ballots, 3 members decrypt only the total (YES=3 NO=2, passes). A7 in the four steps: (1) goal + weakness; (2) weak run, Mallory's A1 proxy turns M2's `c2` into `c2·g`; (3) real 2 yes but `YES=3 -> PASSED`; (4) signed ballots: `ballot signature INVALID`, rejected (+ the code line), and fully secure M2 rejects her handshake. BONUS: `no-range-proof` lets v=3 outvote everyone; secure, `range proof FAILED`. |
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
