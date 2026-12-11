# Viva notes (not part of the 4-page design sheet)

- **Forward secrecy:** session keys come from the per-connection ephemerals
  `x,y` (erased at close), not the long-term keys. A stolen long-term key later
  cannot decrypt past sessions.
- **Login leaks nothing about `x_M`:** anyone can build a valid transcript
  `(R,e,z)` by choosing `z,e` and setting `R=g^z·X_M^{-e}`, so `(R,e,z)` carries
  no information about `x_M`.
- **Vote privacy (M3):** ballots are only ever combined as a product, and the
  threshold decryption reveals `g^{Σv}` — the total — not any single `c2`. No
  coalition below `t` can decrypt, and `t` members learn only the total, so an
  individual vote is never exposed.
- **Range proof (M3 bonus, done):** each ballot carries an OR proof that
  `v ∈ {0,1}`. The voter picks the fake branch's answer `(e_j, z_j)` first and
  solves for its commitments, so that branch checks by construction. But `e` comes
  from the hash and fixes `e_0 + e_1`, so only one branch can be faked: the other
  must be real. Name and number are inside `e`, so a proof can't be copied to
  another member's ballot. Demo: `--weak no-range-proof` + `--bad-vote 3`.
- **Members only decrypt the aggregate:** before sending `D_i`, a member
  recomputes the product of the ballots from `tally-info` and refuses if `C1`
  doesn't match (or there is < 2 ballots), so a dishonest server can't get a
  single ballot decrypted.
- **Remaining limit (M3):** if `t` members collude, they could decrypt any single
  ballot.
