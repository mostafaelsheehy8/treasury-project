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
- **Known limit (M3):** the server cannot see that an encrypted ballot is really
  `0/1`, so a dishonest member could encode a larger `v`. The signature stops
  *ballot stuffing* (A7); a range (OR) proof that `v ∈ {0,1}` would close the
  remaining gap and is a natural next bonus.
