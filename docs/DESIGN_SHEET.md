# Treasury Project — Design Sheet (Milestones 1–3)

**GROUP** = `16001538-16002370-16003976-16004861`

| Member | Student ID |
|---|---|
| Ahmed Ouf | 16001538 |
| Ali Sherif | 16002370 |
| Mostafa Elsheehy | 16003976 |
| Obay Habash | 16004861 |

## Every value in the system (Milestone 1)

| Value | Who chooses it | Who knows it | When created | Public / secret |
|---|---|---|---|---|
| GROUP | the group | everyone | project start | public |
| founder key pair | founder | founder (private part) | fresh start | private key secret, public key (`founder.pub`) public |
| `founder.pub` | founder | every program | fresh start | public |
| each program's P-256 key pair | that program | only that program | fresh start | private secret, public in its certificate |
| certificate (group, name, public_key, expires, sig) | founder signs | everyone | fresh start | public |
| ephemeral `x`, `X=xP` (member) | member, per connection | member (x), both sides (X) | each connection | x secret, X public; x erased at close |
| ephemeral `y`, `Y=yP` (server) | server, per connection | server (y), both sides (Y) | each connection | y secret, Y public; y erased at close |
| ECDH shared secret | — (derived) | the two endpoints | each connection | secret |
| directional AES keys (HKDF, 2×32 B) | — (derived) | the two endpoints | each connection | secret |
| nonce counters (per direction) | — | the two endpoints | each connection | public (sent in each frame) |
| login secret `x_M ∈ Z_q` | member | only the member | first registration | secret (`login_secret.secret`) |
| `X_M = g^{x_M} mod p` | — (derived) | member + server | first registration | public (server stores first `X_M`) |
| login nonce `k`, `R=g^k` | member, per login | member (k) | each login | k secret & erased; R public |
| challenge `e` | server (interactive) or H(...) (non-interactive) | both | each login | public |
| response `z=k+e·x_M mod q` | member | both | each login | public |
| non-interactive nonce `N` (128-bit) | server | both | each NI login | public, accepted once |
| request seq (per member) | member (increasing) | member + server | each request | public |
| request signature (ECDSA) | member | everyone | each request | public |
| ledger | server appends | server | as requests arrive | stored by server |

## Every value in the system (Milestone 2)

| Value | Who chooses it | Who knows it | When created | Public / secret |
|---|---|---|---|---|
| vault secret `s ∈ Z_q` | founder | nobody after setup | treasury setup | secret, then **erased** |
| polynomial `f`, `deg = t-1`, `f(0)=s` | founder | nobody after setup | treasury setup | secret, then erased |
| share `s_i = f(i) mod q` | — (derived) | only member `M_i` | treasury setup | secret (`share.secret`) |
| commitments `C_j = g^{a_j} mod p` | — (derived) | everyone | treasury setup | public, founder-signed (`commitments.json`) |
| verification key `h_i = prod C_j^{i^j}` | — (derived) | everyone | on demand | public (`g^{s_i}`) |
| vault value `m = g^u` | founder | nobody after setup | treasury setup | secret, then erased |
| vault public key `h = g^s = C_0` | — (derived) | everyone | treasury setup | public |
| ElGamal `c1 = g^r`, `c2 = m·h^r` | founder (`r`) | everyone (c1,c2); `r` erased | treasury setup | c1,c2 public (`vault.json`); `r` secret then erased |
| encrypted vault file | founder | everyone (ciphertext) | treasury setup | AES-256-GCM under key from `m` (`vault.enc`) |
| decryption share `d_i = c1^{s_i}` | member `M_i` | everyone | each opening | public |
| share proof `(T1=g^w, T2=c1^w, z=w+e·s_i)` | member `M_i` | everyone | each opening | public; `w` secret & erased |
| recovered `m`, opened file | — (derived by server) | server (at threshold) | each opening | written to `vault_opened.txt` |

## Every value in the system (Milestone 3)

| Value | Who chooses it | Who knows it | When created | Public / secret |
|---|---|---|---|---|
| vote `v ∈ {0,1}` | each member | only that member | each vote | secret (never revealed) |
| ballot randomness `r` | member | that member | each ballot | secret, then erased |
| ballot `c1 = g^r`, `c2 = g^v·h^r` | — (derived) | everyone | each ballot | public (encrypted under `h`) |
| ballot signature | member | everyone | each ballot | public (binds ballot to its member) |
| aggregate `C1 = prod c1`, `C2 = prod c2` | — (server) | everyone | at tally | public, = ElGamal of `g^{Σv}` |
| tally decryption share `D_i = C1^{s_i}` + proof | member `M_i` | everyone | at tally | public |
| total `Σv` (yes count) | — (derived) | everyone | at tally | public (only the total, not who) |

## Group and hash (from the Overview)

- `p` = RFC 3526 group 14 (2048-bit), `q = (p-1)/2` (prime), `g = 4` (order q).
- Accept element `u` only if `1 < u < p` and `u^q mod p = 1`.
- `H(label, *values) = SHA256(["ICS505", GROUP, label, *hex(values)]) mod q`.
- Signed/hashed bytes = `json.dumps(v, sort_keys=True, separators=(",",":"))`.

## Message flow — Milestone 1

**Certificates (fresh start):** each program generates its key → founder signs
`{group, name, public_key, expires}` → each gets `certificate.json` + `founder.pub`.

**Handshake (per connection):**
1. member → server: `{cert_M, X}`
2. server → member: `{cert_S, Y, sig_S(["hs-server", GROUP, name, X, Y])}`
3. member → server: `{sig_M(["hs-member", GROUP, name, X, Y])}`

Each side checks the other's certificate + signature, else closes.
Keys: `HKDF-SHA256(ECDH, info="ICS505|GROUP|channel|" + SHA256(canonical(["hs",GROUP,name,X,Y])))`
→ 64 B = member→server ‖ server→member. Frames: `12-B counter nonce ‖ AES-256-GCM`.

**Registration:** member → server `{X_M}` once; server keeps the first per name.

**Interactive login:** member `R=g^k` → server random 128-bit `e` → member
`z=k+e·x_M` → server accepts if `g^z = R·X_M^e mod p`.

**Non-interactive login:** server fresh `N` → member `R=g^k`,
`e=H("login",name,X_M,R,N)`, `z=k+e·x_M`, sends `(R,z)` → server recomputes `e`,
checks the equation, accepts each `N` once.

**Signed request:** member → server `{op, seq, body, sig_M(["request",GROUP,name,seq,op,body])}`
→ accepted iff signature verifies and `seq >` the member's last seq; appended to the ledger.

## Message flow — Milestone 2

**Treasury setup (founder, once):** pick `s`, build `f` with `f(0)=s`, give each
`M_i` its `s_i=f(i)`, publish signed `C_j=g^{a_j}`, build the vault
`c1=g^r, c2=m·h^r` (`h=g^s`, `m=g^u`), encrypt the file under a key from `m`, then
erase `s, f, u, r`.

**Share check (any member):** fetch signed `commitments.json`, verify the
founder's signature, then check its own share: `g^{s_i} = prod C_j^{i^j} mod p`.

**Why this works (Shamir + Feldman):** The secret `s` is the value at `x = 0` of a
random polynomial `f` of degree `t-1`, and each member `M_i` gets one point on it,
`s_i = f(i)`. With `t = 3`, three points determine the curve and so `s`, while two
points fit a curve for any `s`, so two shares alone reveal nothing. The founder
also publishes signed commitments `C_j = g^{a_j}`. They hide the coefficients
because discrete log is hard, but they let `M_i` compute
`h_i = C_0·C_1^i·C_2^{i^2} = g^{f(i)}` and check that `g^{s_i} = h_i`. If the check
fails, the share is wrong, so `M_i` complains and refuses to take part.

**Open the vault (any `t` members):**
1. one member sends a signed `open` request (resets the server's share set).
2. each `M_i` sends `d_i = c1^{s_i}` with proof `(T1=g^w, T2=c1^w, z=w+e·s_i)`,
   `e = H("dec", i, c1, h_i, d_i, T1, T2)`.
3. server accepts `d_i` iff `g^z = T1·h_i^e` **and** `c1^z = T2·d_i^e mod p`.
4. at `t` accepted shares over subset `S`:
   `D = prod d_i^{λ_i}`, `m = c2·D^{-1}`, decrypt → `vault_opened.txt`.
   Here `sum λ_i·s_i = f(0) = s`, so `D = c1^s = h^r` and `m` comes back — without
   anyone rebuilding `s`.

## Message flow — Milestone 3

**Cast a ballot:** member encrypts `v ∈ {0,1}` as `c1=g^r`, `c2=g^v·h^r`
(`h = C_0`), signs `["ballot", GROUP, name, number, c1, c2]`, sends
`{op:"ballot", name, vote_number, c1, c2, sig}`. Server checks the signature,
that `name` is the session's member, and one ballot per member.

**Tally (any `t` members):**
1. one member sends a signed `tally` request → server aggregates
   `C1 = prod c1`, `C2 = prod c2` over all ballots.
2. each `M_i` fetches `(C1, C2)` (`tally-info`) and sends `D_i = C1^{s_i}` with
   the same Chaum-Pedersen proof as the vault (base `C1` instead of the vault's
   `c1`).
3. at `t` accepted shares: `M = C2 · (prod D_i^{λ_i})^{-1} = g^{Σv}`; the server
   reads `Σv` by a small search over `0..#ballots`. Only the total appears.

## Attacks (one line each)

| Attack | Mallory's goal | Weakness | Fix in the secure version |
|---|---|---|---|
| **A1** (mandatory) | MITM: read M1's traffic and login | `unsigned-handshake` — nobody signs X/Y | server/member sign `["hs-*", GROUP, name, X, Y]`; Mallory can't forge it, M1 rejects the handshake |
| **A4** (bonus) | Log in as M1 by replaying an old login | `no-nonce` — `N` left out of `e` | `N` is inside `e=H("login",name,X_M,R,N)` and accepted only once, so an old `(R,z)` fails |
| **A5** (mandatory) | A member breaks the opening unseen | `no-proof` — share sent with no proof, server skips the check; M3 sends `d_3·g` | each `d_i` carries a Chaum-Pedersen proof; the server rejects M3's forged share and opens with another member |
| **A6** (bonus) | A wrong share breaks any opening it joins | `no-share-check` — founder hands M4 a wrong share, nobody verifies | every member checks `g^{s_i} = prod C_j^{i^j}` and complains before the opening |
| **A7** (bonus) | Stuff a ballot in another member's name | `unsigned-ballots` — ballots unsigned, server trusts the name in the message | each ballot is signed and the server checks `name == session member`, one per member; a forged ballot is rejected |

## Things we can explain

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
