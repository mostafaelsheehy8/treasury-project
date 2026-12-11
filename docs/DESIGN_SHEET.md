# Treasury Project — Design Sheet (Milestones 1–3)

**GROUP** = `16001538-16002370-16003976-16004861` · Ahmed Ouf 16001538 · Ali Sherif 16002370 ·
Mostafa Elsheehy 16003976 · Obay Habash 16004861

## Every value in the system

"Fresh start" = founder setup; "conn" = each connection. Derived values have no chooser.

| Value | Chosen by | Known by | Created | Public / secret |
|---|---|---|---|---|
| GROUP | the group | everyone | project start | public |
| founder key pair, `founder.pub` | founder | founder; `founder.pub` to all | fresh start | private secret, `founder.pub` public |
| each program's P-256 key pair | that program | that program | fresh start | private secret, public in its certificate |
| certificate `{group,name,public_key,expires,sig}` | founder signs | everyone | fresh start | public |
| `x`, `X=xP` / `y`, `Y=yP` | member / server | owner; `X`,`Y` both | each conn | `x`,`y` secret, erased at close; `X`,`Y` public |
| ECDH secret, 2 AES-256 keys (HKDF) | derived | both endpoints | each conn | secret |
| frame nonce counters | — | both endpoints | each conn | public (start of each frame) |
| login secret `x_M` / `X_M=g^{x_M}` | member | member / member + server | first registration | `x_M` secret; `X_M` public (first kept) |
| `k` / `R=g^k` | member | member / both | each login | `k` secret, erased; `R` public |
| challenge `e` | server, or `H(...)` | both | each login | public |
| `z=k+e·x_M`, nonce `N` (128-bit) | member / server | both | each login | public; each `N` accepted once |
| request `seq` + ECDSA signature | member | everyone | each request | public |
| ledger / complaints | server | server | per request / complaint | stored by the server |
| vault secret `s`, polynomial `f` (`f(0)=s`, deg `t-1`) | founder | nobody after setup | treasury setup | secret, **erased** |
| share `s_i=f(i)` | derived | only `M_i` | treasury setup | secret (`share.secret`) |
| commitments `C_j=g^{a_j}` (signed); `h=C_0` | derived | everyone | treasury setup | public |
| verification key `h_i=prod C_j^{i^j}` | derived | everyone | on demand | public (`=g^{s_i}`) |
| `u`, `m=g^u`, `r`; vault `c1=g^r`, `c2=m·h^r` | founder | `c1`,`c2` everyone | treasury setup | `u`,`m`,`r` erased; `c1`,`c2` public |
| encrypted vault file | founder | everyone (ciphertext) | treasury setup | AES-256-GCM, key from `m` |
| `d_i=c1^{s_i}` + proof `(T1,T2,z)`, nonce `w` | `M_i` | everyone | each opening | public; `w` secret, erased |
| recovered `m`, opened file | server (at `t` shares) | server | each opening | `vault_opened.txt` |
| vote number `k` | server | everyone | each signed spend request | public |
| vote `v∈{0,1}`, ballot randomness `r` | member | that member | each vote | secret |
| ballot `c1=g^r`, `c2=g^v·h^r` + signature | member | everyone | each vote | public |
| aggregate `C1=prod c1`, `C2=prod c2` | server | everyone | at tally | public |
| `D_i=C1^{s_i}` + proof | `M_i` | everyone | at tally | public |
| total `T=Σv` | derived | everyone | at tally | public (only the total) |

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
fails, the share is wrong, so `M_i` sends a **signed** complaint (same signature and
`seq` check as a request, kept outside the ledger) and refuses to take part.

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

**Open a vote:** a member sends a signed `spend` request; the server opens a vote
on it with a fresh vote number `k` (kept on disk, never reused) and an empty
ballot box. Members read `k` with `vote-info`.

**Cast a ballot:** member encrypts `v ∈ {0,1}` as `c1=g^r`, `c2=g^v·h^r`
(`h = C_0`), adds an OR proof that `v ∈ {0,1}`, signs
`["ballot", GROUP, name, number, c1, c2]`, sends
`{op:"ballot", name, vote_number, c1, c2, proof, sig}`. Server checks the
signature, that `name` is the session's member, that `number = k`, the OR
proof, and one ballot per member.

**Tally (any `t` members):**
1. one member sends a signed `tally` request → server aggregates
   `C1 = prod c1`, `C2 = prod c2` over all ballots.
2. each `M_i` fetches `(C1, C2)` and the ballots (`tally-info`), checks `C1` is
   the product of ≥ 2 ballots, and only then sends `D_i = C1^{s_i}` with
   the same Chaum-Pedersen proof as the vault (base `C1` instead of the vault's
   `c1`).
3. at `t` accepted shares: `M = C2 · (prod D_i^{λ_i})^{-1} = g^{Σv}`; the server
   reads `Σv` by a small search over `0..#ballots`. Only the total appears. The
   request passes if `T ≥ 3` (our `t`).

**Why nobody learns who voted what:** nobody holds `s` (the founder erased it,
members only hold shares), so no single ballot can be decrypted. With a fresh
`r`, `h^r` hides `g^v`: a `0` and a `1` ballot look like random pairs, and two
`yes` ballots look different. The signature shows *who* voted, never *what*.
Only the product `(C1, C2)` is decrypted, which needs `t` shares and gives just
`g^{Σv}`. The only leak is the total itself (e.g. a unanimous vote).

**Range proof (bonus), `v ∈ {0,1}`:** an OR Chaum-Pedersen proof. Real branch
`v`: `A_v=g^w, B_v=h^w`; fake branch `j=1-v`: random `e_j, z_j`,
`A_j=g^{z_j}c1^{-e_j}`, `B_j=h^{z_j}(c2/g^j)^{-e_j}`;
`e=H("ballot-or",name,number,h,c1,c2,A_0,B_0,A_1,B_1)`, `e_v=e-e_j`,
`z_v=w+e_v·r`. Server: `e_0+e_1=e` and for `j=0,1` `g^{z_j}=A_j c1^{e_j}`,
`h^{z_j}=B_j (c2/g^j)^{e_j}`. Only one branch can be faked, and both look alike.

## Attacks (one line each)

| Attack | Mallory's goal | Weakness | Fix in the secure version |
|---|---|---|---|
| **A1** (mandatory) | MITM: read M1's traffic and login | `unsigned-handshake` — nobody signs X/Y | server/member sign `["hs-*", GROUP, name, X, Y]`; Mallory can't forge it, M1 rejects the handshake |
| **A4** (bonus) | Log in as M1 by replaying an old login | `no-nonce` — `N` left out of `e` | `N` is inside `e=H("login",name,X_M,R,N)` and accepted only once, so an old `(R,z)` fails |
| **A5** (mandatory) | A member breaks the opening unseen | `no-proof` — share sent with no proof, server skips the check; M3 sends `d_3·g` | each `d_i` carries a Chaum-Pedersen proof; the server rejects M3's forged share and opens with another member |
| **A6** (bonus) | A wrong share breaks any opening it joins | `no-share-check` — founder hands M4 a wrong share, nobody verifies | every member checks `g^{s_i} = prod C_j^{i^j}` and complains before the opening |
| **Range** (bonus) | One ballot counts as several votes | `no-range-proof` — `v` not checked; `--bad-vote 3` | OR proof that the ballot encrypts `g^0` or `g^1`; `v=3` fails it and is rejected |
| **A7** (bonus) | Add a yes vote: her A1 proxy turns M2's `c2` into `c2·g` (no → yes) | `unsigned-ballots` — ballots unsigned; total off by one | ballot signed over `(name, k, c1, c2)`; `c2·g` fails the signature, ballot rejected |

### Attack A5 — Why the Chaum-Pedersen Proof Catches a Cheater
When a member sends a decryption share $d_i = c_1^{s_i} \bmod p$, it must prove that $d_i$ was computed using the same secret share $s_i$ committed in $h_i = g^{s_i} \bmod p$, without revealing $s_i$. Using a random $w$, the member computes $T_1 = g^w$ and $T_2 = C_1^w$, hashes them into challenge $e$, and sends $z = w + e \cdot s_i \bmod q$. The server checks both $g^z \equiv T_1 \cdot h_i^e \pmod p$ and $c_1^z \equiv T_2 \cdot d_i^e \pmod p$. If a cheating member like M3 alters its share to $d_3 \cdot g$, the discrete logarithm of $d_3 \cdot g$ to base $c_1$ no longer equals $s_3$, so both equations cannot hold at the same time. The server detects the invalid proof, rejects M3's share, and opens the vault using another valid member.
