# Treasury Project — Design Sheet (Milestone 1)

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

## Attacks (one line each)

| Attack | Mallory's goal | Weakness | Fix in the secure version |
|---|---|---|---|
| **A1** (mandatory) | MITM: read M1's traffic and login | `unsigned-handshake` — nobody signs X/Y | server/member sign `["hs-*", GROUP, name, X, Y]`; Mallory can't forge it, M1 rejects the handshake |
| **A4** (bonus) | Log in as M1 by replaying an old login | `no-nonce` — `N` left out of `e` | `N` is inside `e=H("login",name,X_M,R,N)` and accepted only once, so an old `(R,z)` fails |

## Things we can explain

- **Forward secrecy:** session keys come from the per-connection ephemerals
  `x,y` (erased at close), not the long-term keys. A stolen long-term key later
  cannot decrypt past sessions.
- **Login leaks nothing about `x_M`:** anyone can build a valid transcript
  `(R,e,z)` by choosing `z,e` and setting `R=g^z·X_M^{-e}`, so `(R,e,z)` carries
  no information about `x_M`.
