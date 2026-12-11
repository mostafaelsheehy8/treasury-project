# Treasury Project — Group 16001538-16002370-16003976-16004861

Security system for a student club's shared treasury, built on the official
Treasury Student Starter Project.

| Member | Student ID |
|---|---|
| Ahmed Ouf | 16001538 |
| Ali Sherif | 16002370 |
| Mostafa Elsheehy | 16003976 |
| Obay Habash | 16004861 |

`GROUP = 16001538-16002370-16003976-16004861` (set in `treasury/config.py`).

## Status

- **Milestone 1 — secure channel and login: complete.** Certificates, signed ECDH
  handshake, AES-256-GCM channel, zero-knowledge login (interactive and
  non-interactive), and signed requests.
- Mandatory attack **A1** (unsigned handshake) and bonus attack **A4** (replayed
  login) are implemented, each in a weak and a secure run.
- **Milestone 2 — the treasury key: complete.** Shamir 3-of-5 secret sharing with
  Feldman commitments, an ElGamal vault, and verifiable decryption shares
  (Chaum-Pedersen) that let any 3 members open the vault without ever rebuilding
  the secret. Mandatory attack **A5** (cheating member) is implemented, weak and
  secure; **A6** (wrong share, `--weak no-share-check`) is also available.
- **Milestone 3 — private spending vote: complete.** Secret yes/no ballots
  (exponential ElGamal under the treasury key), aggregated without opening any
  single ballot, then threshold-decrypted to reveal only the total. Bonus attack
  **A7** (`--weak unsigned-ballots`) is implemented, weak and secure.
  Bonus: every ballot carries an OR (range) proof that `v ∈ {0,1}`
  (`--weak no-range-proof` turns the check off).

## Requirements

- Python 3.10+ (developed on 3.14)
- `cryptography` (and `ecdsa`, only for the optional A2 attack)
- Wireshark + Npcap for the captures

## Setup (once)

```powershell
python -m venv .venv
.venv\Scripts\python.exe -m pip install -r requirements.txt
```

Run the tests:

```powershell
.venv\Scripts\python.exe -m unittest discover -s tests -v
```

> Every command below uses `.venv\Scripts\python.exe`. In each **new terminal**
> you can instead activate the venv once with `.venv\Scripts\Activate.ps1` and
> then type `python ...`.

## Fresh start (create all keys, certificates, vault)

Each program makes its **own** key pair first; the founder then signs a
certificate for each and hands over `certificate.json` + `founder.pub`.

```powershell
foreach ($n in 'server','M1','M2','M3','M4','M5') { .venv\Scripts\python.exe -m treasury.keys --name $n }
```

```powershell
.venv\Scripts\python.exe -m treasury.founder --bad-certs
```

`--bad-certs` also writes three certificates that must be refused (for the demo).
Deleting `runtime/` and repeating the two commands is the "fresh start" the
examiner asks for. Use `--t 2 --n 4` etc. to change the threshold/membership.

## Milestone 1 — run it (secure)

Terminal 1 — server:

```powershell
.venv\Scripts\python.exe -m treasury.server
```

Terminal 2 — a member logs in both ways and sends a signed request:

```powershell
.venv\Scripts\python.exe -m treasury.member --name M1 --spend 50 pizza
```

```powershell
.venv\Scripts\python.exe -m treasury.member --name M2 --spend 100 books
```

Accepted requests appear in `runtime/data/server/ledger.json` and in the
server log.

### Show-live checks

Three refused certificates (wrong signer / other group / wrong name):

```powershell
.venv\Scripts\python.exe -m treasury.member --name M1 --cert bad_cert_wrong_signer.json
```
```powershell
.venv\Scripts\python.exe -m treasury.member --name M1 --cert bad_cert_other_group.json
```
```powershell
.venv\Scripts\python.exe -m treasury.member --name M1 --cert bad_cert_wrong_name.json
```

A changed signed request is refused (one character changed after signing):

```powershell
.venv\Scripts\python.exe -m treasury.member --name M1 --spend 50 pizza --tamper
```

A replayed signed request is refused (same seq):

```powershell
.venv\Scripts\python.exe -m treasury.member --name M1 --spend 50 pizza --replay
```

Type commands live (for new inputs from the examiner):

```powershell
.venv\Scripts\python.exe -m treasury.member --name M1 --shell
```
Shell commands: `spend <amount> <reason>`, `tamper <amount> <reason>`,
`request <op> <json>`, `replay`, `login`, `login-ni`, `quit`.

## Attack A1 — unsigned handshake (mandatory)

Mallory is a proxy on port 6000; the member connects to her instead of the
server. Weak run first, then the secure run that stops her.

**Weak (Mallory succeeds):**

```powershell
.venv\Scripts\python.exe -m treasury.server --weak unsigned-handshake
```
```powershell
.venv\Scripts\python.exe -m treasury.mallory --attack A1 --weak unsigned-handshake --member M1 --tamper
```
```powershell
.venv\Scripts\python.exe -m treasury.member --name M1 --port 6000 --weak unsigned-handshake --spend 50 pizza
```

`mallory.log` shows M1's whole login in clear. Her `--tamper` change is still
rejected by the server (`signature INVALID`): she can read but not forge.

**Secure (Mallory stopped):** run the same three without `--weak`
(the member on `--port 6000`). M1 rejects the handshake: `server signature INVALID`.

## Attack A4 — replayed login (bonus)

The non-interactive login leaves `N` out of the hash. Mallory records M1's
login, then replays it while M1 is off.

**1. Record** (through the A1 proxy, with `no-nonce` on):

```powershell
.venv\Scripts\python.exe -m treasury.server --weak unsigned-handshake --weak no-nonce
```
```powershell
.venv\Scripts\python.exe -m treasury.mallory --attack A1 --weak unsigned-handshake --member M1
```
```powershell
.venv\Scripts\python.exe -m treasury.member --name M1 --port 6000 --weak unsigned-handshake --weak no-nonce --login noninteractive
```

**2. Replay** (stop M1 and the proxy first):

```powershell
.venv\Scripts\python.exe -m treasury.mallory --attack A4 --weak unsigned-handshake --member M1
```

`A4 SUCCESS: logged in as M1 with a REPLAYED login` while M1 is not running.

**Secure (stopped):** restart the server with only `--weak unsigned-handshake`
(so Mallory can still connect) — **without** `no-nonce` — and run the A4 replay
again. It fails: `proof does not verify`, because `N` is back in the hash.

## Milestone 2 — the treasury key

The founder picks a random secret `s`, splits it `3-of-5` with a Shamir
polynomial `f` (`f(0)=s`), hands each member `M_i` its own share `s_i = f(i)`,
and uploads **signed** Feldman commitments `C_j = g^{a_j}` plus an ElGamal vault
`c1 = g^r`, `c2 = m·h^r` (with `h = g^s`, `m = g^u`). The vault file is encrypted
with AES-256-GCM under a key derived from `m`. The founder then **erases**
`s`, the polynomial, `u` and `r`: the secret lives nowhere.

The vault is already created by the `founder` command in **Fresh start** above
(default `--t 3 --n 5`, sample note). Use `--vault-file <path>` to encrypt your
own file.

Any member can check the commitments are the founder's and that its own share
fits (`g^{s_i} = prod C_j^{i^j}`):

```powershell
.venv\Scripts\python.exe -m treasury.member --name M1 --check-share
```

**Open the vault (any 3 members).** One member starts the open, each sends a
verifiable decryption share `d_i = c1^{s_i}` with a Chaum-Pedersen proof. At 3
valid shares the server combines them (Lagrange at 0), recovers `m`, and
decrypts the file to `runtime/data/server/vault_opened.txt`:

Terminal 1 — server:

```powershell
.venv\Scripts\python.exe -m treasury.server
```

Terminal 2 — three members send their shares (any 3 of the 5 work):

```powershell
.venv\Scripts\python.exe -m treasury.member --name M1 --open --share
```
```powershell
.venv\Scripts\python.exe -m treasury.member --name M3 --share
```
```powershell
.venv\Scripts\python.exe -m treasury.member --name M5 --share
```

Two members only reach 2/3 and the vault stays closed.

## Attack A5 — cheating member (mandatory)

A member sends a wrong decryption share (`d_3 · g` instead of `d_3`). With
proofs on, the server catches it; without them, the vault silently fails and
nobody can tell who cheated.

**Weak (`--weak no-proof`): vault does NOT open, culprit unknown.**

```powershell
.venv\Scripts\python.exe -m treasury.server --weak no-proof
```
```powershell
.venv\Scripts\python.exe -m treasury.member --name M1 --weak no-proof --open --share
```
```powershell
.venv\Scripts\python.exe -m treasury.member --name M3 --weak no-proof --share --cheat
```
```powershell
.venv\Scripts\python.exe -m treasury.member --name M5 --weak no-proof --share
```

Server log: `vault did NOT open: AES-GCM failed (a share was wrong; cannot tell
which member cheated)`.

**Secure: M3 is rejected, the vault opens with another member.**

```powershell
.venv\Scripts\python.exe -m treasury.server
```
```powershell
.venv\Scripts\python.exe -m treasury.member --name M1 --open --share
```
```powershell
.venv\Scripts\python.exe -m treasury.member --name M3 --share --cheat
```
```powershell
.venv\Scripts\python.exe -m treasury.member --name M5 --share
```
```powershell
.venv\Scripts\python.exe -m treasury.member --name M2 --share
```

M3's share logs `proof FAILED` and is refused; M1, M5, M2 are accepted and the
vault opens (`vault OPENED with members [1, 2, 5]`).

## Attack A6 — wrong share (bonus)

With `--weak no-share-check` the founder hands **M4** a wrong share and no one
verifies it. M4's share then breaks any opening it joins, undetected. Create the
setup with the weakness and check shares:

```powershell
.venv\Scripts\python.exe -m treasury.founder --weak no-share-check
```
```powershell
.venv\Scripts\python.exe -m treasury.member --name M4 --check-share
```

Secure: `founder` without the flag; `--check-share` passes for every member.

## Milestone 3 — private spending vote

Each member casts a secret yes/no ballot, encrypted as `c1 = g^r`,
`c2 = g^v·h^r` (`v ∈ {0,1}`, `h` = the treasury key `C_0`) and **signed**. The
server multiplies the ballots componentwise into one ciphertext
`C1 = g^{Σr}`, `C2 = g^{Σv}·h^{Σr}` **without opening any single ballot**, then
any 3 members threshold-decrypt it (the same proofs as the vault) to recover
`g^{Σv}` — only the **total** is revealed, never who voted what.

Needs the treasury key from **Fresh start** above (`founder`). Server in
terminal 1 (`treasury.server`), then each member votes:

```powershell
.venv\Scripts\python.exe -m treasury.member --name M1 --vote yes
```
```powershell
.venv\Scripts\python.exe -m treasury.member --name M2 --vote no
```
```powershell
.venv\Scripts\python.exe -m treasury.member --name M3 --vote yes
```
```powershell
.venv\Scripts\python.exe -m treasury.member --name M4 --vote yes
```
```powershell
.venv\Scripts\python.exe -m treasury.member --name M5 --vote no
```

Then one member aggregates and three send their decryption shares:

```powershell
.venv\Scripts\python.exe -m treasury.member --name M1 --tally --tally-share
```
```powershell
.venv\Scripts\python.exe -m treasury.member --name M3 --tally-share
```
```powershell
.venv\Scripts\python.exe -m treasury.member --name M5 --tally-share
```

The result (`YES=3 NO=2`) is logged and written to
`runtime/data/server/tally_result.txt`. Restart the server for a fresh vote.
Before sending its share, each member recomputes the product of the ballots and
refuses to decrypt unless the server's `C1` really is that product (so a single
ballot can never be decrypted on its own).

### Bonus — range proof that `v ∈ {0,1}`

Each ballot carries a disjunctive Chaum-Pedersen (OR) proof that it encrypts
`g^0` or `g^1`, without showing which. Server log per ballot:
`range proof OK (v is 0 or 1)`.

**Weak (`--weak no-range-proof`): a member encrypting `v=3` counts three times.**

```powershell
.venv\Scripts\python.exe -m treasury.server --weak no-range-proof
```
```powershell
.venv\Scripts\python.exe -m treasury.member --name M4 --weak no-range-proof --bad-vote 3
```

With three honest `no` votes plus M4's ballot, the tally reads `YES=3 NO=1 -> PASSED`.

**Secure:** server with no flag, then
`.venv\Scripts\python.exe -m treasury.member --name M4 --bad-vote 3` is rejected:
`range proof FAILED`.

## Attack A7 — unsigned ballots (bonus)

Without signatures, anyone who can reach the server can stuff a ballot in
another member's name and swing the vote.

**Weak (`--weak unsigned-ballots`): M1 casts a ballot as M2 — accepted.**

```powershell
.venv\Scripts\python.exe -m treasury.server --weak unsigned-ballots
```
```powershell
.venv\Scripts\python.exe -m treasury.member --name M1 --weak unsigned-ballots --stuff-vote yes --stuff-as M2
```

Server log: `ballot from M2 recorded` (the forged ballot counts).

**Secure: the same attempt is rejected.** Run the server with no flag and repeat
the `--stuff-vote` command (without `--weak`): `ballot names M2 but the session
is M1, rejected` — the ballot must carry M2's signature, which M1 cannot forge.

Recorded demo of the vote, A7 and the range proof:
`recordings/vote_M3_and_attack_A7.mp4` (script: `demos/rec_vote_a7.ps1`).

## Wireshark captures

Capture on the loopback interface with filter
`tcp.port == 5050 || tcp.port == 6000`. Keep the `runtime/logs/*.log` from the
same run with each capture.

| File | How to make it |
|---|---|
| `1_plain.pcapng` | server + member with `--weak no-encryption`; login and request readable in clear |
| `2_secure.pcapng` | same run secure: 3 handshake messages (GROUP, X, Y) in clear, then only ciphertext with nonce counters 0,1,2,… |
| `3_A1_mitm.pcapng` | Attack A1 weak: two connections (M1↔6000, Mallory↔5050); the X differs on each side |
| `5_A4_replay.pcapng` | Attack A4 replay: Mallory's connection while M1 is off |
| `6_replayed_frame.pcapng` | `mallory ... --replay-frame`; server closes on the repeated counter |

`1_plain.pcapng` command:

```powershell
.venv\Scripts\python.exe -m treasury.server --weak no-encryption
```
```powershell
.venv\Scripts\python.exe -m treasury.member --name M1 --weak no-encryption --spend 50 pizza
```

`6_replayed_frame.pcapng` (through the A1 proxy):

```powershell
.venv\Scripts\python.exe -m treasury.mallory --attack A1 --weak unsigned-handshake --member M1 --replay-frame
```

## Project layout

M1: `keys.py` (own P-256 keys + ECDSA), `certificates.py`, `group.py`
(RFC 3526 group 14 p/q/g + hash H), `channel.py` (handshake + AES-GCM),
`login.py`, `requests.py`, `mallory.py`. M2: `sharing.py` (Shamir + Feldman),
`opening.py` (vault + Chaum-Pedersen decryption shares), and the treasury part of
`founder.py`. M3: `voting.py` (ElGamal ballots, aggregate, threshold tally).
Shared: `server.py`, `member.py`.

## Rules we follow

- All secret randomness comes from `secrets`.
- Private keys, login secrets and the ledger stay in each program's own
  `runtime/data/<name>/` folder; no program reads another's private files.
- `--weak <name>` switches on a deliberate weakness; without it, the secure
  version runs.
- `t` and `n` are parameters (`--t`, `--n`), not hard-coded.
