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
- Milestones 2 and 3 are not implemented yet.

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

Implemented this milestone: `keys.py` (own P-256 keys + ECDSA),
`certificates.py`, `founder.py`, `group.py` (RFC 3526 group 14 p/q/g + hash H),
`channel.py` (handshake + AES-GCM), `login.py`, `requests.py`, `server.py`,
`member.py`, `mallory.py`. `sharing.py` / `opening.py` / `voting.py` stay as
TODOs for Milestones 2–3.

## Rules we follow

- All secret randomness comes from `secrets`.
- Private keys, login secrets and the ledger stay in each program's own
  `runtime/data/<name>/` folder; no program reads another's private files.
- `--weak <name>` switches on a deliberate weakness; without it, the secure
  version runs.
- `t` and `n` are parameters (`--t`, `--n`), not hard-coded.
