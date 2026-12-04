# Work Split — Treasury Project (Group 16001538-16002370-16003976-16004861)

Deadline: **12 December 2026**. Live evaluation after. Every member is examined
on **all** the code, and the commit history must show each member's own work — so
each person **builds their part, commits under their own name, and understands the
whole system**.

## Members and ownership

| Member | ID | Builds (own commits) | Explains in the viva |
|---|---|---|---|
| Mostafa Elsheehy | 16003976 | Milestone 1 polish, all Wireshark captures + recordings, README/git | `channel.py`, `keys.py`, `group.py`, the hash H |
| Ahmed Ouf | 16001538 | **M2a:** `sharing.py` (Shamir t-of-n) + founder: split vault key, commitments | `login.py` (Schnorr login) |
| Ali Sherif | 16002370 | **M2b:** `opening.py` (decryption shares + equality-of-dlog proofs, Lagrange) + **attack A5** (`--weak no-proof`, mandatory) + encrypted vault file | `requests.py`, certificate checks |
| Obay Habash | 16004861 | **M3:** `voting.py` (encrypted ballots, aggregate, threshold decrypt) + optional bonus **A7** | attacks **A1** + **A4** |

> Ownership = who writes and commits that part. Everyone still reads
> `DESIGN_SHEET.md` and must be able to explain any part, because the viva is
> individual.

## Status (what is already done — Milestone 1)

- [x] Certificates + founder signing (`certificates.py`, `founder.py`)
- [x] Signed ECDH handshake + AES-256-GCM channel (`channel.py`)
- [x] Zero-knowledge login, interactive + non-interactive (`login.py`, `group.py`)
- [x] Signed requests + ledger (`requests.py`)
- [x] Mandatory attack A1 + bonus attack A4 (`mallory.py`)
- [x] README + design sheet, repo on GitHub
- [~] Wireshark captures: `1_plain`, `2_secure` done; `3_A1_mitm`, `5_A4_replay`, `6_replayed_frame` left

## What is left (whole project)

**Milestone 2 — the treasury key (Ahmed + Ali)**
- [ ] `sharing.py`: general Shamir sharing for configurable `t`, `n`
- [ ] Founder: split the vault key 3-of-5, signed public commitments, encrypted vault, erase temp secrets
- [ ] `opening.py`: decryption shares with equality-of-dlog proofs, member-side share check, Lagrange combine
- [ ] Mandatory **attack A5** (`--weak no-proof`): cheating member / missing decryption proof

**Milestone 3 — private spending vote (Obay)**
- [ ] `voting.py`: encrypted yes/no ballot, ballot signature, aggregate without opening, threshold-decrypt the total
- [ ] Optional bonus **attack A7** (`--weak unsigned-ballots`)

**Submission (everyone)**
- [ ] Each member makes their own commits across the weeks (git identity = own name + email)
- [ ] 5 Wireshark captures, each in its own folder with the matching logs
- [ ] Screen recording of each attack (<= 3 min, OBS)
- [ ] Final README commands + 4-page design sheet updated for M2/M3
- [ ] Invite the TA to the private repo

## How each member commits under their own name (once, per laptop)

```bash
git clone https://github.com/mostafaelsheehy8/treasury-project.git
cd treasury-project
git config user.name  "Your Name"
git config user.email "your-giu-email"
# work on your part, then:
git add -A
git commit -m "..."
git push
```

## Suggested timeline (today 4 Dec -> 12 Dec)

| Days | Focus |
|---|---|
| 4-7 Dec | Build Milestone 2 (sharing + opening + A5) |
| 7-9 Dec | Build Milestone 3 (voting + A7) |
| 9-11 Dec | All captures + logs + screen recordings |
| 11-12 Dec | Rehearse the live demo; finalize README + design sheet |
