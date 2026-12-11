# Work Split — Treasury Project (Group 16001538-16002370-16003976-16004861)

Deadline: **12 December 2026** (today is 10 Dec — 2 days left). Live evaluation
after. Every member is examined on **all** the code, and the commit history must
show each member's own work — so each person **commits under their own name from
their own laptop, and understands the whole system**.

## Members and ownership

| Member | ID | GIU email | Owns / explains |
|---|---|---|---|
| Mostafa Elsheehy | 16003976 | mostafa.elsheehy@student.giu-uni.de | `channel.py`, `keys.py`, `group.py`, hash H; all Wireshark captures + recordings |
| Ahmed Ouf | 16001538 | (add) | `sharing.py` (Shamir + Feldman), `login.py` (Schnorr login) |
| Ali Sherif | 16002370 | (add) | `opening.py` (decryption shares + proofs, Lagrange), attack **A5**, `requests.py` |
| Obay Habash | 16004861 | obay.habbash@student.giu-uni.de | `voting.py` (M3), attacks **A1** + **A4** + **A7** |

> Ownership = who commits that part **and** can explain it in the viva. The viva
> is individual, so everyone still reads `DESIGN_SHEET.md` and can explain any part.

## Status

**Milestone 1 — complete.** Certificates, signed ECDH handshake, AES-256-GCM
channel, zero-knowledge login (interactive + non-interactive), signed requests;
attacks A1 + A4. Captures `1_plain`, `2_secure` done.

**Milestone 2 — complete.** Shamir 3-of-5 + Feldman commitments (`sharing.py`),
ElGamal vault + Chaum-Pedersen decryption shares (`opening.py`), founder setup,
threshold opening; attacks A5 + A6. `tests/test_sharing.py` (44 tests total pass).

> M1 + M2 are already on GitHub, committed by Mostafa. We do **not** rewrite that
> history. Instead, the work **left** is split so each member earns their own
> commits from here on (tests, docs and the viva parts of their owned files count).

## What is left — one owner each (own commits)

**Obay — Milestone 3 (`voting.py`) + attack A7**
- [x] `voting.py`: encrypted yes/no ballot, ballot signature, aggregate without
      opening, threshold-decrypt the total (reuse `sharing.py` + `opening.py`).
- [x] Wire `vote` / `tally` into `server.py` + `member.py`.
- [x] Optional bonus **A7** (`--weak unsigned-ballots`).
- [x] `tests/test_voting.py`.
- [x] Extra: OR range proof that `v ∈ {0,1}` (`--weak no-range-proof`,
      `--bad-vote V`); vote opened by a signed spend request; recording
      `recordings/vote_M3_and_attack_A7.mp4`.

**Ahmed — his owned parts (tests + docs)**
- [ ] `tests/test_login.py` extra cases (bad challenge, replay rejected) if thin.
- [ ] Short write-up in `DESIGN_SHEET.md` of Shamir + Feldman (his own words).
- [ ] Help Mostafa with capture `5_A4_replay` (his login code is in it).

**Ali — his owned parts (tests + docs)**
- [ ] `tests/test_opening.py`: share proof verifies, forged `d_i` (cheat) rejected,
      threshold combine recovers the vault.
- [ ] Short write-up in `DESIGN_SHEET.md` of the A5 proof (his own words).

**Mostafa — captures + final polish**
- [ ] Captures `3_A1_mitm`, `5_A4_replay`, `6_replayed_frame` (each its own folder
      with the matching `runtime/logs/*.log`).
- [ ] Screen recording of each attack (<= 3 min, OBS).
- [ ] Final README pass; invite the TA to the repo.

**Everyone**
- [ ] Clone and set your own git identity (below) before your first commit.
- [ ] Read `DESIGN_SHEET.md` end to end — the viva is individual.

## How each member commits under their own name (once, per laptop)

```bash
git clone https://github.com/mostafaelsheehy8/treasury-project.git
cd treasury-project
git config user.name  "Your Name"
git config user.email "your-giu-email"
python -m venv .venv
.venv\Scripts\python.exe -m pip install -r requirements.txt   # Windows
# work on your part, then:
git pull            # get the latest first
git add -A
git commit -m "..."
git push
```

> Always `git pull` before you start and before you push, so you build on the
> latest and avoid conflicts. If two people touch the same file, talk first.

## Timeline (10 -> 12 Dec)

| When | Focus |
|---|---|
| 10 Dec | Invites + everyone clones; Obay starts `voting.py`; Ahmed/Ali write their tests |
| 11 Dec | Finish M3 + A7; Mostafa records the 3 remaining captures + videos |
| 12 Dec | Rehearse the live demo; final README + design sheet; invite the TA; submit |
