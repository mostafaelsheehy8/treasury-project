#!/usr/bin/env bash
# Recording script - Milestone 3 private vote + Attack A7 (changed ballot) + bonus range proof
# Linux/macOS twin of rec_vote_a7.ps1. Needs the fresh-start keys/vault (founder).
cd "$(dirname "$0")/.."
PY=${PY:-python3}
C='\033[36m'; Y='\033[33m'; G='\033[32m'; M='\033[35m'; N='\033[0m'
hdr()  { echo; echo -e "${C}$(printf '=%.0s' {1..66})${N}"; echo -e "${Y}  $1${N}"; echo -e "${C}$(printf '=%.0s' {1..66})${N}"; sleep 2; }
note() { echo -e "${G}>> $1${N}"; }
concl() { echo -e "${G}   => $1${N}"; sleep 5; }
show() { echo; echo -e "${M}$1${N}"; }
srv()  { echo -e "${C}\$ python -m treasury.server $*${N}"; $PY -m treasury.server "$@" >/dev/null 2>&1 & SRV=$!; sleep 2; }
mal()  { echo -e "${C}\$ python -m treasury.mallory $*${N}"; $PY -m treasury.mallory "$@" >/dev/null 2>&1 & MAL=$!; sleep 2; }
stop() { kill $SRV $MAL 2>/dev/null; wait $SRV $MAL 2>/dev/null; MAL=; sleep 1; }
mem()  { echo -e "${C}\$ python -m treasury.member ${*}${N}"; $PY -m treasury.member --login interactive "$@" 2>&1 | grep -v -E 'frame [0-9]+ (to|from)|logged in' | grep -E ' -> |DISHONEST|refusing|is open' ; }
fresh_log() { rm -f runtime/logs/*.log; }
srvlog() { grep -E "$1" runtime/logs/server.log | cut -c1-128; }
W1="--weak unsigned-handshake"; WB="--weak unsigned-ballots"

hdr "MILESTONE 3 - private spending vote"
echo "A signed spend request opens a vote. Each member encrypts v in {0,1} under the"
echo "vault key h, signs it (+ OR proof that v is 0 or 1). Only the TOTAL is decrypted."
sleep 3

hdr "PART 1 - M1's spend request opens vote #k; five members vote"
fresh_log; srv
mem --name M1 --spend 50 pizza
mem --name M1 --vote yes
mem --name M2 --vote no
mem --name M3 --vote yes
mem --name M4 --vote yes
mem --name M5 --vote no
show "--- Server log: ballots are stored encrypted, no vote in the clear ---"
srvlog 'vote #[0-9]+ opened|ballot from .* recorded'
sleep 2

hdr "PART 2 - tally: aggregate, then M1, M3, M5 decrypt only the total"
mem --name M1 --tally --tally-share
mem --name M3 --tally-share
mem --name M5 --tally-share
srvlog 'tally started|DECRYPTED'
concl "YES=3 NO=2, passes (T >= 3). No single vote was ever decrypted."
stop

hdr "ATTACK A7 - step 1: goal + weakness"
echo "Mallory sits in front of M2 (proxy from A1) and wants to add a yes vote."
echo "Weakness: --weak unsigned-ballots (ballots are not signed)."
echo "(unsigned-handshake is on too, so she can read the channel, like in A1.)"
sleep 4

hdr "ATTACK A7 - step 2: weak run, Mallory multiplies M2's c2 by g"
fresh_log; srv $W1 $WB; mal --attack A7 $W1 --member M2
mem --name M1 $W1 $WB --spend 50 pizza
mem --name M1 $W1 $WB --vote yes
mem --name M2 $W1 $WB --vote no --port 6000
mem --name M3 $W1 $WB --vote no
mem --name M4 $W1 $WB --vote yes
mem --name M5 $W1 $WB --vote no
show "--- Mallory's log ---"
grep -E 'MITM established|A7 TAMPER' runtime/logs/mallory.log | cut -c1-128
sleep 3

hdr "ATTACK A7 - step 3: the damage"
echo "Real votes: yes, no, no, yes, no  ->  2 yes (should NOT pass)"
mem --name M1 $W1 $WB --tally --tally-share
mem --name M3 $W1 $WB --tally-share
mem --name M5 $W1 $WB --tally-share
srvlog 'WEAK unsigned-ballots: NOT checking a signature|DECRYPTED'
concl "Total is off by one: YES=3, the request PASSES. Nobody decrypted anything."
stop

hdr "ATTACK A7 - step 4: signed ballots (no unsigned-ballots)"
note "Same proxy, ballots now signed. Mallory changes c2 again:"
fresh_log; srv $W1; mal --attack A7 $W1 --member M2
mem --name M1 $W1 --spend 50 pizza
mem --name M2 $W1 --vote no --port 6000
grep -E 'A7 TAMPER' runtime/logs/mallory.log | cut -c1-128
srvlog 'ballot from M2'
show "--- The check (treasury/server.py) ---"
grep -n 'voting.verify_ballot(' treasury/server.py
grep -n 'def ballot_transcript' -A2 treasury/voting.py | head -3
concl "The signature covers (name, vote #, c1, c2): c2*g fails it, the ballot is rejected."
stop
note "Fully secure (no --weak at all): M2 already rejects Mallory's handshake:"
fresh_log; srv; mal --attack A7 --member M2
mem --name M2 --port 6000 --vote no
grep -E 'handshake' runtime/logs/M2.log | tail -1 | cut -c1-128
concl "Without the A1 weakness Mallory cannot even sit in the middle."
stop

hdr "BONUS - range proof: M4 dishonestly encrypts v=3"
fresh_log; srv --weak no-range-proof
note "WEAK (no-range-proof): the server does not check the OR proof"
mem --name M1 --weak no-range-proof --spend 50 pizza
mem --name M1 --weak no-range-proof --vote no
mem --name M2 --weak no-range-proof --vote no
mem --name M3 --weak no-range-proof --vote no
mem --name M4 --weak no-range-proof --bad-vote 3
mem --name M1 --weak no-range-proof --tally --tally-share
mem --name M3 --weak no-range-proof --tally-share
mem --name M5 --weak no-range-proof --tally-share
srvlog 'DECRYPTED'
concl "3 honest NO + 1 cheater = 'YES=3, PASSED'. One member outvoted everyone."
stop
fresh_log; srv
note "SECURE: the OR proof is checked"
mem --name M1 --spend 50 pizza
mem --name M4 --bad-vote 3
srvlog 'rejected'
concl "v=3 cannot prove 'v is 0 or 1', so the ballot is refused."
stop
hdr "VOTE + A7 DONE"
