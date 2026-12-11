#!/usr/bin/env bash
# Recording script - Milestone 3 private vote + Attack A7 (+ bonus range proof)
# Linux/macOS twin of rec_vote_a7.ps1. Needs the fresh-start keys/vault (founder).
cd "$(dirname "$0")/.."
PY=${PY:-python3}
C='\033[36m'; Y='\033[33m'; G='\033[32m'; M='\033[35m'; N='\033[0m'
hdr()  { echo; echo -e "${C}$(printf '=%.0s' {1..62})${N}"; echo -e "${Y}  $1${N}"; echo -e "${C}$(printf '=%.0s' {1..62})${N}"; sleep 2; }
note() { echo -e "${G}>> $1${N}"; }
concl() { echo -e "${G}   => $1${N}"; sleep 5; }
show() { echo; echo -e "${M}$1${N}"; }
srv()  { echo -e "${C}\$ python -m treasury.server $*${N}"; $PY -m treasury.server "$@" 2>/dev/null & SRV=$!; sleep 2; }
stop() { kill $SRV 2>/dev/null; wait $SRV 2>/dev/null; sleep 1; }
mem()  { echo -e "${C}\$ python -m treasury.member --name ${2} ${*:3}${N}"; $PY -m treasury.member --login interactive "$@" 2>&1 | grep -v -E 'frame [0-9]+ (to|from)' | grep -E ' -> |DISHONEST|A7:|refusing' ; }
fresh_log() { rm -f runtime/logs/*.log; rm -f runtime/data/M*/ballot_seq.txt; }

hdr "MILESTONE 3 - private spending vote"
echo "Each member encrypts v in {0,1} under the treasury key h, signs it,"
echo "and proves (OR proof) that v is 0 or 1. Only the TOTAL is decrypted."
sleep 3

hdr "PART 1 - five members vote: yes, no, yes, yes, no"
fresh_log; srv
mem --name M1 --vote yes
mem --name M2 --vote no
mem --name M3 --vote yes
mem --name M4 --vote yes
mem --name M5 --vote no
show "--- What the server stored (encrypted only, no vote visible): ---"
grep -E 'range proof OK|recorded' runtime/logs/server.log | cut -c1-110
sleep 2

hdr "PART 2 - tally: aggregate, then any 3 members decrypt the total"
mem --name M1 --tally --tally-share
mem --name M3 --tally-share
mem --name M5 --tally-share
show "--- Result on the server: ---"
grep -E 'tally started|tally share from .* accepted|DECRYPTED' runtime/logs/server.log | cut -c1-120
echo -n "tally_result.txt: "; cat runtime/data/server/tally_result.txt
concl "YES=3 NO=2. Nobody (server or members) learned any single vote."
stop; sleep 2

hdr "ATTACK A7 - WEAK (unsigned-ballots): M1 stuffs a ballot as M2"
fresh_log; srv --weak unsigned-ballots
mem --name M1 --weak unsigned-ballots --stuff-vote yes --stuff-as M2
show "--- Server log: ---"
grep -E 'WEAK|ballot from M2' runtime/logs/server.log | cut -c1-120
concl "The forged ballot counts as M2's vote."
stop; sleep 2

hdr "ATTACK A7 - SECURE: the same attempt is rejected"
fresh_log; srv
mem --name M1 --stuff-vote yes --stuff-as M2
show "--- Server log: ---"
grep -E 'rejected' runtime/logs/server.log | cut -c1-120
concl "A ballot must carry M2's own signature; M1 cannot forge it."
stop; sleep 2

hdr "BONUS - range proof: M4 dishonestly encrypts v=3"
fresh_log; srv --weak no-range-proof
note "WEAK (no-range-proof): the server does not check the OR proof"
mem --name M1 --weak no-range-proof --vote no
mem --name M2 --weak no-range-proof --vote no
mem --name M3 --weak no-range-proof --vote no
mem --name M4 --weak no-range-proof --bad-vote 3
mem --name M1 --weak no-range-proof --tally --tally-share
mem --name M3 --weak no-range-proof --tally-share
mem --name M5 --weak no-range-proof --tally-share
grep -E 'WEAK no-range|DECRYPTED' runtime/logs/server.log | cut -c1-120
concl "3 honest NO + 1 cheater = 'YES=3 NO=1, PASSED'. The cheater outvoted everyone."
stop; sleep 1
fresh_log; srv
note "SECURE: the OR proof is checked"
mem --name M4 --bad-vote 3
grep -E 'rejected' runtime/logs/server.log | cut -c1-120
concl "v=3 cannot prove 'v is 0 or 1', so the ballot is refused."
stop
hdr "VOTE + A7 DONE"
