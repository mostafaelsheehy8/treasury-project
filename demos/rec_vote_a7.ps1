# Recording script - Milestone 3 private vote + Attack A7 (+ bonus range proof)
# Needs the fresh-start keys/vault (founder). Linux/macOS twin: rec_vote_a7.sh
$proj = Split-Path $PSScriptRoot -Parent
Set-Location $proj
$py = Join-Path $proj ".venv\Scripts\python.exe"
function Hdr($t){ Write-Host ""; Write-Host ("=" * 62) -ForegroundColor Cyan; Write-Host "  $t" -ForegroundColor Yellow; Write-Host ("=" * 62) -ForegroundColor Cyan; Start-Sleep 2 }
function Note($t){ Write-Host ">> $t" -ForegroundColor Green }
function Show($t){ Write-Host ""; Write-Host $t -ForegroundColor Magenta }
function Concl($t){ Write-Host "   => $t" -ForegroundColor Green; Start-Sleep 5 }
function Srv($a){ Write-Host "$ python -m treasury.server $a" -ForegroundColor Cyan; $p = Start-Process $py "-m treasury.server $a" -WorkingDirectory $proj -PassThru -WindowStyle Hidden; Start-Sleep 2; $p }
function Mem($a){ Write-Host ("$ python -m treasury.member " + ($a -join ' ')) -ForegroundColor Cyan; & $py -m treasury.member --login interactive @a 2>&1 | ForEach-Object { "$_" } | Select-String -NotMatch 'frame \d+ (to|from)' | Select-String ' -> |DISHONEST|A7:|refusing' }
function Fresh(){ Remove-Item runtime\logs\*.log -ErrorAction SilentlyContinue; Remove-Item runtime\data\M*\ballot_seq.txt -ErrorAction SilentlyContinue }

Hdr "MILESTONE 3 - private spending vote"
Write-Host "Each member encrypts v in {0,1} under the treasury key h, signs it,"
Write-Host "and proves (OR proof) that v is 0 or 1. Only the TOTAL is decrypted."
Start-Sleep 3

Hdr "PART 1 - five members vote: yes, no, yes, yes, no"
Fresh; $srv = Srv ''
Mem @('--name','M1','--vote','yes')
Mem @('--name','M2','--vote','no')
Mem @('--name','M3','--vote','yes')
Mem @('--name','M4','--vote','yes')
Mem @('--name','M5','--vote','no')
Show "--- What the server stored (encrypted only, no vote visible): ---"
Get-Content runtime\logs\server.log | Select-String 'range proof OK|recorded'
Start-Sleep 2

Hdr "PART 2 - tally: aggregate, then any 3 members decrypt the total"
Mem @('--name','M1','--tally','--tally-share')
Mem @('--name','M3','--tally-share')
Mem @('--name','M5','--tally-share')
Show "--- Result on the server: ---"
Get-Content runtime\logs\server.log | Select-String 'tally started|tally share from .* accepted|DECRYPTED'
Write-Host ("tally_result.txt: " + (Get-Content runtime\data\server\tally_result.txt))
Concl "YES=3 NO=2. Nobody (server or members) learned any single vote."
Stop-Process $srv.Id -ErrorAction SilentlyContinue; Start-Sleep 2

Hdr "ATTACK A7 - WEAK (unsigned-ballots): M1 stuffs a ballot as M2"
Fresh; $srv = Srv '--weak unsigned-ballots'
Mem @('--name','M1','--weak','unsigned-ballots','--stuff-vote','yes','--stuff-as','M2')
Show "--- Server log: ---"
Get-Content runtime\logs\server.log | Select-String 'WEAK|ballot from M2'
Concl "The forged ballot counts as M2's vote."
Stop-Process $srv.Id -ErrorAction SilentlyContinue; Start-Sleep 2

Hdr "ATTACK A7 - SECURE: the same attempt is rejected"
Fresh; $srv = Srv ''
Mem @('--name','M1','--stuff-vote','yes','--stuff-as','M2')
Show "--- Server log: ---"
Get-Content runtime\logs\server.log | Select-String 'rejected'
Concl "A ballot must carry M2's own signature; M1 cannot forge it."
Stop-Process $srv.Id -ErrorAction SilentlyContinue; Start-Sleep 2

Hdr "BONUS - range proof: M4 dishonestly encrypts v=3"
Fresh; $srv = Srv '--weak no-range-proof'
Note "WEAK (no-range-proof): the server does not check the OR proof"
Mem @('--name','M1','--weak','no-range-proof','--vote','no')
Mem @('--name','M2','--weak','no-range-proof','--vote','no')
Mem @('--name','M3','--weak','no-range-proof','--vote','no')
Mem @('--name','M4','--weak','no-range-proof','--bad-vote','3')
Mem @('--name','M1','--weak','no-range-proof','--tally','--tally-share')
Mem @('--name','M3','--weak','no-range-proof','--tally-share')
Mem @('--name','M5','--weak','no-range-proof','--tally-share')
Get-Content runtime\logs\server.log | Select-String 'WEAK no-range|DECRYPTED'
Concl "3 honest NO + 1 cheater = 'YES=3 NO=1, PASSED'. The cheater outvoted everyone."
Stop-Process $srv.Id -ErrorAction SilentlyContinue; Start-Sleep 1
Fresh; $srv = Srv ''
Note "SECURE: the OR proof is checked"
Mem @('--name','M4','--bad-vote','3')
Get-Content runtime\logs\server.log | Select-String 'rejected'
Concl "v=3 cannot prove 'v is 0 or 1', so the ballot is refused."
Stop-Process $srv.Id -ErrorAction SilentlyContinue
Hdr "VOTE + A7 DONE"
