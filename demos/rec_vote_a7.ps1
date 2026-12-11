# Recording script - Milestone 3 private vote + Attack A7 (changed ballot) + bonus range proof
# Needs the fresh-start keys/vault (founder). Linux/macOS twin: rec_vote_a7.sh
$proj = Split-Path $PSScriptRoot -Parent
Set-Location $proj
$py = Join-Path $proj ".venv\Scripts\python.exe"
$script:bg = @()
function Hdr($t){ Write-Host ""; Write-Host ("=" * 66) -ForegroundColor Cyan; Write-Host "  $t" -ForegroundColor Yellow; Write-Host ("=" * 66) -ForegroundColor Cyan; Start-Sleep 2 }
function Note($t){ Write-Host ">> $t" -ForegroundColor Green }
function Show($t){ Write-Host ""; Write-Host $t -ForegroundColor Magenta }
function Concl($t){ Write-Host "   => $t" -ForegroundColor Green; Start-Sleep 5 }
function Bg($mod, $a){ Write-Host "$ python -m treasury.$mod $a" -ForegroundColor Cyan; $script:bg += Start-Process $py "-m treasury.$mod $a" -WorkingDirectory $proj -PassThru -WindowStyle Hidden; Start-Sleep 2 }
function StopAll(){ foreach($p in $script:bg){ Stop-Process $p.Id -ErrorAction SilentlyContinue }; $script:bg = @(); Start-Sleep 1 }
function Mem($a){ Write-Host ("$ python -m treasury.member " + ($a -join ' ')) -ForegroundColor Cyan; & $py -m treasury.member --login interactive @a 2>&1 | ForEach-Object { "$_" } | Select-String -NotMatch 'frame \d+ (to|from)|logged in' | Select-String ' -> |DISHONEST|refusing|is open' }
function Fresh(){ Remove-Item runtime\logs\*.log -ErrorAction SilentlyContinue }
function SrvLog($pat){ Get-Content runtime\logs\server.log | Select-String $pat }
$W = @('--weak','unsigned-handshake','--weak','unsigned-ballots')
$H = @('--weak','unsigned-handshake')
$R = @('--weak','no-range-proof')

Hdr "MILESTONE 3 - private spending vote"
Write-Host "A signed spend request opens a vote. Each member encrypts v in {0,1} under the"
Write-Host "vault key h, signs it (+ OR proof that v is 0 or 1). Only the TOTAL is decrypted."
Start-Sleep 3

Hdr "PART 1 - M1's spend request opens vote #k; five members vote"
Fresh; Bg 'server' ''
Mem @('--name','M1','--spend','50','pizza')
Mem @('--name','M1','--vote','yes')
Mem @('--name','M2','--vote','no')
Mem @('--name','M3','--vote','yes')
Mem @('--name','M4','--vote','yes')
Mem @('--name','M5','--vote','no')
Show "--- Server log: ballots are stored encrypted, no vote in the clear ---"
SrvLog 'vote #\d+ opened|ballot from .* recorded'
Start-Sleep 2

Hdr "PART 2 - tally: aggregate, then M1, M3, M5 decrypt only the total"
Mem @('--name','M1','--tally','--tally-share')
Mem @('--name','M3','--tally-share')
Mem @('--name','M5','--tally-share')
SrvLog 'tally started|DECRYPTED'
Concl "YES=3 NO=2, passes (T >= 3). No single vote was ever decrypted."
StopAll

Hdr "ATTACK A7 - step 1: goal + weakness"
Write-Host "Mallory sits in front of M2 (proxy from A1) and wants to add a yes vote."
Write-Host "Weakness: --weak unsigned-ballots (ballots are not signed)."
Write-Host "(unsigned-handshake is on too, so she can read the channel, like in A1.)"
Start-Sleep 4

Hdr "ATTACK A7 - step 2: weak run, Mallory multiplies M2's c2 by g"
Fresh; Bg 'server' '--weak unsigned-handshake --weak unsigned-ballots'
Bg 'mallory' '--attack A7 --weak unsigned-handshake --member M2'
Mem (@('--name','M1') + $W + @('--spend','50','pizza'))
Mem (@('--name','M1') + $W + @('--vote','yes'))
Mem (@('--name','M2') + $W + @('--vote','no','--port','6000'))
Mem (@('--name','M3') + $W + @('--vote','no'))
Mem (@('--name','M4') + $W + @('--vote','yes'))
Mem (@('--name','M5') + $W + @('--vote','no'))
Show "--- Mallory's log ---"
Get-Content runtime\logs\mallory.log | Select-String 'MITM established|A7 TAMPER'
Start-Sleep 3

Hdr "ATTACK A7 - step 3: the damage"
Write-Host "Real votes: yes, no, no, yes, no  ->  2 yes (should NOT pass)"
Mem (@('--name','M1') + $W + @('--tally','--tally-share'))
Mem (@('--name','M3') + $W + @('--tally-share'))
Mem (@('--name','M5') + $W + @('--tally-share'))
SrvLog 'WEAK unsigned-ballots: NOT checking a signature|DECRYPTED'
Concl "Total is off by one: YES=3, the request PASSES. Nobody decrypted anything."
StopAll

Hdr "ATTACK A7 - step 4: signed ballots (no unsigned-ballots)"
Note "Same proxy, ballots now signed. Mallory changes c2 again:"
Fresh; Bg 'server' '--weak unsigned-handshake'
Bg 'mallory' '--attack A7 --weak unsigned-handshake --member M2'
Mem (@('--name','M1') + $H + @('--spend','50','pizza'))
Mem (@('--name','M2') + $H + @('--vote','no','--port','6000'))
Get-Content runtime\logs\mallory.log | Select-String 'A7 TAMPER'
SrvLog 'ballot from M2'
Show "--- The check (treasury/server.py) ---"
Select-String -Path treasury\server.py -Pattern 'voting.verify_ballot\('
Select-String -Path treasury\voting.py -Pattern 'return \["ballot", group'
Concl "The signature covers (name, vote #, c1, c2): c2*g fails it, the ballot is rejected."
StopAll
Note "Fully secure (no --weak at all): M2 already rejects Mallory's handshake:"
Fresh; Bg 'server' ''; Bg 'mallory' '--attack A7 --member M2'
Mem @('--name','M2','--port','6000','--vote','no')
Get-Content runtime\logs\M2.log | Select-String 'handshake' | Select-Object -Last 1
Concl "Without the A1 weakness Mallory cannot even sit in the middle."
StopAll

Hdr "BONUS - range proof: M4 dishonestly encrypts v=3"
Fresh; Bg 'server' '--weak no-range-proof'
Note "WEAK (no-range-proof): the server does not check the OR proof"
Mem (@('--name','M1') + $R + @('--spend','50','pizza'))
Mem (@('--name','M1') + $R + @('--vote','no'))
Mem (@('--name','M2') + $R + @('--vote','no'))
Mem (@('--name','M3') + $R + @('--vote','no'))
Mem (@('--name','M4') + $R + @('--bad-vote','3'))
Mem (@('--name','M1') + $R + @('--tally','--tally-share'))
Mem (@('--name','M3') + $R + @('--tally-share'))
Mem (@('--name','M5') + $R + @('--tally-share'))
SrvLog 'DECRYPTED'
Concl "3 honest NO + 1 cheater = 'YES=3, PASSED'. One member outvoted everyone."
StopAll
Fresh; Bg 'server' ''
Note "SECURE: the OR proof is checked"
Mem @('--name','M1','--spend','50','pizza')
Mem @('--name','M4','--bad-vote','3')
SrvLog 'rejected'
Concl "v=3 cannot prove 'v is 0 or 1', so the ballot is refused."
StopAll
Hdr "VOTE + A7 DONE"
