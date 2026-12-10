# Recording script - Attack A4 (replayed non-interactive login)
$proj = Split-Path $PSScriptRoot -Parent
Set-Location $proj
$py = Join-Path $proj ".venv\Scripts\python.exe"
function Hdr($t){ Write-Host ""; Write-Host ("=" * 62) -ForegroundColor Cyan; Write-Host "  $t" -ForegroundColor Yellow; Write-Host ("=" * 62) -ForegroundColor Cyan }
function Note($t){ Write-Host ">> $t" -ForegroundColor Green }
function Show($t){ Write-Host ""; Write-Host $t -ForegroundColor Magenta }
function Srv($a){ Start-Process $py $a -WorkingDirectory $proj -PassThru -WindowStyle Hidden }

Hdr "ATTACK A4 - Replayed login (bonus)"
Write-Host "The non-interactive login leaves the nonce N out of the hash (weak)."
Write-Host "Mallory records M1's login, then replays it while M1 is OFF."
Start-Sleep 3

Hdr "PART 1 - WEAK (no-nonce): record then replay"
Remove-Item runtime\logs\*.log, "$proj\runtime\data\mallory\recorded_login_M1.json" -ErrorAction SilentlyContinue
$srv = Srv '-m treasury.server --weak unsigned-handshake --weak no-nonce'; Start-Sleep 2
$mal = Srv '-m treasury.mallory --attack A1 --weak unsigned-handshake --member M1'; Start-Sleep 2
Note "M1 logs in ONCE (non-interactive); Mallory records (R, z)"
Start-Sleep 1
& $py -m treasury.member --name M1 --port 6000 --weak unsigned-handshake --weak no-nonce --login noninteractive
Start-Sleep 1; Stop-Process $mal.Id -ErrorAction SilentlyContinue; Start-Sleep 1
Note "M1 is now OFF. Mallory replays the OLD (R, z):"
Start-Sleep 1
& $py -m treasury.mallory --attack A4 --weak unsigned-handshake --member M1
Start-Sleep 1
Show "--- Result: ---"
Get-Content runtime\logs\mallory.log | Select-String 'A4 SUCCESS|replaying the OLD'
Write-Host "   => A4 SUCCESS: logged in as M1 with a replayed login, M1 not even running." -ForegroundColor Green
Stop-Process $srv.Id -ErrorAction SilentlyContinue
Start-Sleep 4

Hdr "PART 2 - SECURE: N is inside the hash and used only once"
Remove-Item runtime\logs\*.log -ErrorAction SilentlyContinue
$srv = Srv '-m treasury.server --weak unsigned-handshake'; Start-Sleep 2
Note "Mallory replays the SAME old login against the secure server:"
Start-Sleep 1
& $py -m treasury.mallory --attack A4 --weak unsigned-handshake --member M1
Start-Sleep 1
Show "--- Result: ---"
Get-Content runtime\logs\server.log | Select-String 'g\^z = R|FAILED|rejected'
Write-Host "   => STOPPED: the proof does not verify, because N is back in the hash." -ForegroundColor Green
Stop-Process $srv.Id -ErrorAction SilentlyContinue
Start-Sleep 2
Hdr "A4 DONE"
