# Recording script - Attack A5 (cheating member in the vault opening)
$proj = Split-Path $PSScriptRoot -Parent
Set-Location $proj
$py = Join-Path $proj ".venv\Scripts\python.exe"
function Hdr($t){ Write-Host ""; Write-Host ("=" * 62) -ForegroundColor Cyan; Write-Host "  $t" -ForegroundColor Yellow; Write-Host ("=" * 62) -ForegroundColor Cyan }
function Note($t){ Write-Host ">> $t" -ForegroundColor Green }
function Show($t){ Write-Host ""; Write-Host $t -ForegroundColor Magenta }
function Srv($a){ Start-Process $py $a -WorkingDirectory $proj -PassThru -WindowStyle Hidden }
function Mem($a){ & $py -m treasury.member --login interactive @a }

Hdr "ATTACK A5 - Cheating member in the vault opening"
Write-Host "M3 sends a wrong decryption share (d_3 * g) instead of d_3."
Start-Sleep 3

Hdr "PART 1 - WEAK (no-proof): shares sent with no proof"
Remove-Item runtime\logs\*.log -ErrorAction SilentlyContinue
$srv = Srv '-m treasury.server --weak no-proof'; Start-Sleep 2
Note "M1 opens, M3 CHEATS, M5 - all with no proof"
Mem @('--name','M1','--weak','no-proof','--open','--share')
Mem @('--name','M3','--weak','no-proof','--share','--cheat')
Mem @('--name','M5','--weak','no-proof','--share')
Start-Sleep 2
Show "--- Result on the server: ---"
Get-Content runtime\logs\server.log | Select-String 'accepted|did NOT open'
Write-Host "   => The vault does NOT open, and nobody can tell WHO cheated." -ForegroundColor Green
Stop-Process $srv.Id -ErrorAction SilentlyContinue
Start-Sleep 4

Hdr "PART 2 - SECURE: every share carries a proof"
Remove-Item runtime\logs\*.log -ErrorAction SilentlyContinue
$srv = Srv '-m treasury.server'; Start-Sleep 2
Note "M1 opens, M3 CHEATS (rejected), M5 ok, then M2 joins instead"
Mem @('--name','M1','--open','--share')
Mem @('--name','M3','--share','--cheat')
Mem @('--name','M5','--share')
Mem @('--name','M2','--share')
Start-Sleep 2
Show "--- Result on the server: ---"
Get-Content runtime\logs\server.log | Select-String 'proof OK|proof FAILED|OPENED'
Write-Host "   => M3's cheat is caught (proof FAILED); the vault OPENS with M1, M5, M2." -ForegroundColor Green
Stop-Process $srv.Id -ErrorAction SilentlyContinue
Start-Sleep 2
Hdr "A5 DONE"
