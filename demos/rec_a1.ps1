# Recording script - Attack A1 (unsigned-handshake MITM)
$proj = Split-Path $PSScriptRoot -Parent
Set-Location $proj
$py = Join-Path $proj ".venv\Scripts\python.exe"
function Hdr($t){ Write-Host ""; Write-Host ("=" * 62) -ForegroundColor Cyan; Write-Host "  $t" -ForegroundColor Yellow; Write-Host ("=" * 62) -ForegroundColor Cyan }
function Note($t){ Write-Host ">> $t" -ForegroundColor Green }
function Show($t){ Write-Host ""; Write-Host $t -ForegroundColor Magenta }
function Srv($a){ Start-Process $py $a -WorkingDirectory $proj -PassThru -WindowStyle Hidden }

Hdr "ATTACK A1 - Unsigned-handshake man-in-the-middle"
Write-Host "GROUP 16001538-16002370-16003976-16004861"
Write-Host "Mallory is a proxy on port 6000; the member connects to her, not the server."
Start-Sleep 3

Hdr "PART 1 - WEAK: nobody signs the handshake"
Remove-Item runtime\logs\*.log -ErrorAction SilentlyContinue
$srv = Srv '-m treasury.server --weak unsigned-handshake'; Start-Sleep 2
$mal = Srv '-m treasury.mallory --attack A1 --weak unsigned-handshake --member M1 --tamper'; Start-Sleep 2
Note "M1 connects THROUGH Mallory (port 6000) and sends 'spend 50 pizza'"
Start-Sleep 1
& $py -m treasury.member --name M1 --port 6000 --weak unsigned-handshake --spend 50 pizza
Start-Sleep 2
Show "--- What Mallory SAW (she read M1's whole login in clear): ---"
Get-Content runtime\logs\mallory.log | Select-String 'MITM established|SAW member->server|RECORDED'
Show "--- Mallory TAMPERED the amount -> the server REJECTS it (signature INVALID): ---"
Get-Content runtime\logs\server.log | Select-String 'signature INVALID'
Write-Host "   => Mallory can READ but cannot FORGE a signed request." -ForegroundColor Green
Stop-Process $mal.Id,$srv.Id -ErrorAction SilentlyContinue
Start-Sleep 4

Hdr "PART 2 - SECURE: the server signs the handshake"
Remove-Item runtime\logs\*.log -ErrorAction SilentlyContinue
$srv = Srv '-m treasury.server'; Start-Sleep 2
$mal = Srv '-m treasury.mallory --attack A1 --member M1 --tamper'; Start-Sleep 2
Note "M1 connects THROUGH Mallory again, but now checks the server's signature"
Start-Sleep 1
& $py -m treasury.member --name M1 --port 6000 --spend 50 pizza
Start-Sleep 2
Show "   => M1 REJECTS the handshake: 'server signature INVALID'. Mallory cannot sign"
Write-Host "      as the server, so the proxy never opens. Attack STOPPED." -ForegroundColor Green
Stop-Process $mal.Id,$srv.Id -ErrorAction SilentlyContinue
Start-Sleep 2
Hdr "A1 DONE"
