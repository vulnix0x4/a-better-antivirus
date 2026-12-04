<#
.SYNOPSIS
  Updates from the last release to this build, then uses the PC the way a
  person does, and fails if ABA freezes or flags anything.

.DESCRIPTION
  What used to need a test PC by hand, on a throwaway CI runner:
    1. Chrome and Edge are used once before ABA is there (like on any PC).
    2. The last published ABA-Setup.exe installs, with a few settings.
    3. This build's ABA-Setup.exe goes over it: the service must come back on
       the new files, with every setting and every bait kept.
    4. Normal use, every program started the way a double-click starts it:
       Chrome and Edge browsing (past the minute after which Edge reads every
       Desktop shortcut), Firefox started for the first time (it looks through
       the other browsers' profiles to offer an import), File Explorer on the
       Desktop and Documents, git cloning a repository.
    5. Nothing may be frozen and no alert may be raised.

  DO NOT run this on a PC you care about. It only runs on a CI runner (or with
  -Force).
#>
param(
    # This build's ABA-Setup.exe.
    [Parameter(Mandatory)][string]$Setup,
    # This build's SHA256SUMS.txt: the aba.exe the update must leave installed.
    [Parameter(Mandatory)][string]$Sums,
    # The last release's ABA-Setup.exe; without it, this build is installed fresh.
    [string]$PrevSetup,
    # scripts/medium: starts a program with the desktop's own token.
    [Parameter(Mandatory)][string]$Medium,
    [ValidateSet('amd64', 'arm64')][string]$Arch = 'amd64',
    [switch]$Force
)

$ErrorActionPreference = 'Stop'
if ($env:GITHUB_ACTIONS -ne 'true' -and -not $Force) {
    throw 'This installs ABA for real. It only runs on a CI runner (or with -Force, on a machine you can throw away).'
}
[Console]::OutputEncoding = [Text.UTF8Encoding]::new()

$Setup = (Resolve-Path $Setup).Path
$Medium = (Resolve-Path $Medium).Path
$installDir = Join-Path $env:ProgramFiles 'File Access Monitor'
$aba = Join-Path $installDir 'aba.exe'
$data = Join-Path $env:ProgramData 'FileAccessMonitor'
$logDir = Join-Path ([IO.Path]::GetTempPath()) 'aba-normal-use'
New-Item -ItemType Directory -Force $logDir | Out-Null
$script:started = @()

function Step($n) { Write-Host "`n=== $n ===" -ForegroundColor Cyan }
function Ok($m) { Write-Host "  ok    $m" -ForegroundColor Green }
function Fail($m) {
    Write-Host "  FAIL  $m" -ForegroundColor Red
    foreach ($f in Get-ChildItem $logDir -Filter *.log -ErrorAction SilentlyContinue) { Write-Host "--- $($f.Name) ---"; Get-Content $f.FullName -Tail 40 }
    if (Test-Path $aba) { & $aba release 2>&1 | Out-Host }
    if (Test-Path "$data\service.log") { Write-Host '--- service.log (tail) ---'; Get-Content "$data\service.log" -Tail 150 }
    exit 1
}
function Check($cond, $m) { if ($cond) { Ok $m } else { Fail $m } }
function WaitFor([scriptblock]$cond, [int]$seconds = 30) {
    $t = Get-Date
    while (((Get-Date) - $t).TotalSeconds -lt $seconds) { $r = & $cond; if ($r) { return $r }; Start-Sleep -Milliseconds 500 }
    return $null
}
function Sha([string]$p) { (Get-FileHash $p -Algorithm SHA256).Hash.ToLower() }
function Run-Setup([string]$exe, [string]$name, [string[]]$more = @()) {
    $log = Join-Path $logDir "$name.log"
    $argv = @('/VERYSILENT', '/SUPPRESSMSGBOXES', '/NORESTART', "/LOG=`"$log`"") + $more
    $p = Start-Process -FilePath $exe -ArgumentList $argv -PassThru
    $null = $p.Handle
    if (-not $p.WaitForExit(300000)) { $p.Kill(); Fail "${name}: the installer was still running after 5 minutes" }
    Write-Host "  $name $($more -join ' ') -> exit code $($p.ExitCode)"
    return $p.ExitCode
}
function Config { Get-Content "$data\config.json" -Raw | ConvertFrom-Json }
function State { Get-Content "$data\state.json" -Raw | ConvertFrom-Json }
function BaitPaths { @((State).baits.PSObject.Properties | ForEach-Object { $_.Value.files.path }) | Sort-Object }
function Alerts { if (Test-Path "$data\alerts") { Get-ChildItem "$data\alerts\*.json" | ForEach-Object { Get-Content $_ -Raw | ConvertFrom-Json } } }
function Running { $s = Get-Service FileAccessMonitor -ErrorAction SilentlyContinue; $s -and $s.Status -eq 'Running' }
function IsSuspended([int]$procId) {
    $p = Get-Process -Id $procId -ErrorAction SilentlyContinue
    if (-not $p) { return $false }
    foreach ($t in $p.Threads) {
        try { if ($t.ThreadState -ne 'Wait' -or $t.WaitReason -ne 'Suspended') { return $false } } catch { return $false }
    }
    return $true
}
# Starts a program as a double-click would (the desktop's token, not the
# runner's administrator one) and returns its process ID.
function Open([string]$exe, [string[]]$argv = @()) {
    $procId = & $Medium -shell $exe @argv
    # No desktop session on this machine: the next best, an ordinary
    # (medium-integrity) program.
    if ($LASTEXITCODE -or -not "$procId".Trim()) { $procId = & $Medium $exe @argv }
    if ($LASTEXITCODE -or -not "$procId".Trim()) { Fail "couldn't start $exe" }
    $script:started += [int]"$procId".Trim()
    return [int]"$procId".Trim()
}
function CloseAll {
    foreach ($n in 'chrome', 'msedge', 'firefox') { Get-Process $n -ErrorAction SilentlyContinue | ForEach-Object { $null = $_.CloseMainWindow() } }
    Start-Sleep -Seconds 3
    foreach ($n in 'chrome', 'msedge', 'firefox') { & taskkill.exe /F /T /IM "$n.exe" 2>&1 | Out-Null }
}
function FirstOf([string[]]$paths) { $paths | Where-Object { $_ -and (Test-Path $_) } | Select-Object -First 1 }

$chrome = FirstOf @("$env:ProgramFiles\Google\Chrome\Application\chrome.exe", "${env:ProgramFiles(x86)}\Google\Chrome\Application\chrome.exe")
$edge = FirstOf @("${env:ProgramFiles(x86)}\Microsoft\Edge\Application\msedge.exe", "$env:ProgramFiles\Microsoft\Edge\Application\msedge.exe")
$firefox = FirstOf @("$env:ProgramFiles\Mozilla Firefox\firefox.exe", "${env:ProgramFiles(x86)}\Mozilla Firefox\firefox.exe")
$git = (Get-Command git.exe -ErrorAction SilentlyContinue).Source

# ---------------------------------------------------------------- before ABA
Step 'Before ABA: the browsers are there and have been used'
if (-not $firefox) {
    # Mozilla's own installer, from Mozilla.
    $fx = Join-Path $logDir 'firefox-setup.exe'
    $os = if ($Arch -eq 'arm64') { 'win64-aarch64' } else { 'win64' }
    & curl.exe -sSL --fail --retry 3 -o $fx "https://download.mozilla.org/?product=firefox-latest-ssl&os=$os&lang=en-US"
    if ($LASTEXITCODE) { Fail 'could not download Firefox' }
    $p = Start-Process $fx -ArgumentList '/S' -PassThru; $null = $p.Handle
    if (-not $p.WaitForExit(300000)) { Fail 'the Firefox installer hung' }
    $firefox = FirstOf @("$env:ProgramFiles\Mozilla Firefox\firefox.exe")
}
Check $chrome "Chrome: $chrome"
Check $edge "Edge: $edge"
Check $firefox "Firefox: $firefox"
Check $git "git: $git"
Check (-not (Test-Path "$env:APPDATA\Mozilla\Firefox\profiles.ini")) 'Firefox has never been started here (its first start comes with ABA on)'
# Chrome and Edge get used before ABA arrives, so ABA plants its fake profile
# inside them and Firefox's first start finds their profiles to import from.
Open $chrome @('--no-first-run', '--no-default-browser-check', 'https://example.com/') | Out-Null
Open $edge @('--no-first-run', '--no-default-browser-check', 'https://example.org/') | Out-Null
Check (WaitFor { (Test-Path "$env:LOCALAPPDATA\Google\Chrome\User Data\Local State") -and (Test-Path "$env:LOCALAPPDATA\Microsoft\Edge\User Data\Local State") } 60) 'Chrome and Edge made their profiles'
Start-Sleep -Seconds 5
CloseAll
$script:started = @()

# ---------------------------------------------------------------- install, update
$topic = 'aba-ci-' + [guid]::NewGuid().ToString('N').Substring(0, 16)
if ($PrevSetup) {
    $PrevSetup = (Resolve-Path $PrevSetup).Path
    Step 'The last release installs, with phone alerts and the clipboard bait on'
    Check ((Run-Setup $PrevSetup 'previous' @("/NTFYTOPIC=$topic", '/AUTOUPDATE=0', '/CLIPPERS=1')) -eq 0) 'the last release''s installer reported success'
    Check (WaitFor { Running } 60) 'its service is running'
    $oldVersion = ((& $aba --version) -split ' ')[-1]
    $oldSha = Sha $aba
    Ok "installed $oldVersion"
    Check (WaitFor { @(BaitPaths).Count -ge 10 } 60) "$(@(BaitPaths).Count) baits planted"
    Start-Sleep -Seconds 5
    $baitsBefore = BaitPaths

    Step 'This build goes over it, the way an update does'
    Check ((Run-Setup $Setup 'update' @()) -eq 0) 'this build''s installer reported success'
} else {
    Step 'This build installs'
    Check ((Run-Setup $Setup 'install' @("/NTFYTOPIC=$topic", '/AUTOUPDATE=0', '/CLIPPERS=1')) -eq 0) 'the installer reported success'
}

$expected = $null
foreach ($line in Get-Content $Sums) {
    $f = $line -split '\s+', 2
    if ($f.Count -eq 2 -and $f[1].Trim() -match "^aba_v?[^_]+_windows_$Arch\.exe$") { $expected = $f[0].ToLower() }
}
if (-not $expected) { throw "No aba_<tag>_windows_$Arch.exe in $Sums" }
Check ((Sha $aba) -eq $expected) 'aba.exe is this build''s, byte for byte'
Check ((Sha (Join-Path $installDir 'famsvc.exe')) -eq $expected) 'and so is the copy the service runs'
Check (WaitFor { Running } 60) 'the service is running'
$svcExe = (Get-CimInstance Win32_Service -Filter "Name='FileAccessMonitor'").ProcessId
Check ($svcExe -and (Get-Process -Id $svcExe).Path -eq (Join-Path $installDir 'famsvc.exe')) 'on the new files'
$cfg = Config
Check ($cfg.clipboardBait -eq $true) 'the clipboard bait is still on'
Check ($cfg.autoUpdate -eq $false) 'automatic updates are still off'
if ($PrevSetup) {
    Check (WaitFor { @(BaitPaths).Count -ge @($baitsBefore).Count } 60) 'the baits are all back after the restart'
    $baitsAfter = BaitPaths
    $gone = @($baitsBefore | Where-Object { $baitsAfter -notcontains $_ })
    Check ($gone.Count -eq 0) "no bait was lost or moved by the update$(if ($gone) { ': ' + ($gone -join ', ') })"
}
& $aba doctor
if ($LASTEXITCODE) { Fail "aba doctor exited $LASTEXITCODE" }
Ok 'aba doctor is happy'

# ---------------------------------------------------------------- normal use
Step 'Normal use: browsing, Firefox''s first start, File Explorer, git'
$alertsBefore = @(Alerts | ForEach-Object { $_.id })
$t0 = Get-Date
$cp = Open $chrome @('--no-first-run', '--no-default-browser-check', 'https://www.wikipedia.org/', 'https://github.com/')
$ep = Open $edge @('--no-first-run', '--no-default-browser-check', 'https://www.bing.com/', 'https://learn.microsoft.com/')
Start-Sleep -Seconds 5
$fp = Open $firefox @('https://www.mozilla.org/')
Check (WaitFor { Test-Path "$env:APPDATA\Mozilla\Firefox\profiles.ini" } 60) 'Firefox made its first profile'
$xp = Open "$env:WINDIR\explorer.exe" @([Environment]::GetFolderPath('Desktop'))
Open "$env:WINDIR\explorer.exe" @([Environment]::GetFolderPath('MyDocuments')) | Out-Null
$repo = Join-Path $env:USERPROFILE 'source\hello-world'
Remove-Item -Recurse -Force $repo -ErrorAction SilentlyContinue
$gp = Open $git @('clone', '--quiet', 'https://github.com/octocat/Hello-World.git', $repo)
Check (WaitFor { -not (Get-Process -Id $gp -ErrorAction SilentlyContinue) } 90) 'git clone finished'
Check (Test-Path (Join-Path $repo 'README')) 'and the repository is there'

# Edge reads every Desktop shortcut about a minute after it starts (issue
# #35), Firefox's import probe runs during its first minutes: wait them out,
# looking for a frozen program all along.
$frozenSeen = @{}
while (((Get-Date) - $t0).TotalSeconds -lt 100) {
    foreach ($n in 'chrome', 'msedge', 'firefox', 'git', 'explorer') {
        foreach ($p in Get-Process $n -ErrorAction SilentlyContinue) {
            if (IsSuspended $p.Id) { $frozenSeen["$n ($($p.Id))"] = $true }
        }
    }
    Start-Sleep -Seconds 2
}

Step 'Nothing was frozen and nothing was flagged'
$all = @(Alerts | Where-Object { $alertsBefore -notcontains $_.id })
# A read ABA judged legitimate is only noted (tier info, no popup, nothing
# done): Edge reading the Desktop a minute after it starts is one (#35).
# Anything more is a false alarm a person would see.
# (Not @($_.actions).Count: @($null) has one item.)
$noted = @($all | Where-Object { $_.tier -eq 'info' -and -not ($_.actions | Where-Object { $_ }) })
$notedIds = @($noted | ForEach-Object { $_.id })
$new = @($all | Where-Object { $notedIds -notcontains $_.id })
foreach ($a in $noted) { Write-Host "  noted (fine): $($a.title) [$($a.verdict.reasons -join '; ')]" }
foreach ($a in $new) { $a.process.connections = $null; Write-Host "  alert: $($a | ConvertTo-Json -Depth 4 -Compress)" }
$frozen = @((State).frozen)
foreach ($f in $frozen) { if ($f) { Write-Host "  frozen: $($f | ConvertTo-Json -Depth 3 -Compress)" } }
Check ($frozenSeen.Count -eq 0) "no program was frozen$(if ($frozenSeen.Count) { ': ' + ($frozenSeen.Keys -join ', ') })"
Check (-not ($frozen | Where-Object { $_ })) 'ABA holds nothing frozen'
Check ($new.Count -eq 0) "no warning or alert was raised ($($new.Count))"
foreach ($x in @(@{ n = 'Chrome'; p = 'chrome' }, @{ n = 'Edge'; p = 'msedge' }, @{ n = 'Firefox'; p = 'firefox' })) {
    Check (Get-Process $x.p -ErrorAction SilentlyContinue) "$($x.n) is still running"
}
CloseAll
Check (Running) 'the service is still running'
Write-Host "`nAll normal-use checks passed." -ForegroundColor Green
