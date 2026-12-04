<#
.SYNOPSIS
  Updates an older ABA to this build, then uses the PC the way a person does,
  and fails if ABA freezes or flags anything.

.DESCRIPTION
  What used to need a test PC by hand, on a throwaway CI runner:
    1. The apps people have are there before ABA: Chrome and Edge used once,
       and with -Apps also Discord, Telegram, VS Code and Bitwarden installed.
    2. An older published ABA-Setup.exe installs (-PrevSetup).
    3. This build goes over it, either with its ABA-Setup.exe (-How setup) or
       the way ABA updates itself (-How auto: the new aba.exe in the updates
       folder, run as SYSTEM with `update apply`, exactly what the service
       does once it has downloaded and verified a release). The service must
       come back on the new files with every setting and bait kept.
    4. Normal use, every program started the way a double-click starts it:
       Chrome and Edge browsing (past the minute after which Edge reads every
       Desktop shortcut), Firefox started for the first time (it looks through
       the other browsers' profiles to offer an import), File Explorer on the
       Desktop and Documents, git cloning a repository; with -Apps also
       Discord's first start (it updates its own files), Telegram, VS Code,
       Bitwarden, npm and pip installing packages. (Not robocopy or xcopy
       copying Documents: stealers have Windows' copy tools do their reading,
       so ABA stops those by design, and the person clicks "It's mine".)
    5. No program may ever be frozen, and nothing may be raised beyond a quiet
       "looks legitimate" note.

  DO NOT run this on a PC you care about. It only runs on a CI runner (or with
  -Force).
#>
param(
    # This build's ABA-Setup.exe.
    [Parameter(Mandatory)][string]$Setup,
    # This build's SHA256SUMS.txt: the aba.exe that must end up installed.
    [Parameter(Mandatory)][string]$Sums,
    # An older release's ABA-Setup.exe; without it, this build is installed fresh.
    [string]$PrevSetup,
    # How this build goes over the older one: its installer, or ABA's own update.
    [ValidateSet('setup', 'auto')][string]$How = 'setup',
    # For -How auto: the folder with this build's aba-<arch>.exe and aba-app-<arch>.exe.
    [string]$Bin,
    # For -How auto: the list of mining pools that comes with an update.
    [string]$Pools,
    # scripts/medium: starts a program with the desktop's own token.
    [Parameter(Mandatory)][string]$Medium,
    [ValidateSet('amd64', 'arm64')][string]$Arch = 'amd64',
    # Install and use the extra apps (needs Chocolatey).
    [switch]$Apps,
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
$appProcs = @('chrome', 'msedge', 'firefox', 'Discord', 'Telegram', 'Code', 'Bitwarden')

function Step($n) { Write-Host "`n=== $n ===" -ForegroundColor Cyan }
function Ok($m) { Write-Host "  ok    $m" -ForegroundColor Green }
function Warn($m) { Write-Host "::warning::$m" }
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
    return [int]"$procId".Trim()
}
function WaitExit([int]$procId, [int]$seconds, [string]$what) {
    Check (WaitFor { -not (Get-Process -Id $procId -ErrorAction SilentlyContinue) } $seconds) "$what finished"
}
function CloseAll {
    foreach ($n in $appProcs) { Get-Process $n -ErrorAction SilentlyContinue | ForEach-Object { $null = $_.CloseMainWindow() } }
    Start-Sleep -Seconds 3
    foreach ($n in $appProcs) { & taskkill.exe /F /T /IM "$n.exe" 2>&1 | Out-Null }
}
function FirstOf([string[]]$paths) { $paths | Where-Object { $_ -and (Test-Path $_) } | Select-Object -First 1 }
# Where an installer put an app: the usual places, two folders deep.
function FindExe([string]$name) {
    foreach ($root in $env:ProgramFiles, ${env:ProgramFiles(x86)}, $env:LOCALAPPDATA, "$env:LOCALAPPDATA\Programs", $env:APPDATA) {
        if (-not $root -or -not (Test-Path $root)) { continue }
        $hit = Get-ChildItem $root -Filter $name -Recurse -Depth 2 -File -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($hit) { return $hit.FullName }
    }
    return $null
}

$chrome = FirstOf @("$env:ProgramFiles\Google\Chrome\Application\chrome.exe", "${env:ProgramFiles(x86)}\Google\Chrome\Application\chrome.exe")
$edge = FirstOf @("${env:ProgramFiles(x86)}\Microsoft\Edge\Application\msedge.exe", "$env:ProgramFiles\Microsoft\Edge\Application\msedge.exe")
$firefox = FirstOf @("$env:ProgramFiles\Mozilla Firefox\firefox.exe", "${env:ProgramFiles(x86)}\Mozilla Firefox\firefox.exe")
$git = (Get-Command git.exe -ErrorAction SilentlyContinue).Source

# ---------------------------------------------------------------- before ABA
Step 'Before ABA: the apps people have are there'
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
# Some runner images come with a Firefox profile made while the image was
# built: gone, so its first start comes with ABA on.
Remove-Item -Recurse -Force "$env:APPDATA\Mozilla\Firefox", "$env:LOCALAPPDATA\Mozilla\Firefox" -ErrorAction SilentlyContinue
Check (-not (Test-Path "$env:APPDATA\Mozilla\Firefox\profiles.ini")) 'Firefox has never been started here (its first start comes with ABA on)'

$extra = @{}
if ($Apps) {
    # From each maker, through Chocolatey (checksummed packages). A download
    # that fails twice is a warning, not a failed check: the maker's site is
    # down, not ABA.
    $want = [ordered]@{ discord = 'Update.exe'; telegram = 'Telegram.exe'; vscode = 'Code.exe'; bitwarden = 'Bitwarden.exe' }
    foreach ($pkg in $want.Keys) {
        $done = $false
        for ($i = 1; $i -le 2 -and -not $done; $i++) {
            & choco install $pkg -y --no-progress --limit-output *> (Join-Path $logDir "choco-$pkg.txt")
            $done = ($LASTEXITCODE -eq 0)
        }
        $exe = if ($pkg -eq 'discord') { FirstOf @("$env:LOCALAPPDATA\Discord\Update.exe") } else { FindExe $want[$pkg] }
        if ($done -and $exe) { $extra[$pkg] = $exe; Ok "$pkg installed: $exe" }
        else { Warn "$pkg could not be installed here; its part of the run is skipped"; Get-Content (Join-Path $logDir "choco-$pkg.txt") -Tail 15 }
    }
    # Some installers start their app at the end: the first real start comes with ABA on.
    CloseAll
}

# Chrome and Edge get used before ABA arrives, so ABA plants its fake profile
# inside them and Firefox's first start finds their profiles to import from.
# A browser's very first start on a fresh runner can take minutes (seen on
# Windows on Arm, before ABA is even installed): one that hasn't made its
# profile after a minute is started again, and each gets 3 minutes in all.
$profiles = [ordered]@{
    Chrome = @{ exe = $chrome; url = 'https://example.com/'; state = "$env:LOCALAPPDATA\Google\Chrome\User Data\Local State" }
    Edge   = @{ exe = $edge; url = 'https://example.org/'; state = "$env:LOCALAPPDATA\Microsoft\Edge\User Data\Local State" }
}
foreach ($b in $profiles.Values) { Open $b.exe @('--no-first-run', '--no-default-browser-check', $b.url) | Out-Null }
foreach ($name in $profiles.Keys) {
    $b = $profiles[$name]
    if (-not (WaitFor { Test-Path $b.state } 60)) {
        Warn "$name hadn't made its profile after a minute; starting it again"
        Open $b.exe @('--no-first-run', '--no-default-browser-check', $b.url) | Out-Null
        if (-not (WaitFor { Test-Path $b.state } 120)) {
            Get-Process -ErrorAction SilentlyContinue | Where-Object { $_.Path -eq $b.exe } | Format-Table Id, StartTime, Path -AutoSize | Out-Host
            Fail "$name made its profile (no $($b.state) after 3 minutes)"
        }
    }
    Ok "$name made its profile"
}
Start-Sleep -Seconds 5
CloseAll

# ---------------------------------------------------------------- install, update
$topic = 'aba-ci-' + [guid]::NewGuid().ToString('N').Substring(0, 16)
$keep = 'preset', 'autoUpdate', 'clipboardBait', 'minerTrap', 'phoneMinTier', 'instantFreeze', 'canaryEnabled', 'updateChannel'
if ($PrevSetup) {
    $PrevSetup = (Resolve-Path $PrevSetup).Path
    Step 'An older release installs, with phone alerts and the clipboard bait on'
    Check ((Run-Setup $PrevSetup 'previous' @("/NTFYTOPIC=$topic", '/AUTOUPDATE=0', '/CLIPPERS=1')) -eq 0) 'the older installer reported success'
    Check (WaitFor { Running } 60) 'its service is running'
    $oldVersion = ((& $aba --version) -split ' ')[-1]
    Ok "installed $oldVersion"
    Check (WaitFor { @(BaitPaths).Count -ge 10 } 60) "$(@(BaitPaths).Count) baits planted"
    Start-Sleep -Seconds 5
    $baitsBefore = BaitPaths
    $cfgBefore = Config

    if ($How -eq 'setup') {
        Step 'This build''s installer goes over it'
        Check ((Run-Setup $Setup 'update' @()) -eq 0) 'this build''s installer reported success'
    } else {
        Step 'ABA updates itself to this build'
        # What the service does once a release is downloaded and verified
        # (internal/service/updater.go): the new aba.exe, with the app and the
        # pool list beside it in the updates folder, runs `update apply` as
        # SYSTEM, stops the service, swaps the files and starts the new one.
        $upd = Join-Path $installDir 'updates'
        New-Item -ItemType Directory -Force $upd | Out-Null
        $newExe = Join-Path $upd 'aba-ci-update.exe'
        Copy-Item (Join-Path $Bin "aba-$Arch.exe") $newExe -Force
        Copy-Item (Join-Path $Bin "aba-app-$Arch.exe") ($newExe -replace '\.exe$', '.app.exe') -Force
        if ($Pools) { Copy-Item $Pools ($newExe -replace '\.exe$', '.pools.txt') -Force }
        $act = New-ScheduledTaskAction -Execute $newExe -Argument "update apply --file `"$newExe`" --from $oldVersion"
        $who = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
        Register-ScheduledTask -TaskName 'aba-ci-update' -Action $act -Principal $who -Force | Out-Null
        $t = Get-Date
        Start-ScheduledTask -TaskName 'aba-ci-update'
        Check (WaitFor { $i = Get-ScheduledTaskInfo -TaskName 'aba-ci-update'; $i.LastRunTime -ge $t.AddSeconds(-5) -and (Get-ScheduledTask -TaskName 'aba-ci-update').State -eq 'Ready' } 240) 'the update step ran to the end'
        $res = (Get-ScheduledTaskInfo -TaskName 'aba-ci-update').LastTaskResult
        Check ($res -eq 0) "and reported success ($res)"
        Check (WaitFor { "$((State).update.lastResult)" -match 'updated from' } 60) "ABA records it: $((State).update.lastResult)"
    }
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
Check (WaitFor { (Sha $aba) -eq $expected } 30) 'aba.exe is this build''s, byte for byte'
Check ((Sha (Join-Path $installDir 'famsvc.exe')) -eq $expected) 'and so is the copy the service runs'
Check (WaitFor { Running } 60) 'the service is running'
$svcPid = (Get-CimInstance Win32_Service -Filter "Name='FileAccessMonitor'").ProcessId
Check ($svcPid -and (Get-Process -Id $svcPid).Path -eq (Join-Path $installDir 'famsvc.exe')) 'on the new files'
$cfg = Config
if ($PrevSetup) {
    foreach ($k in $keep) {
        $was = $cfgBefore.$k
        if ($null -eq $was) { continue }
        Check ("$($cfg.$k)" -eq "$was") "setting $k is kept ($was)"
    }
    Check (@($cfg.ignore).Count -ge @($cfgBefore.ignore).Count) 'the trusted-programs list is kept'
    Check (WaitFor { @(BaitPaths).Count -ge @($baitsBefore).Count } 60) 'the baits are all back after the restart'
    $baitsAfter = BaitPaths
    $gone = @($baitsBefore | Where-Object { $baitsAfter -notcontains $_ })
    Check ($gone.Count -eq 0) "no bait was lost or moved by the update$(if ($gone) { ': ' + ($gone -join ', ') })"
} else {
    Check ($cfg.clipboardBait -eq $true -and $cfg.autoUpdate -eq $false) 'the installer''s settings were taken'
}
& $aba doctor
if ($LASTEXITCODE) { Fail "aba doctor exited $LASTEXITCODE" }
Ok 'aba doctor is happy'

# ---------------------------------------------------------------- normal use
Step 'Normal use, everything started the way a double-click starts it'
$alertsBefore = @(Alerts | ForEach-Object { $_.id })
$t0 = Get-Date
Open $chrome @('--no-first-run', '--no-default-browser-check', 'https://www.wikipedia.org/', 'https://github.com/') | Out-Null
Open $edge @('--no-first-run', '--no-default-browser-check', 'https://www.bing.com/', 'https://learn.microsoft.com/') | Out-Null
Start-Sleep -Seconds 5
Open $firefox @('https://www.mozilla.org/') | Out-Null
Check (WaitFor { Test-Path "$env:APPDATA\Mozilla\Firefox\profiles.ini" } 60) 'Firefox made its first profile'
Open "$env:WINDIR\explorer.exe" @([Environment]::GetFolderPath('Desktop')) | Out-Null
Open "$env:WINDIR\explorer.exe" @([Environment]::GetFolderPath('MyDocuments')) | Out-Null
$repo = Join-Path $env:USERPROFILE 'source\hello-world'
Remove-Item -Recurse -Force $repo -ErrorAction SilentlyContinue
WaitExit (Open $git @('clone', '--quiet', 'https://github.com/octocat/Hello-World.git', $repo)) 90 'git clone'
Check (Test-Path (Join-Path $repo 'README')) 'and the repository is there'

if ($Apps) {
    if ($extra.discord) { Open $extra.discord @('--processStart', 'Discord.exe') | Out-Null; Ok 'Discord started (its first start updates its own files)' }
    if ($extra.telegram) { Open $extra.telegram | Out-Null; Ok 'Telegram started' }
    if ($extra.vscode) { Open $extra.vscode @('--new-window', $repo) | Out-Null; Ok 'VS Code opened the repository' }
    if ($extra.bitwarden) { Open $extra.bitwarden | Out-Null; Ok 'Bitwarden started' }
    $proj = Join-Path $env:USERPROFILE 'source\npm-test'
    New-Item -ItemType Directory -Force $proj | Out-Null
    if (Get-Command npm.cmd -ErrorAction SilentlyContinue) {
        # As a script file: a command line with quotes and && doesn't survive
        # being handed on to cmd.exe in one piece.
        $npmCmd = Join-Path $proj 'npm-test.cmd'
        Set-Content -Path $npmCmd -Encoding ascii -Value "@echo off`r`ncd /d `"$proj`"`r`ncall npm init -y >nul`r`ncall npm install --no-fund --no-audit left-pad > npm.log 2>&1`r`n"
        WaitExit (Open "$env:WINDIR\System32\cmd.exe" @('/d', '/c', $npmCmd)) 180 'npm install'
        if (-not (Test-Path (Join-Path $proj 'node_modules\left-pad'))) { Get-Content (Join-Path $proj 'npm.log') -ErrorAction SilentlyContinue | Out-Host }
        Check (Test-Path (Join-Path $proj 'node_modules\left-pad')) 'and the package is there'
    } else { Warn 'no npm here' }
    $py = (Get-Command python.exe -ErrorAction SilentlyContinue).Source
    if ($py) {
        WaitExit (Open $py @('-m', 'pip', 'install', '--user', '--quiet', '--disable-pip-version-check', 'requests')) 180 'pip install'
    } else { Warn 'no python here' }
}

# Edge reads every Desktop shortcut about a minute after it starts (issue
# #35), Firefox's import probe and Discord's update run in their first
# minutes: wait them out, looking for a frozen program all along.
$watch = $appProcs + @('git', 'explorer', 'node', 'python', 'Update')
$until = if ($Apps) { 150 } else { 100 }
$frozenSeen = @{}
while (((Get-Date) - $t0).TotalSeconds -lt $until) {
    foreach ($n in $watch) {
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
$still = @(@{ n = 'Chrome'; p = 'chrome' }, @{ n = 'Edge'; p = 'msedge' }, @{ n = 'Firefox'; p = 'firefox' })
if ($extra.discord) { $still += @{ n = 'Discord'; p = 'Discord' } }
if ($extra.telegram) { $still += @{ n = 'Telegram'; p = 'Telegram' } }
if ($extra.vscode) { $still += @{ n = 'VS Code'; p = 'Code' } }
if ($extra.bitwarden) { $still += @{ n = 'Bitwarden'; p = 'Bitwarden' } }
foreach ($x in $still) { Check (Get-Process $x.p -ErrorAction SilentlyContinue) "$($x.n) is still running" }
CloseAll
Check (Running) 'the service is still running'
Write-Host "`nAll normal-use checks passed." -ForegroundColor Green
# (Not the exit code of the last program run here, e.g. taskkill finding
# nothing left to end.)
exit 0
