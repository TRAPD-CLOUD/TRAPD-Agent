# Record the events a Windows agent build emits for the validation scenarios,
# as a compatibility artifact (TRAPD ADR B-0027 D1). Counterpart of
# compat_events_linux.sh.
#
#   compat_events_windows.ps1 -AgentExe trapd-agent.exe -Output out.json [-RunnerExe newer.exe]
#
# Runs in release.yml and compat-record.yml on a GitHub-hosted runner.
# The scenarios depend on two things: ETW process events carry the start time the
# runner reports (otherwise no event is attributed and the recording fails), and
# Security 4688 supplies the command lines of processes that exit at once.
#
# Needs an elevated shell, python and a disposable machine without an
# installed agent. The agent's state lives in the work directory and goes with
# it, so the next version finds no older binary baseline.
# RunnerExe (default: AgentExe) provides the scenarios.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$AgentExe,
    [Parameter(Mandatory)][string]$Output,
    [string]$RunnerExe = $AgentExe
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$AgentExe = (Resolve-Path $AgentExe).Path
$RunnerExe = (Resolve-Path $RunnerExe).Path
$builder = (Resolve-Path (Join-Path $PSScriptRoot '../../scripts/compat_artifact.py')).Path

$identity = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $identity.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Needs an elevated shell.' }
if (Get-Service trapd-agent -ErrorAction SilentlyContinue) { throw 'An installed agent would run next to the one under test.' }

$version = (& $AgentExe --version) -replace '^trapd-agent v', ''
if ($LASTEXITCODE -ne 0 -or $version -notmatch '^\d+\.\d+\.\d+$') { throw 'Cannot read the agent version.' }

# Scenario events name the runner's path (parent_exe): run copies from a fixed,
# neutral directory, never from a profile or a lab-specific path.
$dir = Join-Path $env:SystemDrive 'trapd-compat'
if (Test-Path -LiteralPath $dir) { throw "$dir already exists; remove it first." }
New-Item -ItemType Directory $dir | Out-Null
# C:\ lets every user write below it; the agent refuses such a state directory.
& icacls $dir /inheritance:r /grant '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null
if ($LASTEXITCODE -ne 0) { throw "Cannot protect $dir." }
$saved = @{}
$settings = @{ TRAPD_OFFLINE = '1'; TRAPD_OUTPUT = 'stdout'; RUST_LOG = 'info' }
foreach ($name in 'STATE', 'CONFIG', 'LOG') { $settings["TRAPD_${name}_DIR"] = Join-Path $dir $name.ToLowerInvariant() }
$agent = $null
$baseline = $false
try {
    $agentCopy = Join-Path $dir 'agent.exe'
    $runnerCopy = Join-Path $dir 'runner.exe'
    Copy-Item -LiteralPath $AgentExe $agentCopy
    Copy-Item -LiteralPath $RunnerExe $runnerCopy
    foreach ($name in $settings.Keys) {
        $saved[$name] = [Environment]::GetEnvironmentVariable($name)
        [Environment]::SetEnvironmentVariable($name, $settings[$name])
    }
    # The MSI does this at every install (Package.wxs, ApplyAuditBaseline). ETW
    # reads a command line from the live process, so without the audit setting the
    # carriers of the scenarios, which exit at once, are recorded without one.
    $baseline = $true
    & $agentCopy audit-baseline apply
    if ($LASTEXITCODE -ne 0) { throw 'The audit baseline of the installer could not be applied.' }
    $log = Join-Path $dir 'agent.log'
    $events = Join-Path $dir 'events.ndjson'
    $agent = Start-Process $agentCopy -ArgumentList 'run' -PassThru -NoNewWindow -RedirectStandardOutput $events -RedirectStandardError $log
    $attached = $false
    for ($i = 0; $i -lt 60 -and -not $attached; $i++) {
        if ($agent.HasExited) { break }
        Start-Sleep -Milliseconds 500
        $attached = [bool](Select-String -Path $log, $events -Pattern 'real-time ETW session started' -SimpleMatch -Quiet)
    }
    if (-not $attached) {
        Get-Content $log -Tail 40 | Write-Host
        throw 'The ETW process sensor did not start.'
    }
    Start-Sleep -Seconds 5

    $results = Join-Path $dir 'results.json'
    $run = Start-Process $runnerCopy -ArgumentList 'validation', 'run', '--offline' -Wait -PassThru -NoNewWindow -RedirectStandardOutput $results -RedirectStandardError (Join-Path $dir 'run.log')
    if ($run.ExitCode -ne 0) {
        Get-Content (Join-Path $dir 'run.log') | Write-Host
        throw "The validation runner failed ($($run.ExitCode))."
    }
    # On a cold machine the agent is many seconds behind. Records are handled in
    # order, so once it has reported the start of a later process from ETW (the
    # Security log reports it too, on its own schedule), the scenarios are out.
    $marker = Start-Process (Join-Path $env:SystemRoot 'System32\cmd.exe') -ArgumentList '/c', 'exit' -PassThru -NoNewWindow
    $pattern = '"pid":\s*' + $marker.Id + '\b'
    $deadline = [DateTime]::UtcNow.AddSeconds(180)
    do {
        if ($agent.HasExited) { throw 'The agent exited during the run.' }
        if ([DateTime]::UtcNow -gt $deadline) { throw 'The agent did not catch up with the scenarios within 180 s.' }
        Start-Sleep -Seconds 1
        $caughtUp = [bool](Select-String -Path $events -Pattern '"windows_etw"' -SimpleMatch | Where-Object { $_.Line -match $pattern } | Select-Object -First 1)
    } until ($caughtUp)
    Start-Sleep -Seconds 7 # events of other sensors and output flush
    if ($agent.HasExited) { throw 'The agent exited during the run.' }
    Stop-Process -InputObject $agent
    $agent.WaitForExit()

    # The console agent is killed, so its last line can be cut off; that line is
    # after the settle time above and never belongs to a scenario.
    $text = [IO.File]::ReadAllText($events)
    $complete = Join-Path $dir 'complete.ndjson'
    [IO.File]::WriteAllText($complete, $text.Substring(0, $text.LastIndexOf("`n") + 1))

    $artifact = Join-Path $dir 'artifact.json'
    $build = Start-Process python -ArgumentList "`"$builder`"", '--os', 'windows', '--version', $version, '--events', "`"$complete`"", '--results', "`"$results`"" -Wait -PassThru -NoNewWindow -RedirectStandardOutput $artifact
    if ($build.ExitCode -ne 0) {
        Get-Content (Join-Path $dir 'run.log') | Write-Host
        Get-Content $log -Tail 40 | Write-Host
        throw 'The recording is not a usable artifact.'
    }
    Move-Item -Force $artifact $Output
    Write-Host "recorded agent ${version}: $Output"
} finally {
    if ($agent -and -not $agent.HasExited) { Stop-Process -InputObject $agent -Force }
    # Before the settings below: the receipt of what was changed is in the state directory.
    if ($baseline) {
        & $agentCopy audit-baseline restore
        if ($LASTEXITCODE -ne 0) { Write-Warning 'The audit settings of this machine were not restored.' }
    }
    foreach ($name in $saved.Keys) { [Environment]::SetEnvironmentVariable($name, $saved[$name]) }
    Remove-Item -Recurse -Force $dir -ErrorAction SilentlyContinue
}
