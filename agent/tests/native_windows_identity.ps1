# Lab validation of the Windows process and boot identity (TRAPD ADR B-0025 D2;
# TRAPD#668, TRAPD#669, TRAPD-Agent#410, TRAPD-Agent#413).
#
#   native_windows_identity.ps1 -Phase <phase> [-Step Before|Diverge|After] -AgentExe trapd-agent.exe
#   native_windows_identity.ps1 -Phase Summary
#
# NOT YET RUN on a Windows host: only parsed, and its verdict logic run with
# -Phase SelfTest. The runbook docs/process-identity-validation-windows.md says
# which phase needs which machine and what to do between Before and After.
#
# Every phase writes one JSON result with one entry per check: pass, fail or
# not_run. Whatever could not be measured is not_run, never pass; the exit code
# is 0 only when every check of the phase passed (1 = fail, 2 = not_run).
#
# Needs an elevated shell on an isolated lab machine without an installed agent
# (its ETW session and state would mix with the one under test). The agent runs
# offline from a copy, with its state below -WorkDir. The script changes the
# clock (TimeChange, undone at the end of the phase) and files below -WorkDir.
# What the operator changes for a phase is recorded by -Phase RecordHost before
# the first one and put back by -Phase RestoreHost after the last.
[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [ValidateSet('StartTimes', 'PidReuse', 'SwitchOff', 'AgentRestart', 'Metadata', 'TimeChange', 'UpdateRollback',
        'Restart', 'ColdStart', 'Standby', 'Hibernate', 'FastStartup', 'SnapshotRestore',
        'RecordHost', 'RestoreHost', 'Summary', 'SelfTest')]
    [string]$Phase,
    # Phases that span a restart, a sleep or a restore are run in steps.
    [ValidateSet('', 'Before', 'Diverge', 'After')][string]$Step = '',
    [string]$AgentExe = '',
    [string]$WorkDir = "$env:SystemDrive\trapd-identity",
    # Must survive a snapshot restore for that phase (a share, another disk).
    [string]$ResultDir = '',
    # UpdateRollback: the other version, and whether it has the persisted identity.
    [string]$OtherAgentExe = '',
    [switch]$OtherAgentPersists,
    [ValidateRange(10, 5000)][int]$ProcessCount = 200,
    [ValidateRange(100, 100000)][int]$MaxSpawns = 20000
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$ResultSchema = 'trapd/windows-identity-result/v1'
$RequiredPhases = 'StartTimes', 'PidReuse', 'SwitchOff', 'AgentRestart', 'Metadata', 'TimeChange', 'UpdateRollback',
    'Restart', 'ColdStart', 'Standby', 'Hibernate', 'FastStartup', 'SnapshotRestore'
$SteppedPhases = 'Restart', 'ColdStart', 'Standby', 'Hibernate', 'FastStartup', 'SnapshotRestore'
# Two readings of one boot's start may differ by this many FILETIME ticks (the
# agent's own tolerance).
$BootTimeTolerance = 20000000
$script:Checks = New-Object System.Collections.ArrayList

# --- Verdicts (no Windows needed; covered by -Phase SelfTest) ---

function Add-Check([string]$Id, [string]$Status, [string]$Reason, $Observed = $null) {
    if ($Status -notin 'pass', 'fail', 'not_run') { throw "Unknown status $Status." }
    [void]$script:Checks.Add([ordered]@{ id = $Id; status = $Status; reason = $Reason; observed = $Observed })
}

function Get-Overall($Statuses) {
    $all = @($Statuses)
    if ($all -contains 'fail') { return 'fail' }
    if ($all.Count -eq 0 -or @($all | Where-Object { $_ -ne 'pass' }).Count -gt 0) { return 'not_run' }
    'pass'
}

# A nested property, or $null when any part is missing.
function Get-Prop($Object, [string]$Path) {
    $value = $Object
    foreach ($name in $Path.Split('.')) {
        if ($null -eq $value) { return $null }
        $property = $value.PSObject.Properties[$name]
        if ($null -eq $property) { return $null }
        $value = $property.Value
    }
    $value
}

# Did the kernel session survive between two samples? Session-0 processes that
# live as long as the session are the witness, not one of the values under test:
# 'same', 'new' or 'unknown'.
function Compare-Session($Before, $After) {
    $old = @($Before.witnesses)
    $new = @($After.witnesses)
    if ($old.Count -lt 2 -or $new.Count -lt 2) { return 'unknown' }
    $keys = @($new | ForEach-Object { "$($_.name)|$($_.pid)|$($_.start)" })
    $kept = @($old | Where-Object { $keys -contains "$($_.name)|$($_.pid)|$($_.start)" })
    if ($kept.Count -eq $old.Count) { return 'same' }
    if ($kept.Count -eq 0) { return 'new' }
    'unknown'
}

# Why a sample carries no usable host boot identity; empty when it does.
function Get-IdentityProblem($Sample) {
    if ($Sample.events -lt 1) { return 'no event with an origin was recorded' }
    if (@($Sample.boot_ids).Count -ne 1) { return "one agent run used $(@($Sample.boot_ids).Count) boot ids" }
    if (@($Sample.scopes).Count -ne 1) { return 'the boot_id scope changed within one agent run' }
    if (@($Sample.scopes)[0] -ne 'host') { return "boot_id_scope is $(@($Sample.scopes)[0])" }
    ''
}

function Get-PairObservation($Before, $After, [string]$Session) {
    [ordered]@{
        kernel_session = $Session
        before = [ordered]@{ boot_id = @($Before.boot_ids)[0]; scope = @($Before.scopes); os = $Before.os }
        after = [ordered]@{ boot_id = @($After.boot_ids)[0]; scope = @($After.scopes); os = $After.os }
    }
}

# The agent's boot_id must say what the kernel session says.
function Add-BootPairCheck([string]$Id, $Before, $After, [string]$Session) {
    $observed = Get-PairObservation $Before $After $Session
    if ($Session -notin 'same', 'new') {
        Add-Check $Id 'not_run' 'cannot tell whether the kernel session survived' $observed
        return
    }
    foreach ($sample in $Before, $After) {
        if ($sample.events -lt 1) {
            Add-Check $Id 'not_run' 'an agent run recorded no events' $observed
            return
        }
        $problem = Get-IdentityProblem $sample
        if ($problem) {
            Add-Check $Id 'fail' "no_host_identity: $problem" $observed
            return
        }
    }
    $equal = @($Before.boot_ids)[0] -eq @($After.boot_ids)[0]
    if ($Session -eq 'new' -and $equal) {
        Add-Check $Id 'fail' 'false_continuity: two kernel sessions share one boot_id' $observed
    } elseif ($Session -eq 'same' -and -not $equal) {
        Add-Check $Id 'fail' 'lost_correlation: one kernel session has two boot_ids' $observed
    } else {
        Add-Check $Id 'pass' "$Session kernel session, boot_id agrees" $observed
    }
}

# The two OS values the agent relies on, each judged on its own.
function Add-MarkerChecks([string]$Prefix, $Before, $After, [string]$Session) {
    $old = $Before.os
    $new = $After.os
    $values = [ordered]@{
        'os_counter' = $(if ($null -ne $old.counter -and $null -ne $new.counter) { $old.counter -eq $new.counter } else { $null })
        'os_boot_time' = $(if ($null -ne $old.started -and $null -ne $new.started) { [Math]::Abs($old.started - $new.started) -le $BootTimeTolerance } else { $null })
    }
    foreach ($name in $values.Keys) {
        $equal = $values[$name]
        $observed = [ordered]@{ kernel_session = $Session; before = $old; after = $new }
        if ($null -eq $equal -or $Session -notin 'same', 'new') {
            Add-Check "$Prefix.$name" 'not_run' 'value or kernel session unknown' $observed
        } elseif ($equal -eq ($Session -eq 'same')) {
            Add-Check "$Prefix.$name" 'pass' "$Session kernel session, value agrees" $observed
        } else {
            Add-Check "$Prefix.$name" 'fail' "$Session kernel session, value says otherwise" $observed
        }
    }
}

# Did the scenario the operator was asked for really happen? Empty when proven,
# otherwise the reason why it is not.
function Get-ScenarioProblem([string]$Name, $Before, $After, [string]$Session) {
    $since = [long]$Before.os.now
    $boots = @($After.os.boot_types | Where-Object { [long]$_.time -gt $since } | ForEach-Object { [int]$_.type })
    $sleeps = @($After.os.sleeps | Where-Object { [long]$_.time -gt $since } | ForEach-Object { [string]$_.kind })
    switch ($Name) {
        { $_ -in 'Restart', 'ColdStart' } {
            if ($Session -ne 'new') { return 'the kernel session did not change: no full boot happened' }
            if ($boots.Count -ne 1 -or $boots[0] -ne 0) { return "expected one Kernel-Boot type 0 record since Before, found: $($boots -join ',')" }
        }
        'FastStartup' {
            if ($boots.Count -ne 1 -or $boots[0] -ne 1) { return "expected one Kernel-Boot type 1 (Fast Startup) record since Before, found: $($boots -join ',')" }
        }
        'Hibernate' {
            if ($Session -ne 'same') { return 'the kernel session did not survive: not a resume from hibernation' }
            if ($sleeps -notcontains 'hibernate') { return 'no Kernel-Power hibernation record since Before' }
        }
        'Standby' {
            if ($Session -ne 'same') { return 'the kernel session did not survive: not a resume from standby' }
            if ($sleeps -notcontains 'standby') { return 'no Kernel-Power standby record since Before' }
        }
        default { return "no evidence rule for $Name" }
    }
    ''
}

# Was the memory of the Before boot really brought back after another boot had
# used the disk? A restored disk that cold-boots (production checkpoint, VM off)
# is simply a new boot and says nothing about a replayed one.
function Get-RestoreProblem($Before, $After, $Diverged) {
    if ((Compare-Session $Before $Diverged) -ne 'new') { return 'Diverge did not run in another boot than Before' }
    if ((Compare-Session $Diverged $After) -ne 'new') { return 'After runs in the diverged boot: no restore happened' }
    if ((Compare-Session $Before $After) -ne 'same') { return 'the restored VM booted anew: the checkpoint did not contain the memory' }
    ''
}

# Why the results of the phases do not add up to a validation of one system.
function Get-SummaryProblems($Rows) {
    foreach ($field in 'agent_sha256', 'host_build') {
        $values = @($Rows | Where-Object { $_.Contains($field) } | ForEach-Object { if ($_[$field]) { $_[$field] } else { 'unknown' } } | Sort-Object -Unique)
        if ($values.Count -gt 1 -or $values -contains 'unknown') { "results of different or unknown ${field}: $($values -join ', ')" }
    }
}

# Host settings that are not (or not provably) what they were.
function Get-SettingDifferences($Original, $Now) {
    foreach ($name in 'w32time_start', 'w32time_status', 'vmictimesync_start', 'vmictimesync_status', 'hibernate_enabled', 'hiberboot_enabled') {
        $was = Get-Prop $Original $name
        $is = Get-Prop $Now $name
        if ("$was" -cne "$is") { "$name was '$was', is '$is'" }
    }
}

# Compare children with known creation times against process events. `Events`
# maps a PID to the start times ($null = field absent) the agent reported.
# `Known` are all processes of that name the script started: every reported
# generation must be one of them, and none may be reported twice.
function Add-StartTimeCheck([string]$Id, $Children, $Events, [int]$Minimum, $Known = $Children) {
    $children = @($Children)
    $generations = @{}
    foreach ($process in @($Known)) { $generations["$($process.pid)|$($process.start)"] = $true }
    $exact = 0
    $missing = New-Object System.Collections.ArrayList
    $wrong = New-Object System.Collections.ArrayList
    foreach ($child in $children) {
        $starts = @()
        if ($Events.ContainsKey([int]$child.pid)) { $starts = @($Events[[int]$child.pid]) }
        $foreign = @($starts | Where-Object { $null -eq $_ -or -not $generations.ContainsKey("$($child.pid)|$_") })
        $own = @($starts | Where-Object { $_ -eq [long]$child.start })
        if ($foreign.Count -eq 0 -and $own.Count -eq 1) { $exact++ }
        elseif ($foreign.Count -eq 0 -and $own.Count -eq 0) { [void]$missing.Add($child) }
        else { [void]$wrong.Add([ordered]@{ pid = $child.pid; expected = $child.start; reported = $starts }) }
    }
    $observed = [ordered]@{
        processes = $children.Count; exact = $exact; without_event = $missing.Count; different = $wrong.Count
        examples = @(@($wrong) + @($missing) | Select-Object -First 5)
    }
    if ($children.Count -lt $Minimum) { Add-Check $Id 'not_run' "only $($children.Count) of $Minimum processes measured" $observed }
    elseif ($wrong.Count -gt 0) { Add-Check $Id 'fail' 'a reported start time is wrong, absent or reported twice' $observed }
    elseif ($missing.Count -gt 0) { Add-Check $Id 'fail' 'processes without an event' $observed }
    else { Add-Check $Id 'pass' 'every start time equals GetProcessTimes' $observed }
}

# PIDs that had more than one owner, as pid -> creation times.
function Get-ReusedPids($Children) {
    $byPid = @{}
    foreach ($child in @($Children)) {
        if (-not $byPid.ContainsKey([int]$child.pid)) { $byPid[[int]$child.pid] = @() }
        if ($byPid[[int]$child.pid] -notcontains [long]$child.start) { $byPid[[int]$child.pid] += [long]$child.start }
    }
    $reused = @{}
    foreach ($id in $byPid.Keys) { if (@($byPid[$id]).Count -gt 1) { $reused[$id] = @($byPid[$id]) } }
    $reused
}

function Invoke-SelfTest {
    $os = { param($Counter, $Started, $Now, $Types, $Sleeps) [ordered]@{ counter = $Counter; started = $Started; now = $Now; boot_types = @($Types); sleeps = @($Sleeps) } }
    $sample = {
        param($Id, $Scope, $Witness, $Os)
        [ordered]@{ events = 1; boot_ids = @($Id); run_ids = @('r'); scopes = @($Scope); os = $Os
            witnesses = @(@{ name = 'services'; pid = 5; start = $Witness }, @{ name = 'lsass'; pid = 6; start = $Witness + 1 }) }
    }
    $failures = New-Object System.Collections.ArrayList
    $expect = { param($Name, $Actual, $Wanted) if ("$Actual" -cne "$Wanted") { [void]$failures.Add("${Name}: got '$Actual', wanted '$Wanted'") } }
    $last = { @($script:Checks)[-1].status }
    $reason = { @($script:Checks)[-1].reason.Split(':')[0] }

    & $expect 'overall of nothing' (Get-Overall @()) 'not_run'
    & $expect 'overall all pass' (Get-Overall @('pass', 'pass')) 'pass'
    & $expect 'overall one open' (Get-Overall @('pass', 'not_run')) 'not_run'
    & $expect 'overall fail wins' (Get-Overall @('not_run', 'fail')) 'fail'

    $cold = @(@{ time = 150; type = 0 })
    $a = & $sample 'A' 'host' 10 (& $os 22 1000 100 @() @())
    $aAgain = & $sample 'A' 'host' 10 (& $os 22 1000 200 @() @())
    $b = & $sample 'B' 'host' 90 (& $os 23 900000000 200 $cold @())
    $aNewSession = & $sample 'A' 'host' 90 (& $os 22 900000000 200 $cold @())
    $local = & $sample 'C' 'agent_process' 10 (& $os 22 1000 200 @() @())
    $silent = & $sample 'A' 'host' 10 (& $os 22 1000 200 @() @())
    $silent.events = 0
    & $expect 'session same' (Compare-Session $a $aAgain) 'same'
    & $expect 'session new' (Compare-Session $a $b) 'new'
    $mixed = & $sample 'A' 'host' 10 (& $os 22 1000 200 @() @())
    $mixed.witnesses = @(@($a.witnesses)[0], @{ name = 'lsass'; pid = 9; start = 77 })
    & $expect 'session mixed' (Compare-Session $a $mixed) 'unknown'
    $blind = & $sample 'A' 'host' 10 (& $os 22 1000 200 @() @())
    $blind.witnesses = @()
    & $expect 'session unseen' (Compare-Session $a $blind) 'unknown'

    Add-BootPairCheck 't' $a $aAgain 'same'; & $expect 'pair same' (& $last) 'pass'
    Add-BootPairCheck 't' $a $b 'new'; & $expect 'pair new' (& $last) 'pass'
    Add-BootPairCheck 't' $a $aNewSession 'new'; & $expect 'pair false continuity' "$(& $last) $(& $reason)" 'fail false_continuity'
    Add-BootPairCheck 't' $a $b 'same'; & $expect 'pair lost' "$(& $last) $(& $reason)" 'fail lost_correlation'
    Add-BootPairCheck 't' $a $local 'same'; & $expect 'pair fallback' "$(& $last) $(& $reason)" 'fail no_host_identity'
    Add-BootPairCheck 't' $a $silent 'same'; & $expect 'pair silent' (& $last) 'not_run'
    Add-BootPairCheck 't' $a $aAgain 'unknown'; & $expect 'pair unknown session' (& $last) 'not_run'

    $count = $script:Checks.Count
    Add-MarkerChecks 't' $a $aNewSession 'new'
    & $expect 'stuck counter' $script:Checks[$count].status 'fail'
    & $expect 'boot time notices' $script:Checks[$count + 1].status 'pass'
    $count = $script:Checks.Count
    Add-MarkerChecks 't' $a (& $sample 'A' 'host' 10 (& $os $null $null 200 @() @())) 'same'
    & $expect 'missing counter' $script:Checks[$count].status 'not_run'
    & $expect 'missing boot time' $script:Checks[$count + 1].status 'not_run'

    & $expect 'restart proven' (Get-ScenarioProblem 'Restart' $a $b 'new') ''
    & $expect 'restart did not happen' ([bool](Get-ScenarioProblem 'Restart' $a $aAgain 'same')) 'True'
    & $expect 'fast startup was a cold boot' ([bool](Get-ScenarioProblem 'FastStartup' $a $b 'new')) 'True'
    $fast = & $sample 'A' 'host' 10 (& $os 22 1000 200 @(@{ time = 150; type = 1 }) @())
    & $expect 'fast startup proven' (Get-ScenarioProblem 'FastStartup' $a $fast 'same') ''
    $slept = & $sample 'A' 'host' 10 (& $os 22 1000 200 @() @(@{ time = 150; kind = 'standby' }))
    & $expect 'standby proven' (Get-ScenarioProblem 'Standby' $a $slept 'same') ''
    & $expect 'standby is not hibernation' ([bool](Get-ScenarioProblem 'Hibernate' $a $slept 'same')) 'True'
    $before = & $sample 'A' 'host' 10 (& $os 22 1000 200 @() @(@{ time = 50; kind = 'standby' }))
    & $expect 'an earlier standby does not count' ([bool](Get-ScenarioProblem 'Standby' $a $before 'same')) 'True'

    $children = @(@{ pid = 1; start = 11 }, @{ pid = 2; start = 22 })
    Add-StartTimeCheck 't' $children @{ 1 = @([long]11); 2 = @([long]22) } 2; & $expect 'starts equal' (& $last) 'pass'
    Add-StartTimeCheck 't' $children @{ 1 = @([long]11); 2 = @([long]23) } 2; & $expect 'start differs' (& $last) 'fail'
    Add-StartTimeCheck 't' $children @{ 1 = @([long]11); 2 = @($null) } 2; & $expect 'start absent' (& $last) 'fail'
    Add-StartTimeCheck 't' $children @{ 1 = @([long]11) } 2; & $expect 'event missing' (& $last) 'fail'
    Add-StartTimeCheck 't' $children @{ 1 = @([long]11); 2 = @([long]22) } 3; & $expect 'too few' (& $last) 'not_run'
    Add-StartTimeCheck 't' @() @{} 1; & $expect 'none' (& $last) 'not_run'
    Add-StartTimeCheck 't' $children @{ 1 = @([long]11, [long]12); 2 = @([long]22) } 2; & $expect 'a wrong start next to the right one' (& $last) 'fail'
    Add-StartTimeCheck 't' $children @{ 1 = @([long]11, $null); 2 = @([long]22) } 2; & $expect 'an absent start next to the right one' (& $last) 'fail'
    Add-StartTimeCheck 't' $children @{ 1 = @([long]11, [long]11); 2 = @([long]22) } 2; & $expect 'a start reported twice' (& $last) 'fail'
    $known = $children + @{ pid = 1; start = 12 }
    Add-StartTimeCheck 't' $children @{ 1 = @([long]11, [long]12); 2 = @([long]22) } 2 $known; & $expect 'the other owner of a reused pid' (& $last) 'pass'
    Add-StartTimeCheck 't' $children @{ 1 = @([long]12); 2 = @([long]22) } 2 $known; & $expect 'only the other owner reported' (& $last) 'fail'

    & $expect 'restore proven' (Get-RestoreProblem $a $aAgain $b) ''
    $coldAfter = & $sample 'C' 'host' 170 (& $os 23 1800000000 300 $cold @())
    & $expect 'restore cold-booted' (Get-RestoreProblem $a $coldAfter $b) 'the restored VM booted anew: the checkpoint did not contain the memory'
    & $expect 'diverge without a restart' (Get-RestoreProblem $a $aAgain $aAgain) 'Diverge did not run in another boot than Before'
    & $expect 'not restored' (Get-RestoreProblem $a $b $b) 'After runs in the diverged boot: no restore happened'
    & $expect 'restore unproven' ([bool](Get-RestoreProblem $a $blind $b)) 'True'

    $row = { param($Agent, $Build) [ordered]@{ phase = 'p'; status = 'pass'; agent_sha256 = $Agent; host_build = $Build } }
    $open = [ordered]@{ phase = 'q'; status = 'not_run' }
    & $expect 'summary of one system' @(Get-SummaryProblems @((& $row 'a' '1.1'), (& $row 'a' '1.1'), $open)).Count '0'
    & $expect 'summary of two OS builds' @(Get-SummaryProblems @((& $row 'a' '1.1'), (& $row 'a' '1.2'))).Count '1'
    & $expect 'summary of two agents' @(Get-SummaryProblems @((& $row 'a' '1.1'), (& $row 'b' '1.1'))).Count '1'
    & $expect 'summary of an unknown build' @(Get-SummaryProblems @((& $row 'a' $null), (& $row 'a' $null))).Count '1'

    $was = [pscustomobject]@{ w32time_start = 'Manual'; w32time_status = 'Running'; vmictimesync_start = $null; vmictimesync_status = $null; hibernate_enabled = 0; hiberboot_enabled = $null }
    $is = $was.PSObject.Copy()
    & $expect 'settings restored' @(Get-SettingDifferences $was $is).Count '0'
    $is.hiberboot_enabled = 0
    & $expect 'setting not restored' (Get-SettingDifferences $was $is) "hiberboot_enabled was '', is '0'"

    $reused = Get-ReusedPids @(@{ pid = 1; start = 11 }, @{ pid = 1; start = 12 }, @{ pid = 2; start = 22 })
    & $expect 'reused pids' ($reused.Keys -join ',') '1'

    & $expect 'nested property' (Get-Prop ('{"a":{"b":3}}' | ConvertFrom-Json) 'a.b') '3'
    & $expect 'missing property' ($null -eq (Get-Prop ('{"a":{}}' | ConvertFrom-Json) 'a.b.c')) 'True'
    if ($failures.Count -gt 0) { throw "SelfTest failed:`n$($failures -join "`n")" }
    Write-Host 'SelfTest passed (verdict logic only; nothing was measured).'
}

if ($Phase -eq 'SelfTest') { Invoke-SelfTest; exit 0 }

# --- Windows access ---

if ($env:OS -ne 'Windows_NT') { throw 'Needs a Windows host.' }
if (-not $ResultDir) { $ResultDir = Join-Path $WorkDir 'results' }

function Get-Results {
    if (-not (Test-Path -LiteralPath $ResultDir)) { return }
    foreach ($file in Get-ChildItem -LiteralPath $ResultDir -Filter '*.result.json') {
        $result = [IO.File]::ReadAllText($file.FullName) | ConvertFrom-Json
        if ((Get-Prop $result 'schema') -eq $ResultSchema) { $result }
    }
}

if ($Phase -eq 'Summary') {
    $results = @(Get-Results)
    $rows = foreach ($name in $RequiredPhases) {
        $latest = $results | Where-Object { $_.phase -eq $name } | Sort-Object { [long]$_.finished } | Select-Object -Last 1
        if ($null -eq $latest) { [ordered]@{ phase = $name; status = 'not_run'; open = @('never completed') } }
        else {
            # Recomputed: an edited or cut result must not count as a pass.
            $status = Get-Overall @($latest.checks | ForEach-Object { $_.status })
            [ordered]@{ phase = $name; status = $status; host_build = "$($latest.host.product) $($latest.host.build)".Trim(); agent_sha256 = $latest.agent_sha256
                open = @($latest.checks | Where-Object { $_.status -ne 'pass' } | ForEach-Object { "$($_.status) $($_.id): $($_.reason)" }) }
        }
    }
    $statuses = @($rows | ForEach-Object { $_.status })
    $problems = @(Get-SummaryProblems $rows)
    foreach ($problem in $problems) { $statuses += 'not_run'; Write-Host "not_run: $problem" }
    $overall = Get-Overall $statuses
    $summary = [ordered]@{ schema = 'trapd/windows-identity-summary/v1'; status = $overall; problems = $problems; phases = @($rows) } | ConvertTo-Json -Depth 8
    [void](New-Item -ItemType Directory -Force $ResultDir)
    [IO.File]::WriteAllText((Join-Path $ResultDir 'summary.json'), $summary)
    foreach ($row in $rows) { Write-Host ('{0,-16} {1}' -f $row.phase, $row.status); foreach ($open in $row.open) { Write-Host "                 $open" } }
    exit @{ pass = 0; fail = 1; not_run = 2 }[$overall]
}

$identity = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $identity.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Needs an elevated shell.' }
if (Get-Service trapd-agent -ErrorAction SilentlyContinue) { throw 'An installed agent would run next to the one under test.' }
$hostPhase = $Phase -in 'RecordHost', 'RestoreHost'
if (-not $hostPhase) {
    if (-not $AgentExe) { throw '-AgentExe is required.' }
    $AgentExe = (Resolve-Path -LiteralPath $AgentExe).Path
}
$stepped = $SteppedPhases -contains $Phase
if ($stepped -and -not $Step) { throw "-Phase $Phase needs -Step Before, then -Step After." }
if (-not $stepped -and $Step) { throw "-Phase $Phase has no steps." }
if ($Step -eq 'Diverge' -and $Phase -ne 'SnapshotRestore') { throw '-Step Diverge belongs to SnapshotRestore.' }

Add-Type -TypeDefinition @'
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Runtime.InteropServices;

public static class TrapdLab
{
    [StructLayout(LayoutKind.Sequential)]
    struct TimeOfDay
    {
        public long BootTime, CurrentTime, TimeZoneBias;
        public uint TimeZoneId, Reserved;
        public long BootTimeBias, SleepTimeBias;
    }
    [DllImport("ntdll.dll")]
    static extern int NtQuerySystemInformation(int cls, ref TimeOfDay info, int size, out int returned);
    [DllImport("kernel32.dll")]
    static extern ulong GetTickCount64();
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern IntPtr OpenProcess(uint access, bool inherit, int pid);
    [DllImport("kernel32.dll")]
    static extern bool CloseHandle(IntPtr handle);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool GetProcessTimes(IntPtr process, out long created, out long exited, out long kernel, out long user);

    // BootTime, BootTimeBias, SleepTimeBias; null when the call fails.
    public static long[] BootTimes()
    {
        TimeOfDay info = new TimeOfDay();
        int returned;
        int size = Marshal.SizeOf(typeof(TimeOfDay));
        if (NtQuerySystemInformation(3, ref info, size, out returned) < 0 || returned < size) return null;
        return new long[] { info.BootTime, info.BootTimeBias, info.SleepTimeBias };
    }

    public static long TickMs() { return (long)GetTickCount64(); }

    static long CreatedOf(IntPtr handle)
    {
        long created, exited, kernel, user;
        return GetProcessTimes(handle, out created, out exited, out kernel, out user) ? created : 0;
    }

    // Creation FILETIME of a running process, 0 when unknown.
    public static long Created(int pid)
    {
        IntPtr handle = OpenProcess(0x1000, false, pid);
        if (handle == IntPtr.Zero) return 0;
        try { return CreatedOf(handle); } finally { CloseHandle(handle); }
    }

    public static Process Start(string exe, string args)
    {
        ProcessStartInfo info = new ProcessStartInfo(exe, args);
        info.UseShellExecute = false;
        info.CreateNoWindow = true;
        return Process.Start(info);
    }

    // Read through the handle CreateProcess returned: right even after exit.
    public static long Created(Process process) { return CreatedOf(process.Handle); }

    // Starts short processes one after another until `wanted` PIDs had a second
    // owner. Returns pid, creation time, pid, creation time, ...
    public static long[] UntilReused(string exe, string args, int max, int wanted, int seconds)
    {
        List<long> all = new List<long>();
        // Not HashSet: Windows PowerShell does not reference its assembly.
        Dictionary<int, bool> seen = new Dictionary<int, bool>();
        Dictionary<int, bool> reused = new Dictionary<int, bool>();
        Stopwatch clock = Stopwatch.StartNew();
        for (int i = 0; i < max && reused.Count < wanted && clock.Elapsed.TotalSeconds < seconds; i++)
        {
            using (Process process = Start(exe, args))
            {
                long created = CreatedOf(process.Handle);
                process.WaitForExit();
                all.Add(process.Id);
                all.Add(created);
                if (seen.ContainsKey(process.Id)) reused[process.Id] = true;
                seen[process.Id] = true;
            }
        }
        return all.ToArray();
    }
}
'@

function Get-RegistryDword([string]$Path, [string]$Name) {
    $item = Get-ItemProperty -LiteralPath $Path -ErrorAction SilentlyContinue
    if ($null -eq $item) { return $null }
    Get-Prop $item $Name
}

function Get-SystemEvents([string]$Provider, [int[]]$Ids) {
    # No match is an error to Get-WinEvent; here it is "nothing recorded".
    @(Get-WinEvent -FilterHashtable @{ LogName = 'System'; ProviderName = $Provider; Id = $Ids } -MaxEvents 20 -ErrorAction SilentlyContinue)
}

function Get-OsBoot {
    $manager = 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager'
    $times = [TrapdLab]::BootTimes()
    $wmi = Get-CimInstance Win32_OperatingSystem
    # Kernel-Boot 27: "The boot type was 0x..": 0 = full, 1 = Fast Startup, 2 = resume from hibernation.
    $types = foreach ($record in Get-SystemEvents 'Microsoft-Windows-Kernel-Boot' @(27)) {
        if ($record.Properties.Count -gt 0) { [ordered]@{ time = $record.TimeCreated.ToFileTimeUtc(); type = [int]$record.Properties[0].Value } }
    }
    # Kernel-Power 42 = entering sleep (first field: 2..4 = S1..S3, 5 = S4), 506 = modern standby.
    $sleeps = foreach ($record in Get-SystemEvents 'Microsoft-Windows-Kernel-Power' @(42, 506)) {
        $kind = 'unknown'
        if ($record.Id -eq 506) { $kind = 'standby' }
        elseif ($record.Properties.Count -gt 0) {
            $state = [int]$record.Properties[0].Value
            if ($state -ge 2 -and $state -le 4) { $kind = 'standby' } elseif ($state -eq 5) { $kind = 'hibernate' }
        }
        [ordered]@{ time = $record.TimeCreated.ToFileTimeUtc(); kind = $kind }
    }
    [ordered]@{
        now = (Get-Date).ToFileTimeUtc()
        counter = Get-RegistryDword "$manager\Memory Management\PrefetchParameters" 'BootId'
        boot_time = $(if ($null -ne $times) { $times[0] } else { $null })
        boot_time_bias = $(if ($null -ne $times) { $times[1] } else { $null })
        started = $(if ($null -ne $times) { $times[0] - $times[1] } else { $null })
        wmi_last_boot = $wmi.LastBootUpTime.ToFileTimeUtc()
        tick_ms = [TrapdLab]::TickMs()
        hiberboot_enabled = Get-RegistryDword "$manager\Power" 'HiberbootEnabled'
        boot_types = @($types)
        sleeps = @($sleeps)
    }
}

function Get-Witnesses {
    foreach ($process in Get-Process -Name wininit, services, lsass -ErrorAction SilentlyContinue) {
        $start = [TrapdLab]::Created([int]$process.Id)
        if ($start -gt 0) { [ordered]@{ name = $process.ProcessName; pid = $process.Id; start = $start } }
    }
}

$StateDir = Join-Path $WorkDir 'state'
$IdentityFile = Join-Path $StateDir 'boot_identity.json'

# Says that this script made the folder, so it may run programs from it and
# delete in it.
$WorkMarker = Join-Path $WorkDir '.trapd-identity-lab'
$HostRecord = Join-Path $WorkDir 'host-settings.json'

# Every user can create folders in C:\ and could plant one, marker included, but
# not hand it to the Administrators group.
function Assert-WorkDir {
    $owner = (Get-Acl -LiteralPath $WorkDir).GetOwner([Security.Principal.SecurityIdentifier]).Value
    if ($owner -notin 'S-1-5-32-544', 'S-1-5-18' -or -not (Test-Path -LiteralPath $WorkMarker -PathType Leaf)) {
        throw "$WorkDir was not created by this script. Choose another -WorkDir, or check and remove it yourself."
    }
}

function Remove-LabTree([string]$Path) {
    Assert-WorkDir
    if (Test-Path -LiteralPath $Path) { Remove-Item -LiteralPath $Path -Recurse -Force }
}

function Initialize-WorkDir {
    if (-not (Test-Path -LiteralPath $WorkDir)) {
        [void](New-Item -ItemType Directory $WorkDir)
        # C:\ lets every user write below it; the agent refuses such a state directory.
        & icacls $WorkDir /inheritance:r /grant '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "Cannot protect $WorkDir." }
        & icacls $WorkDir /setowner '*S-1-5-32-544' | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "Cannot protect $WorkDir." }
        [IO.File]::WriteAllText($WorkMarker, 'native_windows_identity.ps1')
    }
    Assert-WorkDir
    [void](New-Item -ItemType Directory -Force $ResultDir)
}

# Runs the agent offline while `Body` executes and returns its events, parsed.
function Invoke-Agent([string]$Exe, [scriptblock]$Body = {}, [bool]$Persisted = $true) {
    $bin = Join-Path $WorkDir 'bin'
    [void](New-Item -ItemType Directory -Force $bin)
    # One path per version: the agent pins the digest of its own binary.
    $digest = (Get-FileHash -LiteralPath $Exe -Algorithm SHA256).Hash
    $copy = Join-Path $bin "$($digest.Substring(0, 16)).exe"
    if (-not (Test-Path -LiteralPath $copy)) { Copy-Item -LiteralPath $Exe $copy }
    if ((Get-FileHash -LiteralPath $copy -Algorithm SHA256).Hash -ne $digest) { throw "$copy is not the agent under test." }
    $settings = @{
        TRAPD_OFFLINE = '1'; TRAPD_OUTPUT = 'stdout'; RUST_LOG = 'info'; TRAPD_STATE_DIR = $StateDir
        TRAPD_CONFIG_DIR = (Join-Path $WorkDir 'config'); TRAPD_LOG_DIR = (Join-Path $WorkDir 'log')
        TRAPD_PERSISTED_BOOT_ID = $(if ($Persisted) { '1' } else { '0' })
    }
    $saved = @{}
    $run = [Guid]::NewGuid().ToString('N')
    $output = Join-Path $WorkDir "events-$run.ndjson"
    $log = Join-Path $WorkDir "agent-$run.log"
    $agent = $null
    try {
        foreach ($name in $settings.Keys) {
            $saved[$name] = [Environment]::GetEnvironmentVariable($name)
            [Environment]::SetEnvironmentVariable($name, $settings[$name])
        }
        # The recorded digest belongs to the version that ran last. Only with the
        # settings above: this must not touch an installation's own baseline.
        & $copy reset-baseline | Out-Null
        if ($LASTEXITCODE -ne 0) { throw 'Cannot reset the binary baseline.' }
        $agent = Start-Process $copy -ArgumentList 'run' -PassThru -NoNewWindow -RedirectStandardOutput $output -RedirectStandardError $log
        $attached = $false
        for ($i = 0; $i -lt 120 -and -not $attached -and -not $agent.HasExited; $i++) {
            Start-Sleep -Milliseconds 500
            $attached = [bool](Select-String -LiteralPath $log -Pattern 'real-time ETW session started' -SimpleMatch -Quiet)
        }
        if (-not $attached) {
            Get-Content -LiteralPath $log -Tail 40 | Write-Host
            throw 'The ETW process sensor did not start.'
        }
        Start-Sleep -Seconds 5
        & $Body | Out-Null
        Start-Sleep -Seconds 12 # longest hold of a create, plus the output flush
        if ($agent.HasExited) { throw 'The agent exited during the run.' }
        Stop-Process -InputObject $agent -Force
        $agent.WaitForExit()
        # Killed, so the last line can be cut off; it is after the settle time.
        $text = [IO.File]::ReadAllText($output)
        $text = $text.Substring(0, $text.LastIndexOf("`n") + 1)
        foreach ($line in $text.Split("`n")) {
            if ($line.StartsWith('{')) { Get-Prop ($line | ConvertFrom-Json) 'unmapped.trapd' }
        }
    } finally {
        if ($agent -and -not $agent.HasExited) { Stop-Process -InputObject $agent -Force }
        foreach ($name in $saved.Keys) { [Environment]::SetEnvironmentVariable($name, $saved[$name]) }
        Remove-Item -LiteralPath $output, $log -Force -ErrorAction SilentlyContinue
    }
}

function Get-Sample([string]$Exe = $AgentExe, [bool]$Persisted = $true) {
    $origins = @(Invoke-Agent -Exe $Exe -Persisted $Persisted | ForEach-Object { Get-Prop $_ 'origin' } | Where-Object { $null -ne $_ })
    [ordered]@{
        events = $origins.Count
        boot_ids = @($origins | ForEach-Object { Get-Prop $_ 'boot_id' } | Sort-Object -Unique)
        run_ids = @($origins | ForEach-Object { Get-Prop $_ 'run_id' } | Sort-Object -Unique)
        scopes = @($origins | ForEach-Object { $scope = Get-Prop $_ 'boot_id_scope'; if ($null -eq $scope) { 'host' } else { $scope } } | Sort-Object -Unique)
        os = Get-OsBoot
        witnesses = @(Get-Witnesses)
    }
}

function Add-RunIdCheck([string]$Id, $Samples) {
    $runs = @($Samples | ForEach-Object { $_.run_ids })
    if ($runs.Count -ne @($Samples).Count) { Add-Check $Id 'not_run' 'not exactly one run_id per agent run' $runs }
    elseif (@($runs | Sort-Object -Unique).Count -ne $runs.Count) { Add-Check $Id 'fail' 'two agent runs share a run_id' $runs }
    else { Add-Check $Id 'pass' 'every agent run has its own run_id' $runs }
}

# pid -> start times of the process events with this action and image name.
function Get-StartsByPid($Events, [string]$Action, [string]$Name) {
    $map = @{}
    foreach ($entry in $Events) {
        if ((Get-Prop $entry 'class') -ne 'process' -or (Get-Prop $entry 'action') -ne $Action) { continue }
        if ((Get-Prop $entry 'data.name') -ne $Name) { continue }
        $id = [int](Get-Prop $entry 'data.pid')
        $start = Get-Prop $entry 'data.process_start_time'
        if ($null -ne $start) { $start = [long]$start }
        if (-not $map.ContainsKey($id)) { $map[$id] = @() }
        $map[$id] += , $start
    }
    $map
}

# --- Phases ---

function Start-Children([int]$Count, [int]$Seconds) {
    $ping = Join-Path $env:SystemRoot 'System32\PING.EXE'
    for ($i = 0; $i -lt $Count; $i++) {
        $process = [TrapdLab]::Start($ping, "-n $($Seconds + 1) 127.0.0.1")
        [pscustomobject]@{ pid = $process.Id; start = [TrapdLab]::Created($process); process = $process }
    }
}

function Get-Identities($Children) {
    @($Children | Where-Object { $_.start -gt 0 } | ForEach-Object { [ordered]@{ pid = $_.pid; start = $_.start } })
}

function Invoke-StartTimes {
    # TRAPD#668: the manifest decides whether the optional sequence numbers exist.
    $manifest = @((Get-WinEvent -ListProvider 'Microsoft-Windows-Kernel-Process').Events | Where-Object { $_.Id -in 1, 2 })
    $start = @($manifest | Where-Object { $_.Id -eq 1 })
    $stop = @($manifest | Where-Object { $_.Id -eq 2 })
    if ($start.Count -eq 0 -or $stop.Count -eq 0) { Add-Check 'manifest.create_time' 'not_run' 'events 1 and 2 not found in the manifest' }
    else {
        $without = @($manifest | Where-Object { $_.Template -notmatch '"CreateTime"' } | ForEach-Object { "$($_.Id) v$($_.Version)" })
        Add-Check 'manifest.create_time' $(if ($without.Count -eq 0) { 'pass' } else { 'fail' }) 'CreateTime in every version of ProcessStart and ProcessStop' ([ordered]@{ without = $without })
        # Presence is the measurement; both answers are valid. Uniqueness per
        # boot is not measured, so the attribute stays optional either way.
        Add-Check 'manifest.sequence_number' 'pass' 'presence recorded (optional attribute)' @($manifest | ForEach-Object {
                [ordered]@{ event = $_.Id; version = $_.Version; process = [bool]($_.Template -match '"ProcessSequenceNumber"'); parent = [bool]($_.Template -match '"ParentProcessSequenceNumber"') } })
    }

    $early = @(Start-Children 5 600)
    $live = New-Object System.Collections.ArrayList
    $marker = @()
    $wmi = New-Object System.Collections.ArrayList
    try {
        $events = @(Invoke-Agent -Exe $AgentExe -Body {
                $script:markerChild = @(Start-Children 1 14)
                for ($done = 0; $done -lt $ProcessCount; $done += 25) {
                    $batch = @(Start-Children ([Math]::Min(25, $ProcessCount - $done)) 3)
                    if ($done -eq 0) {
                        foreach ($child in $batch) {
                            $row = Get-CimInstance Win32_Process -Filter "ProcessId=$($child.pid)"
                            if ($row) { [void]$wmi.Add([ordered]@{ pid = $child.pid; native = $child.start; wmi = $row.CreationDate.ToFileTimeUtc() }) }
                        }
                    }
                    foreach ($child in $batch) { $child.process.WaitForExit(); [void]$live.Add($child) }
                }
                foreach ($child in $script:markerChild) { $child.process.WaitForExit() }
                foreach ($child in $early) { $child.process.Kill(); $child.process.WaitForExit() }
            })
        $marker = $script:markerChild
    } finally {
        foreach ($child in $early) { if (-not $child.process.HasExited) { $child.process.Kill() } }
    }
    $creates = Get-StartsByPid $events 'create' 'PING.EXE'
    $stops = Get-StartsByPid $events 'terminate' 'PING.EXE'
    $snapshots = Get-StartsByPid $events 'snapshot' 'PING.EXE'
    $known = @(Get-Identities (@($live) + @($marker) + @($early)))
    Add-StartTimeCheck 'create.equals_getprocesstimes' (Get-Identities $live) $creates $ProcessCount $known
    Add-StartTimeCheck 'terminate.equals_getprocesstimes' (Get-Identities $live) $stops $ProcessCount $known
    # TRAPD-Agent#410: the PING marker as in the #668 probe.
    Add-StartTimeCheck 'marker.create' (Get-Identities $marker) $creates 1 $known
    Add-StartTimeCheck 'marker.terminate' (Get-Identities $marker) $stops 1 $known
    Add-StartTimeCheck 'pre_agent.snapshot' (Get-Identities $early) $snapshots 5 $known
    Add-StartTimeCheck 'pre_agent.terminate' (Get-Identities $early) $stops 5 $known

    $all = @($events | Where-Object { (Get-Prop $_ 'class') -eq 'process' -and (Get-Prop $_ 'action') -eq 'terminate' })
    $empty = @($all | Where-Object { $null -eq (Get-Prop $_ 'data.process_start_time') })
    $observed = [ordered]@{ terminates = $all.Count; without_start_time = $empty.Count; names = @($empty | ForEach-Object { Get-Prop $_ 'data.name' } | Sort-Object -Unique | Select-Object -First 10) }
    if ($all.Count -eq 0) { Add-Check 'terminate.coverage' 'not_run' 'no terminate events' $observed }
    else { Add-Check 'terminate.coverage' $(if ($empty.Count -eq 0) { 'pass' } else { 'fail' }) 'every terminate on the host carries a start time' $observed }

    $different = @($wmi | Where-Object { $_.native -ne $_.wmi }).Count
    Add-Check 'wmi.recorded' $(if ($wmi.Count -eq 0) { 'not_run' } else { 'pass' }) 'recorded only: WMI is never used as identity' ([ordered]@{ compared = $wmi.Count; different = $different })
}

function Invoke-PidReuse {
    $spawned = $null
    $events = @(Invoke-Agent -Exe $AgentExe -Body {
            $script:spawnedPairs = [TrapdLab]::UntilReused((Join-Path $env:SystemRoot 'System32\cmd.exe'), '/d /c exit', $MaxSpawns, 3, 900)
        })
    $spawned = $script:spawnedPairs
    $children = @(for ($i = 0; $i -lt $spawned.Length; $i += 2) { [ordered]@{ pid = [int]$spawned[$i]; start = [long]$spawned[$i + 1] } })
    $reused = Get-ReusedPids $children
    $owners = @($children | Where-Object { $reused.ContainsKey([int]$_.pid) })
    # An owner whose creation time could not be read leaves the check open.
    $minimum = [Math]::Max(2, $owners.Count)
    $owners = @(Get-Identities $owners)
    # Both owners of a PID must have one stop of their own generation, and no
    # stop may name a generation that never existed.
    Add-StartTimeCheck 'reuse.create' $owners (Get-StartsByPid $events 'create' 'cmd.exe') $minimum
    Add-StartTimeCheck 'reuse.terminate' $owners (Get-StartsByPid $events 'terminate' 'cmd.exe') $minimum
}

function Invoke-SwitchOff {
    Remove-LabTree $StateDir
    $samples = @((Get-Sample -Persisted $false), (Get-Sample -Persisted $false))
    $observed = @($samples | ForEach-Object { [ordered]@{ boot_ids = $_.boot_ids; scopes = $_.scopes } })
    if (@($samples | Where-Object { $_.events -lt 1 }).Count -gt 0) { Add-Check 'off.scope' 'not_run' 'an agent run recorded no events' $observed; return }
    $marked = @($samples | Where-Object { @($_.scopes).Count -eq 1 -and @($_.scopes)[0] -eq 'agent_process' }).Count -eq 2
    Add-Check 'off.scope' $(if ($marked) { 'pass' } else { 'fail' }) 'boot_id is marked as covering the agent process only' $observed
    $differ = @($samples | ForEach-Object { $_.boot_ids } | Sort-Object -Unique).Count -eq 2
    Add-Check 'off.per_process' $(if ($differ) { 'pass' } else { 'fail' }) 'every agent run has its own boot_id' $observed
    Add-Check 'off.no_state' $(if (Test-Path -LiteralPath $IdentityFile) { 'fail' } else { 'pass' }) 'no identity file is written'
}

function Invoke-AgentRestart {
    $samples = @((Get-Sample), (Get-Sample), (Get-Sample))
    for ($i = 1; $i -lt $samples.Count; $i++) {
        $session = Compare-Session $samples[0] $samples[$i]
        Add-BootPairCheck "restart.$i" $samples[0] $samples[$i] $session
        Add-MarkerChecks "restart.$i" $samples[0] $samples[$i] $session
    }
    Add-RunIdCheck 'restart.run_id' $samples
}

function Invoke-Metadata {
    $cases = [ordered]@{
        missing = { Remove-Item -LiteralPath $IdentityFile -Force }
        empty = { [IO.File]::WriteAllBytes($IdentityFile, (New-Object byte[] 0)) }
        corrupt = { [IO.File]::WriteAllText($IdentityFile, '{"version":1,"boot_id":') }
        oversized = { [IO.File]::WriteAllText($IdentityFile, [IO.File]::ReadAllText($IdentityFile) + (' ' * 8192)) }
        unknown_version = { [IO.File]::WriteAllText($IdentityFile, ([IO.File]::ReadAllText($IdentityFile) -replace '"version":1', '"version":99')) }
    }
    foreach ($name in $cases.Keys) {
        $before = Get-Sample
        $problem = Get-IdentityProblem $before
        if ($problem -or -not (Test-Path -LiteralPath $IdentityFile -PathType Leaf)) {
            Add-Check "metadata.$name" 'not_run' "no persisted identity to damage: $problem"
            continue
        }
        & $cases[$name]
        $after = Get-Sample
        $again = Get-Sample
        $ids = [ordered]@{ before = $before.boot_ids; after = $after.boot_ids; again = $again.boot_ids; scopes = @($after.scopes) + @($again.scopes) }
        if ($after.events -lt 1 -or $again.events -lt 1) { Add-Check "metadata.$name" 'not_run' 'an agent run recorded no events' $ids; continue }
        $problem = "$(Get-IdentityProblem $after)$(Get-IdentityProblem $again)"
        $good = -not $problem -and @($before.boot_ids)[0] -ne @($after.boot_ids)[0] -and @($after.boot_ids)[0] -eq @($again.boot_ids)[0]
        Add-Check "metadata.$name" $(if ($good) { 'pass' } else { 'fail' }) "a new UUID, then kept $problem" $ids
    }
    # A directory in the file's place cannot be replaced: nothing may be claimed.
    Remove-Item -LiteralPath $IdentityFile -Force -ErrorAction SilentlyContinue
    [void](New-Item -ItemType Directory -Force (Join-Path $IdentityFile 'blocked'))
    try {
        $blocked = Get-Sample
        $observed = [ordered]@{ boot_ids = $blocked.boot_ids; scopes = $blocked.scopes }
        if ($blocked.events -lt 1) { Add-Check 'metadata.unwritable' 'not_run' 'the agent run recorded no events' $observed }
        else { Add-Check 'metadata.unwritable' $(if (@($blocked.scopes).Count -eq 1 -and @($blocked.scopes)[0] -eq 'agent_process') { 'pass' } else { 'fail' }) 'falls back to a marked per-process id' $observed }
    } finally { Remove-LabTree $IdentityFile }
}

function Invoke-TimeChange {
    Assert-HostRecord
    $before = Get-Sample
    foreach ($offset in 600, -600) {
        $name = $(if ($offset -gt 0) { 'forward' } else { 'backward' })
        $clock = [Diagnostics.Stopwatch]::StartNew()
        $origin = Get-Date
        $moved = { ((Get-Date) - $origin).TotalSeconds - $clock.Elapsed.TotalSeconds }
        try {
            [void](Set-Date -Adjust ([TimeSpan]::FromSeconds($offset)))
            $first = & $moved
            $after = Get-Sample
            $last = & $moved
        } finally {
            # Undo what is left of the change; a time service may have undone it already.
            [void](Set-Date -Adjust ([TimeSpan]::FromSeconds(-(& $moved))))
        }
        if ([Math]::Abs($first - $offset) -gt 30 -or [Math]::Abs($last - $offset) -gt 30) {
            Add-Check "time_change.$name" 'not_run' 'the clock did not keep the change; stop time synchronisation (w32time, hypervisor)' ([ordered]@{ wanted = $offset; first = $first; last = $last })
            continue
        }
        $session = Compare-Session $before $after
        Add-BootPairCheck "time_change.$name" $before $after $session
        Add-MarkerChecks "time_change.$name" $before $after $session
    }
}

function Invoke-UpdateRollback {
    if (-not $OtherAgentExe) { Add-Check 'update.boot_id' 'not_run' '-OtherAgentExe not given'; return }
    $other = (Resolve-Path -LiteralPath $OtherAgentExe).Path
    if ((Get-FileHash -LiteralPath $other).Hash -eq (Get-FileHash -LiteralPath $AgentExe).Hash) { Add-Check 'update.boot_id' 'not_run' 'both agents are the same binary'; return }
    $before = Get-Sample
    $between = Get-Sample -Exe $other
    $after = Get-Sample
    if ($OtherAgentPersists) { Add-BootPairCheck 'update.boot_id' $before $between (Compare-Session $before $between) }
    elseif ($between.events -lt 1) { Add-Check 'update.other_ran' 'not_run' 'the other version recorded no events' }
    else { Add-Check 'update.other_ran' 'pass' 'the other version ran in between (declared as without persisted identity)' ([ordered]@{ boot_ids = $between.boot_ids }) }
    Add-BootPairCheck 'rollback.boot_id' $before $after (Compare-Session $before $after)
}

function Get-PendingFile { Join-Path $WorkDir "$Phase.before.json" }
function Get-DivergeMarker { Join-Path $WorkDir 'SnapshotRestore.diverged' }
function Get-DivergeRecord { Join-Path $ResultDir 'SnapshotRestore.diverge.json' }

function Save-Json([string]$Path, $Value) { [IO.File]::WriteAllText($Path, ($Value | ConvertTo-Json -Depth 12)) }
function Read-Json([string]$Path) { [IO.File]::ReadAllText($Path) | ConvertFrom-Json }

function Get-HostSettings {
    $settings = [ordered]@{}
    # vmictimesync: Hyper-V's time integration, absent elsewhere.
    foreach ($name in 'w32time', 'vmictimesync') {
        $service = Get-Service $name -ErrorAction SilentlyContinue
        $settings["${name}_start"] = $(if ($service) { "$($service.StartType)" } else { $null })
        $settings["${name}_status"] = $(if ($service) { "$($service.Status)" } else { $null })
    }
    $settings['hibernate_enabled'] = Get-RegistryDword 'HKLM:\SYSTEM\CurrentControlSet\Control\Power' 'HibernateEnabled'
    $settings['hiberboot_enabled'] = Get-RegistryDword $HiberbootKey 'HiberbootEnabled'
    [pscustomobject]$settings
}
$HiberbootKey = 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Power'

function Assert-HostRecord {
    if (-not (Test-Path -LiteralPath $HostRecord)) { throw 'Run -Phase RecordHost first, before changing any host setting.' }
}

function Invoke-RecordHost {
    if (Test-Path -LiteralPath $HostRecord) { throw "$HostRecord exists; a second record could hold changed values." }
    $settings = Get-HostSettings
    Save-Json $HostRecord $settings
    $settings | Format-List | Out-Host
}

# Exit code 0 only when every recorded setting reads back as recorded.
function Invoke-RestoreHost {
    Assert-HostRecord
    $original = Read-Json $HostRecord
    foreach ($name in 'w32time', 'vmictimesync') {
        $service = Get-Service $name -ErrorAction SilentlyContinue
        $start = Get-Prop $original "${name}_start"
        if (-not $service -or -not $start) { continue }
        if ("$($service.StartType)" -ne $start) { Set-Service $name -StartupType $start }
        $status = Get-Prop $original "${name}_status"
        if ($status -eq 'Running') { Start-Service $name } elseif ($status -eq 'Stopped') { Stop-Service $name -Force }
    }
    # First: switching hibernation can change HiberbootEnabled too.
    $hibernate = Get-Prop $original 'hibernate_enabled'
    if ($null -ne $hibernate -and $hibernate -ne (Get-HostSettings).hibernate_enabled) {
        & powercfg /hibernate $(if ($hibernate -ne 0) { 'on' } else { 'off' })
    }
    $hiberboot = Get-Prop $original 'hiberboot_enabled'
    if ($null -ne $hiberboot) { Set-ItemProperty -LiteralPath $HiberbootKey -Name HiberbootEnabled -Value $hiberboot -Type DWord }
    else { Remove-ItemProperty -LiteralPath $HiberbootKey -Name HiberbootEnabled -ErrorAction SilentlyContinue }
    $open = @(Get-SettingDifferences $original (Get-HostSettings))
    foreach ($difference in $open) { Write-Host "NOT RESTORED: $difference" }
    if ($open.Count -gt 0) { exit 1 }
    Write-Host 'Host settings are as recorded. Settings of the hypervisor itself are yours to restore.'
}

function Invoke-Before {
    if ($Phase -in 'Hibernate', 'FastStartup') { Assert-HostRecord }
    Remove-Item -LiteralPath (Get-PendingFile), (Get-DivergeMarker) -Force -ErrorAction SilentlyContinue
    $sample = Get-Sample
    $problem = Get-IdentityProblem $sample
    if ($problem) { throw "No host identity to start from: $problem" }
    Save-Json (Get-PendingFile) ([ordered]@{ nonce = [Guid]::NewGuid().ToString(); sample = $sample })
    Write-Host "Recorded. Now perform '$Phase' as described in the runbook, then run -Step After."
}

function Invoke-Diverge {
    $pending = Read-Json (Get-PendingFile)
    if ($ResultDir.StartsWith($WorkDir, [StringComparison]::OrdinalIgnoreCase)) { throw '-ResultDir must be outside the restored disk.' }
    $sample = Get-Sample
    if ((Compare-Session $pending.sample $sample) -ne 'new') { throw 'Still the boot of -Step Before. Restart the VM first.' }
    Save-Json (Get-DivergeRecord) ([ordered]@{ nonce = $pending.nonce; sample = $sample })
    [IO.File]::WriteAllText((Get-DivergeMarker), $pending.nonce)
    Write-Host 'Recorded. Now restore the snapshot, then run -Step After.'
}

function Invoke-After {
    if (-not (Test-Path -LiteralPath (Get-PendingFile))) { Add-Check "$Phase.boot_id" 'not_run' 'no -Step Before on this disk'; return }
    $pending = Read-Json (Get-PendingFile)
    $before = $pending.sample
    $after = Get-Sample
    $session = Compare-Session $before $after
    $samples = @($before, $after)
    if ($Phase -eq 'SnapshotRestore') {
        $problem = ''
        if (-not (Test-Path -LiteralPath (Get-DivergeRecord))) { $problem = 'no -Step Diverge record in -ResultDir' }
        elseif (Test-Path -LiteralPath (Get-DivergeMarker)) { $problem = 'the diverged state is still on this disk: no restore happened' }
        else {
            $diverged = Read-Json (Get-DivergeRecord)
            if ($diverged.nonce -ne $pending.nonce) { $problem = 'the Diverge record belongs to another run' }
            else { $problem = Get-RestoreProblem $before $after $diverged.sample }
            $samples += $diverged.sample
        }
    } else { $problem = Get-ScenarioProblem $Phase $before $after $session }
    if ($problem) {
        Add-Check "$Phase.boot_id" 'not_run' "scenario not proven: $problem" (Get-PairObservation $before $after $session)
        return
    }
    # After a restore this demands the UUID of the restored boot.
    Add-BootPairCheck "$Phase.boot_id" $before $after $session
    if ($Phase -eq 'SnapshotRestore') { Add-BootPairCheck "$Phase.diverged_boot_id" $before $diverged.sample 'new' }
    Add-MarkerChecks $Phase $before $after $session
    Add-RunIdCheck "$Phase.run_id" $samples
    Remove-Item -LiteralPath (Get-PendingFile) -Force
}

Initialize-WorkDir
if ($hostPhase) { & "Invoke-$Phase"; exit 0 }
if ($Step -eq 'Before') { Invoke-Before; exit 0 }
if ($Step -eq 'Diverge') { Invoke-Diverge; exit 0 }

$started = (Get-Date).ToFileTimeUtc()
try {
    if ($Step -eq 'After') { Invoke-After } else { & "Invoke-$Phase" }
} catch {
    # Checks recorded so far stay; the phase itself did not finish.
    Add-Check 'phase.completed' 'not_run' "$($_.Exception.Message) (line $($_.InvocationInfo.ScriptLineNumber))"
}
$overall = Get-Overall @($script:Checks | ForEach-Object { $_.status })
$windows = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
$computer = Get-CimInstance Win32_ComputerSystem
$result = [ordered]@{
    schema = $ResultSchema
    phase = $Phase
    status = $overall
    started = $started
    finished = (Get-Date).ToFileTimeUtc()
    agent_version = "$(& $AgentExe --version)"
    agent_sha256 = (Get-FileHash -LiteralPath $AgentExe -Algorithm SHA256).Hash.ToLowerInvariant()
    host = [ordered]@{
        product = Get-Prop $windows 'ProductName'; build = "$(Get-Prop $windows 'CurrentBuild').$(Get-Prop $windows 'UBR')"
        model = "$($computer.Manufacturer) $($computer.Model)"; sleep_states = @(& powercfg /a)
    }
    checks = @($script:Checks)
}
$file = Join-Path $ResultDir "$Phase-$((Get-Date).ToUniversalTime().ToString('yyyyMMddTHHmmssZ')).result.json"
Save-Json $file $result
foreach ($check in $script:Checks) { Write-Host ('{0,-8} {1}: {2}' -f $check.status, $check.id, $check.reason) }
Write-Host "${Phase}: $overall ($file)"
exit @{ pass = 0; fail = 1; not_run = 2 }[$overall]
