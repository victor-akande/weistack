# Runs this example's README end to end: every ```powershell block in
# order, in one scope, as a reader pastes them into terminal 2. A block
# after "<!-- ci: skip -->" is not run (downloads, terminal 1, cleanup of
# the reader's machine); one after "<!-- ci: restart ARGS -->" restarts
# WeiStack with ARGS, as the reader does in terminal 1.
#
#   .\test.ps1 -Exe C:\path\to\weistack.exe
param([Parameter(Mandatory = $true)][string]$Exe)

$ErrorActionPreference = 'Stop'
$Exe = (Resolve-Path $Exe).Path
$DataDir = Join-Path ([IO.Path]::GetTempPath()) ('larkspur-ci-' + [guid]::NewGuid().ToString('N').Substring(0, 8))
$LogOut = "$DataDir.out.log"
$LogErr = "$DataDir.err.log"

function Start-WeiStack([string[]]$Extra) {
    $argv = @('-persist', '-data-dir', $DataDir, '-lifecycle-delay', '1s', '-log-format', 'text') + $Extra
    $script:Server = Start-Process -FilePath $Exe -ArgumentList $argv -PassThru -NoNewWindow `
        -RedirectStandardOutput $LogOut -RedirectStandardError $LogErr
    for ($i = 0; $i -lt 60; $i++) {
        try { Invoke-WebRequest 'http://127.0.0.1:8780/_weistack/health' -UseBasicParsing | Out-Null; return }
        catch { if ($script:Server.HasExited) { break }; Start-Sleep -Milliseconds 500 }
    }
    Get-Content $LogErr -ErrorAction SilentlyContinue
    throw "WeiStack did not start ($($argv -join ' '))"
}

function Stop-WeiStack {
    if ($script:Server -and -not $script:Server.HasExited) {
        Start-Sleep -Seconds 1   # let the audit log's batch reach the disk
        Stop-Process -Id $script:Server.Id -Force
        $script:Server.WaitForExit()
    }
}

# The README's blocks, with their markers. Every fence is tracked, so a
# block inside another fence, a misnamed or unterminated fence, or an
# unknown marker fails the test instead of going untested (C-039-1).
$Blocks = New-Object System.Collections.Generic.List[object]
$marker = ''
$fence = $null
$code = @()
$lineNo = 0
foreach ($line in (Get-Content (Join-Path $PSScriptRoot 'README.md') -Encoding UTF8)) {
    $lineNo++
    if ($null -ne $fence) {
        if ($line -eq '```') {
            if ($fence -eq 'powershell') { $Blocks.Add([pscustomobject]@{ Marker = $marker; Code = ($code -join "`n"); Line = $start }) }
            $fence = $null; $marker = ''; $code = @()
        } else { $code += $line }
        continue
    }
    if ($line -match '^<!-- ci: (.+) -->$') {
        $marker = $Matches[1]
        if ($marker -ne 'skip' -and $marker -notlike 'restart *') { throw "README line ${lineNo}: unknown marker '$marker'" }
        continue
    }
    if ($line -match '^```(.*)$') {
        $fence = $Matches[1]
        $start = $lineNo
        if ($fence -cne 'powershell' -and $fence -match '^(ps1?|pwsh|posh|powershell)$') { throw "README line ${lineNo}: write the fence as ``````powershell, not ``````$fence" }
        if ($marker -and $fence -ne 'powershell') { throw "README line ${lineNo}: a ci marker before a ``````$fence block" }
        continue
    }
    if ($line.Trim() -ne '') { $marker = '' }
}
if ($null -ne $fence) { throw "README: a ``````$fence fence is never closed" }

# The plan the README is written to: change it with the README.
$Expected = @('skip', 'skip') + @('run') * 14 + @('restart -iam=enforce') + @('run') * 5 + @('skip', 'skip')
$Plan = @($Blocks | ForEach-Object { if ($_.Marker) { $_.Marker } else { 'run' } })
if (($Plan -join ',') -ne ($Expected -join ',')) {
    throw "README blocks changed: expected $($Expected -join ', '); found $($Plan -join ', ')"
}
"README: $($Blocks.Count) PowerShell blocks, as planned"

Start-WeiStack @()
$TestFailed = $true
try {
    $n = 0
    $ran = 0
    foreach ($Block in $Blocks) {
        $n++
        if ($Block.Marker -eq 'skip') { "--- block $n skipped (the reader's machine)"; continue }
        if ($Block.Marker -like 'restart *') {
            "--- block $n restarts WeiStack with $($Block.Marker.Substring(8))"
            Stop-WeiStack
            Start-WeiStack @($Block.Marker.Substring(8).Split(' '))
            continue
        }
        "--- block $n (README line $($Block.Line))"
        $BlockCode = $Block.Code.Replace('$HOME\weistack\weistack.exe', $Exe)
        . ([scriptblock]::Create($BlockCode))
        $ran++
    }
    # The guide's end state, checked rather than assumed.
    if ($ran -ne @($Plan | Where-Object { $_ -eq 'run' }).Count) { throw "only $ran blocks ran" }
    if (@($Servers).Count -ne 2) { throw "the guide made $(@($Servers).Count) servers, not 2" }
    if (-not $TopicUrn -or -not $Lb.id -or -not $Snat.id) { throw 'a step left no resource behind it' }
    if (@((Invoke-Ws -Path "/vpc/v1/$Project/vpcs").vpcs).Count -ne 0) { throw 'the teardown left a VPC' }
    $TestFailed = $false
    'The guide ran end to end.'
} finally {
    Stop-WeiStack
    if ($TestFailed) {
        '--- WeiStack log (last 80 lines)'
        Get-Content $LogOut, $LogErr -ErrorAction SilentlyContinue | Select-Object -Last 80
    }
    Remove-Item $DataDir -Recurse -Force -ErrorAction SilentlyContinue
}
