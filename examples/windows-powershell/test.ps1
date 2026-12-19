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

# The README's blocks, with their markers.
$Blocks = New-Object System.Collections.Generic.List[object]
$marker = ''
$code = $null
foreach ($line in (Get-Content (Join-Path $PSScriptRoot 'README.md') -Encoding UTF8)) {
    if ($null -ne $code) {
        if ($line -eq '```') { $Blocks.Add([pscustomobject]@{ Marker = $marker; Code = ($code -join "`n") }); $code = $null; $marker = '' }
        else { $code += $line }
        continue
    }
    if ($line -match '^<!-- ci: (.+) -->$') { $marker = $Matches[1]; continue }
    if ($line -eq '```powershell') { $code = @(); continue }
    if ($line.Trim() -ne '') { $marker = '' }
}
"README: $($Blocks.Count) PowerShell blocks"

Start-WeiStack @()
$TestFailed = $true
try {
    $n = 0
    foreach ($Block in $Blocks) {
        $n++
        if ($Block.Marker -eq 'skip') { "--- block $n skipped (the reader's machine)"; continue }
        if ($Block.Marker -like 'restart *') {
            "--- block $n restarts WeiStack with $($Block.Marker.Substring(8))"
            Stop-WeiStack
            Start-WeiStack @($Block.Marker.Substring(8).Split(' '))
            continue
        }
        "--- block $n"
        $BlockCode = $Block.Code.Replace('$HOME\weistack\weistack.exe', $Exe)
        . ([scriptblock]::Create($BlockCode))
    }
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
