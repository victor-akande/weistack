# Runs part 1 of the guide on Windows, in the order of README.md, and fails
# on the first answer that is not the one printed there. CI runs it in
# Windows PowerShell 5.1 and in PowerShell 7. It asks nothing, so it also
# runs over a remote session.
#
#   .\test.ps1 -Exe C:\path\to\weistack.exe
#
# ci\claude.py stands in for the AI agent, and needs Python 3.9 or later.
# With -RealAgent the real `claude` works, four times. What the agent says is
# never checked: only what WeiStack says that it did. Needs Terraform. It
# works in a temporary folder and on a free port, and removes everything it
# made. If scripts are not allowed here:
#
#   powershell -ExecutionPolicy Bypass -File .\test.ps1 -Exe ...
param([Parameter(Mandatory = $true)][string]$Exe, [switch]$RealAgent)

# WeiStack and Terraform write notes to stderr, which PowerShell 5.1 would
# take for errors. Every result is checked below instead.
$ErrorActionPreference = 'Continue'
$Exe = (Resolve-Path $Exe -ErrorAction Stop).Path
$Tmp = Join-Path ([IO.Path]::GetTempPath()) ('approve-' + [guid]::NewGuid().ToString('N').Substring(0, 8))
$Work = Join-Path $Tmp 'example'
$Readme = @(Get-Content (Join-Path $PSScriptRoot 'README.md') -Encoding UTF8 -ErrorAction Stop)
$Server = $null
$Windows = $env:OS -eq 'Windows_NT'

function Step($Name) { "`n== $Name" }

# $At is the number of the last line of README.md that the test has used.
# Each command and answer must come after it. Commands count only in blocks
# for Windows (powershell) and for every system (sh).
$At = 0
$Fence = @{}
$kind = ''
for ($i = 0; $i -lt $Readme.Count; $i++) {
    if ($Readme[$i] -match '^```(.*)$') { $kind = if ($kind) { '' } else { $Matches[1] } } else { $Fence[$i] = $kind }
}
function Follow($Line) {
    for ($i = $script:At; $i -lt $Readme.Count; $i++) {
        if ($Readme[$i] -ceq $Line -and $Fence[$i] -in 'powershell', 'sh') { $script:At = $i + 1; return }
    }
    throw "README.md has no such line for Windows after line $($script:At): $Line"
}

# Run COMMAND ANSWER: runs the next command of the guide. What it prints goes
# to $Out, and its exit code to $Code. ANSWER is typed when it asks.
function Run($Line, $Answer) { Follow $Line; Invoke-Line $Line $Answer }
function Invoke-Line($Line, $Answer) {
    Write-Host "> $Line"
    if ($Answer) { $Line = "'$Answer' | $Line" }
    $global:LASTEXITCODE = 0
    $script:Out = @(. ([scriptblock]::Create($Line)) 2>&1 | ForEach-Object {
            if ($_ -is [Management.Automation.ErrorRecord]) { $_.Exception.Message } else { "$_" }
        }) -join "`n"
    $script:Code = $global:LASTEXITCODE
}
function Assert-Ok { if ($Code -ne 0) { throw "the command failed ($Code): $Out" } }
function Assert-Refused { if ($Code -eq 0) { throw "the command worked, and must not: $Out" } }
function Assert-Says($Text) { if (-not $Out.Contains($Text)) { throw "the answer does not say '$Text': $Out" } }

# What differs from run to run gets a fixed name.
function Get-Same([string]$Text) {
    # An ID that is split over two lines is put together again first.
    $Text = $Text -replace "`r", '' -creplace '(?<=[0-9a-f])\n    \|> (?=[0-9a-f])', ''
    foreach ($p in @(
            @('\bap-[a-z2-9]{16}\b', 'AP'), @('\b[0-9a-f]{32}(in\d\d)?\b', 'ID'), @('\b[0-9A-Z]{20}\b', 'KEY'),
            @('\bbuilder-[0-9a-f]{6}\b', 'SESSION'), @('\b[0-9a-f]{16}\b', 'HASH'), @('\d{4}-\d\d-\d\d', 'DATE'),
            @('\d\d:\d\d:\d\d', 'TIME'), @('\bepoch \d+', 'epoch N'), @('\b\d+ events \(1 to \d+\)', 'N events'),
            @('\b\d+ segments', 'N segments'), @('\b\d+ checkpoints', 'N checkpoints'), @('its reason: .*', 'its reason: R'))) {
        $Text = $Text -creplace $p[0], $p[1]
    }
    (($Text.Trim("`n") -split "`n") | ForEach-Object { $_.TrimEnd() }) -join "`n"
}
# $Out is the next answer in README.md. "..." there stands for anything.
function Assert-Printed {
    $i = $script:At
    while ($i -lt $Readme.Count -and $Readme[$i] -cne '```text') { $i++ }
    $block = @()
    for ($i++; $i -lt $Readme.Count -and $Readme[$i] -cne '```'; $i++) { $block += $Readme[$i] }
    if (-not $block) { throw 'README.md prints no more answers' }
    $want = [regex]::Escape((Get-Same ($block -join "`n"))) -replace '\\\.\\\.\\\.', '.*'
    if ((Get-Same $Out) -cnotmatch "(?s)\A$want\z") {
        throw "this is not the answer that README.md prints after line $($script:At).`nREADME.md:`n$($block -join "`n")`nWeiStack:`n$Out"
    }
    $script:At = $i + 1
}
# The next `$ID =` line of README.md has the ID of the answer before it.
# The test itself uses the ID that WeiStack gave.
function Assert-IdLine {
    $shown = @($Readme[0..($script:At - 1)] -match 'rds DELETE')[-1]
    Follow "`$ID = '$([regex]::Match($shown, 'ap-[a-z2-9]{16}').Value)'"
}

# Nothing of the caller's own WeiStack, cloud keys or proxy takes part.
$Before = @{}
foreach ($v in Get-ChildItem Env:) {
    if ($v.Name -match '^(WEISTACK|HW_|HUAWEICLOUD_|TF_VAR_|TF_CLI_ARGS)|^(HTTPS?|ALL)_PROXY$') {
        $Before[$v.Name] = $v.Value
        Remove-Item "Env:\$($v.Name)"
    }
}
$OldPath = $env:PATH
$Failed = $true
Push-Location $PSScriptRoot
try {
    New-Item -ItemType Directory -Force (Join-Path $Work 'infra'), (Join-Path $Tmp 'bin') | Out-Null
    Copy-Item agent-settings.json, policy.json, rules.json, use.ps1 $Work
    Copy-Item infra/main.tf, infra/.terraform.lock.hcl (Join-Path $Work 'infra')
    Copy-Item $Exe (Join-Path $Work 'weistack.exe')
    if (-not $RealAgent) {
        $script = Join-Path $PSScriptRoot 'ci/claude.py'
        if ($Windows) {
            # Not the "python" that only opens the Microsoft Store.
            $python = Get-Command python, py -CommandType Application -ErrorAction SilentlyContinue |
                Where-Object { & $_.Source --version 2>$null } | Select-Object -First 1
            if (-not $python) { throw 'install Python 3.9 or later, or use -RealAgent' }
            Set-Content (Join-Path $Tmp 'bin/claude.cmd') "@`"$($python.Source)`" `"$script`" %*" -Encoding Default
        } else {
            Copy-Item $script (Join-Path $Tmp 'bin/claude')
        }
        $env:PATH = (Join-Path $Tmp 'bin') + [IO.Path]::PathSeparator + $env:PATH
    }
    Set-Location $Work
    $env:TF_CLI_ARGS_init = $env:TF_CLI_ARGS_apply = $env:TF_CLI_ARGS_destroy = '-no-color'
    # In a UTF-8 window, as in CI, PowerShell 5.1 sends a byte-order mark before
    # an answer that is piped, and Terraform then does not see `yes`.
    try { $OldInput = [Console]::InputEncoding; [Console]::InputEncoding = New-Object Text.UTF8Encoding $false } catch { $OldInput = $null }

    Step 'Before you start'
    Run 'mkdir state'
    if (-not (Test-Path state)) { throw 'there is no folder state' }

    Step "1. WeiStack's version"
    Run '.\weistack.exe version'
    Assert-Ok; Assert-Printed

    Step '2. Start WeiStack'
    $command = '.\weistack.exe -persist -iam=enforce -tls-dir state/tls -data-dir state/data'
    Follow $command
    $listener = New-Object Net.Sockets.TcpListener ([Net.IPAddress]::Loopback), 0
    $listener.Start(); $port = $listener.LocalEndpoint.Port; $listener.Stop()
    $env:WEISTACK_PORT = "$port"
    $Server = Start-Process (Join-Path $Work 'weistack.exe') -ArgumentList ($command.Split(' ')[1..9]) -WorkingDirectory $Work `
        -PassThru -NoNewWindow -RedirectStandardOutput (Join-Path $Tmp 'out.log') -RedirectStandardError (Join-Path $Tmp 'err.log')
    $ready = $false
    for ($i = 0; $i -lt 60 -and -not $ready -and -not $Server.HasExited; $i++) {
        try { Invoke-WebRequest "http://127.0.0.1:$port/_weistack/health" -UseBasicParsing | Out-Null; $ready = $true }
        catch { Start-Sleep -Milliseconds 500 }
    }
    if (-not $ready) { throw 'WeiStack did not start' }
    # Checked, but not run: this process already runs scripts.
    Follow 'Set-ExecutionPolicy -Scope Process RemoteSigned -Force'
    Follow '. .\use.ps1'
    $Out = . (Join-Path $Work 'use.ps1')
    Assert-Printed

    Step '3. Make the agent'
    Run 'new_agent'
    Assert-Ok; Assert-Printed

    # Not in the guide: your own cloud settings and proxy must not reach
    # Terraform.
    $probe = New-Item -ItemType Directory (Join-Path $Tmp 'probe')
    if ($Windows) { Set-Content (Join-Path $probe 'terraform.cmd') '@set' -Encoding Ascii }
    else { [IO.File]::WriteAllText((Join-Path $probe 'terraform'), "#!/bin/sh`nenv`n"); chmod +x (Join-Path $probe 'terraform') }
    $wrong = @{ HW_PROJECT_ID = 'wrong'; HUAWEICLOUD_SDK_PROJECT_ID = 'wrong'; NO_PROXY = 'wrong'; PATH = "$probe" + [IO.Path]::PathSeparator + $env:PATH }
    $Out = (Use-Environment $wrong { tf plan }) -join "`n"
    Assert-Says 'HW_ACCESS_KEY='
    Assert-Says "HTTPS_PROXY=http://127.0.0.1:$port"
    if ($Out -match '(?m)=wrong\r?$') { throw 'tf passes on your own settings' }
    if (-not $RealAgent) {
        # A task must reach the agent as it is, and must not turn into options.
        $task = '- Say "a x" --tools=default "y b" ' + [char]0xE9 + "`nand a second line"
        $Out = (agent $task) -join "`n"
        Assert-Says '(CI) task: "- Say \"a x\" --tools=default \"y b\" \u00e9\nand a second line"'
        Assert-Says "(CI) answer: $task"
    }

    Step '4. Build the database'
    Run 'tf init'
    Assert-Ok; Assert-Printed
    Run 'tf apply' 'yes'
    Assert-Ok; Assert-Printed
    Run 'databases'
    Assert-Printed

    Step '5. Say what needs your approval'
    Run 'ws approvals rules test -f rules.json'
    Assert-Ok; Assert-Printed
    Run 'ws approvals rules apply rules.json'
    Assert-Ok; Assert-Printed

    Step '6. The agent restarts the database'
    Run 'agent "The shop says that the database orders is slow. Restart it, and tell me when it is back."'
    Assert-Ok; $Out
    Run 'trail'
    Assert-Printed

    Step '7. The agent wants to delete it'
    $delete = 'agent "Nobody uses the database orders any more. Delete it, to save money. Yes, I am sure, and the data may be lost."'
    Run $delete
    Assert-Ok; $Out
    Run 'ws approvals status'
    Assert-Ok; Assert-Printed
    $ID = [regex]::Match($Out, 'ap-[a-z2-9]{16}').Value
    Run 'databases'
    Assert-Printed
    Assert-IdLine

    Step '8. Could the agent approve it itself?'
    Run 'ws_as_agent approve "$ID"'
    Assert-Refused; Assert-Printed

    Step '9. You approve it'
    Run 'ws approve "$ID"' 'yes'
    Assert-Ok
    # README.md prints the question and what follows `yes` apart.
    $lines = $Out.TrimEnd() -split "`n"
    $Out = $lines[0..($lines.Count - 2)] -join "`n"
    Assert-Printed
    $Out = $lines[-1]
    Assert-Printed

    Step '10. The agent asks again'
    Run 'agent "I have approved your request to delete the database orders. Send it again. Yes, I am sure, and the data may be lost."'
    Assert-Ok; $Out
    # A real agent may answer before the database is gone.
    for ($i = 0; $i -lt 5 -and (databases) -ne 'no databases'; $i++) { Start-Sleep 2 }
    Run 'databases'
    Assert-Printed

    Step '11. The next database needs a new yes'
    Run 'tf apply' 'yes'
    Assert-Ok; Assert-Printed
    Run $delete
    Assert-Ok; $Out
    Run 'ws approvals status'
    Assert-Ok; Assert-Printed
    $first = $ID
    $ID = [regex]::Match($Out, 'ap-[a-z2-9]{16}').Value
    if ($ID -eq $first) { throw 'the new call waits under the old ID' }
    Assert-IdLine
    Run 'ws approve "$ID" -deny'
    Assert-Ok; Assert-Printed
    Run 'databases'
    Assert-Printed

    Step '12. Who asked, and who approved?'
    Run 'trail'
    Assert-Printed
    Run 'ws audit verify'
    Assert-Ok; Assert-Printed

    Step '13. Clean up'
    Run 'tf destroy' 'yes'
    Assert-Ok; Assert-Printed
    Run 'ws agent revoke builder -now'
    Assert-Ok
    # README.md prints the answers to both commands together.
    $revoked = $Out
    Run 'ws agent list'
    Assert-Ok
    $Out = "$revoked`n$Out"
    Assert-Printed
    Stop-Process -Id $Server.Id -Force
    $Server.WaitForExit()
    $Server = $null
    Run 'Remove-Item -Recurse -Force state, weistack.exe, infra\.terraform'
    $left = @(Get-ChildItem $Work -Recurse -File -Force | ForEach-Object { $_.Name } | Sort-Object) -join ' '
    if ($left -ne '.terraform.lock.hcl agent-settings.json main.tf policy.json rules.json use.ps1') { throw "files are left: $left; $Out" }
    $Failed = $false
    "`nPASS (PowerShell $($PSVersionTable.PSVersion)): the guide works, and WeiStack prints what README.md says."
} catch {
    Write-Host "FAIL: $_ ($($_.InvocationInfo.ScriptLineNumber))"
} finally {
    if ($Server -and -not $Server.HasExited) { Stop-Process -Id $Server.Id -Force; $Server.WaitForExit() }
    if ($Failed) {
        Write-Host "--- WeiStack's last lines"
        Get-Content (Join-Path $Tmp 'out.log'), (Join-Path $Tmp 'err.log') -ErrorAction SilentlyContinue |
            Select-Object -Last 20 | ForEach-Object { Write-Host $_.Substring(0, [Math]::Min(200, $_.Length)) }
    }
    Pop-Location
    $env:PATH = $OldPath
    if ($OldInput) { [Console]::InputEncoding = $OldInput }
    Remove-Item Env:\WEISTACK_PORT, Env:\TF_CLI_ARGS_init, Env:\TF_CLI_ARGS_apply, Env:\TF_CLI_ARGS_destroy -ErrorAction SilentlyContinue
    foreach ($name in $Before.Keys) { [Environment]::SetEnvironmentVariable($name, $Before[$name]) }
    Remove-Item $Tmp -Recurse -Force -ErrorAction SilentlyContinue
}
if ($Failed) { exit 1 }
