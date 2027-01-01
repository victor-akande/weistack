# Run this in your PowerShell window, from examples\approve-before-delete:
#
#   . .\use.ps1
#
# WeiStack runs in another window. This defines the same commands as use.sh,
# which says what each one does: ws, tf, new_agent, agent, databases, trail
# and ws_as_agent. It works in Windows PowerShell 5.1 and in PowerShell 7.
# The administrator's keys never stay in your window and never go to a file.
# -Folder is for another guide that uses these commands from its own folder.
param([string]$Folder)

$WsFolder = if ($Folder) { (Resolve-Path $Folder).ProviderPath } else { $PSScriptRoot }
$WsExe = Join-Path $WsFolder 'weistack.exe'
$WsPort = if ($env:WEISTACK_PORT) { $env:WEISTACK_PORT } else { '8780' }

# Runs a block with other environment variables, and puts the old ones back.
# A name with the value $null is taken away.
function Use-Environment([hashtable]$Set, [scriptblock]$Block) {
    $old = @{}
    foreach ($name in $Set.Keys) { $old[$name] = [Environment]::GetEnvironmentVariable($name) }
    try {
        foreach ($name in $Set.Keys) { [Environment]::SetEnvironmentVariable($name, $Set[$name]) }
        & $Block
    } finally {
        foreach ($name in $old.Keys) { [Environment]::SetEnvironmentVariable($name, $old[$name]) }
    }
}

# Runs a block, and reads what its programs print as UTF-8, which PowerShell
# 5.1 does not do.
function Use-Utf8([scriptblock]$Block) {
    $old = $null
    try { $old = [Console]::OutputEncoding; [Console]::OutputEncoding = New-Object Text.UTF8Encoding $false } catch { $old = $null }
    try { & $Block } finally { if ($old) { [Console]::OutputEncoding = $old } }
}

function Read-Ws { $words = $args; Use-Utf8 { ws @words } }

function ws {
    $all = $args + @('-tls-dir', "$WsFolder/state/tls", '-data-dir', "$WsFolder/state/data", '-port', $WsPort)
    if ($MyInvocation.ExpectingInput) { $input | & $WsExe @all } else { & $WsExe @all }
}

function new_agent { ws agent create builder -policy-file "$WsFolder/policy.json" -out "$WsFolder/state/agent.json" }

function ws_as_agent {
    $key = Get-Content "$WsFolder/state/agent.json" -Raw | ConvertFrom-Json
    $all = $args + @('-port', $WsPort)
    $piped = if ($MyInvocation.ExpectingInput) { @($input) } else { $null }
    Use-Environment @{ WEISTACK_ADMIN_ACCESS_KEY = $key.access_key; WEISTACK_ADMIN_SECRET_KEY = $key.secret_key } {
        if ($null -ne $piped) { $piped | & $WsExe @all } else { & $WsExe @all }
    }
}

# One session, in an empty folder. --tools= takes away the shell and the
# files, so WeiStack's tools are all the agent has. --setting-sources= and
# --strict-mcp-config keep your own settings and MCP servers out.
# agent-settings.json keeps out files that the task names as @file, what
# Claude Code remembers about you, and the state of your git folder.
# The task goes in on standard input: PowerShell 5.1 does not protect quotes
# in an argument, so parts of a task could turn into options.
function agent([Parameter(Mandatory = $true)][string]$Task) {
    if (-not (Get-Command claude -ErrorAction SilentlyContinue)) { Write-Warning 'agent: install Claude Code first'; return }
    $desk = "$WsFolder/state/desk"
    New-Item -ItemType Directory -Force $desk | Out-Null
    $server = @{ command = $WsExe; args = @('mcp', 'builder', '-agent-file', (Join-Path $WsFolder 'state/agent.json')) }
    # Set-Content would add a byte-order mark in PowerShell 5.1.
    [IO.File]::WriteAllText("$WsFolder/state/mcp.json", (@{ mcpServers = @{ weistack = $server } } | ConvertTo-Json -Depth 5))
    Copy-Item "$WsFolder/agent-settings.json" "$WsFolder/state/settings.json"
    # PowerShell 5.1 reads only the window's own $OutputEncoding, not one that
    # is set in a function.
    $old = $global:OutputEncoding
    Push-Location $desk
    try {
        $global:OutputEncoding = New-Object Text.UTF8Encoding $false
        Use-Utf8 {
            $Task | claude -p --model sonnet --mcp-config '../mcp.json' --strict-mcp-config --settings '../settings.json' `
                '--tools=' --allowedTools mcp__weistack '--setting-sources=' --no-session-persistence
        }
    } finally {
        $global:OutputEncoding = $old
        Pop-Location
    }
}

# The time of day of a time in WeiStack's JSON. PowerShell 7 has already
# made it a date; 5.1 leaves it as it is.
function Format-Time($Time) {
    if ($Time -is [datetime]) { $Time.ToUniversalTime().ToString('HH:mm:ss') } else { "$Time".Substring(11, 8) }
}

function databases {
    $found = (Read-Ws admin GET 'inventory?type=rds.instances') -join "`n" | ConvertFrom-Json
    if ($found.count -eq 0) { 'no databases' }
    foreach ($d in $found.resources) { "$($d.name)  created $(Format-Time $d.created)" }
}

# The same list as trail.jq makes.
# Who made a call, as trail names it.
function Format-Who($Actor) {
    $who = @($Actor.agency_name, $Actor.user_name, $Actor.principal_urn, 'somebody unknown') | Where-Object { $_ } | Select-Object -First 1
    $who -replace '.*:user:', '' -replace '^weistack-agent-', 'the agent '
}

function trail {
    foreach ($line in (Read-Ws audit tail -n 1000 -output json)) {
        $e = $line | ConvertFrom-Json
        $at = Format-Time $e.time
        $op = $e.op.operation
        $who = Format-Who $e.actor
        if ($e.approval) {
            if ($op -in 'approval.approved', 'approval.denied', 'approval.used') {
                if ($e.approval.passkey_label -and $op -ne 'approval.used') { # the agent used it
                    $who = "the passkey $($e.approval.passkey_label) of $($e.approval.passkey_user)"
                }
                "$at  $($e.approval.id)  $($op.Replace('approval.', '')) by $who"
            }
        } elseif ($e.decision.approval -or ($e.actor.agency_name -and $e.agent -and -not $e.op.read_only)) {
            $id = if ($e.decision.approval) { $e.decision.approval } else { '(no approval)      ' }
            $code = if ($e.result.code) { $e.result.code } else { 'accepted' }
            "$at  $id  $who calls ${op}: $($e.result.status) $code"
            "            its reason: $($e.agent.reason)"
        } elseif ($op -eq 'ShowApproval' -and $e.decision.outcome -eq 'denied') {
            $id = [regex]::Match($e.op.path, 'approvals/(ap-[a-z2-9]+)').Groups[1].Value
            "$at  $id  $who tries to approve it: $($e.result.status)"
        }
    }
}

# Requests to *.myhuaweicloud.com go to WeiStack. Only `init` talks to the
# internet: it downloads.
function tf {
    $all = @("-chdir=$WsFolder/infra") + $args
    $piped = if ($MyInvocation.ExpectingInput) { @($input) } else { $null }
    $set = @{}
    if ($args[0] -ne 'init') {
        $keys = (ws credentials -output json) -join "`n"
        if (-not $keys) { Write-Warning 'tf: no keys: have you started WeiStack?'; return }
        # Your own cloud settings, such as HW_PROJECT_ID, stay out of it.
        foreach ($v in Get-ChildItem Env:) { if ($v.Name -match '^(HW|HUAWEICLOUD)_|^NO_PROXY$') { $set[$v.Name] = $null } }
        foreach ($v in ($keys | ConvertFrom-Json).env.PSObject.Properties) { $set[$v.Name] = $v.Value }
        $set['HTTPS_PROXY'] = "http://127.0.0.1:$WsPort"
        # On Windows the provider reads only the system's certificates, so it
        # does not check WeiStack's. Its requests stay on this computer.
        $set['HW_INSECURE'] = 'true'
    }
    $program = (Get-Command terraform -CommandType Application -ErrorAction Stop | Select-Object -First 1).Source
    Use-Environment $set { if ($null -ne $piped) { $piped | & $program @all } else { & $program @all } }
}

'ready: ws, tf, new_agent, agent, databases and trail'
