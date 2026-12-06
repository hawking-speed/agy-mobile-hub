param(
  [Parameter(Mandatory=$true)][string]$Prompt,
  [ValidateSet("new-conversation","send-message")][string]$Mode = "new-conversation",
  [string]$ConversationId = "",
  [string]$HostAlias = "mac"
)

$ErrorActionPreference = "Stop"
$obj = @{
  mode = $Mode
  source = $env:COMPUTERNAME
  prompt = $Prompt
}
if ($Mode -eq "send-message") {
  if (-not $ConversationId) { throw "send-message requires -ConversationId" }
  $obj.conversation_id = $ConversationId
}

$json = $obj | ConvertTo-Json -Depth 5
$b64 = [Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes($json))
$ts = Get-Date -Format "yyyyMMdd-HHmmss"
$name = "$ts-task.json"

$remote = @"
set -e
echo '$b64' | base64 -d > ~/.agent-inbox/${name}.tmp
mv ~/.agent-inbox/${name}.tmp ~/.agent-inbox/pending/${name}
sleep 2
cat ~/.agent-inbox/done/${name} 2>/dev/null || cat ~/.agent-inbox/failed/${name} 2>/dev/null || echo "PENDING:${name}"
"@

try {
  $remote | ssh -o BatchMode=yes -o ConnectTimeout=5 $HostAlias "tr -d '\r' | sh -s"
} catch {
  if ($HostAlias -eq "mac") {
    $remote | ssh -o BatchMode=yes -o ConnectTimeout=8 mac-ts "tr -d '\r' | sh -s"
  } else {
    throw
  }
}
