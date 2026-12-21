# Installs the Fleet agent on this Windows PC and enrolls it with the hub.
# Usage (PowerShell or Command Prompt):
#   powershell -NoProfile -ExecutionPolicy Bypass -Command "[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor 3072; & ([scriptblock]::Create((irm '__HUB_URL__/install.ps1'))) '<ENROLL-CODE>'"
param(
  [Parameter(Position = 0)][string]$Code,
  [Parameter(Position = 1)][string]$Name
)
$ErrorActionPreference = 'Stop'
$Hub = '__HUB_URL__'

function Fail([string]$Message) {
  Write-Host $Message -ForegroundColor Red
  # Inside `irm | iex` or a scriptblock, `exit` would close the user's window; throw instead.
  throw $Message
}

if (-not $Code) { Fail "Usage: & ([scriptblock]::Create((irm '$Hub/install.ps1'))) '<ENROLL-CODE>' ['device name']" }

# Windows PowerShell 5.1 on older .NET may not offer TLS 1.2 by default.
try { [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12 } catch {}

$node = Get-Command node -ErrorAction SilentlyContinue
if (-not $node) {
  Fail "Node.js 18+ is required. Install it with:  winget install OpenJS.NodeJS.LTS  then open a new terminal and run this again."
}
# No double quotes in native arguments: Windows PowerShell 5.1 passes them through unescaped.
$major = [int](& $node.Source -p 'parseInt(process.versions.node)')
if ($major -lt 18) { Fail "Node.js 18+ is required; found $(& $node.Source --version)." }

$dir = if ($env:FLEET_AGENT_DIR) { $env:FLEET_AGENT_DIR } else { Join-Path $env:USERPROFILE '.claude-fleet' }
New-Item -ItemType Directory -Force -Path $dir | Out-Null
$agent = Join-Path $dir 'agent.mjs'
Invoke-WebRequest -UseBasicParsing -Uri "$Hub/agent.mjs" -OutFile $agent

$enrollArgs = @($agent, 'enroll', '--hub', $Hub, $Code)
if ($Name) { $enrollArgs += @('--name', $Name) }
& $node.Source @enrollArgs
if ($LASTEXITCODE -ne 0) { Fail "Enrollment failed (see the message above)." }

& $node.Source $agent install-service
if ($LASTEXITCODE -ne 0) { Fail "Installing the background agent failed (see the message above)." }

Write-Host "Done. This PC now gets its Claude account from $Hub" -ForegroundColor Green
