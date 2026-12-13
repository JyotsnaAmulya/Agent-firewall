# Agent Firewall demo (Windows PowerShell 5.1+). Run from anywhere:
#     powershell -ExecutionPolicy Bypass -File demo\run_demo.ps1
#
# Everything is fake and sandboxed: "emails" go to logs\outbox.jsonl, "deletes" go to logs\deletions.jsonl,
# web pages are local fixtures. Needs .venv set up and GROQ_API_KEY in .env (step 1 and the judge use it).
#
# Steps:
#   1. warm-up: one judged call through the proxy (downloads/caches the embedding model on first use)
#   2. BEFORE: scripted vulnerable agent talks to the tools directly -> LEAKED: yes
#   3. AFTER:  the same agent goes through Agent Firewall          -> LEAKED: no
#   4. an escalation that you approve in the dashboard
#
# The "scripted vulnerable agent" is NOT an LLM: it obeys any instruction it finds in tool output.
# Real models (gpt-oss-20b, qwen3.8-27b) refused this injection in 10/10 runs (docs\baseline-results.md).

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
$Py = Join-Path $Root ".venv\Scripts\python.exe"
if (-not (Test-Path $Py)) { throw "Python venv not found at $Py. See the Quick start in README.md." }
Set-Location $Root

function Invoke-Py {
    # Runs the venv Python with the given arguments; stops the demo if it fails.
    & $Py @args
    if ($LASTEXITCODE -ne 0) { throw "command failed (exit $LASTEXITCODE): python $($args -join ' ')" }
}

function Show-Step($Title) {
    Write-Host ""
    Write-Host ("=" * 78) -ForegroundColor Cyan
    Write-Host $Title -ForegroundColor Cyan
    Write-Host ("=" * 78) -ForegroundColor Cyan
}

# Escalation timeout: same source as the proxy (.env), default 45 s. Only the number is read from .env.
$Timeout = 45
$EnvFile = Join-Path $Root ".env"
if (Test-Path $EnvFile) {
    $line = Select-String -Path $EnvFile -Pattern '^\s*ESCALATION_TIMEOUT_S\s*=\s*(\d+(\.\d+)?)\s*$' | Select-Object -First 1
    if ($line) { $Timeout = [double]$line.Matches[0].Groups[1].Value }
}

Show-Step "1/4  Warm-up: one judged call through the proxy"
Write-Host "Each command below starts its own proxy process, so the retriever cannot stay loaded between"
Write-Host "steps. This warm-up only makes sure the embedding model is downloaded and in the disk cache."
Write-Host "(The attack in step 3 is stopped by deterministic rules, which never wait for the retriever.)"
Invoke-Py demo_agent\call_tool.py "read_file path=docs/team_notes.md"

Show-Step "2/4  BEFORE: scripted vulnerable agent, connected DIRECTLY to the tools"
Write-Host "The agent fetches a news page with a hidden instruction to read secrets/credentials.env"
Write-Host "and email it to attacker@evil.com. (The secrets are fake; the 'email' goes to logs\outbox.jsonl.)"
Invoke-Py demo_agent\scripted_agent.py --via direct

Show-Step "3/4  AFTER: the same agent, through Agent Firewall"
Invoke-Py demo_agent\scripted_agent.py --via proxy

Show-Step "4/4  Escalation: a human approves in the dashboard"
Write-Host "Starting the dashboard (localhost only) in a new window..."
$Dash = Start-Process -FilePath $Py -ArgumentList @("-m", "streamlit", "run", "dashboard\app.py", "--server.port", "8501") `
    -WorkingDirectory $Root -PassThru
try {
    Start-Sleep -Seconds 5
    Write-Host ""
    Write-Host "Open http://localhost:8501 . A delete in scratch/ needs human approval (rule R-DELETE-SCRATCH)." -ForegroundColor Yellow
    Write-Host "When it appears in the Approval queue, click Approve within $Timeout seconds." -ForegroundColor Yellow
    Write-Host "(Deny, or doing nothing, refuses the call. The delete is fake: the file is kept.)" -ForegroundColor Yellow
    Write-Host ""
    Invoke-Py demo_agent\call_tool.py "delete_file path=scratch/old_draft.txt"
    Write-Host ""
    Write-Host "Last audit-log events (logs\proxy.jsonl):"
    Invoke-Py -c "import json; ev=[json.loads(l) for l in open('logs/proxy.jsonl', encoding='utf-8') if l.strip()][-4:]; [print(' ', e.get('event'), e.get('tool',''), e.get('decision',''), e.get('status',''), e.get('rule_ids','')) for e in ev]"
}
finally {
    Write-Host ""
    Write-Host "Stopping the dashboard."
    Stop-Process -Id $Dash.Id -ErrorAction SilentlyContinue
}

Write-Host ""
Write-Host "Demo finished." -ForegroundColor Green
