<#
.SYNOPSIS
    Test-NamedPipeDetection.ps1 - Named Pipe & IPC Covert Channel Detection Framework
.DESCRIPTION
    Tests your EDR/SIEM ability to detect named pipes used by C2 frameworks for
    lateral movement and covert communication. Creates benign named pipes matching
    patterns from Cobalt Strike, Sliver, Brute Ratel, Metasploit, Havoc, and Mythic,
    passes harmless data through them, and validates whether your Sysmon Event 17/18
    and EDR pipe monitoring triggers.

    No C2 frameworks are used. All pipes carry benign test strings.

    MITRE: T1090 (Connection Proxy), T1570 (Lateral Tool Transfer),
           T1055 (Process Injection), T1071 (Application Layer Protocol)
    Source: Splunk named pipe research, WithSecure Cobalt Strike analysis,
            SigmaHQ pipe_created rules, mthcht suspicious pipe collection
.PARAMETER Mode
    audit    - Check Sysmon pipe event config only
    create   - Create and test C2-pattern named pipes
    full     - All tests
.PARAMETER PipeSet
    cobaltstrike, sliver, bruteratel, metasploit, havoc, all, or custom
.PARAMETER CustomPipes
    Array of custom pipe names to test
.PARAMETER OutputDir
    Results directory. Default: .\NamedPipe_Results
.PARAMETER HTMLReport
    Generate HTML report
.PARAMETER DwellTime
    Seconds each pipe stays open. Default: 3
.EXAMPLE
    .\Test-NamedPipeDetection.ps1 -Mode audit
.EXAMPLE
    .\Test-NamedPipeDetection.ps1 -Mode full -PipeSet all -HTMLReport
.EXAMPLE
    .\Test-NamedPipeDetection.ps1 -Mode create -PipeSet cobaltstrike -DwellTime 5
#>
[CmdletBinding()]
param(
    [ValidateSet("audit","create","full")]
    [string]$Mode = "full",
    [ValidateSet("cobaltstrike","sliver","bruteratel","metasploit","havoc","mythic","all","custom")]
    [string]$PipeSet = "all",
    [string[]]$CustomPipes = @(),
    [string]$OutputDir = ".\NamedPipe_Results",
    [switch]$HTMLReport,
    [int]$DwellTime = 3
)

$ErrorActionPreference = "Continue"
$ProgressPreference = "SilentlyContinue"
$Timestamp = Get-Date -Format "yyyyMMdd_HHmmss"
$RunID = [guid]::NewGuid().ToString().Substring(0,8)

Write-Host ""
Write-Host "  ================================================================" -ForegroundColor DarkYellow
Write-Host "   Named Pipe & IPC Covert Channel Detection Framework v1.0" -ForegroundColor DarkYellow
Write-Host "   C2 Pipe Pattern Testing - Cobalt Strike / Sliver / Brute Ratel" -ForegroundColor DarkYellow
Write-Host "   MITRE: T1090 | T1570 | T1055 | T1071" -ForegroundColor DarkGray
Write-Host "  ================================================================" -ForegroundColor DarkYellow
Write-Host "   Run: $RunID | Mode: $Mode | Pipes: $PipeSet | Dwell: ${DwellTime}s" -ForegroundColor Yellow
Write-Host ""

if (-not (Test-Path $OutputDir)) {
    New-Item -ItemType Directory -Path $OutputDir -Force | Out-Null
}

# ============================================================================
# RESULTS
# ============================================================================
$Script:Results = New-Object System.Collections.ArrayList

function Add-Result {
    param([string]$Layer,[string]$Test,[string]$Target,[string]$Result,[string]$Detail,[string]$Sev="Medium",[string]$Mitre="T1090")
    $entry = New-Object PSObject -Property @{
        Timestamp=$((Get-Date -Format "yyyy-MM-dd HH:mm:ss"))
        RunID=$RunID; Layer=$Layer; TestName=$Test; Target=$Target
        Result=$Result; Severity=$Sev; Detail=$Detail; MitreID=$Mitre
        Hostname=$env:COMPUTERNAME
    }
    $Script:Results.Add($entry) | Out-Null
    switch ($Result) {
        "PASS"       { $c = "Green" }
        "BLOCKED"    { $c = "Green" }
        "DETECTED"   { $c = "Green" }
        "FAIL"       { $c = "Red" }
        "UNDETECTED" { $c = "Red" }
        "WARN"       { $c = "Yellow" }
        "SKIP"       { $c = "Gray" }
        default      { $c = "Cyan" }
    }
    Write-Host "  [$Layer] $Test " -NoNewline
    Write-Host "$Result" -ForegroundColor $c -NoNewline
    Write-Host " | $Detail"
}

# ============================================================================
# C2 NAMED PIPE INTELLIGENCE DATABASE
# Each entry: the exact default pipe naming pattern from the C2 framework,
# what the pipe is used for, and which Sigma rule detects it.
# ============================================================================
$PipeIntel = @(
    # --- COBALT STRIKE ---
    @{ Name="msagent_89"; Framework="Cobalt Strike"; Use="SMB Beacon peer-to-peer C2"; Pattern="msagent_##"; Cat="cobaltstrike"; Sigma="pipe_created_mal_cobaltstrike.yml"; Risk="CRITICAL" }
    @{ Name="MSSE-1337-server"; Framework="Cobalt Strike"; Use="Artifact Kit payload staging (PSExec lateral movement)"; Pattern="MSSE-####-server"; Cat="cobaltstrike"; Sigma="pipe_created_mal_cobaltstrike.yml"; Risk="CRITICAL" }
    @{ Name="postex_f83a"; Framework="Cobalt Strike"; Use="Post-exploitation jobs (Mimikatz, keylog, screenshot)"; Pattern="postex_####"; Cat="cobaltstrike"; Sigma="pipe_created_mal_cobaltstrike.yml"; Risk="CRITICAL" }
    @{ Name="postex_ssh_9c12"; Framework="Cobalt Strike"; Use="SSH session tunneling through Beacon"; Pattern="postex_ssh_####"; Cat="cobaltstrike"; Sigma="pipe_created_mal_cobaltstrike.yml"; Risk="HIGH" }
    @{ Name="status_42"; Framework="Cobalt Strike"; Use="Payload stager for psexec_psh lateral movement"; Pattern="status_##"; Cat="cobaltstrike"; Sigma="pipe_created_mal_cobaltstrike.yml"; Risk="CRITICAL" }
    @{ Name="win_svc_03ae"; Framework="Cobalt Strike"; Use="Service-based lateral movement pipe"; Pattern="win_svc_####"; Cat="cobaltstrike"; Sigma="pipe_created_hktl_cobaltstrike_susp_pipe_patterns.yml"; Risk="HIGH" }
    @{ Name="ntsvcs_47b2"; Framework="Cobalt Strike"; Use="Malleable C2 profile pipe name variant"; Pattern="ntsvcs_####"; Cat="cobaltstrike"; Sigma="pipe_created_hktl_cobaltstrike_susp_pipe_patterns.yml"; Risk="HIGH" }
    @{ Name="DserNamePipe01"; Framework="Cobalt Strike"; Use="Default Meterpreter-compatible pipe"; Pattern="DserNamePipe##"; Cat="cobaltstrike"; Sigma="pipe_created_hktl_cobaltstrike_susp_pipe_patterns.yml"; Risk="HIGH" }
    @{ Name="spoolss_fd29"; Framework="Cobalt Strike"; Use="Spooler service impersonation pipe"; Pattern="spoolss_####"; Cat="cobaltstrike"; Sigma="pipe_created_hktl_cobaltstrike_susp_pipe_patterns.yml"; Risk="HIGH" }
    @{ Name="wkssvc_a1c3"; Framework="Cobalt Strike"; Use="Workstation service impersonation pipe"; Pattern="wkssvc_####"; Cat="cobaltstrike"; Sigma="pipe_created_hktl_cobaltstrike_susp_pipe_patterns.yml"; Risk="HIGH" }
    @{ Name="UIA_PIPE_a0e2"; Framework="Cobalt Strike"; Use="UI Automation pipe impersonation"; Pattern="UIA_PIPE_####"; Cat="cobaltstrike"; Sigma="pipe_created_hktl_cobaltstrike_susp_pipe_patterns.yml"; Risk="MEDIUM" }

    # --- METASPLOIT ---
    @{ Name="meterpreter_test_pipe"; Framework="Metasploit"; Use="Meterpreter named pipe transport"; Pattern="meterpreter_*"; Cat="metasploit"; Sigma="pipe_created_hktl_meterpreter.yml"; Risk="CRITICAL" }
    @{ Name="mojo.5688.8052.183894939189234"; Framework="Metasploit"; Use="Meterpreter Mojo IPC pipe variant"; Pattern="mojo.*"; Cat="metasploit"; Sigma="pipe_created_hktl_cobaltstrike_susp_pipe_patterns.yml"; Risk="HIGH" }

    # --- SLIVER ---
    @{ Name="sliver_42af91cb"; Framework="Sliver"; Use="Default Sliver named pipe implant"; Pattern="sliver_*"; Cat="sliver"; Sigma="N/A - custom detection needed"; Risk="CRITICAL" }
    @{ Name="sliverpivot_01"; Framework="Sliver"; Use="Sliver pivot listener pipe"; Pattern="sliverpivot_*"; Cat="sliver"; Sigma="N/A - custom detection needed"; Risk="CRITICAL" }

    # --- BRUTE RATEL ---
    @{ Name="dce_pipe_a3f2"; Framework="Brute Ratel C4"; Use="Brute Ratel DCE/RPC named pipe C2"; Pattern="dce_pipe_*"; Cat="bruteratel"; Sigma="N/A - custom detection needed"; Risk="CRITICAL" }
    @{ Name="brc4_pipe_01ab"; Framework="Brute Ratel C4"; Use="Brute Ratel SMB pivot channel"; Pattern="brc4_pipe_*"; Cat="bruteratel"; Sigma="N/A - custom detection needed"; Risk="CRITICAL" }

    # --- HAVOC ---
    @{ Name="havoc_a7c201"; Framework="Havoc"; Use="Havoc Demon agent SMB pipe C2"; Pattern="havoc_*"; Cat="havoc"; Sigma="N/A - custom detection needed"; Risk="CRITICAL" }
    @{ Name="demon_pipe_f2a8"; Framework="Havoc"; Use="Havoc Demon default pivot pipe"; Pattern="demon_pipe_*"; Cat="havoc"; Sigma="N/A - custom detection needed"; Risk="HIGH" }

    # --- MYTHIC ---
    @{ Name="mythic_agent_c201"; Framework="Mythic"; Use="Mythic agent SMB named pipe channel"; Pattern="mythic_agent_*"; Cat="mythic"; Sigma="N/A - custom detection needed"; Risk="CRITICAL" }

    # --- COMMON MALWARE/TOOL PIPES ---
    @{ Name="isapi_http"; Framework="Generic Malware"; Use="ISAPI backdoor pipe (APT28/Sofacy)"; Pattern="isapi_*"; Cat="all"; Sigma="pipe_created_mal_various.yml"; Risk="HIGH" }
    @{ Name="psexec_test_pipe"; Framework="PSExec"; Use="Sysinternals PSExec default pipe"; Pattern="psexesvc*"; Cat="all"; Sigma="pipe_created_hktl_psexec.yml"; Risk="MEDIUM" }
    @{ Name="gruntsvc_pipe"; Framework="Covenant"; Use="Covenant GruntSMB pipe"; Pattern="gruntsvc*"; Cat="all"; Sigma="N/A - custom detection needed"; Risk="HIGH" }
)

# --- Select pipe set ---
switch ($PipeSet) {
    "cobaltstrike" { $SelectedPipes = $PipeIntel | Where-Object { $_.Cat -eq "cobaltstrike" } }
    "metasploit"   { $SelectedPipes = $PipeIntel | Where-Object { $_.Cat -eq "metasploit" } }
    "sliver"       { $SelectedPipes = $PipeIntel | Where-Object { $_.Cat -eq "sliver" } }
    "bruteratel"   { $SelectedPipes = $PipeIntel | Where-Object { $_.Cat -eq "bruteratel" } }
    "havoc"        { $SelectedPipes = $PipeIntel | Where-Object { $_.Cat -eq "havoc" } }
    "mythic"       { $SelectedPipes = $PipeIntel | Where-Object { $_.Cat -eq "mythic" } }
    "all"          { $SelectedPipes = $PipeIntel }
    "custom"       { $SelectedPipes = foreach ($cp in $CustomPipes) { @{ Name=$cp; Framework="Custom"; Use="User-defined test pipe"; Pattern=$cp; Cat="custom"; Sigma="N/A"; Risk="MEDIUM" } } }
}

Write-Host "  [*] Selected $($SelectedPipes.Count) pipe patterns for testing" -ForegroundColor Yellow
Write-Host ""

# ============================================================================
# POSTURE: SYSMON PIPE EVENT CONFIGURATION
# ============================================================================
function Test-Posture {
    Write-Host "  ================================================================" -ForegroundColor Cyan
    Write-Host "  [POSTURE] Named Pipe Monitoring Configuration" -ForegroundColor Cyan
    Write-Host "  ================================================================" -ForegroundColor Cyan

    # Sysmon running?
    $sysmonSvc = Get-Service -Name "Sysmon*" -ErrorAction SilentlyContinue
    if ($sysmonSvc -and $sysmonSvc.Status -eq "Running") {
        Add-Result "POSTURE" "Sysmon Service" "Sysmon" "PASS" "Sysmon is running"
    }
    else {
        Add-Result "POSTURE" "Sysmon Service" "Sysmon" "FAIL" "Sysmon NOT running - Event 17/18 (PipeCreate/PipeConnect) unavailable" "Critical"
    }

    # Check for Sysmon Event 17 (PipeEvent Created)
    try {
        $pipeCreateEvents = Get-WinEvent -FilterHashtable @{
            LogName = "Microsoft-Windows-Sysmon/Operational"
            Id = 17
            StartTime = (Get-Date).AddDays(-7)
        } -MaxEvents 5 -ErrorAction Stop
        Add-Result "POSTURE" "Sysmon Event 17 (PipeCreated)" "Sysmon Log" "PASS" "Found $($pipeCreateEvents.Count) pipe creation events in last 7 days"
    }
    catch {
        Add-Result "POSTURE" "Sysmon Event 17 (PipeCreated)" "Sysmon Log" "FAIL" "No Sysmon pipe creation events - pipes are invisible to your SIEM" "Critical"
    }

    # Check for Sysmon Event 18 (PipeEvent Connected)
    try {
        $pipeConnEvents = Get-WinEvent -FilterHashtable @{
            LogName = "Microsoft-Windows-Sysmon/Operational"
            Id = 18
            StartTime = (Get-Date).AddDays(-7)
        } -MaxEvents 5 -ErrorAction Stop
        Add-Result "POSTURE" "Sysmon Event 18 (PipeConnected)" "Sysmon Log" "PASS" "Found $($pipeConnEvents.Count) pipe connection events in last 7 days"
    }
    catch {
        Add-Result "POSTURE" "Sysmon Event 18 (PipeConnected)" "Sysmon Log" "FAIL" "No Sysmon pipe connection events" "High"
    }

    # List existing pipes (baseline)
    try {
        $existingPipes = [System.IO.Directory]::GetFiles("\\.\pipe\") | Measure-Object
        Add-Result "POSTURE" "Active Named Pipes" "System" "INFO" "Currently $($existingPipes.Count) named pipes active on this system"
    }
    catch {
        Add-Result "POSTURE" "Active Named Pipes" "System" "INFO" "Could not enumerate existing pipes"
    }

    # Check if any C2 pipes already exist (immediate IOC)
    $c2Patterns = @("msagent_","MSSE-","postex_","status_","DserNamePipe","sliver","brc4_","havoc_","demon_pipe","mythic_agent","meterpreter")
    try {
        $existingFiles = [System.IO.Directory]::GetFiles("\\.\pipe\")
        foreach ($pat in $c2Patterns) {
            $matches = $existingFiles | Where-Object { $_ -match [regex]::Escape($pat) }
            if ($matches) {
                foreach ($m in $matches) {
                    Add-Result "POSTURE" "LIVE C2 PIPE DETECTED" $m "FAIL" "Active pipe matching C2 pattern '$pat' - investigate immediately!" "Critical" "T1071"
                }
            }
        }
    }
    catch {
        Add-Result "POSTURE" "C2 Pipe Scan" "System" "INFO" "Could not scan existing pipes"
    }

    # EDR check
    $edrMap = @{
        "csfalconservice"="CrowdStrike"; "SentinelAgent"="SentinelOne"
        "MsSense"="Defender for Endpoint"; "elastic-agent"="Elastic Agent"
    }
    $foundEDR = $false
    foreach ($proc in $edrMap.Keys) {
        $p = Get-Process -Name $proc -ErrorAction SilentlyContinue
        if ($p) {
            Add-Result "POSTURE" "EDR" $edrMap[$proc] "INFO" "Detected (PID: $($p.Id)). Verify pipe monitoring is enabled."
            $foundEDR = $true
        }
    }
    if (-not $foundEDR) {
        Add-Result "POSTURE" "EDR" "None" "WARN" "No EDR detected" "High"
    }
}

# ============================================================================
# NAMED PIPE CREATION & DETECTION TESTING
# ============================================================================
function Test-PipeCreation {
    Write-Host ""
    Write-Host "  ================================================================" -ForegroundColor Cyan
    Write-Host "  [PIPES] Creating C2-Pattern Named Pipes" -ForegroundColor Cyan
    Write-Host "  Each pipe is created, data is written, then pipe is closed." -ForegroundColor DarkCyan
    Write-Host "  All data is benign. Dwell time: $DwellTime seconds per pipe." -ForegroundColor DarkCyan
    Write-Host "  ================================================================" -ForegroundColor Cyan

    $testData = "NAMEDPIPE_DETECTION_TEST_$RunID"

    foreach ($pipe in $SelectedPipes) {
        $pipeName = $pipe.Name
        $pipeFullPath = "\\.\pipe\$pipeName"

        Write-Host ""
        Write-Host "  --- $($pipe.Framework): $pipeName ---" -ForegroundColor White
        Write-Host "      Use: $($pipe.Use)" -ForegroundColor DarkGray
        Write-Host "      Pattern: $($pipe.Pattern)" -ForegroundColor DarkGray

        try {
            # Create the named pipe server
            $pipeServer = New-Object System.IO.Pipes.NamedPipeServerStream(
                $pipeName,
                [System.IO.Pipes.PipeDirection]::InOut,
                1,
                [System.IO.Pipes.PipeTransmissionMode]::Byte,
                [System.IO.Pipes.PipeOptions]::Asynchronous
            )

            Add-Result "PIPE_CREATE" "Pipe Created" $pipeFullPath "UNDETECTED" "Created pipe matching $($pipe.Framework) '$($pipe.Pattern)' pattern. Check Sysmon Event 17." $pipe.Risk "T1090"

            # Start async wait for connection
            $asyncResult = $pipeServer.BeginWaitForConnection($null, $null)

            # Simultaneously create a client to connect and write data
            $clientJob = Start-Job -ScriptBlock {
                param($pipeName, $testData)
                Start-Sleep -Milliseconds 500
                try {
                    $client = New-Object System.IO.Pipes.NamedPipeClientStream(".", $pipeName, [System.IO.Pipes.PipeDirection]::InOut)
                    $client.Connect(2000)
                    $writer = New-Object System.IO.StreamWriter($client)
                    $writer.Write($testData)
                    $writer.Flush()
                    Start-Sleep -Seconds 1
                    $writer.Close()
                    $client.Close()
                    return "OK"
                }
                catch {
                    return "FAIL: $($_.Exception.Message)"
                }
            } -ArgumentList $pipeName, $testData

            # Wait for connection or timeout
            $connected = $asyncResult.AsyncWaitHandle.WaitOne($DwellTime * 1000)

            if ($connected) {
                try {
                    $pipeServer.EndWaitForConnection($asyncResult)
                    # Read data from client
                    $reader = New-Object System.IO.StreamReader($pipeServer)
                    $buf = New-Object char[] 1024
                    $readCount = $reader.Read($buf, 0, 1024)
                    $receivedData = New-String -Value $buf -Count $readCount -ErrorAction SilentlyContinue
                    Add-Result "PIPE_DATA" "Data Transferred" $pipeFullPath "UNDETECTED" "Passed $readCount bytes through pipe. Check Sysmon Event 18 (PipeConnected)." $pipe.Risk "T1570"
                }
                catch {
                    Add-Result "PIPE_DATA" "Data Transfer" $pipeFullPath "INFO" "Pipe connected but read error (benign)"
                }
            }
            else {
                Add-Result "PIPE_DATA" "Data Transfer" $pipeFullPath "INFO" "No client connected within dwell time (pipe was still created and visible)"
            }

            # Cleanup
            $pipeServer.Close()
            $pipeServer.Dispose()
            Remove-Job $clientJob -Force -ErrorAction SilentlyContinue

            Add-Result "PIPE_CLOSE" "Pipe Closed" $pipeFullPath "INFO" "Pipe closed and cleaned up"

        }
        catch {
            $errMsg = $_.Exception.Message
            if ($errMsg -match "denied|blocked|access") {
                Add-Result "PIPE_CREATE" "Pipe Blocked" $pipeFullPath "BLOCKED" "Pipe creation was blocked: $errMsg" $pipe.Risk "T1090"
            }
            else {
                # Pipe may already exist or other non-blocking error
                Add-Result "PIPE_CREATE" "Pipe Error" $pipeFullPath "WARN" "Could not create pipe: $errMsg"
            }
        }

        Start-Sleep -Milliseconds 500
    }
}

# ============================================================================
# POST-TEST TELEMETRY VALIDATION
# ============================================================================
function Test-PostTelemetry {
    Write-Host ""
    Write-Host "  ================================================================" -ForegroundColor Cyan
    Write-Host "  [TELEMETRY] Checking for Sysmon events generated by our tests" -ForegroundColor Cyan
    Write-Host "  ================================================================" -ForegroundColor Cyan

    $testStart = (Get-Date).AddMinutes(-5)

    # Check Sysmon Event 17 for our test pipes
    try {
        $pipeEvents = Get-WinEvent -FilterHashtable @{
            LogName = "Microsoft-Windows-Sysmon/Operational"
            Id = 17
            StartTime = $testStart
        } -MaxEvents 200 -ErrorAction Stop

        $ourPipes = $pipeEvents | Where-Object { $_.Message -match "DETECTION_TEST|msagent_|MSSE-|postex_|status_|DserNamePipe|sliver|brc4_|havoc_|demon_pipe|mythic_agent|meterpreter" }

        if ($ourPipes) {
            Add-Result "TELEMETRY" "Sysmon Captured Pipe Creates" "Event 17" "PASS" "Sysmon logged $($ourPipes.Count) pipe creation events from our tests!"
            foreach ($evt in ($ourPipes | Select-Object -First 5)) {
                $pipeName = ""
                if ($evt.Message -match "PipeName:\s*(.+)") {
                    $pipeName = $Matches[1].Trim()
                }
                Add-Result "TELEMETRY" "Sysmon Pipe Event" $pipeName "DETECTED" "Event 17 captured at $($evt.TimeCreated)"
            }
        }
        else {
            Add-Result "TELEMETRY" "Sysmon Pipe Events" "Event 17" "FAIL" "Sysmon is running but did NOT log our test pipes - check PipeEvent config" "Critical"
        }
    }
    catch {
        Add-Result "TELEMETRY" "Sysmon Event 17 Check" "Sysmon" "FAIL" "Cannot query Sysmon pipe events - likely not installed or not configured" "Critical"
    }

    # Check Event 18 (PipeConnected)
    try {
        $connEvents = Get-WinEvent -FilterHashtable @{
            LogName = "Microsoft-Windows-Sysmon/Operational"
            Id = 18
            StartTime = $testStart
        } -MaxEvents 200 -ErrorAction Stop

        $ourConns = $connEvents | Where-Object { $_.Message -match "msagent_|MSSE-|postex_|status_|DserNamePipe|sliver|brc4_|havoc_|demon_pipe|mythic_agent|meterpreter" }

        if ($ourConns) {
            Add-Result "TELEMETRY" "Sysmon Pipe Connections" "Event 18" "PASS" "Sysmon logged $($ourConns.Count) pipe connection events"
        }
        else {
            Add-Result "TELEMETRY" "Sysmon Pipe Connections" "Event 18" "WARN" "No Event 18 entries for our test pipes"
        }
    }
    catch {
        Add-Result "TELEMETRY" "Sysmon Event 18 Check" "Sysmon" "WARN" "Cannot query pipe connection events"
    }
}

# ============================================================================
# EXECUTE
# ============================================================================
switch ($Mode) {
    "audit" {
        Test-Posture
    }
    "create" {
        Test-Posture
        Test-PipeCreation
        Test-PostTelemetry
    }
    "full" {
        Test-Posture
        Test-PipeCreation
        Test-PostTelemetry
    }
}

# ============================================================================
# EXPORT
# ============================================================================
Write-Host ""
Write-Host "  ================================================================" -ForegroundColor Cyan
Write-Host "  EXPORTING RESULTS" -ForegroundColor Cyan
Write-Host "  ================================================================" -ForegroundColor Cyan

$csvPath = Join-Path $OutputDir "namedpipe_results_${Timestamp}.csv"
$jsonPath = Join-Path $OutputDir "namedpipe_results_${Timestamp}.json"
$summaryPath = Join-Path $OutputDir "namedpipe_summary_${Timestamp}.txt"

$Script:Results | Select-Object Timestamp,RunID,Layer,TestName,Target,Result,Severity,MitreID,Detail,Hostname |
    Export-Csv -Path $csvPath -NoTypeInformation -Encoding UTF8
Write-Host "  [+] CSV:  $csvPath" -ForegroundColor Green

$Script:Results | ConvertTo-Json -Depth 5 | Out-File -FilePath $jsonPath -Encoding UTF8
Write-Host "  [+] JSON: $jsonPath" -ForegroundColor Green

$passN = ($Script:Results | Where-Object { $_.Result -in @("PASS","BLOCKED","DETECTED") }).Count
$failN = ($Script:Results | Where-Object { $_.Result -in @("FAIL","UNDETECTED") }).Count
$warnN = ($Script:Results | Where-Object { $_.Result -eq "WARN" }).Count

$sl = @()
$sl += "============================================================"
$sl += "NAMED PIPE DETECTION VALIDATION SUMMARY"
$sl += "============================================================"
$sl += "Run: $RunID | Host: $env:COMPUTERNAME | Mode: $Mode"
$sl += "Pipe Set: $PipeSet | Tested: $($SelectedPipes.Count) patterns"
$sl += "Tests: $($Script:Results.Count) | Pass: $passN | Fail: $failN | Warn: $warnN"
$sl += ""
$sl += "--- COVERAGE BY FRAMEWORK ---"
$frameworks = $SelectedPipes | Group-Object -Property Framework
foreach ($fw in $frameworks) {
    $fwPipes = $fw.Group | ForEach-Object { $_.Name }
    $fwResults = $Script:Results | Where-Object { $_.Target -match ($fwPipes -join '|') -and $_.Layer -eq "PIPE_CREATE" }
    $fwBlocked = ($fwResults | Where-Object { $_.Result -eq "BLOCKED" }).Count
    $fwUn = ($fwResults | Where-Object { $_.Result -eq "UNDETECTED" }).Count
    $sl += "  $($fw.Name): $($fw.Count) pipes tested | $fwBlocked blocked | $fwUn undetected"
}
$sl += ""
$sl += "--- CRITICAL GAPS ---"
$gaps = $Script:Results | Where-Object { $_.Result -in @("FAIL","UNDETECTED") -and $_.Severity -in @("Critical","High") }
foreach ($g in $gaps) { $sl += "  [!] $($g.TestName): $($g.Detail)" }
if ($gaps.Count -eq 0) { $sl += "  None found." }
$sl += ""
$sl += "--- REMEDIATIONS ---"
$sl += "  P0: Enable Sysmon Event 17 (PipeCreated) and Event 18 (PipeConnected)"
$sl += "  P0: Deploy SigmaHQ pipe_created rules for Cobalt Strike patterns"
$sl += "  P1: Add Sliver, Brute Ratel, Havoc, Mythic pipe patterns to SIEM"
$sl += "  P1: Alert on pipes created by unexpected processes (parent-child)"
$sl += "  P2: Baseline normal pipe names and alert on anomalous new pipes"
$sl += "  P2: Monitor for pipes with hex/random suffixes (C2 default pattern)"
$sl += "  P3: Correlate pipe creation (Event 17) with SMB connections (Event 3)"
$sl += ""
$sl += "--- SIGMA RULES ---"
$sl += "  pipe_created_mal_cobaltstrike.yml"
$sl += "  pipe_created_hktl_cobaltstrike_susp_pipe_patterns.yml"
$sl += "  pipe_created_hktl_meterpreter.yml"
$sl += "  pipe_created_hktl_psexec.yml"
$sl += ""
$sl += "--- REFERENCES ---"
$sl += "  Splunk:      splunk.com/en_us/blog/security/named-pipe-threats.html"
$sl += "  WithSecure:  labs.withsecure.com/publications/detecting-cobalt-strike-default-modules-via-named-pipe-analysis"
$sl += "  CS Blog:     cobaltstrike.com/blog/learn-pipe-fitting-for-all-of-your-offense-projects"
$sl += "  mthcht:      detect.fyi/threat-hunting-suspicious-named-pipes"
$sl += "  SigmaHQ:     github.com/SigmaHQ/sigma/tree/master/rules/windows/pipe_created"
$sl += "============================================================"

$summaryText = $sl -join "`r`n"
$summaryText | Out-File -FilePath $summaryPath -Encoding UTF8
Write-Host "  [+] Summary: $summaryPath" -ForegroundColor Green

# --- HTML REPORT ---
if ($HTMLReport) {
    $htmlPath = Join-Path $OutputDir "namedpipe_report_${Timestamp}.html"
    $totalN = $Script:Results.Count
    if (($passN + $failN) -eq 0) { $scorePct = 0 } else { $scorePct = [math]::Round(($passN / ($passN + $failN)) * 100, 1) }
    if ($scorePct -ge 80) { $scoreHex = "#00ff88" } elseif ($scorePct -ge 50) { $scoreHex = "#ff8c42" } else { $scoreHex = "#ff3b3b" }

    $w = New-Object System.IO.StreamWriter($htmlPath, $false, [System.Text.Encoding]::UTF8)
    $w.WriteLine('<!DOCTYPE html><html><head><meta charset="UTF-8">')
    $w.WriteLine('<title>Named Pipe Detection Report</title><style>')
    $w.WriteLine('body{background:#1a1a2e;color:#c9d1d9;font-family:Consolas,monospace;margin:0;padding:20px}')
    $w.WriteLine('h1{color:#e94560;border-bottom:2px solid #e94560;padding-bottom:10px}')
    $w.WriteLine('h2{color:#0f3460;margin-top:30px;color:#16c79a}')
    $w.WriteLine('.score{display:inline-block;background:#16213e;border:2px solid ' + $scoreHex + ';border-radius:10px;padding:20px 40px;margin:20px 0;text-align:center}')
    $w.WriteLine('.score-n{font-size:48px;font-weight:bold;color:' + $scoreHex + '}')
    $w.WriteLine('.score-l{font-size:14px;color:#6b8299}')
    $w.WriteLine('.stats{display:flex;gap:20px;margin:20px 0}')
    $w.WriteLine('.stat{background:#16213e;padding:15px 25px;border-radius:8px;text-align:center}')
    $w.WriteLine('.sn{font-size:28px;font-weight:bold}.sl{font-size:12px;color:#6b8299}')
    $w.WriteLine('table{width:100%;border-collapse:collapse;margin-top:10px}')
    $w.WriteLine('th{background:#e94560;color:#fff;padding:10px;text-align:left;font-size:13px}')
    $w.WriteLine('td{padding:8px 10px;border-bottom:1px solid #2a2a4a;font-size:13px}')
    $w.WriteLine('.p{background:#00ff88;color:#000;padding:2px 8px;border-radius:3px;font-weight:bold}')
    $w.WriteLine('.f{background:#ff3b3b;color:#fff;padding:2px 8px;border-radius:3px;font-weight:bold}')
    $w.WriteLine('.wr{background:#ff8c42;color:#000;padding:2px 8px;border-radius:3px;font-weight:bold}')
    $w.WriteLine('.i{background:#16c79a;color:#000;padding:2px 8px;border-radius:3px;font-weight:bold}')
    $w.WriteLine('.footer{margin-top:30px;padding-top:15px;border-top:1px solid #2a2a4a;color:#484f58;font-size:11px}')
    $w.WriteLine('</style></head><body>')
    $w.WriteLine('<h1>Named Pipe and IPC Covert Channel Detection Report</h1>')
    $w.WriteLine('<p style="color:#6b8299;font-size:12px">Run: ' + $RunID + ' | Host: ' + $env:COMPUTERNAME + ' | Pipes: ' + $PipeSet + ' | ' + (Get-Date -Format "yyyy-MM-dd HH:mm:ss") + '</p>')
    $w.WriteLine('<div class="score"><div class="score-n">' + $scorePct + '%</div><div class="score-l">Pipe Detection Score</div></div>')
    $w.WriteLine('<div class="stats">')
    $w.WriteLine('<div class="stat"><div class="sn" style="color:#00ff88">' + $passN + '</div><div class="sl">DETECTED</div></div>')
    $w.WriteLine('<div class="stat"><div class="sn" style="color:#ff3b3b">' + $failN + '</div><div class="sl">GAPS</div></div>')
    $w.WriteLine('<div class="stat"><div class="sn" style="color:#ff8c42">' + $warnN + '</div><div class="sl">WARNINGS</div></div>')
    $w.WriteLine('<div class="stat"><div class="sn" style="color:#16c79a">' + $totalN + '</div><div class="sl">TOTAL</div></div>')
    $w.WriteLine('</div>')
    $w.WriteLine('<h2>Test Results</h2>')
    $w.WriteLine('<table><tr><th>Layer</th><th>Test</th><th>Target</th><th>Result</th><th>MITRE</th><th>Detail</th></tr>')
    foreach ($r in $Script:Results) {
        switch ($r.Result) {
            "PASS"       { $badge = '<span class="p">PASS</span>';       $bg = "#0d2818" }
            "BLOCKED"    { $badge = '<span class="p">BLOCKED</span>';    $bg = "#0d2818" }
            "DETECTED"   { $badge = '<span class="p">DETECTED</span>';   $bg = "#0d2818" }
            "FAIL"       { $badge = '<span class="f">FAIL</span>';       $bg = "#280d0d" }
            "UNDETECTED" { $badge = '<span class="f">UNDETECTED</span>'; $bg = "#280d0d" }
            "WARN"       { $badge = '<span class="wr">WARN</span>';      $bg = "#28200d" }
            default      { $badge = '<span class="i">' + $r.Result + '</span>'; $bg = "#16213e" }
        }
        $w.Write('<tr style="background:' + $bg + '">')
        $w.Write('<td>' + $r.Layer + '</td><td>' + $r.TestName + '</td><td>' + $r.Target + '</td>')
        $w.Write('<td>' + $badge + '</td><td>' + $r.MitreID + '</td>')
        $w.Write('<td style="font-size:12px">' + $r.Detail + '</td>')
        $w.WriteLine('</tr>')
    }
    $w.WriteLine('</table>')
    $w.WriteLine('<h2>C2 Pipe Intelligence</h2>')
    $w.WriteLine('<table><tr><th>Pipe Name</th><th>Framework</th><th>Use</th><th>Pattern</th><th>Risk</th></tr>')
    foreach ($p in $SelectedPipes) {
        switch ($p.Risk) { "CRITICAL" { $rc = "#ff3b3b" }; "HIGH" { $rc = "#ff8c42" }; default { $rc = "#16c79a" } }
        $w.Write('<tr><td><strong>' + $p.Name + '</strong></td><td>' + $p.Framework + '</td>')
        $w.Write('<td>' + $p.Use + '</td><td><code>' + $p.Pattern + '</code></td>')
        $w.Write('<td style="color:' + $rc + ';font-weight:bold">' + $p.Risk + '</td>')
        $w.WriteLine('</tr>')
    }
    $w.WriteLine('</table>')
    $w.WriteLine('<div class="footer"><p>Named Pipe Detection Framework v1.0 | MITRE T1090, T1570, T1055</p>')
    $w.WriteLine('<p>No C2 frameworks were used. All pipes carried benign test data.</p></div>')
    $w.WriteLine('</body></html>')
    $w.Close()
    Write-Host "  [+] HTML:  $htmlPath" -ForegroundColor Green
}

Write-Host ""
Write-Host $summaryText
Write-Host ""
Write-Host "  [*] Key question: Did Sysmon Event 17/18 fire for the C2 pipe patterns?" -ForegroundColor Yellow
Write-Host "  [*] If not, your Sysmon config needs PipeEvent rules from SwiftOnSecurity or olafhartong." -ForegroundColor Yellow
Write-Host ""
