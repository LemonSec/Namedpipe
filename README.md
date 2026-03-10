# Named Pipe & IPC Covert Channel Detection Framework

Test your EDR/SIEM ability to detect named pipes used by C2 frameworks for lateral movement and covert communication. Creates benign named pipes matching real patterns from Cobalt Strike, Sliver, Brute Ratel, Metasploit, Havoc, and Mythic, passes harmless data through them, and validates whether your Sysmon Event 17/18 and EDR pipe monitoring triggers.

> **MITRE ATT&CK:** T1090 (Connection Proxy), T1570 (Lateral Tool Transfer), T1055 (Process Injection)  
> **Source:** Splunk named pipe research, WithSecure Cobalt Strike analysis, SigmaHQ pipe_created rules, mthcht suspicious pipe collection (300+ patterns), Cobalt Strike official pipe documentation  
> **Key Finding:** Most orgs have Sysmon deployed but don't have Pipe events (17/18) enabled, and even fewer have rules written for C2 pipe patterns.

---

## The Blind Spot

Named pipes are a Windows IPC mechanism that C2 frameworks exploit for lateral movement over SMB. When an attacker pivots through named pipes, the traffic runs inside existing authenticated SMB sessions on port 445 — completely invisible to network monitoring that only sees "normal SMB traffic."

Cobalt Strike, Sliver, Brute Ratel, Metasploit, Havoc, and Mythic all use named pipes for SMB beacons, post-exploitation jobs, payload staging, and peer-to-peer C2 communication. Each framework has default pipe naming conventions that are well-documented but rarely monitored because most organizations haven't enabled Sysmon's PipeEvent logging (Event ID 17 and 18).

The detection gap: your EDR sees process behavior on each host, but not the pipe-based IPC connecting those hosts during lateral movement.

---

## C2 Pipe Intelligence Database

The framework includes 25+ pipe patterns from 7 C2 frameworks:

### Cobalt Strike (11 patterns)
| Pipe Pattern | Use |
|---|---|
| `msagent_##` | SMB Beacon peer-to-peer C2 |
| `MSSE-####-server` | Artifact Kit payload staging via PSExec |
| `postex_####` | Post-exploitation jobs (Mimikatz, keylog, screenshot) |
| `postex_ssh_####` | SSH session tunneling through Beacon |
| `status_##` | Payload stager for psexec_psh lateral movement |
| `win_svc_####` | Service-based lateral movement |
| `DserNamePipe##` | Meterpreter-compatible default pipe |
| `spoolss_####`, `wkssvc_####`, `ntsvcs_####`, `UIA_PIPE_####` | Malleable C2 profile variants |

### Other Frameworks
| Framework | Patterns | Notes |
|---|---|---|
| **Metasploit** | `meterpreter_*`, `mojo.*` | Meterpreter transport and IPC pipes |
| **Sliver** | `sliver_*`, `sliverpivot_*` | Default implant and pivot listener |
| **Brute Ratel C4** | `dce_pipe_*`, `brc4_pipe_*` | DCE/RPC C2 and SMB pivot channels |
| **Havoc** | `havoc_*`, `demon_pipe_*` | Demon agent SMB pipe C2 |
| **Mythic** | `mythic_agent_*` | Agent SMB named pipe channel |
| **Covenant** | `gruntsvc*` | GruntSMB pipe |

---

## Quick Start

```powershell
# Posture check - verify Sysmon pipe event config
powershell -ExecutionPolicy Bypass -File .\Test-NamedPipeDetection.ps1 -Mode audit

# Full test with all C2 frameworks and HTML report
powershell -ExecutionPolicy Bypass -File .\Test-NamedPipeDetection.ps1 -Mode full -PipeSet all -HTMLReport

# Test only Cobalt Strike patterns
powershell -ExecutionPolicy Bypass -File .\Test-NamedPipeDetection.ps1 -Mode create -PipeSet cobaltstrike

# Test Sliver and Brute Ratel (emerging frameworks)
powershell -ExecutionPolicy Bypass -File .\Test-NamedPipeDetection.ps1 -Mode create -PipeSet sliver
powershell -ExecutionPolicy Bypass -File .\Test-NamedPipeDetection.ps1 -Mode create -PipeSet bruteratel

# Custom pipe names
powershell -ExecutionPolicy Bypass -File .\Test-NamedPipeDetection.ps1 -Mode create -PipeSet custom -CustomPipes @("my_c2_pipe","evil_pipe_01")

# Longer dwell time (keep pipes open 10 seconds for slow SIEM ingestion)
powershell -ExecutionPolicy Bypass -File .\Test-NamedPipeDetection.ps1 -Mode full -DwellTime 10 -HTMLReport
```

---

## Test Modes

### `audit` — Posture check only
Verifies Sysmon is running and PipeEvent logging (Event 17/18) is active. Enumerates current active pipes and scans for any existing pipes matching C2 patterns (immediate IOC check). Production-safe.

### `create` — Pipe creation and data transfer
For each selected C2 pipe pattern:
1. Creates a named pipe server with the C2 pattern name
2. Connects a client to the pipe
3. Writes benign test data through the pipe
4. Holds the pipe open for the configured dwell time
5. Closes and cleans up the pipe
6. Checks Sysmon for Event 17 (PipeCreated) and Event 18 (PipeConnected) entries

### `full` — All of the above

---

## What Gets Tested

| Layer | Test | What It Validates |
|---|---|---|
| **Posture** | Sysmon Event 17/18 availability | Are pipe events even being logged? |
| **Posture** | Existing C2 pipe scan | Are there live C2 pipes on the system right now? |
| **Pipe Create** | Named pipe creation with C2 pattern | Does Sysmon/EDR log the creation? |
| **Pipe Data** | Data transfer through pipe | Does Sysmon/EDR log the connection? |
| **Telemetry** | Post-test Sysmon query | Did our test pipes actually generate Event 17/18? |

---

## Output

| File | Description |
|---|---|
| `namedpipe_results_<ts>.csv` | Full results, SIEM-importable |
| `namedpipe_results_<ts>.json` | Full results, programmatic |
| `namedpipe_summary_<ts>.txt` | Gap analysis with per-framework coverage |
| `namedpipe_report_<ts>.html` | Visual HTML report (with `-HTMLReport`) |

### Result Values
| Result | Meaning |
|---|---|
| `PASS` / `DETECTED` | Sysmon/EDR logged the pipe activity |
| `BLOCKED` | Pipe creation was prevented |
| `UNDETECTED` | Pipe was created but no detection fired |
| `FAIL` | Required telemetry source is missing |
| `WARN` | Partial coverage |

---

## Detection Gap Workflow

1. Run `.\Test-NamedPipeDetection.ps1 -Mode full -PipeSet all -HTMLReport`
2. Open the HTML report
3. Check the per-framework coverage breakdown
4. For every `UNDETECTED`, check your SIEM for the test time window
5. The key question: **did Sysmon Event 17/18 fire for the C2 pipe patterns?**
6. If not, your Sysmon config needs PipeEvent rules

---

## Remediation Priority

| Priority | Action |
|---|---|
| **P0** | Enable Sysmon Event 17 (PipeCreated) and Event 18 (PipeConnected) in your Sysmon config |
| **P0** | Deploy SigmaHQ `pipe_created_mal_cobaltstrike.yml` and `pipe_created_hktl_cobaltstrike_susp_pipe_patterns.yml` |
| **P1** | Add detection rules for Sliver, Brute Ratel, Havoc, and Mythic pipe patterns (no Sigma rules exist yet for these) |
| **P1** | Alert on pipes created by unexpected parent processes (e.g., rundll32 creating msagent pipes) |
| **P2** | Baseline normal pipe names in your environment and alert on anomalous new pipes with hex/random suffixes |
| **P2** | Correlate Sysmon pipe creation (Event 17) with SMB network connections (Event 3) for remote pipe pivoting detection |
| **P3** | Monitor for high-frequency pipe creation/destruction cycles (C2 beacon pattern) |

---

## Sysmon Configuration

Most Sysmon configs (including SwiftOnSecurity's popular config) include PipeEvent rules, but they may be too broad or too narrow. Verify your config includes:

```xml
<PipeEvent onmatch="include">
    <PipeName condition="contains">msagent_</PipeName>
    <PipeName condition="contains">MSSE-</PipeName>
    <PipeName condition="contains">postex_</PipeName>
    <PipeName condition="contains">status_</PipeName>
    <PipeName condition="contains">DserNamePipe</PipeName>
    <PipeName condition="contains">meterpreter</PipeName>
    <PipeName condition="contains">sliver</PipeName>
    <PipeName condition="contains">brc4_</PipeName>
    <PipeName condition="contains">havoc_</PipeName>
    <PipeName condition="contains">demon_pipe</PipeName>
    <PipeName condition="contains">mythic_agent</PipeName>
    <PipeName condition="contains">gruntsvc</PipeName>
</PipeEvent>
```

For a broader approach, use olafhartong's sysmon-modular config which captures more pipe patterns.

---

## Safety

- No C2 frameworks are used or referenced at runtime
- All pipes carry the benign string `NAMEDPIPE_DETECTION_TEST_<runid>`
- Pipes are created, briefly held open, then closed and cleaned up
- No lateral movement or remote pipe access is attempted
- The test validates your *monitoring configuration*, not your endpoint's vulnerability

---

## Requirements

- Windows 10/11 or Server 2016+ (PowerShell 5.1+)
- Sysmon with PipeEvent logging for full validation (gracefully reports gap if absent)
- No admin required (named pipes are user-accessible)

---

## References

- [Splunk - Detecting & Hunting Named Pipes Tutorial](https://www.splunk.com/en_us/blog/security/named-pipe-threats.html)
- [WithSecure - Detecting Cobalt Strike Default Modules via Named Pipe Analysis](https://labs.withsecure.com/publications/detecting-cobalt-strike-default-modules-via-named-pipe-analysis)
- [Cobalt Strike - Learn Pipe Fitting for Offense Projects](https://www.cobaltstrike.com/blog/learn-pipe-fitting-for-all-of-your-offense-projects)
- [Microsoft Sentinel - Hunting for Cobalt Strike Named Pipes](https://techcommunity.microsoft.com/t5/microsoft-sentinel/hunting-for-default-pipe-names-used-by-cobalt-strike/td-p/2169679)
- [mthcht - Threat Hunting Suspicious Named Pipes (300+ patterns)](https://detect.fyi/threat-hunting-suspicious-named-pipes)
- [SigmaHQ - pipe_created detection rules](https://github.com/SigmaHQ/sigma/tree/master/rules/windows/pipe_created)
- [SMB Named Pipe Pivoting - Hunting & Detection Guide](https://bherunda.medium.com/hunting-detecting-smb-named-pipe-pivoting-lateral-movement-b4382bd1df4)
- [svch0st - Guide to Named Pipes and Hunting for Cobalt Strike](https://svch0st.medium.com/guide-to-named-pipes-and-hunting-for-cobalt-strike-pipes-dc46b2c5f575)
