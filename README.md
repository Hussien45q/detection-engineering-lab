# Detection Engineering Home Lab

Hands-on SOC lab: I simulate real attacker techniques on a Windows endpoint, collect the telemetry with **Sysmon**, and write and tune my own **Wazuh** detection rules mapped to **MITRE ATT&CK**.

**Skills shown:** SIEM (Wazuh), endpoint telemetry (Sysmon), detection rule writing, MITRE ATT&CK mapping, attack simulation, log analysis, false-positive tuning, technical documentation.

## Architecture

```mermaid
flowchart LR
    A[Attack simulation<br/>run-tests*.ps1] --> B[Windows 10 victim<br/>Sysmon + Defender log]
    B -->|Wazuh agent<br/>TCP 1514| C[Wazuh manager<br/>custom rules 1001xx]
    C --> D[Wazuh dashboard<br/>alerts + MITRE view]
```

| Component | Details |
|---|---|
| Hypervisor | Oracle VirtualBox, isolated host-only network |
| SIEM | Wazuh 4.x (manager, indexer, dashboard) on Ubuntu |
| Endpoint | Windows 10 + Sysmon (SwiftOnSecurity config) + Microsoft Defender log + Wazuh agent |

## Detections

| # | MITRE ATT&CK | Technique | Wazuh rule | Level | Result |
|---|---|---|---|---|---|
| 1 | [T1059.001](detections/T1059.001-encoded-powershell.md) | Encoded PowerShell command | 100100 + 100106 | 12 | ✅ Detected (after tuning) |
| 2 | [T1105](detections/defender-block-visibility.md) | certutil file download (LOLBin) | 100101 + built-in 62123 | 12 | 🛡️ Blocked by Defender, and the block now alerts (62123) |
| 3 | T1136.001 | Local account creation | 100102 | 10 | ✅ Detected |
| 4 | T1053.005 | Scheduled task creation | 100103 | 8 | ✅ Detected |
| 5 | T1003.001 | LSASS dump via comsvcs.dll | 100104 | 14 | ✅ Detected |
| 6 | T1070.001 | Event log clearing | 100105 | 12 | ✅ Detected |
| 7 | [T1033](detections/T1033-whoami-discovery.md) | Account discovery (`whoami /groups`) | 100107 | 6 | ✅ Detected |
| 8 | [T1069.001](detections/T1069.001-local-admin-group-discovery.md) | Local Administrators group discovery | 100108 | 8 | ✅ Detected |
| 9 | [T1547.001](detections/T1547.001-run-key-persistence.md) | Run key persistence to a user-writable folder | 100109 | 12 | ✅ Detected |
| 10 | [T1033 + T1069.001](detections/discovery-burst-correlation.md) | **Correlation:** 3+ discovery commands in 2 min on one host | 100110 | 12 | ✅ Detected |
| 11 | [T1562.001](detections/T1562.001-agent-stopped.md) | Security agent stopped / disconnected | 100112 / 100111 | 10 | ✅ Stop detected (100112); disconnect rule deployed |

**Test run 1 (Week 2): 5 of 6 techniques detected by custom rules; the 6th was prevented by the endpoint's antivirus.**

**Test run 2 (Week 3): all 3 new techniques detected, and the antivirus block from run 1 now raises a level-12 alert. Total: 9 techniques, 8 detected by custom rules and 1 prevented and alerted.**

**Test run 3 (Week 4, 29 Nov 2026): the discovery burst raised correlation alert 100110 (level 12), and stopping the agent raised 100112 (level 10) both times. Rule 100109 also caught a real false positive from OneDrive (finding 9).**

**Coverage: 10 MITRE ATT&CK techniques across 7 tactics, 13 custom rules.** See the [ATT&CK Navigator layer](coverage/attack-navigator-layer.json) (how to open it: [docs/04-week4.md](docs/04-week4.md#step-5--coverage-map)).

Alert log on the Wazuh manager after test run 3 (server time, 29 Nov 2026):

```
15:16:27 100112 10 Wazuh agent stopped on an endpoint - possible defense evasion
15:16:53 100107  6 Discovery: whoami used to list groups or privileges
15:16:55 100110 12 Discovery burst: 3+ discovery commands within 2 minutes
15:16:58 100107  6 Discovery: whoami used to list groups or privileges
15:17:00 100110 12 Discovery burst: 3+ discovery commands within 2 minutes
15:17:00 100108  8 Discovery: local Administrators group listed with net
15:17:19 100112 10 Wazuh agent stopped on an endpoint - possible defense evasion
```

## Findings from testing

1. **Rule precedence matters.** The first run, rule 100100 never fired. The alert log showed the event had been claimed by Wazuh's built-in rule **92057** ("Powershell.exe spawned a powershell process which executed a base64 encoded command"). Wazuh evaluates child rules in load order and only the first match continues, so built-in rules shadow later custom rules on the same parent. **Fix:** companion rule **100106**, chained to 92057 with `<if_sid>`, so the lab's detection fires whenever the built-in one does.
2. **Prevention before detection.** The certutil download never produced a Sysmon process-creation event. `Get-MpThreatDetection` showed Microsoft Defender blocked it at launch. The rule is still useful on hosts where Defender is disabled or bypassed. **Week 3 fix:** I forwarded Defender's own event log to Wazuh ([setup/forward-defender-logs.ps1](setup/forward-defender-logs.ps1)), so the block now raises built-in alert 62123 (level 12).
3. **Validated end to end.** Each alert was confirmed in `/var/ossec/logs/alerts/alerts.json` on the manager, not just in the endpoint's logs.
4. **Silent built-in rules can be made useful.** Wazuh's rule 92300 matches every Run key change but at level 0 (no alert), because updaters write Run keys all the time. Child rule **100109** alerts only when the new entry points to a user-writable folder (`Users\Public`, `AppData`, `Temp`, `ProgramData`), which keeps the noise low and the signal high.
5. **One action, two alerts.** `net.exe` launches `net1.exe` to do the work, so rule 100108 fired twice per command. I kept both because attackers can call `net1.exe` directly, and documented the duplicate for analysts.
6. **Agent health is part of detection.** On the first Week 3 run the agent's connection to the manager broke (status *Pending*, `Server unavailable` in the agent log), and the Defender event from that run never reached Wazuh. After restarting the agent and re-running the test, the alert arrived. A disconnected agent is a blind spot, so agent-health alerts matter as much as attack alerts. **Week 4 fix:** rules 100112 and 100111 raise the built-in "agent stopped" (506) and "agent disconnected" (504) events from level 3 to level 10 and map them to T1562.001.
7. **Weak signals add up.** One `whoami` is normal admin work, so rules 100107/100108 stay at levels 6–8. Correlation rule **100110** uses Wazuh's `frequency`, `timeframe`, `if_matched_group` and `same_location` to raise one level-12 alert when 3 or more discovery commands run on the same host within 2 minutes, which is what an intruder's first minutes look like.
8. **Restarting the manager breaks the agent connection.** After every `systemctl restart wazuh-manager` in this lab, the Windows agent stayed *Pending* until its service was restarted. Tests run in that state silently lose events, so the deploy steps now check `agent_control -l` before every test run.
9. **A real false positive, found by accident.** Rule 100109 fired twice on 29 Nov with no test running. The writer was Microsoft's `OneDriveSetup.exe`, which runs from `AppData\Local\Microsoft\OneDrive\Update` and adds a Run entry to delete its temp folder at the next logon. The rule worked as written, but a signed Microsoft updater living in `AppData` is exactly the noise the false-positive section predicted. The fix is a narrow exclusion for that exact path, not for all of `AppData`.
10. **Correlation thresholds need testing too.** Rule 100110 is set to 3 events, but it fired on the 2nd discovery command. If I hadn't run the test, I would have documented the wrong threshold.

## Repository layout

```
rules/detection_lab_rules.xml   custom Wazuh rules
attacks/run-tests.ps1           Week 2 safe attack simulations (with cleanup)
attacks/run-tests-week3.ps1     Week 3 simulations: discovery, persistence, Defender visibility
attacks/run-tests-week4.ps1     Week 4 simulations: discovery burst, agent stop
coverage/attack-navigator-layer.json  MITRE ATT&CK Navigator coverage layer
setup/forward-defender-logs.ps1 adds the Defender event log to the Wazuh agent
detections/                     one write-up per detection
docs/01-lab-setup.md            how the lab was built
docs/02-deploy-and-test.md      how to deploy the rules and run the tests
docs/03-week3.md                Week 3 steps: Defender logs, new rules, tests
docs/04-week4.md                Week 4 steps: correlation, agent health, coverage map
docs/demo-video-script.md       3-minute demo recording plan
docs/portfolio-summary.md       CV bullets, LinkedIn post, interview prep
screenshots/                    dashboard screenshots (to add)
```

## Roadmap

- [x] Week 1: Wazuh server, Windows victim, Sysmon, agent
- [x] Week 2: first 6 custom detections deployed and tested (5 detected, 1 prevented)
- [x] Week 3: discovery + persistence detections, Defender log forwarding (9 techniques total, all alerting)
- [x] Week 4: correlation rule for discovery bursts, agent-stop/disconnect alerting, MITRE coverage map, demo video script
- [ ] Next: lateral movement detections (PsExec, WMI), Sigma versions of the rules, automated testing

## Disclaimer

Everything here runs in an isolated lab. The attack simulations are harmless and clean up after themselves.
