# Week 4 – Correlation, agent-health alerting and coverage map

Goal: turn weak signals into one strong alert (discovery burst), alert when the endpoint agent stops reporting (T1562.001), and publish a MITRE ATT&CK coverage map of the whole lab.

## Step 1 – Install the updated rules (Wazuh server)

```bash
sudo bash -c 'cd /var/ossec/etc/rules && \
  curl -sfLo detection_lab_rules.xml https://raw.githubusercontent.com/Hussien45q/detection-engineering-lab/main/rules/detection_lab_rules.xml && \
  /var/ossec/bin/wazuh-analysisd -t && systemctl restart wazuh-manager && echo RULES-OK'
```

New in this version:

| Rule | Level | What it does |
|---|---|---|
| 100107, 100108 | 6, 8 | unchanged logic, now also in group `lab_discovery` |
| 100110 | 12 | 3+ `lab_discovery` alerts within 120 s on the same agent |
| 100112 | 10 | child of built-in 506: agent stopped |
| 100111 | 10 | child of built-in 504: agent disconnected |

## Step 2 – Reconnect the agent

Every `systemctl restart wazuh-manager` left the Windows agent in **Pending**. Check it, and restart it on the Windows Victim if needed:

```bash
sudo /var/ossec/bin/agent_control -l          # on the server: must show Active
```
```powershell
Stop-Service WazuhSvc -Force; Start-Service WazuhSvc   # on the Victim, if Pending
```

## Step 3 – Run the Week 4 simulations (Windows Victim, Administrator PowerShell)

```powershell
cd C:\lab
iwr -useb https://raw.githubusercontent.com/Hussien45q/detection-engineering-lab/main/attacks/run-tests-week4.ps1 -OutFile w4.ps1
powershell -ExecutionPolicy Bypass -File .\w4.ps1
```

| Test | What it does | Expected alert |
|---|---|---|
| Discovery burst | `whoami /groups`, `/priv`, `/all`, `net localgroup administrators`, 2 s apart | 100107 ×3, 100108 ×2, then **100110** |
| T1562.001 | stop the Wazuh agent for 20 s, then start it | **100112** |

## Step 4 – Check the alerts

Dashboard search: `rule.id:(100110 or 100112 or 100111)`

On the server:

```bash
sudo tail -n 3000 /var/ossec/logs/alerts/alerts.json | python3 -c 'import sys,json;[print(a["timestamp"][11:19],a["rule"]["id"],a["rule"]["level"],a["rule"]["description"][:62]) for a in map(json.loads,sys.stdin) if a["rule"]["id"].startswith(("1001","50"))]' | tail -n 14
```

## Results (29 Nov 2026)

```
15:16:27 100112 10 Wazuh agent stopped on an endpoint - possible defense evasion
15:16:41 503    3  Wazuh agent started.
15:16:53 100107 6  Discovery: whoami used to list groups or privileges
15:16:55 100110 12 Discovery burst: 3+ discovery commands within 2 minutes
15:16:58 100107 6  Discovery: whoami used to list groups or privileges
15:17:00 100110 12 Discovery burst: 3+ discovery commands within 2 minutes
15:17:00 100108 8  Discovery: local Administrators group listed with net
15:17:19 100112 10 Wazuh agent stopped on an endpoint - possible defense evasion
15:18:29 503    3  Wazuh agent started.
```

- **100110 (discovery burst): ✅ detected**, twice. It fired on the 2nd command, earlier than the configured 3 (see the [write-up](../detections/discovery-burst-correlation.md)).
- **100112 (agent stopped): ✅ detected** for both stops: the pre-test agent restart and the simulation.
- **100111 (agent disconnected):** deployed but not triggered; it needs the agent silent for several minutes.
- **Unexpected finding:** rule 100109 fired at 14:30 and 15:07 without any test running. The writer was `C:\Users\kassem\AppData\Local\Microsoft\OneDrive\Update\OneDriveSetup.exe`, adding a Run entry `cmd.exe /q /c rmdir /s /q "C:\Users\kassem\..."` to clean up after itself at the next logon. A real false positive: a signed Microsoft updater that lives in `AppData`. Suggested tuning: exclude this exact image path (not all of `AppData`).

![Week 4 alert log](../screenshots/week4-alerts.jpg)

## Step 5 – Coverage map

[coverage/attack-navigator-layer.json](../coverage/attack-navigator-layer.json) is an ATT&CK Navigator layer for everything the lab detects. To view it, open <https://mitre-attack.github.io/attack-navigator/>, choose **Open Existing Layer → Upload from local**, and select the file. Green = detected and tested, blue = prevented by Defender and alerted.

**Final coverage: 10 techniques across 7 tactics, 13 custom rules.**
