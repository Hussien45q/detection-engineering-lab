# Demo video script (about 3 minutes)

A short screen recording that shows the lab working end to end. Record with the **Xbox Game Bar** (Win + G, then the record button) or OBS, at 1080p. Upload it to YouTube as *Unlisted* or attach it to the LinkedIn post, then put the link in the README.

Before recording: start both VMs, log in to the Wazuh dashboard, open an Administrator PowerShell on Windows Victim in `C:\lab`, and close anything private (email, chats, passwords).

| Time | Show on screen | Say |
|---|---|---|
| 0:00 – 0:20 | GitHub repo README (architecture diagram) | "This is my detection engineering home lab. A Windows 10 endpoint with Sysmon sends its logs to a Wazuh SIEM, where I write my own detection rules mapped to MITRE ATT&CK." |
| 0:20 – 0:40 | VirtualBox with both VMs | "Everything runs in two VMs on an isolated host-only network, so the attack simulations can't touch anything real." |
| 0:40 – 1:10 | `rules/detection_lab_rules.xml`, scroll to rules 100109 and 100110 | "Each rule has a MITRE ID. This one catches Run-key persistence pointing to a user-writable folder. This one is a correlation rule: three discovery commands in two minutes on the same host is a stronger signal than any one of them." |
| 1:10 – 1:40 | Windows Victim: `powershell -ep bypass -f .\w4.ps1` | "Now I run the harmless simulations: discovery commands, and stopping the security agent like an attacker trying to go dark." |
| 1:40 – 2:20 | Wazuh dashboard → Threat Hunting, search `rule.groups:local_detections`, open one alert and show the MITRE field | "The alerts arrive within seconds, with the technique ID attached, so an analyst knows what the attacker is trying to do." |
| 2:20 – 2:45 | The coverage table in the README, or the ATT&CK Navigator layer | "Across four weeks I covered 10 techniques in 7 tactics. Every one was tested, not just written." |
| 2:45 – 3:00 | README "Findings" section | "The most useful part was what broke: a built-in rule shadowing mine, Defender blocking an attack before Sysmon saw it, and an agent going silent. Each one is written up with the fix. Link in the description." |

Tips: keep the mouse slow, zoom the browser to 125% so text is readable, and record the voice-over separately if you prefer, then combine them in Clipchamp (built into Windows).
