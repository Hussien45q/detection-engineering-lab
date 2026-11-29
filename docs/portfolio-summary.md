# Portfolio summary – how to present this project

## One-line description (CV / LinkedIn "Projects")
**Detection Engineering Home Lab** – Built a Wazuh SIEM lab with a Sysmon-instrumented Windows 10 endpoint; wrote, tested and tuned 13 custom detection rules covering 10 MITRE ATT&CK techniques across 7 tactics, including a correlation rule and endpoint-health alerting.

## CV bullet points (pick 3–4)
- Deployed a Wazuh 4.x SIEM (manager, indexer, dashboard) and a Windows 10 endpoint with Sysmon and the Wazuh agent on an isolated VirtualBox network.
- Wrote 13 custom Wazuh detection rules mapped to MITRE ATT&CK (execution, persistence, privilege escalation, credential access, defense evasion, discovery) and validated each one with harmless attack simulations.
- Diagnosed and fixed a rule-precedence issue where a built-in rule shadowed a custom detection, by chaining the custom rule to it with `if_sid`.
- Closed a visibility gap by forwarding Microsoft Defender's event log to the SIEM, so attacks blocked by the antivirus still raise level-12 alerts.
- Built a correlation rule that turns several low-severity discovery commands into one high-severity "discovery burst" alert, plus alerting for agents that are stopped or stop reporting.
- Documented every detection (logic, test, evidence, false positives and tuning) in a public GitHub repository with an ATT&CK Navigator coverage layer.

## Skills to list
SIEM (Wazuh) · Sysmon · Windows event logs · Detection engineering · MITRE ATT&CK · Threat hunting · Log analysis · Alert tuning · PowerShell · Linux administration · VirtualBox · Git/GitHub

## LinkedIn post (draft – edit it into your own words)

> I just finished a 4-week detection engineering project: building a home SOC lab and writing my own detections. 🛡️
>
> **Setup:** a Wazuh SIEM on Ubuntu plus a Windows 10 endpoint with Sysmon, on an isolated VirtualBox network.
>
> **What I built:** 13 custom detection rules covering 10 MITRE ATT&CK techniques: encoded PowerShell, LSASS dumping, event log clearing, Run-key persistence, discovery commands and more. Every rule was tested with a harmless simulation and confirmed in the SIEM.
>
> **What I learned from the things that broke:**
> 1️⃣ A built-in rule was silently "stealing" events from my rule. I fixed it by chaining my rule to the built-in one.
> 2️⃣ Microsoft Defender blocked an attack before my rule could see it, so the SOC saw nothing. Forwarding Defender's own logs fixed that blind spot.
> 3️⃣ The endpoint agent went quiet once and an event was lost, so I added alerts for agents that are stopped or stop reporting.
>
> Everything is documented on GitHub: rules, test scripts, write-ups and the ATT&CK coverage map 👇
> https://github.com/Hussien45q/detection-engineering-lab
>
> #cybersecurity #SOC #detectionengineering #blueteam #SIEM #Wazuh #MITREATTACK

Post it with 2–3 images: the architecture diagram, the Wazuh dashboard with your alerts, and the ATT&CK Navigator coverage map. Or attach the demo video (see `demo-video-script.md`).

## Interview questions you should be ready for
- *Why Sysmon and not just Windows Security logs?* Sysmon gives full command lines, parent processes, hashes and registry changes, which most detections here depend on.
- *How do you reduce false positives?* Narrow the rule to what attackers do (e.g. Run keys pointing to user-writable folders, not all Run keys), set the level by confidence, and correlate weak signals instead of alerting loudly on each one.
- *What would you do next?* Lateral movement detections (PsExec, WMI), a Sigma version of each rule so it ports to other SIEMs, and automated tests in CI.
