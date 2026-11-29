# Discovery burst – correlation of several discovery commands

| Field | Value |
|---|---|
| MITRE ATT&CK | [T1033 – System Owner/User Discovery](https://attack.mitre.org/techniques/T1033/), [T1069.001 – Permission Groups Discovery: Local Groups](https://attack.mitre.org/techniques/T1069/001/) |
| Wazuh rule | 100110 (level 12), correlation over rules 100107 and 100108 |
| Log source | Sysmon Event ID 1 – Process creation (through rules 100107 / 100108) |
| Status | ✅ Detected (test run 3, 29 Nov 2026) |

## What the attacker does
Right after getting a foothold, attackers ask the machine "who am I and what can I do?": `whoami /all`, `whoami /priv`, `net localgroup administrators`, `net user`, and so on. Admins run these commands too, so each one alone is a weak signal (rules 100107 and 100108 are levels 6 and 8). Several of them within a minute or two on the same host is much more typical of an intruder working through a checklist.

## How I simulated it
```powershell
whoami.exe /groups ; Start-Sleep 2
whoami.exe /priv   ; Start-Sleep 2
whoami.exe /all    ; Start-Sleep 2
net.exe localgroup administrators
```
All four commands only read information. Script: [attacks/run-tests-week4.ps1](../attacks/run-tests-week4.ps1).

## The detection logic
Rules 100107 and 100108 were given an extra group, `lab_discovery`. Rule 100110 is a Wazuh **frequency** rule:

```xml
<rule id="100110" level="12" frequency="3" timeframe="120">
  <if_matched_group>lab_discovery</if_matched_group>
  <same_location />
  <description>Discovery burst: 3+ discovery commands within 2 minutes on the same host</description>
</rule>
```

- `if_matched_group` counts earlier alerts from any rule in the group, so whoami and net commands add up together.
- `frequency="3"` and `timeframe="120"`: 3 matching alerts within 120 seconds.
- `same_location` means the alerts must come from the same agent, so two admins on two machines don't combine into one false alert.

## Result
✅ Rule 100110 fired at level 12, twice in one run (29 Nov 2026, server time):

```
15:16:53 100107  6  whoami.exe /groups
15:16:55 100110 12  whoami.exe /priv            <- correlation fired
15:16:58 100107  6  whoami.exe /all
15:17:00 100110 12  net.exe localgroup administrators   <- fired again
15:17:00 100108  8  net1 localgroup administrators
```

![Alert log after test run 3](../screenshots/week4-alert-details.jpg)

Two things I learned from the output:
- **The correlation alert replaces the single alert.** When 100110 fires, that event is shown as 100110 instead of 100107/100108, so an analyst sees one high-severity alert per event, not two.
- **It fired earlier than I expected.** I set `frequency="3"`, but the first 100110 came on the 2nd command. Wazuh counted the current event plus earlier matches differently from my reading of the docs. For a strict "3 separate commands" threshold I would raise `frequency` by one and re-test. I left it as is for now, because firing early on a discovery burst is the safer mistake.

## False positives and tuning
- Login scripts and inventory tools sometimes run several of these commands at once. Allow-list them by parent process or by the service account that runs them.
- The threshold (3 in 2 minutes) is a starting point. In a real environment I would look at a week of alerts and adjust it, or add more discovery commands to the group (`net user`, `systeminfo`, `nltest`, `ipconfig /all`) and raise the threshold.
