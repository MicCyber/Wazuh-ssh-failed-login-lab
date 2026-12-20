# Detecting Failed SSH Logins with Wazuh

![Wazuh](https://img.shields.io/badge/SIEM-Wazuh%204.14.7-3585F9)
![VirtualBox](https://img.shields.io/badge/Hypervisor-VirtualBox-183A61)
![MITRE ATT&CK](https://img.shields.io/badge/MITRE%20ATT%26CK-T1110-red)

A home lab in which I make failed SSH logins against a vulnerable Linux server and detect them in the Wazuh SIEM.

**Result:** three wrong passwords, sent from BlackArch to Metasploitable 2, were followed by two Wazuh alerts within the same minute. They were rule **2501** (level 5) and rule **2502** (level 10, mapped to MITRE ATT&CK Brute Force).

> [!WARNING]
> This lab is for education. Every machine is a virtual machine I own on a private virtual network. Never test systems without permission, and never expose Metasploitable 2 to the internet.

## Contents

- [Objectives](#objectives)
- [Lab architecture](#lab-architecture)
- [Part 1: Prepare the lab](#part-1-prepare-the-lab)
- [Part 2: Simulate the attack](#part-2-simulate-the-attack)
- [Part 3: Detect it in Wazuh](#part-3-detect-it-in-wazuh)
- [Part 4: Analyze the rules](#part-4-analyze-the-rules)
- [Findings](#findings)
- [Limitations](#limitations)
- [Hardening recommendations](#hardening-recommendations)
- [Next steps](#next-steps)
- [Repository structure](#repository-structure)
- [References](#references)

## Objectives

- Build a small security monitoring lab with separate attacker, target and SIEM machines.
- Generate failed SSH logins in a controlled way.
- Find the resulting alerts in Wazuh Threat Hunting.
- Explain why each rule fired, how severe it is, and what it maps to.

## Lab architecture

```mermaid
flowchart LR
    K["Kali Linux<br/>10.0.2.15<br/>Analyst workstation, Wazuh agent"]
    B["BlackArch<br/>10.0.2.3<br/>Attacker"]
    M["Metasploitable 2<br/>10.0.2.4<br/>Target"]
    W["Wazuh server 4.14.7<br/>10.0.2.5<br/>SIEM"]

    K -->|"1. SSH session"| B
    B -->|"2. Failed SSH logins"| M
    M -->|"3. Syslog (inferred)"| W
    K -->|"4. Dashboard over HTTPS"| W
    K -.->|"Agent events"| W
```

| Machine | IP address | Role | How Wazuh sees it |
|---|---|---|---|
| Kali Linux | `10.0.2.15` | Analyst workstation, used to control BlackArch and open the dashboard | Agent `002` (`KaliLinus`), active |
| BlackArch Linux | `10.0.2.3` | Attacker | Not monitored |
| Metasploitable 2 | `10.0.2.4` | Deliberately vulnerable target | No agent. Events appear to arrive by syslog |
| Wazuh server (OVA) | `10.0.2.5` | SIEM: manager, indexer and dashboard | Monitors itself |

All four machines run in Oracle VirtualBox and share the `10.0.2.0/24` network, so they can reach each other directly.

## Part 1: Prepare the lab

### 1.1 Confirm the Kali address

```bash
ip -4 a
```

`-4` limits the output to IPv4. The lab interface is `eth0` at `10.0.2.15/24`. The `172.x.x.x` addresses belong to Docker networks on Kali and play no part in this lab.

![Output of ip -4 a on Kali, showing eth0 at 10.0.2.15](images/01-kali-ip-address.png)

### 1.2 Confirm the BlackArch address and start SSH

```bash
ip a
sudo systemctl enable --now sshd
```

BlackArch is at `10.0.2.3`. `enable` starts the SSH server at every boot, and `--now` also starts it immediately. This lets me control BlackArch from Kali.

![BlackArch showing address 10.0.2.3 and the sshd service being enabled](images/03-blackarch-ip-and-sshd.png)

### 1.3 Connect from Kali to BlackArch

```bash
ssh respect@10.0.2.3
```

The prompt changes to `[ blackarch ~ ]#`. From here, commands run on BlackArch, so the target sees connections from `10.0.2.3` and not from Kali.

![Kali terminal with an SSH session open on BlackArch](images/02-kali-ssh-to-blackarch.png)

### 1.4 Confirm the Wazuh server address

```bash
ip a
```

The Wazuh OVA is at `10.0.2.5`. The dashboard is available from Kali at `https://10.0.2.5`. The browser shows "Not Secure" because the certificate is self-signed.

The password in the banner is the public default of the OVA. Change it on any machine that other people can reach.

![Wazuh server console showing address 10.0.2.5](images/04-wazuh-server-ip.png)

### 1.5 Check the connected agents

The **Endpoints** page shows two registered agents. Kali is active, and a Windows agent is disconnected and not used here.

Metasploitable 2 is not in the count. It has no Wazuh agent, so its logs must reach Wazuh another way.

![Wazuh Endpoints page with one active Kali agent and one disconnected agent](images/05-wazuh-endpoints.png)

### 1.6 Confirm the target address

```bash
ip a
```

Metasploitable 2 is at `10.0.2.4`.

![Metasploitable 2 console showing address 10.0.2.4](images/06-metasploitable-ip.png)

### 1.7 Send the target's logs to Wazuh

Wazuh can receive logs by syslog from systems that cannot run an agent. Two changes are needed:

| Machine | File to edit | Reference configuration |
|---|---|---|
| Wazuh server | `/var/ossec/etc/ossec.conf` | [`configs/wazuh-remote-syslog.xml`](configs/wazuh-remote-syslog.xml) |
| Metasploitable 2 | `/etc/syslog.conf` | [`configs/metasploitable-syslog.conf`](configs/metasploitable-syslog.conf) |

On the Wazuh server, accept syslog from the target, then run `sudo systemctl restart wazuh-manager`:

```xml
<remote>
  <connection>syslog</connection>
  <port>514</port>
  <protocol>udp</protocol>
  <allowed-ips>10.0.2.4</allowed-ips>
  <local_ip>10.0.2.5</local_ip>
</remote>
```

On Metasploitable 2, forward all messages, then run `sudo /etc/init.d/sysklogd restart`:

```text
*.*	@10.0.2.5
```

> [!NOTE]
> I did not capture this step in a screenshot. These files are reference configurations that match the behavior seen in the lab, not exports from the machines.

## Part 2: Simulate the attack

From the BlackArch session, I tried to log in to the target as `fakeuser` and entered a wrong password three times:

```bash
ssh -oHostKeyAlgorithms=+ssh-rsa fakeuser@10.0.2.4
```

| Part | Meaning |
|---|---|
| `-oHostKeyAlgorithms=+ssh-rsa` | Allows the old `ssh-rsa` host key type. Modern OpenSSH turns it off by default, but Metasploitable 2 is too old to offer a newer one |
| `fakeuser` | A made-up username for the test |
| `10.0.2.4` | The Metasploitable 2 target |

The first two attempts return `Permission denied, please try again.` The third ends the connection with `Permission denied (publickey,password).` No login succeeded.

![Three failed SSH password attempts from BlackArch to 10.0.2.4](images/07-failed-ssh-logins.png)

## Part 3: Detect it in Wazuh

In the dashboard I opened **Threat Hunting > Events** and set the range to the last 24 hours. The newest of the 177 events were:

| Time (20 Dec 2026) | Rule | Level | Description | Reading |
|---|---|---|---|---|
| 08:12:51 | 2502 | 10 | syslog: User missed the password more than one time | **Repeated failures** |
| 08:12:36 | 2501 | 5 | syslog: User authentication failure. | **First failure** |
| 08:12:10 | 5501 | 3 | PAM: Login session opened. | Same second as the `sudo` event below |
| 08:12:10 | 5402 | 3 | Successful sudo to ROOT executed. | Administrative activity, not the attack |
| 08:11:05 | 1006 | 5 | Syslogd restarted. | Consistent with the target's syslog service starting |
| 08:08:15 | 502 | 3 | Wazuh server started. | Lab start-up |

The `agent.name` column says `wazuh-server`, not the target. This is expected for syslog input: with no agent on the sending machine, Wazuh records the event under the manager that received it.

![Threat Hunting events with rules 2502 and 2501 at the top](images/08-threat-hunting-events.png)

## Part 4: Analyze the rules

### Rule 2501: User authentication failure

| Field | Value |
|---|---|
| Level | 5 |
| Groups | `authentication_failed`, `syslog`, `access_control` |
| File | `0020-syslog_rules.xml` |
| Fires when | A log line contains a phrase such as `authentication failure`, `invalid password for` or `login failed` |
| MITRE ATT&CK | None assigned |

One failed login is often just a typing mistake, so the level is moderate.

![Rule 2501 information, match pattern and compliance mapping](images/09-rule-2501-details.png)

<details>
<summary>Related rules for 2501</summary>

The other rules Wazuh lists as related. Those on this first page come from the same file, `0020-syslog_rules.xml`, and include rule 1006 from the event list above.

![Rules related to rule 2501](images/10-rule-2501-related-rules.png)

</details>

### Rule 2502: User missed the password more than one time

| Field | Value |
|---|---|
| Level | 10 |
| Groups | `authentication_failed`, `syslog`, `access_control` |
| File | `0020-syslog_rules.xml` |
| Fires when | A log line contains `more authentication failures;` or `REPEATED login failures` |
| MITRE ATT&CK | Technique: Brute Force (T1110). Tactic: Credential Access |

The level is higher because repeated failures can mean someone is guessing passwords.

**This rule does not count attempts.** It matches one log line. When an SSH connection closes after several wrong passwords, the target writes a summary such as `PAM 2 more authentication failures;`, and that text triggers the rule. This fits the 15-second gap between the two alerts: one at the first failure, one at the end.

![Rule 2502 information, match pattern, compliance and MITRE mapping](images/11-rule-2502-details.png)

<details>
<summary>Related rules for 2502</summary>

The first page matches the list for 2501, because both rules are in the same file.

![Rules related to rule 2502](images/12-rule-2502-related-rules.png)

</details>

### Compliance mapping

Both rules carry the same compliance tags:

| Framework | Controls |
|---|---|
| PCI DSS | 10.2.4, 10.2.5 |
| GDPR | IV_35.7.d, IV_32.2 |
| HIPAA | 164.312.b |
| NIST 800-53 | AU.14, AC.7 |
| TSC | CC6.1, CC6.8, CC7.2, CC7.3 |
| GPG 13 | 7.8 |

### Why the generic syslog rules fired

Wazuh also has SSH-specific rules, such as 5710 (non-existent user) and 5760 (failed password). They need Wazuh to recognize the message as coming from `sshd`, and neither appears between the two alerts.

The likely reason is the target's old syslog service, which forwards messages without the usual timestamp and hostname. Wazuh then cannot identify the program, so only the rules that search the raw text can match. Rule 1006 supports this: it fires only when a line *starts* with `syslogd ... restart`, with no header before it.

This can be confirmed by pasting the alert's `full_log` value into `/var/ossec/bin/wazuh-logtest` on the server.

## Findings

| Question | Answer |
|---|---|
| What happened? | Three failed SSH password attempts for `fakeuser` |
| Source | `10.0.2.3` (BlackArch) |
| Target | `10.0.2.4` (Metasploitable 2) |
| Was access gained? | No |
| Was it detected? | Yes, by rules 2501 and 2502 |
| Highest level | 10 |
| ATT&CK technique | T1110, Brute Force |
| Verdict | True positive, authorized test |

**What I learned**

- A system with no agent can still be monitored through syslog, but with less detail.
- A rule's description can mislead. Reading its match condition showed that 2502 does not count attempts.
- `agent.name` is not always the machine that was attacked.

## Limitations

- **The link between attack and alerts rests on timing.** The expanded alerts were not captured, so the screenshots do not show the source IP, the username or the raw log.
- **The syslog path is inferred** from the missing agent, the `wazuh-server` agent name and rule 1006.
- **This is a small manual test.** Three attempts show that the alerts work. They do not show how Wazuh handles a fast or distributed brute-force attack.

## Hardening recommendations

On a real server, these findings would lead to:

1. Use SSH keys and set `PasswordAuthentication no`.
2. Set `PermitRootLogin no` and limit access with `AllowUsers`.
3. Lower `MaxAuthTries` and block repeat offenders with Fail2ban or Wazuh Active Response.
4. Allow SSH only from a management network or VPN.
5. Replace systems that only support outdated SSH algorithms.

## Next steps

- [ ] Capture the expanded JSON of both alerts, including `full_log` and `location`.
- [ ] Run the raw logs through `wazuh-logtest` and add a decoder so the SSH-specific rules match.
- [ ] Write a correlation rule that counts failures from one source IP.
- [ ] Test Active Response by blocking the attacker automatically.
- [ ] Reconnect the Windows agent and test failed RDP logins.

## Repository structure

```text
.
├── README.md
├── .gitignore
├── configs/
│   ├── metasploitable-syslog.conf
│   └── wazuh-remote-syslog.xml
└── images/
    └── 01 to 12, the lab screenshots
```

## References

- [Wazuh: Configuring syslog on the Wazuh server](https://documentation.wazuh.com/current/user-manual/capabilities/log-data-collection/syslog.html)
- [Wazuh: `remote` configuration reference](https://documentation.wazuh.com/current/user-manual/reference/ossec-conf/remote.html)
- [Wazuh 4.14.7 source: `0020-syslog_rules.xml`](https://github.com/wazuh/wazuh/blob/v4.14.7/ruleset/rules/0020-syslog_rules.xml)
- [MITRE ATT&CK T1110: Brute Force](https://attack.mitre.org/techniques/T1110/)
