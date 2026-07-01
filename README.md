# 📋 Linux Log Analysis for SOC Analysts
### Understanding /var/log — Evidence, Attack Patterns and Detection

---

## 🎯 What This Project Is About

Linux logs are the most important evidence source
during any security investigation. This project
covers every critical log file a SOC analyst must
know — what each file contains, how to read it,
what normal looks like and how to identify
attack patterns.

This knowledge directly supports incident
investigation, threat hunting and real-time
detection on Linux systems.

---

## 🧠 Why Linux Logs Matter

When something happens on a Linux server it gets
recorded in a log file — logins, commands run,
files changed, services started, connections made.

Logs are your CCTV footage. Without them you
cannot investigate what happened, when it happened,
who did it or how they got in.

As a SOC analyst your first question in any
investigation is always:
What do the logs say?

---

## 🎯 MITRE ATT&CK Mapping

| Technique | ID | Log Evidence |
|---|---|---|
| Brute Force SSH | T1110.001 | /var/log/auth.log — Failed password entries |
| Valid Accounts | T1078 | /var/log/auth.log — Accepted password entries |
| Create Account | T1136 | /var/log/auth.log — useradd entries |
| Clear Linux Logs | T1070.002 | Log gaps, empty files, rsyslog stopped |
| Software Deployment | T1072 | /var/log/dpkg.log — unexpected installs |
| Scheduled Task/Cron | T1053.003 | /var/log/syslog — CRON entries |

---

## 🛠️ Prerequisites

### Environment
| Component | Details |
|---|---|
| OS | Ubuntu Server 24.04.4 LTS |
| Log directory | /var/log |
| Required access | sudo privileges |

### Required Tools
| Tool | Purpose |
|---|---|
| grep | Search log files |
| tail | View recent log entries |
| cat | View entire log file |
| awk | Extract specific fields |
| wc | Count log entries |
| zcat | Read compressed rotated logs |

---

## 📁 The /var/log Directory

All Linux system logs live in /var/log.
Think of it as the building's complete
security camera recording system — every
event recorded with timestamp.

```
/var/log/
├── auth.log      ← Authentication — FIRST TO CHECK
├── syslog        ← General system events
├── dpkg.log      ← Software installations
├── kern.log      ← Kernel events
├── ufw.log       ← Firewall events
├── auth.log.1    ← Yesterday's auth log
├── auth.log.2.gz ← Older — compressed
└── syslog.1      ← Yesterday's syslog
```

---

## 🔴 /var/log/auth.log — Most Critical

### What It Records
Every authentication event on the system:
- SSH login attempts — success and failure
- sudo commands — who ran what as root
- User switching — su commands
- Password changes
- Account lockouts

This is ALWAYS the first file checked
during any security investigation.

### Log Entry Structure

Every log entry follows this structure:
```
Jun 29 11:28:05 socserver sshd[3489]: Accepted password for fred
```

| Field | Value | Meaning |
|---|---|---|
| Date | Jun 29 | Month and day |
| Time | 11:28:05 | Exact time of event |
| Hostname | socserver | Which machine |
| Service | sshd | Which service logged it |
| PID | [3489] | Process ID |
| Message | Accepted password for fred | What happened |

### Common auth.log Entries

Successful SSH login:
```
Jun 29 11:28:05 socserver sshd[3489]:
Accepted password for fred from
192.168.10.100 port 54321 ssh2
```

Failed SSH login:
```
Jun 29 11:30:12 socserver sshd[3489]:
Failed password for root from
192.168.10.102 port 54322 ssh2
```

Sudo command used:
```
Jun 29 11:35:44 socserver sudo: fred :
TTY=pts/0 ; PWD=/home/fred ; USER=root ;
COMMAND=/bin/cat /etc/shadow
```

Invalid username attempt:
```
Jun 29 11:40:01 socserver sshd[3489]:
Invalid user admin from 192.168.10.102
```

### Attack Patterns in auth.log

Brute force attack:
```
Failed password for root from 192.168.10.102
Failed password for root from 192.168.10.102
Failed password for root from 192.168.10.102
... repeated many times ...
Accepted password for root from 192.168.10.102
```

Critical: Last line shows ACCEPTED — server compromised.
Immediate response required.

Username enumeration:
```
Invalid user admin from 192.168.10.102
Invalid user test from 192.168.10.102
Invalid user postgres from 192.168.10.102
```

Attacker guessing usernames — none exist on server.

---

## 🟡 /var/log/syslog — General System Events

### What It Records
Everything that happens on the system that
is not authentication specific:
- Service starts and stops
- System errors
- Network events
- Hardware events
- Cron job execution

### Common syslog Entries

Service started:
```
Jun 29 11:28:05 socserver systemd[1]:
Started ssh.service - OpenBSD Secure Shell server
```

Service failed:
```
Jun 29 11:28:05 socserver systemd[1]:
Failed to start apache2.service
```

Cron job executed:
```
Jun 29 12:00:01 socserver CRON[1234]:
(root) CMD (/usr/bin/backup.sh)
```

### SOC Relevance
Unexpected service starts — especially at
unusual hours — are red flags. An attacker
starting a backdoor service or stopping a
security tool appears in syslog.

---

## 🟠 /var/log/dpkg.log — Software Installations

### What It Records
Every software package installed or removed
on the system.

### Normal vs Suspicious

Normal installation during business hours:
```
2026-06-29 10:15:22 install openssh-server
```

Critical finding — attack tools at 3AM:
```
2026-05-21 03:15:22 install nmap
2026-05-21 03:15:45 install netcat
2026-05-21 03:16:02 install hydra
```

### SOC Response to Suspicious Installs
1. Check auth.log at same timestamp — who was logged in?
2. Check bash history of that user
3. Check if netcat was used to create backdoor
4. Uninstall the packages
5. Check for other changes made at same time
6. Escalate to Tier 2 investigation

---

## 🔵 /var/log/kern.log — Kernel Events

### What It Records
Events from the Linux kernel — the core
operating system.

### SOC Relevance
Rootkits operate at kernel level. Unusual
kernel errors can indicate rootkit activity —
malware hiding itself at the deepest level
of the operating system.

---

## 🟢 /var/log/ufw.log — Firewall Events

### What It Records
All traffic that UFW firewall blocks or allows.

### Example Blocked Connection
```
Jun 29 11:45:01 socserver kernel:
[UFW BLOCK] IN=enp0s3 OUT=
SRC=192.168.10.102 DST=192.168.20.101
PROTO=TCP DPT=80
```

Breaking this down:
- UFW BLOCK — traffic was blocked
- SRC=192.168.10.102 — Kali Linux tried to connect
- DST=192.168.20.101 — to Ubuntu Server
- DPT=80 — on port 80 (web server)
- Blocked because apache2 is disabled

---

## 🔬 Essential Log Analysis Commands

### Viewing Logs

View entire log file:
```
cat /var/log/auth.log
```

View last 50 lines — most recent events:
```
tail -50 /var/log/auth.log
```

Watch log live in real time:
```
tail -f /var/log/auth.log
```

### Searching Logs

Search for specific word:
```
grep "Failed" /var/log/auth.log
```

Search for specific IP address:
```
grep "192.168.10.102" /var/log/auth.log
```

Search for specific time period:
```
grep "Jun 29 11:" /var/log/auth.log
```

### Counting and Ranking

Count total failed attempts:
```
grep "Failed password" /var/log/auth.log | wc -l
```

Find attacking IPs ranked by attempts:
```
grep "Failed password" /var/log/auth.log | awk '{print $11}' | sort | uniq -c | sort -rn
```

This command is extremely powerful — shows
exactly which IPs are attacking and how many
times each one tried. Output example:
```
847  192.168.10.102
  3  192.168.10.100
  1  192.168.10.105
```

First IP is clearly an attacker — 847 attempts.

### Reading Compressed Rotated Logs

Read compressed log:
```
zcat /var/log/auth.log.2.gz | grep "Failed"
```

Search all rotated logs at once:
```
zcat /var/log/auth.log.*.gz | grep "Failed password"
```

---

## 🧠 Log Rotation

Logs don't grow forever. Linux automatically
rotates them on a schedule:

```
auth.log      ← current log — today
auth.log.1    ← previous log — yesterday
auth.log.2.gz ← older — compressed
auth.log.3.gz ← even older — compressed
```

### Why Log Rotation Matters for Investigations

If an attack happened last week — the evidence
is in auth.log.2.gz or auth.log.3.gz not in
the current auth.log.

Always check ALL rotated log files during
an investigation — not just the current one.
An attacker who got in 3 weeks ago will not
appear in today's log at all.

---

## 🧠 Log Tampering — What Attackers Do

After compromising a server attackers try
to delete evidence of their access:

Delete log file:
```
rm /var/log/auth.log
```

Clear log contents:
```
echo "" > /var/log/auth.log
```

Stop logging service:
```
systemctl stop rsyslog
```

### Detecting Log Tampering

| Sign | What it means |
|---|---|
| Log file suddenly empty | Attacker cleared contents |
| Gap in timestamps | Specific entries deleted |
| Log file missing entirely | Attacker deleted the file |
| rsyslog service stopped | Attacker disabled logging |
| Logs stop arriving in Splunk | Local logging disabled |

### Why Real-Time Forwarding to Splunk is Critical

If logs are forwarded to Splunk in real time —
deleting local logs is useless. Splunk already
has every event safely stored remotely.

The attacker can delete /var/log/auth.log but
cannot delete what is already in Splunk.

This is why Day 13 pfSense log forwarding and
Day 19 Ubuntu log forwarding are critical
security controls — not just nice to have.

---

## 🔍 Normal vs Suspicious Patterns

| Pattern | Normal | Suspicious |
|---|---|---|
| Failed logins | 1-2 occasionally | 50+ in minutes |
| Login time | Business hours | 2AM-4AM |
| Source IP | Known internal IPs | Unknown or external IP |
| Software installs | Scheduled maintenance | 3AM unplanned install |
| Sudo usage | Specific admin tasks | Reading /etc/shadow |
| New user created | IT department request | Unannounced account |
| Service stopped | Planned maintenance | Security tool stopped |

---

## 🔍 Indicators of Compromise (IOCs)

| IOC | Log File | Entry to Look For |
|---|---|---|
| Brute force attack | auth.log | Many Failed password from same IP |
| Successful breach | auth.log | Accepted password after many failures |
| Root compromise | auth.log | Accepted password for root |
| Backdoor account | auth.log | New user creation entries |
| Attack tools installed | dpkg.log | nmap, netcat, hydra, metasploit |
| Log tampering | syslog | rsyslog stopped unexpectedly |
| Suspicious cron job | syslog | Unexpected CRON entries at odd hours |
| Kernel rootkit | kern.log | Unusual kernel errors |

---

## 🧠 SOC Analyst Investigation Workflow

When called to investigate a Linux server:

Step 1 — Check auth.log first:
```
tail -100 /var/log/auth.log
grep "Failed password" /var/log/auth.log | wc -l
grep "Accepted" /var/log/auth.log
```

Step 2 — Find attacking IPs:
```
grep "Failed password" /var/log/auth.log | awk '{print $11}' | sort | uniq -c | sort -rn
```

Step 3 — Check software installs:
```
cat /var/log/dpkg.log | grep -E "install|remove"
```

Step 4 — Check syslog for service changes:
```
grep "systemd" /var/log/syslog | grep -E "Started|Stopped|Failed"
```

Step 5 — Check rotated logs:
```
zcat /var/log/auth.log.*.gz | grep "Failed password"
```

Step 6 — Verify in Splunk:
```
index=main sourcetype=syslog
```

---

## 💡 Key Learnings

| Concept | What I Learned |
|---|---|
| /var/log/auth.log | First file in every investigation |
| Log entry structure | Date, time, hostname, service, PID, message |
| tail -f | Live log monitoring — watch events as they happen |
| grep + awk + sort | Find and rank attacking IPs automatically |
| Log rotation | Always check rotated files during investigation |
| Log tampering | Attackers delete logs — Splunk prevents evidence loss |
| dpkg.log | Attack tools installed at 3AM = critical finding |
| Real-time forwarding | Splunk protects evidence even if local logs deleted |

---

## 🔗 Related Projects
- [Ubuntu Server Hardening](https://github.com/Phredreeq/ubuntu-server-hardening)
- [Linux Security Fundamentals](https://github.com/Phredreeq/linux-security-fundamentals)
- [pfSense Real-Time Log Forwarding](https://github.com/Phredreeq/pfsense-splunk-log-forwarding)
- [Brute Force Detection](https://github.com/Phredreeq/brute-force-detection)

---

## 🔗 References
- Linux log files guide: ubuntu.com/server/docs/logging
- MITRE ATT&CK Clear Linux Logs: attack.mitre.org/techniques/T1070/002
- grep manual: man7.org/linux/man-pages/man1/grep.1.html
- Log rotation: linux.die.net/man/8/logrotate

---

## 👤 Author
Fredrick Agufenwa

Cybersecurity Student | SOC Analyst in Training
