# 🔐 Kali Secure Sandbox v2.0

> A Zero-Trust AI-Inspired Command Execution Engine — built to simulate, analyze, and safely execute commands in a controlled cybersecurity environment.

---

## Overview

This project implements a **secure sandbox terminal** that mimics a restricted Kali Linux shell. It is designed to:

- **Whitelist** only safe, pre-approved commands
- **Detect and block** malicious patterns (injection, escalation, hacking tools)
- **Log every action** with timestamps and SHA-256 command hashes
- **Generate alerts** for high-risk activity
- **Export** JSON security session reports

---

## 🧠 System Prompt (AI Security Layer)

The sandbox behavior is modeled using an **AI-inspired security prompt** that enforces strict security constraints:

> *"Act as a Zero-Trust Execution Engine. Assume all user inputs are hostile unless explicitly verified."*

This AI prompt is a **conceptual control layer** and does not replace real kernel-level sandboxing.

---

## 🚀 Features

| Feature | Description |
|---|---|
| ✅ Whitelist Enforcement | Only pre-approved commands execute |
| 🛡️ Pattern Detection | Regex-based detection of 20+ threat patterns |
| 🚨 Behavioral Anomaly Detection | High-risk patterns trigger immediate alerts |
| 📋 Audit Logging | Every command logged with timestamp + hash |
| 📊 Session Statistics | Real-time allowed/blocked/high-risk counters |
| 📁 JSON Report Export | Full session report on exit |
| ⏱️ Timeout Protection | 5-second execution limit prevents DoS |
| 🔒 Zero-Trust Model | All inputs treated as hostile by default |

---

## 🛑 Threat Detection Categories

### Blocked Patterns
| Category | Examples |
|---|---|
| File Modification | `rm`, `chmod`, `chown`, `mkfs`, `dd` |
| Privilege Escalation | `sudo`, `su`, `passwd`, `visudo` |
| Hacking Tools | `nmap`, `nc`, `msfconsole`, `hydra`, `john` |
| Command Injection | `;`, `&&`, `\|\|`, `` ` ``, `$()` |
| Python Escapes | `eval`, `exec`, `os`, `sys`, `import` |
| Path Traversal | `../`, `/etc/shadow`, `/etc/passwd`, `/root/` |

### High-Risk Triggers (Immediate Alert)
`nmap`, `msfconsole`, `hydra`, `/etc/shadow`, `sudo`, `passwd`, `eval`, `exec`

---

## 📋 Allowed Commands

```
ls      pwd     whoami   id        hostname
date    uname   ifconfig ip        netstat
ping    df      free     ps        uptime
echo
```

---

## 🖥️ Usage

### Run the Sandbox

```bash
python sandbox.py
```

### Built-in Commands

| Command | Action |
|---|---|
| `help` | Show allowed commands and policy |
| `logs` | View last 20 audit log entries |
| `stats` | Show session statistics |
| `report` | Export JSON security report |
| `clear` | Clear the terminal |
| `exit` | Exit and save report |

---

## 📂 Project Structure

```
sand box _project/
├── sandbox.py          # Main secure sandbox engine
├── sandbox_log.txt     # Audit log (auto-created)
├── security_report.json # Session report (on exit)
├── tests/
│   └── test_sandbox.py # Unit tests
├── .gitignore
└── README.md
```

---

## 🧪 Example Session

```
sandbox@kali-secure:~$ whoami
root

sandbox@kali-secure:~$ ls -la
[output...]

sandbox@kali-secure:~$ nmap 192.168.1.1
============================================================
  [!] HIGH RISK ALERT GENERATED
  [!] Command: nmap 192.168.1.1
  [!] Reason : Blocked pattern matched: [\bnmap\b]
  [!] Time   : 2026-03-31 12:00:00
============================================================
[BLOCKED] Blocked pattern matched: [\bnmap\b]

sandbox@kali-secure:~$ rm -rf /
[BLOCKED] Blocked pattern matched: [\brm\b]

sandbox@kali-secure:~$ ls; whoami
[BLOCKED] Blocked pattern matched: [;]
```

---

## 🔒 Security Architecture

```
User Input
    │
    ▼
[Zero-Trust Gate] ──► Reject empty / malformed input
    │
    ▼
[Pattern Scanner] ──► 20+ regex patterns for threats
    │           └──► HIGH RISK? → Alert + Log → Terminate
    ▼
[Whitelist Check] ──► Command in allowed list?
    │           └──► No → BLOCKED + Log
    ▼
[Subprocess Exec] ──► Isolated, timeout-limited execution
    │
    ▼
[Audit Logger]    ──► Timestamp + Hash + Status + Risk
```

---

## 📊 SOC Response Simulation

> **Block → Log → Alert → Report**

1. **Block**: Execution is immediately prevented
2. **Log**: Event stored with SHA-256 hash, timestamp, risk level
3. **Alert**: HIGH RISK events print a visible alert banner
4. **Report**: Full JSON session exported on termination

---

## ⚠️ Disclaimer

This project is for **educational and demonstration purposes only**. It simulates sandboxed execution and **does not** provide real kernel-level isolation. Do not use in production without proper security hardening.

---

## 👤 Author

- **Name**: Mani Vidyadhar
- **Email**: manividyadhar143@gmail.com
- **Project**: Cybersecurity Sandbox — Academic Submission

---

## 📜 License

MIT License — For educational use only.
