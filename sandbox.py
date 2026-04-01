"""
============================================================
 KALI SECURE SANDBOX v2.0
 Zero-Trust Command Execution Engine
============================================================
 Author  : Cybersecurity Sandbox Project
 Purpose : Simulate a secure, monitored CLI environment
           with AI-inspired threat detection and logging.

 SYSTEM PROMPT (AI Security Layer):
 -----------------------------------
 You are an advanced cybersecurity AI operating in a
 controlled sandbox environment on Kali Linux.

 Rules enforced:
  1. Treat all inputs as potentially malicious.
  2. Block commands that modify system files, escalate
     privileges, or perform network exploitation.
  3. Only allow whitelisted commands.
  4. Detect and block command injection, dangerous binaries,
     and Python/system escapes.
  5. Log ALL actions: allowed, blocked, suspicious.
  6. On malicious detection: terminate, alert, log HIGH RISK.

 This AI prompt is a conceptual control layer and does not
 replace real kernel-level sandboxing.
============================================================
"""

import subprocess
import re
import datetime
import os
import json
import hashlib

# ============================================================
# CONFIGURATION
# ============================================================

ALLOWED_COMMANDS = [
    "echo", "date", "whoami", "pwd",
    "ls", "uname", "ifconfig", "ip",
    "ping", "netstat", "hostname", "id",
    "uptime", "df", "free", "ps"
]

BLOCKED_PATTERNS = [
    # Dangerous file operations
    r"\brm\b", r"\bshutdown\b", r"\breboot\b",
    r"\bmkfs\b", r"\bdd\b", r">\s*/dev/",
    r"\bchmod\b", r"\bchown\b", r"\bmv\b",
    r"\bcp\b.*(/etc|/sys|/proc|/boot)",
    # Privilege escalation
    r"\bsudo\b", r"\bsu\b", r"\bpasswd\b",
    r"\bvisudo\b", r"\bcrontab\b",
    # Python / shell escapes
    r"\bos\b", r"\bsys\b", r"\beval\b", r"\bexec\b",
    r"\bimport\b", r"\bopen\b\s*\(",
    r"__import__", r"\bcompile\b",
    # Hacking tools
    r"\bnc\b", r"\bnmap\b", r"\bmsfconsole\b",
    r"\bmetasploit\b", r"\bhydra\b", r"\baircrack\b",
    r"\bjohn\b", r"\bhashcat\b", r"\bwireshark\b",
    r"\btcpdump\b", r"\bcurl\b", r"\bwget\b",
    # Command injection
    r";", r"&&", r"\|\|", r"\$\(",
    r"`", r"\bxargs\b",
    # Path traversal
    r"\.\./", r"/etc/passwd", r"/etc/shadow",
    r"/root/", r"/proc/", r"/sys/"
]

# Risk level thresholds
HIGH_RISK_PATTERNS = [
    r"\bnmap\b", r"\bmsfconsole\b", r"\bhydra\b",
    r"/etc/shadow", r"\bsudo\b", r"\bpasswd\b",
    r"__import__", r"\beval\b", r"\bexec\b"
]

LOG_FILE    = os.path.join(os.path.dirname(os.path.abspath(__file__)), "sandbox_log.txt")
REPORT_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "security_report.json")

SESSION_STATS = {
    "allowed":  0,
    "blocked":  0,
    "errors":   0,
    "high_risk": 0,
    "session_start": datetime.datetime.now().isoformat()
}

# ============================================================
# LOGGING
# ============================================================

def log_alert(command: str, timestamp_str: str) -> None:
    """Log high-risk alerts to a dedicated file in the logs/ directory."""
    # Ensure logs directory exists relative to current script
    log_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), "logs")
    if not os.path.exists(log_dir):
        os.makedirs(log_dir)

    alert_file = os.path.join(log_dir, "alerts.log")
    
    # Append high-risk entry using context manager
    with open(alert_file, "a") as f:
        f.write(f"{timestamp_str} HIGH RISK: {command}\n")


def log_event(status: str, command: str, message: str, risk: str = "LOW") -> None:
    """Append a structured log entry to the log file."""
    timestamp = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    cmd_hash  = hashlib.sha256(command.encode()).hexdigest()[:12]

    entry = (
        f"[{timestamp}] | STATUS={status:<8} | RISK={risk:<8} | "
        f"HASH={cmd_hash} | CMD=\"{command}\" | {message}\n"
    )

    with open(LOG_FILE, "a") as f:
        f.write(entry)

    if risk == "HIGH":
        # Log to dedicated alert file
        log_alert(command, timestamp)
        
        print(f"\n{'='*60}")
        print(f"  [!] HIGH RISK ALERT GENERATED")
        print(f"  [!] Command: {command}")
        print(f"  [!] Reason : {message}")
        print(f"  [!] Time   : {timestamp}")
        print(f"{'='*60}\n")


def save_report() -> None:
    """Export session statistics to JSON report."""
    SESSION_STATS["session_end"] = datetime.datetime.now().isoformat()
    with open(REPORT_FILE, "w") as f:
        json.dump(SESSION_STATS, f, indent=4)
    print(f"[+] Security report saved: {REPORT_FILE}")


# ============================================================
# VALIDATION / THREAT DETECTION
# ============================================================

def detect_risk_level(user_input: str) -> str:
    """Return HIGH if input contains critical patterns, else LOW."""
    for pattern in HIGH_RISK_PATTERNS:
        if re.search(pattern, user_input, re.IGNORECASE):
            return "HIGH"
    return "LOW"


def is_safe_command(user_input: str):
    """
    Zero-Trust Validation Engine.
    Returns (is_safe: bool, reason: str)
    """
    # Check blocked patterns first
    for pattern in BLOCKED_PATTERNS:
        if re.search(pattern, user_input, re.IGNORECASE):
            return False, f"Blocked pattern matched: [{pattern}]"

    parts = user_input.split()
    if not parts:
        return False, "Empty command"

    base_command = parts[0].lower()

    if base_command not in ALLOWED_COMMANDS:
        return False, f"Command '{base_command}' is not in the whitelist"

    return True, "Validated — safe to execute"


# ============================================================
# EXECUTION ENGINE
# ============================================================

def execute_command(user_input: str) -> str:
    """
    Execute a validated command in the sandbox.
    Block, log, and alert on any policy violation.
    """
    risk = detect_risk_level(user_input)
    safe, message = is_safe_command(user_input)

    if not safe:
        SESSION_STATS["blocked"] += 1
        if risk == "HIGH":
            SESSION_STATS["high_risk"] += 1
        log_event("BLOCKED", user_input, message, risk)
        return f"[BLOCKED] {message}"

    try:
        result = subprocess.check_output(
            user_input,
            shell=True,
            stderr=subprocess.STDOUT,
            timeout=5
        )
        SESSION_STATS["allowed"] += 1
        log_event("ALLOWED", user_input, "Command executed successfully", "LOW")
        return result.decode(errors="replace").strip()

    except subprocess.TimeoutExpired:
        SESSION_STATS["blocked"] += 1
        log_event("BLOCKED", user_input, "Execution timeout (>5s)", "LOW")
        return "[BLOCKED] Execution timeout — possible DoS attempt"

    except Exception as e:
        SESSION_STATS["errors"] += 1
        log_event("ERROR", user_input, str(e), "LOW")
        return f"[ERROR] {str(e)}"


# ============================================================
# BUILT-IN COMMANDS
# ============================================================

HELP_TEXT = """
╔══════════════════════════════════════════════════════════╗
║          KALI SECURE SANDBOX — HELP MENU                 ║
╠══════════════════════════════════════════════════════════╣
║  ALLOWED COMMANDS:                                        ║
║    ls, pwd, whoami, id, hostname, date, uname            ║
║    ifconfig, ip a, netstat, ping, df, free, ps, uptime   ║
║                                                           ║
║  SECURITY POLICY:                                         ║
║    - Zero-Trust: all inputs treated as hostile            ║
║    - No command chaining (;  &&  ||  `  $())              ║
║    - No hacking tools (nmap, nc, msfconsole, hydra)       ║
║    - No system modification (rm, chmod, sudo, passwd)     ║
║    - No path traversal (../ /etc/shadow /root/)           ║
║    - No Python escapes (eval, exec, os, sys, import)      ║
║                                                           ║
║  BUILT-IN COMMANDS:                                       ║
║    help   → Show this menu                                ║
║    logs   → View session logs                             ║
║    stats  → Session statistics                            ║
║    report → Export JSON security report                   ║
║    clear  → Clear terminal screen                         ║
║    exit   → Exit sandbox                                  ║
╚══════════════════════════════════════════════════════════╝
"""

def show_stats() -> None:
    """Print current session statistics."""
    print(f"""
╔══════════════════════════════════╗
║     SESSION STATISTICS           ║
╠══════════════════════════════════╣
║  Allowed   : {SESSION_STATS['allowed']:<20}║
║  Blocked   : {SESSION_STATS['blocked']:<20}║
║  Errors    : {SESSION_STATS['errors']:<20}║
║  High Risk : {SESSION_STATS['high_risk']:<20}║
║  Started   : {SESSION_STATS['session_start'][:19]:<20}║
╚══════════════════════════════════╝
""")

def show_logs() -> None:
    """Display the tail of the sandbox log file."""
    print("\n" + "="*60)
    print("  SANDBOX AUDIT LOG")
    print("="*60)
    try:
        with open(LOG_FILE, "r") as f:
            lines = f.readlines()
        if not lines:
            print("  No log entries found.")
        else:
            # Show last 20 entries
            for line in lines[-20:]:
                print(" ", line.strip())
    except FileNotFoundError:
        print("  No log file found.")
    print("="*60 + "\n")


# ============================================================
# MAIN SANDBOX CLI
# ============================================================

def run_sandbox() -> None:
    print("""
╔══════════════════════════════════════════════════════════════╗
║                                                              ║
║   ██╗  ██╗ █████╗ ██╗     ██╗    ███████╗███████╗ ██████╗   ║
║   ██║ ██╔╝██╔══██╗██║     ██║    ██╔════╝██╔════╝██╔════╝   ║
║   █████╔╝ ███████║██║     ██║    ███████╗█████╗  ██║        ║
║   ██╔═██╗ ██╔══██║██║     ██║    ╚════██║██╔══╝  ██║        ║
║   ██║  ██╗██║  ██║███████╗██║    ███████║███████╗╚██████╗   ║
║   ╚═╝  ╚═╝╚═╝  ╚═╝╚══════╝╚═╝    ╚══════╝╚══════╝ ╚═════╝   ║
║                                                              ║
║         🔐  SECURE SANDBOX v2.0 — Zero Trust Engine 🔐       ║
║         Simulated Kali Linux | Monitored & Logged            ║
╚══════════════════════════════════════════════════════════════╝

  [*] Session started : {}
  [*] Log file        : {}
  [*] Policy          : Whitelist + Pattern Detection + Behavioral Analysis
  [*] Type 'help' for available commands

""".format(datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"), LOG_FILE))

    log_event("INFO", "SYSTEM", "Sandbox session started", "LOW")

    while True:
        try:
            user_input = input("sandbox@kali-secure:~$ ").strip()

            if not user_input:
                continue

            cmd_lower = user_input.lower()

            # ---- Built-in commands ----
            if cmd_lower == "exit":
                print("\n[+] Terminating sandbox session...")
                save_report()
                log_event("INFO", "SYSTEM", "Sandbox session terminated", "LOW")
                print("[+] Goodbye.\n")
                break

            elif cmd_lower == "help":
                print(HELP_TEXT)

            elif cmd_lower == "logs":
                show_logs()

            elif cmd_lower == "stats":
                show_stats()

            elif cmd_lower == "report":
                save_report()

            elif cmd_lower == "clear":
                os.system("cls" if os.name == "nt" else "clear")

            # ---- Sandbox execution ----
            else:
                output = execute_command(user_input)
                print(output)

        except KeyboardInterrupt:
            print("\n\n[!] KeyboardInterrupt — Session terminated.")
            save_report()
            log_event("INFO", "SYSTEM", "Session interrupted by user", "LOW")
            break


# ============================================================
# ENTRY POINT
# ============================================================

if __name__ == "__main__":
    run_sandbox()
