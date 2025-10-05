
import subprocess
import shlex
import logging
import json
from datetime import datetime
from pathlib import Path

LOG = logging.getLogger("firewall_manager")
LOG.setLevel(logging.INFO)
handler = logging.FileHandler("firewall_manager.log")
handler.setFormatter(logging.Formatter("%(asctime)s - %(levelname)s - %(message)s"))
LOG.addHandler(handler)

BACKUP_DIR = Path("/var/backups/firewall_automation")
BACKUP_DIR.mkdir(parents=True, exist_ok=True)
STATE_FILE = Path("/var/lib/firewall_automation/state.json")
STATE_FILE.parent.mkdir(parents=True, exist_ok=True)


def run_cmd(cmd_args):
    """Run a command safely without shell=True by accepting list of args or a string.
    Returns (returncode, stdout, stderr)
    """
    if isinstance(cmd_args, str):
        cmd = shlex.split(cmd_args)
    else:
        cmd = cmd_args
    LOG.info("Running cmd: %s", " ".join(cmd))
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    out, err = proc.communicate()
    return proc.returncode, out.strip(), err.strip()


# ------------------- basic iptables operations -------------------

def block_ip(ip, comment=None):
    """Block an IP by adding a DROP rule in INPUT chain. Returns True on success."""
    # Use -m comment --comment "..." to tag rules (iptables built with comment support)
    cmd = ["iptables", "-A", "INPUT", "-s", ip, "-j", "DROP"]
    if comment:
        cmd += ["-m", "comment", "--comment", comment]
    rc, out, err = run_cmd(cmd)
    if rc == 0:
        LOG.info("Blocked IP: %s", ip)
        _record_state({"action": "block_ip", "ip": ip, "comment": comment, "ts": datetime.utcnow().isoformat()})
        return True
    else:
        LOG.error("Failed to block %s: %s", ip, err)
        return False


def unblock_ip(ip):
    """Remove DROP rules matching a source IP from INPUT chain. Returns number of deleted rules."""
    # List rules and delete rules which match criteria. We'll use iptables-save to find rule lines.
    rc, out, err = run_cmd(["iptables-save"])
    if rc != 0:
        LOG.error("iptables-save failed: %s", err)
        return 0
    removed = 0
    lines = out.splitlines()
    # Find lines with -s <ip> and -j DROP in INPUT chain (format: -A INPUT -s X -j DROP ...)
    for line in lines:
        if line.startswith("-A INPUT") and f"-s {ip}" in line and "-j DROP" in line:
            # Transform to deletion command: replace -A with -D
            del_line = line.replace("-A", "-D", 1)
            parts = shlex.split(del_line)
            rc2, _, err2 = run_cmd(["iptables"] + parts[1:])
            if rc2 == 0:
                removed += 1
                LOG.info("Removed rule: %s", del_line)
            else:
                LOG.error("Failed to remove rule: %s : %s", del_line, err2)
    if removed:
        _record_state({"action": "unblock_ip", "ip": ip, "count": removed, "ts": datetime.utcnow().isoformat()})
    return removed


def block_port(port, protocol="tcp", comment=None):
    """Block incoming connections to a port by DROP rule."""
    cmd = ["iptables", "-A", "INPUT", "-p", protocol, "--dport", str(port), "-j", "DROP"]
    if comment:
        cmd += ["-m", "comment", "--comment", comment]
    rc, out, err = run_cmd(cmd)
    if rc == 0:
        LOG.info("Blocked port %s/%s", port, protocol)
        _record_state({"action": "block_port", "port": port, "protocol": protocol, "ts": datetime.utcnow().isoformat()})
        return True
    else:
        LOG.error("Failed to block port %s: %s", port, err)
        return False


def list_rules():
    """Return iptables-save output (full ruleset)."""
    rc, out, err = run_cmd(["iptables-save"])
    if rc == 0:
        return out
    else:
        LOG.error("Failed to list rules: %s", err)
        return ""


# ------------------- backup / restore -------------------

def backup_rules(name=None):
    """Save iptables-save output to a timestamped file."""
    now = datetime.utcnow().strftime("%Y%m%dT%H%M%SZ")
    name = name or f"iptables_backup_{now}.rules"
    dest = BACKUP_DIR / name
    rc, out, err = run_cmd(["iptables-save"])
    if rc != 0:
        LOG.error("Failed to run iptables-save: %s", err)
        return None
    dest.write_text(out)
    LOG.info("Saved backup to %s", str(dest))
    _record_state({"action": "backup", "file": str(dest), "ts": datetime.utcnow().isoformat()})
    return str(dest)


def restore_rules(path):
    """Restore iptables rules from a file using iptables-restore."""
    p = Path(path)
    if not p.exists():
        LOG.error("Backup file not found: %s", path)
        return False
    rc, out, err = run_cmd(["iptables-restore", str(p)])
    if rc == 0:
        LOG.info("Restored rules from %s", path)
        _record_state({"action": "restore", "file": str(p), "ts": datetime.utcnow().isoformat()})
        return True
    else:
        LOG.error("Failed to restore %s: %s", path, err)
        return False


# ------------------- state bookkeeping -------------------

def _record_state(entry):
    """Append entry to JSON state file for auditing/history."""
    state = {"history": []}
    if STATE_FILE.exists():
        try:
            state = json.loads(STATE_FILE.read_text())
        except Exception:
            state = {"history": []}
    state.setdefault("history", []).append(entry)
    try:
        STATE_FILE.write_text(json.dumps(state, indent=2))
    except Exception as e:
        LOG.error("Failed to write state file: %s", e)


# ------------------- utility helpers -------------------

def is_root():
    import os
    return os.geteuid() == 0


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser()
    parser.add_argument("--list", action="store_true")
    parser.add_argument("--block-ip")
    parser.add_argument("--unblock-ip")
    parser.add_argument("--backup", action="store_true")
    parser.add_argument("--restore")
    args = parser.parse_args()
    if not is_root():
        print("This script should be run as root.")
        raise SystemExit(1)
    if args.list:
        print(list_rules())
    if args.block_ip:
        print(block_ip(args.block_ip))
    if args.unblock_ip:
        print(unblock_ip(args.unblock_ip))
    if args.backup:
        print(backup_rules())
    if args.restore:
        print(restore_rules(args.restore))
