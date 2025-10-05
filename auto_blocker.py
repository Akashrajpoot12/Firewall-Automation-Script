import time
import re
from collections import defaultdict, deque
from datetime import datetime, timedelta
from firewall_manager import block_ip, is_root
import logging

LOG = logging.getLogger("auto_blocker")
LOG.setLevel(logging.INFO)
LOG.addHandler(logging.FileHandler("auto_blocker.log"))

AUTH_LOG = "/var/log/auth.log"  # Debian/Ubuntu; change to /var/log/secure on RHEL
THRESHOLD = 5  # attempts
WINDOW_MINUTES = 10
POLL_INTERVAL = 5

FAILED_REGEX = re.compile(r"(?:Failed|failed).*(?:password|authentication).*from ([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)")


def tail_f(path):
    with open(path, "r") as f:
        # go to end
        f.seek(0, 2)
        while True:
            line = f.readline()
            if not line:
                time.sleep(0.5)
                continue
            yield line


def monitor_and_block():
    if not is_root():
        LOG.error("auto_blocker must be run as root")
        return
    attempts = defaultdict(deque)  # ip -> deque of timestamps
    for line in tail_f(AUTH_LOG):
        m = FAILED_REGEX.search(line)
        if m:
            ip = m.group(1)
            now = datetime.utcnow()
            dq = attempts[ip]
            dq.append(now)
            # remove old timestamps outside window
            cutoff = now - timedelta(minutes=WINDOW_MINUTES)
            while dq and dq[0] < cutoff:
                dq.popleft()
            if len(dq) >= THRESHOLD:
                LOG.info("Threshold reached for %s: %d attempts. Blocking.", ip, len(dq))
                ok = block_ip(ip, comment="auto_blocker")
                if ok:
                    dq.clear()  # reset after block


if __name__ == '__main__':
    try:
        monitor_and_block()
    except KeyboardInterrupt:
        print("Stopping auto-blocker")
