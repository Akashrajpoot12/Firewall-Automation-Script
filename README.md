# Firewall Automation Script Project

## Overview

This project provides a complete **Firewall Automation System** for Linux environments. It allows administrators to automatically manage firewall rules, block/unblock IP addresses and ports, monitor suspicious activity, and maintain backups of firewall configurations. It also includes a simple web interface and REST API for easy interaction.

## Features

* **Block/Unblock IP addresses** using iptables.
* **Block specific ports** (TCP/UDP).
* **List all firewall rules**.
* **Backup and restore firewall rules**.
* **Automatic IP blocking** based on failed login attempts (auto-blocker).
* **Web-based UI and REST API** for managing firewall rules.
* **Logging and state tracking** for auditing.

## Project Structure

```
Firewall_Automation_Project/
├── firewall_manager.py   # Core firewall commands and helper functions
├── auto_blocker.py       # Background monitor to auto-block suspicious IPs
├── app.py                # Flask web UI and REST API
├── templates/
│   └── index.html        # Simple UI for firewall management
├── requirements.txt      # Python dependencies
└── README.md             # Project instructions and details
```

## Prerequisites

* Linux system with **iptables** installed.
* Python 3.8+ and pip.
* Root access (or proper sudo configuration) to manage firewall rules.

## Installation

1. Clone the repository:

```bash
git clone <repo_url>
cd Firewall_Automation_Project
```

2. Create and activate a virtual environment:

```bash
python3 -m venv venv
source venv/bin/activate
```

3. Install dependencies:

```bash
pip install -r requirements.txt
```

## Usage

### Running the Flask Web UI

```bash
sudo python3 app.py
```

* Access the web UI at: `http://localhost:5000`
* Use the UI to block/unblock IPs, list rules, or perform backups.

### Running the Auto-blocker

```bash
sudo python3 auto_blocker.py
```

* Monitors `/var/log/auth.log` for failed login attempts.
* Automatically blocks IPs that exceed the threshold.

### Command-line Firewall Manager

```bash
sudo python3 firewall_manager.py --block-ip 192.168.1.100
sudo python3 firewall_manager.py --unblock-ip 192.168.1.100
sudo python3 firewall_manager.py --list
sudo python3 firewall_manager.py --backup
sudo python3 firewall_manager.py --restore <backup_file>
```

## Safety & Notes

* **Root privileges are required** to modify firewall rules.
* Test carefully in a virtual machine to avoid locking yourself out.
* Web UI currently has **no authentication** — secure it before exposing to a network.
* Logs are stored in `firewall_manager.log` and `auto_blocker.log`.

## Enhancements (Optional)

* Add **token-based authentication** for the API.
* Create **systemd service files** for auto-starting the Flask app and auto-blocker.
* Improve UI using React or Bootstrap.
* Support for **nftables** instead of iptables for modern systems.

## License

MIT License.

---

*Developed for educational and security automation purposes.*
