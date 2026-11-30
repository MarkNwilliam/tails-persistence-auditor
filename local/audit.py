import json
import os
import re
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse

PORT = 8792
SERVICE = "tails-persistence-auditor"
ROOT = os.environ.get("TAILS_ROOT", "").rstrip("/")
CONFIG_PATH = "/live/persistence/TailsData_unlocked/persistence.conf"
PERSISTENT_PATH = "/home/amnesia/Persistent"
CMDLINE_PATH = "/proc/cmdline"
RELEASE_PATH = "/etc/tails_release"
SENSITIVE_TYPES = {"ssh", "gpg", "dotfiles", "browser", "network"}


def resolve(path):
    return ROOT + path


def classify(source):
    name = source.lower()
    if "dotfile" in name:
        return "dotfiles"
    if any(token in name for token in ("browser", "firefox", "chrome")):
        return "browser"
    if "ssh" in name:
        return "ssh"
    if "gpg" in name or "gnupg" in name:
        return "gpg"
    if "backup" in name:
        return "backups"
    if "apt" in name:
        return "apt"
    if "network" in name or name == "nm":
        return "network"
    if "persistent" in name:
        return "persistent"
    if "tor" in name:
        return "tor"
    return "other"


def entry_warning(kind):
    if kind in ("ssh", "gpg"):
        return "Keys or credentials in this source survive reboots."
    if kind in ("dotfiles", "browser"):
        return "User settings or browsing data may survive reboots."
    if kind == "network":
        return "Network configuration may survive reboots."
    if kind == "tor":
        return "Tor configuration may survive reboots."
    if kind == "apt":
        return "Installed packages may survive reboots."
    if kind == "backups":
        return "Backup data may survive reboots."
    if kind == "persistent":
        return "Files in this source survive reboots."
    return "Configured data may survive reboots."


def parse_config(text):
    grouped = {}
    order = []
    for raw in (text or "").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split(None, 1)
        if len(parts) != 2:
            continue
        source, path = parts[0], parts[1].strip()
        if not source or not path:
            continue
        if source not in grouped:
            grouped[source] = []
            order.append(source)
        if path not in grouped[source]:
            grouped[source].append(path)
    return [(source, grouped[source]) for source in order]


def audit():
    config = Path(resolve(CONFIG_PATH))
    persistent = Path(resolve(PERSISTENT_PATH))
    cmdline_file = Path(resolve(CMDLINE_PATH))
    release = Path(resolve(RELEASE_PATH))
    try:
        cmdline = cmdline_file.read_text(encoding="utf-8", errors="replace").strip()
    except OSError:
        cmdline = ""
    boot_has_toram = bool(re.search(r"(?:^|\s)toram(?:\s|$)", cmdline))
    try:
        config_text = config.read_text(encoding="utf-8", errors="replace") if config.exists() else ""
    except OSError:
        config_text = ""
    entries = []
    for source, paths in parse_config(config_text):
        kind = classify(source)
        entries.append({
            "source": source,
            "paths": paths,
            "type": kind,
            "warning": entry_warning(kind),
        })
    persistent_present = persistent.exists()
    persistence_enabled = config.exists() and persistent_present and bool(entries)
    likely_survive = []
    if persistence_enabled:
        for entry in entries:
            for path in entry["paths"]:
                likely_survive.append("%s: %s" % (entry["source"], path))
    warnings = []
    on_tails = release.exists() or "/live/" in cmdline or config.exists()
    if not on_tails:
        warnings.append("Not running on Tails. This is a safe generic result; run the helper on the machine you want to audit.")
    if persistence_enabled:
        warnings.append("Persistence is enabled: configured files and settings survive reboots.")
    if not boot_has_toram:
        warnings.append("toram was not found in /proc/cmdline; full amnesia is not guaranteed.")
    for entry in entries:
        if entry["type"] in SENSITIVE_TYPES:
            warnings.append("%s (%s) may expose sensitive data across sessions: %s" % (entry["source"], entry["type"], ", ".join(entry["paths"])))
    if on_tails and not persistent_present:
        warnings.append("Persistent directory not found at %s" % persistent)
    result = {
        "ok": on_tails,
        "persistenceEnabled": persistence_enabled,
        "configPath": str(config),
        "bootHasToram": boot_has_toram,
        "entries": entries,
        "likelySurvive": likely_survive,
        "warnings": warnings,
        "amnesic": not persistence_enabled,
    }
    if not on_tails:
        result["error"] = "Not running on Tails. Start this helper on a Tails system to inspect its persistence configuration. Use: python3 local/audit.py"
    return result


class Handler(BaseHTTPRequestHandler):
    server_version = "TailsPersistenceAuditor/1.0"

    def send_json(self, status, payload):
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        self.end_headers()
        self.wfile.write(body)

    def do_OPTIONS(self):
        self.send_response(204)
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_GET(self):
        path = urlparse(self.path).path
        if path == "/health":
            self.send_json(200, {
                "ok": True,
                "service": SERVICE,
                "port": PORT,
                "python": sys.version.split()[0],
            })
        elif path == "/audit":
            self.send_json(200, audit())
        else:
            self.send_json(404, {"ok": False, "error": "Unknown endpoint: %s" % path})

    def do_POST(self):
        self.send_json(405, {"ok": False, "error": "This helper only supports GET and OPTIONS"})


if __name__ == "__main__":
    server = ThreadingHTTPServer(("127.0.0.1", PORT), Handler)
    print("%s helper listening on http://127.0.0.1:%d" % (SERVICE, PORT))
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
