# ghostpine 
import os
import sys
import json
import time
import socket
import argparse
import platform
import hashlib
import logging
from datetime import datetime, timezone
from pathlib import Path
from collections import defaultdict

try:
    import psutil
except ImportError:
    print("Missing dependency: psutil")
    print("Install using: pip install psutil")
    sys.exit(1)


APP_NAME = "GHOSTPINE"
VERSION = "1.0.0"

BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = BASE_DIR / "ghostpine_data"
LOG_DIR = DATA_DIR / "logs"
INCIDENT_DIR = DATA_DIR / "incidents"

for directory in (DATA_DIR, LOG_DIR, INCIDENT_DIR):
    directory.mkdir(parents=True, exist_ok=True)

EVENT_LOG = LOG_DIR / "events.jsonl"

logging.basicConfig(
    level=logging.ERROR,
    format="%(asctime)s %(levelname)s %(message)s"
)

# ============================================================
# TERMINAL UI
# ============================================================

class UI:
    GREEN = "\033[92m"
    RED = "\033[91m"
    YELLOW = "\033[93m"
    CYAN = "\033[96m"
    WHITE = "\033[97m"
    GRAY = "\033[90m"
    RESET = "\033[0m"
    BOLD = "\033[1m"

    @staticmethod
    def clear():
        os.system("cls" if os.name == "nt" else "clear")

    @staticmethod
    def banner():
        print(f"""
{UI.CYAN}{UI.BOLD}
   ____ _   _  ___  ____ _____ ____ ___ _   _ _____
  / ___| | | |/ _ \\/ ___|_   _|  _ \\_ _| \\ | | ____|
 | |  _| |_| | | | \\___ \\ | | | |_) | ||  \\| |  _|
 | |_| |  _  | |_| |___) || | |  __/| || |\\  | |___
  \\____|_| |_|\\___/|____/ |_| |_|  |___|_| \\_|_____|

        AUTONOMOUS DEFENSIVE SECURITY AGENT
{UI.RESET}
        Version : {VERSION}
        Platform: {platform.system()}
        Host    : {socket.gethostname()}
""")

    @staticmethod
    def status(label, value, color=WHITE):
        print(f"  {color}[{label}]{UI.RESET} {value}")

    @staticmethod
    def line():
        print(UI.GRAY + "─" * 72 + UI.RESET)

    @staticmethod
    def severity(score):
        if score >= 80:
            return "CRITICAL", UI.RED
        if score >= 60:
            return "HIGH", UI.RED
        if score >= 40:
            return "MEDIUM", UI.YELLOW
        if score >= 20:
            return "LOW", UI.CYAN
        return "INFO", UI.GREEN


# ============================================================
# EVENT STORE
# ============================================================

class EventStore:
    def __init__(self):
        self.event_log = EVENT_LOG

    def write(self, event):
        event["timestamp"] = datetime.now(timezone.utc).isoformat()

        with self.event_log.open("a", encoding="utf-8") as f:
            f.write(json.dumps(event, default=str) + "\n")

    def recent(self, limit=100):
        if not self.event_log.exists():
            return []

        lines = self.event_log.read_text(
            encoding="utf-8",
            errors="replace"
            ).splitlines()

        result = []

        for line in lines[-limit:]:
            try:
                result.append(json.loads(line))
            except json.JSONDecodeError:
                continue

        return result


# ============================================================
# PROCESS MONITOR
# ============================================================

class ProcessMonitor:
    def __init__(self):
        self.previous_cpu = {}
        self.first_seen = {}
        self.process_cache = {}

    def snapshot(self):
        current = {}
        now = time.time()

        for proc in psutil.process_iter(
            ["pid", "name", "username", "exe", "cmdline", "create_time"]
        ):
            try:
                info = proc.info
                pid = info.get("pid")

                if not pid:
                    continue

                cpu = proc.cpu_percent(interval=None)
                memory = proc.memory_percent()
                status = proc.status()

                try:
                    connections = proc.net_connections(kind="inet")
                except (psutil.AccessDenied, OSError):
                    connections = []

                connection_data = []

                for conn in connections[:30]:
                    local = conn.laddr if conn.laddr else None
                    remote = conn.raddr if conn.raddr else None

                    connection_data.append({
                        "local": str(local) if local else None,
                        "remote": str(remote) if remote else None,
                        "status": conn.status
                    })

                exe_path = info.get("exe") or ""

                current[pid] = {
                    "pid": pid,
                    "name": info.get("name") or "unknown",
                    "username": info.get("username"),
                    "exe": exe_path,
                    "cmdline": info.get("cmdline") or [],
                    "cpu_percent": round(cpu, 2),
                    "memory_percent": round(memory, 2),
                    "status": status,
                    "create_time": info.get("create_time"),
                    "connections": connection_data,
                    "connection_count": len(connection_data),
                    "observed_at": now
                }

                self.first_seen.setdefault(pid, now)

            except (psutil.NoSuchProcess,
                    psutil.AccessDenied,
                    psutil.ZombieProcess,
                    OSError):
                continue

        # Clean up terminated processes from tracking
        for pid in list(self.first_seen.keys()):
            if pid not in current:
                self.first_seen.pop(pid, None)
                self.previous_cpu.pop(pid, None)

        self.process_cache = current
        return current


# ============================================================
# ANOMALY ENGINE
# ============================================================

class AnomalyEngine:
    def __init__(self):
        self.cpu_threshold = 85.0
        self.memory_threshold = 30.0
        self.connection_threshold = 40
        self.seen_alerts = set()

    @staticmethod
    def hash_event(pid, event_type):
        value = f"{pid}:{event_type}"
        return hashlib.sha256(value.encode()).hexdigest()[:16]

    def analyze_process(self, p):
        alerts = []
        pid = p["pid"]

        # Sustained high CPU
        if p["cpu_percent"] >= self.cpu_threshold:
            key = self.hash_event(pid, "high_cpu")

            if key not in self.seen_alerts:
                alerts.append({
                    "type": "HIGH_CPU_USAGE",
                    "pid": pid,
                    "process": p["name"],
                    "value": p["cpu_percent"],
                    "threshold": self.cpu_threshold,
                    "score": 45,
                    "description": "Process CPU consumption exceeds configured threshold."
                })

                self.seen_alerts.add(key)

        # High memory use
        if p["memory_percent"] >= self.memory_threshold:
            key = self.hash_event(pid, "high_memory")

            if key not in self.seen_alerts:
                alerts.append({
                    "type": "HIGH_MEMORY_USAGE",
                    "pid": pid,
                    "process": p["name"],
                    "value": p["memory_percent"],
                    "threshold": self.memory_threshold,
                    "score": 30,
                    "description": "Process memory usage exceeds configured threshold."
                })

                self.seen_alerts.add(key)

        # Unexpected number of connections
        if p["connection_count"] >= self.connection_threshold:
            key = self.hash_event(pid, "many_connections")

            if key not in self.seen_alerts:
                alerts.append({
                    "type": "HIGH_CONNECTION_COUNT",
                    "pid": pid,
                    "process": p["name"],
                    "value": p["connection_count"],
                    "threshold": self.connection_threshold,
                    "score": 35,
                    "description": "Process has an unusually high connection count."
                })

                self.seen_alerts.add(key)

        # Missing executable path
        if not p["exe"]:
            key = self.hash_event(pid, "no_exe_path")

            if key not in self.seen_alerts:
                alerts.append({
                    "type": "UNKNOWN_EXECUTABLE_PATH",
                    "pid": pid,
                    "process": p["name"],
                    "value": "unavailable",
                    "score": 20,
                    "description": "Executable path could not be obtained."
                })

                self.seen_alerts.add(key)

        return alerts


# ============================================================
# INCIDENT ENGINE
# ============================================================

class IncidentEngine:
    def __init__(self, store):
        self.store = store
        self.incident_counter = 0

    def create_incident(self, alert, process_data):
        self.incident_counter += 1

        score = min(alert["score"], 100)
        severity, _ = UI.severity(score)

        incident_id = (
            datetime.now().strftime("%Y%m%d")
            + "-"
            + str(int(time.time()))
            + "-"
            + str(self.incident_counter)
        )

        incident = {
            "incident_id": incident_id,
            "severity": severity,
            "risk_score": score,
            "alert": alert,
            "process_snapshot": process_data,
            "host": socket.gethostname(),
            "platform": platform.platform(),
            "created_at": datetime.now(timezone.utc).isoformat()
        }

        incident_path = INCIDENT_DIR / f"{incident_id}.json"

        with incident_path.open("w", encoding="utf-8") as f:
            json.dump(incident, f, indent=4, default=str)

        self.store.write({
            "event": "INCIDENT_CREATED",
            "incident_id": incident_id,
            "severity": severity,
            "risk_score": score,
            "alert_type": alert["type"],
            "process": alert.get("process"),
            "pid": alert.get("pid"),
            "evidence_file": str(incident_path)
        })

        return incident


# ============================================================
# SYSTEM INTELLIGENCE
# ============================================================

class SystemIntel:
    @staticmethod
    def collect():
        return {
            "host": socket.gethostname(),
            "platform": platform.platform(),
            "python": sys.version,
            "cpu_count": psutil.cpu_count(),
            "cpu_percent": psutil.cpu_percent(interval=0.5),
            "memory": {
                "total": psutil.virtual_memory().total,
                "available": psutil.virtual_memory().available,
                "percent": psutil.virtual_memory().percent
            },
            "boot_time": psutil.boot_time(),
            "timestamp": datetime.now(timezone.utc).isoformat()
        }


# ============================================================
# AUTONOMOUS AGENT
# ============================================================

class GhostPine:
    def __init__(self, interval=10):
        self.interval = interval
        self.store = EventStore()
        self.monitor = ProcessMonitor()
        self.analyzer = AnomalyEngine()
        self.incidents = IncidentEngine(self.store)
        self.running = True
        self.cycle = 0

    def startup(self):
        UI.clear()
        UI.banner()

        self.store.write({
            "event": "AGENT_STARTUP",
            "version": VERSION,
            "host": socket.gethostname(),
            "interval": self.interval
        })

        UI.status("AGENT", "INITIALIZED", UI.GREEN)
        UI.status("MODE", "LOCAL DEFENSIVE MONITORING", UI.CYAN)
        UI.status("INTERVAL", f"{self.interval} seconds")
        UI.status("DATA", str(DATA_DIR))
        UI.line()

    def inspect(self):
        self.cycle += 1

        system = SystemIntel.collect()
        processes = self.monitor.snapshot()

        self.store.write({
            "event": "MONITOR_CYCLE",
            "cycle": self.cycle,
            "system": system,
            "process_count": len(processes)
        })

        alerts_this_cycle = 0

        for pid, process_data in processes.items():
            alerts = self.analyzer.analyze_process(process_data)

            for alert in alerts:
                incident = self.incidents.create_incident(
                    alert,
                    process_data
                )

                alerts_this_cycle += 1
                severity, color = UI.severity(
                    incident["risk_score"]
                )

                print(
                    f"\n{color}[ALERT]{UI.RESET} "
                    f"{alert['type']} | PID={pid} | "
                    f"{process_data['name']} | "
                    f"Risk={incident['risk_score']}"
                )

        return {
            "system": system,
            "processes": processes,
            "alerts": alerts_this_cycle
        }

    def dashboard(self, results):
        system = results["system"]
        processes = results["processes"]

        UI.clear()
        UI.banner()

        UI.status("AGENT", "RUNNING", UI.GREEN)
        UI.status("CYCLE", self.cycle)
        UI.status("CPU", f"{system['cpu_percent']}%")
        UI.status("RAM", f"{system['memory']['percent']}%")
        UI.status("PROCESSES", len(processes))
        UI.status("ALERTS THIS CYCLE", results["alerts"])
        UI.status("INTERVAL", f"{self.interval}s")

        UI.line()
        print(f"{UI.BOLD}TOP PROCESSES{UI.RESET}")
        print(f"{'PID':<8} {'CPU':<10} {'RAM':<10} {'NAME':<28}")

        top = sorted(
            processes.values(),
            key=lambda p: p["cpu_percent"],
            reverse=True
        )[:12]

        for p in top:
            print(
                f"{p['pid']:<8} "
                f"{p['cpu_percent']:<10.1f} "
                f"{p['memory_percent']:<10.1f} "
                f"{p['name'][:28]}"
            )

        UI.line()
        print(f"{UI.BOLD}RECENT EVENTS{UI.RESET}")

        for event in self.store.recent(8)[::-1]:
            timestamp = event.get("timestamp", "")
            event_type = event.get("event", "EVENT")
            incident = event.get("incident_id", "")
            alert_type = event.get("alert_type", "")

            print(
                f"{UI.GRAY}{timestamp[-15:]}{UI.RESET} "
                f"{event_type} {alert_type} {incident}"
            )

        UI.line()
        print("Press CTRL+C to stop monitoring.")

    def export_report(self):
        report = {
            "agent": APP_NAME,
            "version": VERSION,
            "host": socket.gethostname(),
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "system": SystemIntel.collect(),
            "recent_events": self.store.recent(500)
        }

        path = DATA_DIR / (
            "report_"
            + datetime.now().strftime("%Y%m%d_%H%M%S")
            + ".json"
        )

        with path.open("w", encoding="utf-8") as f:
            json.dump(report, f, indent=4, default=str)

        print(f"\nReport exported: {path}")

    def run(self, once=False):
        self.startup()

        try:
            while self.running:
                results = self.inspect()
                self.dashboard(results)

                if once:
                    break

                time.sleep(self.interval)

        except KeyboardInterrupt:
            print("\nStopping GhostPine...")

        finally:
            self.store.write({
                "event": "AGENT_SHUTDOWN",
                "cycle": self.cycle
            })

            self.export_report()

            print("GhostPine stopped.")


# ============================================================
# CLI
# ============================================================

def main():
    parser = argparse.ArgumentParser(
        description="GhostPine Autonomous Defensive Monitor"
    )

    parser.add_argument(
        "--interval",
        type=int,
        default=10,
        help="Monitoring interval in seconds"
    )

    parser.add_argument(
        "--once",
        action="store_true",
        help="Run one monitoring cycle and exit"
    )

    args = parser.parse_args()

    if args.interval < 2:
        parser.error("Interval must be at least 2 seconds.")

    agent = GhostPine(interval=args.interval)
    agent.run(once=args.once)


if __name__ == "__main__":
    main()
