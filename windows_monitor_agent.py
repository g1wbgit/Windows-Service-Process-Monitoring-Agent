r"""
Simple Windows Service & Process Monitoring Agent

Workflow:
start -> enumerate processes & services -> analyze process tree -> audit startup
services -> detect anomalous processes -> generate alerts -> export text report

Run from Administrator PowerShell for best results:
    python .\windows_monitor_agent.py

Install requirements:
    python -m pip install psutil wmi pywin32
"""

from __future__ import annotations

import platform
import socket
from datetime import datetime
from pathlib import Path

try:
    import psutil
except ImportError:
    raise SystemExit("Missing psutil. Install it with: python -m pip install psutil")


REPORT_FOLDER = "reports"

SUSPICIOUS_PROCESS_NAMES = {
    "powershell.exe",
    "cmd.exe",
    "wscript.exe",
    "cscript.exe",
    "mshta.exe",
    "rundll32.exe",
    "regsvr32.exe",
    "certutil.exe",
    "bitsadmin.exe",
    "wmic.exe",
    "schtasks.exe",
}

SUSPICIOUS_PATHS = [
    "\\appdata\\",
    "\\temp\\",
    "\\users\\public\\",
    "\\programdata\\",
    "\\windows\\tasks\\",
    "\\perflogs\\",
]

SUSPICIOUS_COMMANDS = [
    "-enc",
    "-encodedcommand",
    "downloadstring",
    "downloadfile",
    "invoke-expression",
    "iex ",
    "bypass",
    "hidden",
    "reg add",
    "sc create",
    "new-service",
    "schtasks /create",
    "certutil -urlcache",
    "bitsadmin",
    "mshta http",
]

RISKY_PARENT_CHILD = {
    "winword.exe": {"powershell.exe", "cmd.exe", "wscript.exe", "mshta.exe"},
    "excel.exe": {"powershell.exe", "cmd.exe", "wscript.exe", "mshta.exe"},
    "outlook.exe": {"powershell.exe", "cmd.exe", "wscript.exe", "mshta.exe"},
    "chrome.exe": {"powershell.exe", "cmd.exe", "mshta.exe"},
    "msedge.exe": {"powershell.exe", "cmd.exe", "mshta.exe"},
    "firefox.exe": {"powershell.exe", "cmd.exe", "mshta.exe"},
    "explorer.exe": {"regsvr32.exe", "mshta.exe", "certutil.exe", "bitsadmin.exe"},
}


def main() -> None:
    print("[START] Windows Service & Process Monitoring Agent")

    print("[1] Enumerating processes and services...")
    processes = enumerate_processes()
    services = enumerate_services()

    print("[2] Analyzing parent-child process behavior...")
    alerts = []
    alerts.extend(analyze_process_tree(processes))

    print("[3] Auditing startup services...")
    alerts.extend(audit_startup_services(services))

    print("[4] Detecting anomalous processes...")
    alerts.extend(detect_anomalous_processes(processes))

    print("[5] Exporting final text report...")
    report_path = export_text_report(processes, services, alerts)

    print("[DONE] Report saved to:")
    print(report_path)
    print(f"Alerts generated: {len(alerts)}")


def enumerate_processes() -> list[dict]:
    """Collect running processes with useful investigation fields."""
    processes = []

    for proc in psutil.process_iter(["pid", "ppid", "name", "exe", "cmdline", "username"]):
        try:
            info = proc.info
            processes.append(
                {
                    "pid": info.get("pid"),
                    "ppid": info.get("ppid"),
                    "name": info.get("name") or "",
                    "exe": info.get("exe") or "",
                    "cmdline": " ".join(info.get("cmdline") or []),
                    "username": info.get("username") or "",
                }
            )
        except (psutil.AccessDenied, psutil.NoSuchProcess, psutil.ZombieProcess):
            continue

    pid_to_name = {proc["pid"]: proc["name"] for proc in processes}
    for proc in processes:
        proc["parent_name"] = pid_to_name.get(proc["ppid"], "")

    return processes


def enumerate_services() -> list[dict]:
    """Collect Windows services using WMI first, then pywin32 as backup."""
    if platform.system().lower() != "windows":
        return []

    services = enumerate_services_with_wmi()
    if services:
        return services

    return enumerate_services_with_pywin32()


def enumerate_services_with_wmi() -> list[dict]:
    try:
        import wmi  # type: ignore
    except ImportError:
        return []

    services = []
    try:
        connection = wmi.WMI()
        for svc in connection.Win32_Service():
            path = str(getattr(svc, "PathName", "") or "")
            services.append(
                {
                    "name": str(getattr(svc, "Name", "") or ""),
                    "display_name": str(getattr(svc, "DisplayName", "") or ""),
                    "state": str(getattr(svc, "State", "") or ""),
                    "start_mode": str(getattr(svc, "StartMode", "") or ""),
                    "account": str(getattr(svc, "StartName", "") or ""),
                    "path": path,
                }
            )
    except Exception:
        return []

    return services


def enumerate_services_with_pywin32() -> list[dict]:
    try:
        import win32service  # type: ignore
    except ImportError:
        return []

    services = []
    manager = None

    try:
        manager = win32service.OpenSCManager(None, None, win32service.SC_MANAGER_ENUMERATE_SERVICE)
        raw_services = win32service.EnumServicesStatusEx(
            manager,
            win32service.SC_ENUM_PROCESS_INFO,
            win32service.SERVICE_WIN32,
            win32service.SERVICE_STATE_ALL,
        )

        for raw in raw_services:
            name = raw.get("ServiceName", "")
            display_name = raw.get("DisplayName", "")
            handle = None

            try:
                handle = win32service.OpenService(manager, name, win32service.SERVICE_QUERY_CONFIG)
                config = win32service.QueryServiceConfig(handle)

                services.append(
                    {
                        "name": name,
                        "display_name": display_name,
                        "state": str(raw.get("CurrentState", "")),
                        "start_mode": service_start_type(config[1]),
                        "account": config[7],
                        "path": config[3],
                    }
                )
            except Exception:
                continue
            finally:
                if handle:
                    win32service.CloseServiceHandle(handle)
    except Exception:
        return []
    finally:
        if manager:
            win32service.CloseServiceHandle(manager)

    return services


def analyze_process_tree(processes: list[dict]) -> list[dict]:
    alerts = []

    for proc in processes:
        parent = lower(proc["parent_name"])
        child = lower(proc["name"])

        if parent in RISKY_PARENT_CHILD and child in RISKY_PARENT_CHILD[parent]:
            alerts.append(
                create_alert(
                    "CRITICAL",
                    "Process Tree",
                    f"Suspicious parent-child chain: {parent} -> {child}",
                    proc,
                )
            )

    return alerts


def audit_startup_services(services: list[dict]) -> list[dict]:
    alerts = []

    for svc in services:
        start_mode = lower(svc["start_mode"])
        path = lower(svc["path"])

        service_auto_starts = start_mode in {"auto", "automatic"}
        service_in_suspicious_path = contains_any(path, SUSPICIOUS_PATHS)

        if service_auto_starts and service_in_suspicious_path:
            alerts.append(
                create_alert(
                    "HIGH",
                    "Startup Service",
                    f"Auto-start service runs from suspicious path: {svc['name']}",
                    svc,
                )
            )

    return alerts


def detect_anomalous_processes(processes: list[dict]) -> list[dict]:
    alerts = []

    for proc in processes:
        name = lower(proc["name"])
        exe = lower(proc["exe"])
        cmdline = lower(proc["cmdline"])

        if name in SUSPICIOUS_PROCESS_NAMES:
            alerts.append(
                create_alert(
                    "MEDIUM",
                    "Process",
                    f"Suspicious process name observed: {proc['name']}",
                    proc,
                )
            )

        if contains_any(exe, SUSPICIOUS_PATHS):
            alerts.append(
                create_alert(
                    "HIGH",
                    "Process",
                    f"Process is running from suspicious path: {proc['name']}",
                    proc,
                )
            )

        if contains_any(cmdline, SUSPICIOUS_COMMANDS):
            alerts.append(
                create_alert(
                    "HIGH",
                    "Command Line",
                    f"Suspicious command line detected: {proc['name']}",
                    proc,
                )
            )

    return alerts


def export_text_report(processes: list[dict], services: list[dict], alerts: list[dict]) -> str:
    Path(REPORT_FOLDER).mkdir(exist_ok=True)

    host = socket.gethostname()
    timestamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    report_path = Path(REPORT_FOLDER) / f"detection-report-{host}-{timestamp}.txt"

    report_lines = [
        "WINDOWS SERVICE & PROCESS MONITORING REPORT",
        "=" * 55,
        f"Host: {host}",
        f"Generated: {datetime.now()}",
        "",
        "WORKFLOW",
        "-" * 55,
        "Start -> Enumerate Processes & Services -> Analyze Process Tree",
        "-> Audit Startup Services -> Detect Anomalies -> Generate Alerts",
        "-> Export Final Detection Report",
        "",
        "SUMMARY",
        "-" * 55,
        f"Processes scanned: {len(processes)}",
        f"Services scanned : {len(services)}",
        f"Alerts generated : {len(alerts)}",
        "",
        "ALERTS",
        "-" * 55,
    ]

    if alerts:
        for number, alert in enumerate(alerts, start=1):
            report_lines.extend(format_alert(number, alert))
    else:
        report_lines.append("No suspicious activity was detected.")
        report_lines.append("")

    report_lines.extend(format_processes(processes))
    report_lines.extend(format_services(services))

    report_path.write_text("\n".join(report_lines), encoding="utf-8")
    return str(report_path)


def format_alert(number: int, alert: dict) -> list[str]:
    item = alert["evidence"]
    lines = [
        f"Alert #{number}",
        f"Severity : {alert['severity']}",
        f"Category : {alert['category']}",
        f"Finding  : {alert['message']}",
        "Evidence:",
    ]

    for key, value in item.items():
        lines.append(f"  {key}: {value}")

    lines.append("")
    return lines


def format_processes(processes: list[dict]) -> list[str]:
    lines = ["PROCESS INVENTORY", "-" * 55]

    for proc in sorted(processes, key=lambda p: lower(p["name"])):
        lines.append(
            f"PID {proc['pid']} | PPID {proc['ppid']} | "
            f"Name: {proc['name']} | Parent: {proc['parent_name'] or 'N/A'}"
        )
        lines.append(f"  User: {proc['username'] or 'N/A'}")
        lines.append(f"  Path: {proc['exe'] or 'N/A'}")
        if proc["cmdline"]:
            lines.append(f"  Command: {proc['cmdline']}")
        lines.append("")

    return lines


def format_services(services: list[dict]) -> list[str]:
    lines = ["SERVICE INVENTORY", "-" * 55]

    for svc in sorted(services, key=lambda s: lower(s["name"])):
        lines.append(f"Name : {svc['name']}")
        lines.append(f"Display Name: {svc['display_name']}")
        lines.append(f"State: {svc['state']} | Start Mode: {svc['start_mode']}")
        lines.append(f"Account: {svc['account']}")
        lines.append(f"Path: {svc['path'] or 'N/A'}")
        lines.append("")

    return lines


def create_alert(severity: str, category: str, message: str, evidence: dict) -> dict:
    return {
        "severity": severity,
        "category": category,
        "message": message,
        "evidence": evidence,
    }


def contains_any(text: str, markers: list[str]) -> bool:
    return any(marker in text for marker in markers)


def lower(value: object) -> str:
    return str(value or "").lower()


def service_start_type(value: int) -> str:
    names = {
        0: "Boot",
        1: "System",
        2: "Auto",
        3: "Manual",
        4: "Disabled",
    }
    return names.get(value, str(value))


if __name__ == "__main__":
    main()
