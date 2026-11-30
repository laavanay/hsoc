"""
Native Windows Host Telemetry Collector for H-SOC.

Collects real-time security telemetry:
  1. Process Monitoring:
     - Running processes inventory with CPU and memory usage
     - Real-time new process creation detection (Event ID 4688 / psutil delta)
     - Process termination detection (Event ID 4689 / psutil delta)
     - Suspicious process execution pattern detection (whoami, vssadmin, mimikatz, encoded PowerShell, net user, certutil)
  2. Host Resource Telemetry:
     - CPU utilization %, virtual memory utilization %, system uptime
  3. Network Socket & Listening Port Monitoring:
     - Active TCP connections (Local IP/Port, Remote IP/Port, state, owning PID and name)
     - Listening ports (Local Address/Port, protocol, owning process)
  4. User Sessions & Logins:
     - Logged-in users, terminal, login time, logon events (4624/4625)
  5. Windows Security Event Logs:
     - Event ID 4624 (Successful logon)
     - Event ID 4625 (Failed logon / brute force)
     - Event ID 4720 (User account created)
     - Event ID 4728 / 4732 (Security group member added)
     - Event ID 7045 (New Windows service installed / persistence)
     - Event ID 4688 (Process creation)
  6. File and System Changes:
     - Detects executable/script creation in %TEMP% or user directories

Features:
  - Continuously running background thread/task with configurable polling interval
  - Bounded local buffer with buffer_events() and flush_buffer()
  - Automatic credential and token redaction
  - Deduplication via raw hash tracking
  - UTC ISO 8601 timestamping on every event
  - Thread-safe EventBus publishing and database persistence
"""

from __future__ import annotations

import collections
import datetime
from datetime import timezone
import glob
import hashlib
import json
import logging
import os
import platform
import re
import socket
import subprocess
import tempfile
import threading
import time
from typing import Any, Callable
import uuid

try:
    import psutil
    _HAS_PSUTIL = True
except ImportError:
    _HAS_PSUTIL = False

from hsoc.config import get_settings
from hsoc.db import EventORM, SessionLocal
from hsoc.ingest.enrich import enrich
from hsoc.ingest.mapper import map_to_event
from hsoc.ingest.parsers.win_security import parse as parse_win_security
from hsoc.schema import Event, SourceType
from hsoc.streaming.bus import StreamMessage, get_event_bus

logger = logging.getLogger(__name__)

# Sensitive argument patterns to redact
_REDACT_PATTERNS = [
    re.compile(r"(password|pwd|passwd|secret|token|apikey|api_key)\s*[:=]\s*\S+", re.IGNORECASE),
    re.compile(r"Bearer\s+[A-Za-z0-9\-_\.=]+", re.IGNORECASE),
]

# Signatures for suspicious process activity
_SUSPICIOUS_CMD_PATTERNS = [
    (re.compile(r"vssadmin(\.exe)?\s+delete\s+shadows", re.IGNORECASE), "T1490", "Inhibit System Recovery: Volume shadow copy deletion"),
    (re.compile(r"whoami(\.exe)?\s*(/all)?", re.IGNORECASE), "T1033", "System Owner/User Discovery: whoami execution"),
    (re.compile(r"net(\.exe)?\s+user(\s+\S+\s+/add|\s+/domain)?", re.IGNORECASE), "T1136.001", "Create Account: Local or domain account creation"),
    (re.compile(r"mimikatz|sekurlsa|kerberos::", re.IGNORECASE), "T1003", "OS Credential Dumping: Mimikatz artifact"),
    (re.compile(r"powershell(\.exe)?\s+.*-(enc|encodedcommand)\s+[A-Za-z0-9+/=]{10,}", re.IGNORECASE), "T1059.001", "Command and Scripting Interpreter: Encoded PowerShell"),
    (re.compile(r"certutil(\.exe)?\s+.*-urlcache", re.IGNORECASE), "T1105", "Ingress Tool Transfer: certutil download"),
    (re.compile(r"nltest(\.exe)?\s+/dclist", re.IGNORECASE), "T1482", "Domain Trust Discovery: nltest execution"),
    (re.compile(r"(rundll32|regsvr32)(\.exe)?\s+.*(http|ftp|script:)", re.IGNORECASE), "T1218", "System Binary Proxy Execution: Remote execution"),
    (re.compile(r"schtasks(\.exe)?\s+/create", re.IGNORECASE), "T1053.005", "Scheduled Task/Job: Scheduled Task Creation"),
]


def sanitize_windows_text(text: str) -> str:
    """Redact sensitive credentials, passwords, or tokens from raw log text."""
    if not text:
        return ""
    result = text
    for pat in _REDACT_PATTERNS:
        result = pat.sub("[REDACTED_CREDENTIAL]", result)
    return result


class WindowsTelemetryCollector:
    """
    Lightweight, modular collector for Windows host telemetry.
    Supports on-demand snapshots, queue buffering, and continuous background execution.
    """

    def __init__(
        self,
        polling_interval: float = 3.0,
        max_buffer_size: int = 5000,
        event_channels: list[str] | None = None,
    ) -> None:
        self.polling_interval = float(polling_interval)
        self.max_buffer_size = max_buffer_size
        self.event_channels = event_channels or ["Security", "System", "Application"]
        self.hostname = platform.node() or socket.gethostname() or "windows-host"

        # Bounded local buffer
        self._buffer: collections.deque[dict[str, Any]] = collections.deque(maxlen=max_buffer_size)
        self._seen_hashes: set[str] = set()

        # State tracking
        self.last_event_time: datetime.datetime | None = None
        self.last_poll_time: datetime.datetime | None = None
        self.last_event_summary: str = "Collector initialized"
        self.total_collected: int = 0
        self.total_forwarded: int = 0
        self.total_processes_monitored: int = 0
        self.total_active_connections: int = 0
        self.total_listening_ports: int = 0
        self.current_cpu_percent: float = 0.0
        self.current_memory_percent: float = 0.0
        self.last_error: str | None = None
        self.is_running = False

        # Process tracking cache: pid -> {name, create_time, cmdline}
        self._known_processes: dict[int, dict[str, Any]] = {}

        # Logged in users cache
        self._known_users: set[str] = set()

        # Temp directory files watermark
        self._known_temp_files: set[str] = set()

        # Background thread control
        self._thread: threading.Thread | None = None
        self._stop_event = threading.Event()
        self._lock = threading.Lock()

    def is_windows(self) -> bool:
        """Verify host operating system is Windows."""
        return platform.system().lower() == "windows"

    # ── Buffer Management ──────────────────────────────────────────────────────

    def buffer_events(self, items: list[dict[str, Any]]) -> None:
        """Buffer events into bounded internal queue."""
        with self._lock:
            for item in items:
                self._buffer.append(item)

    def flush_buffer(self) -> list[dict[str, Any]]:
        """Drain and return all queued items in buffer."""
        with self._lock:
            items = list(self._buffer)
            self._buffer.clear()
            return items

    def get_status(self) -> dict[str, Any]:
        """Return collector operational health and telemetry metrics."""
        status_str = "LIVE" if self.is_running else ("STOPPED" if self.total_collected > 0 else "STANDBY")
        return {
            "os": platform.system(),
            "hostname": self.hostname,
            "is_windows": self.is_windows(),
            "is_running": self.is_running,
            "polling_interval_seconds": self.polling_interval,
            "polling_interval_sec": self.polling_interval,
            "collector_enabled": self.is_running,
            "buffer_depth": len(self._buffer),
            "max_buffer_size": self.max_buffer_size,
            "total_collected": self.total_collected,
            "events_collected": self.total_collected,
            "total_forwarded": self.total_forwarded,
            "processes_monitored": self.total_processes_monitored,
            "tracked_processes_count": self.total_processes_monitored,
            "active_connections": self.total_active_connections,
            "listening_ports_count": self.total_listening_ports,
            "cpu_percent": self.current_cpu_percent,
            "memory_percent": self.current_memory_percent,
            "last_poll_time": self.last_poll_time.isoformat() if self.last_poll_time else None,
            "last_collection_time": self.last_poll_time.isoformat() if self.last_poll_time else None,
            "last_event_time": self.last_event_time.isoformat() if self.last_event_time else None,
            "last_event_summary": self.last_event_summary,
            "last_error": self.last_error,
            "channels_monitored": self.event_channels,
            "status": status_str,
        }

    # ── Continuous Loop Controls ───────────────────────────────────────────────

    def start(self) -> None:
        """Start the continuous background telemetry loop."""
        with self._lock:
            if self.is_running:
                return
            self.is_running = True
            self._stop_event.clear()
            self._thread = threading.Thread(target=self._run_loop, name="WindowsTelemetryWorker", daemon=True)
            self._thread.start()
            logger.info("WindowsTelemetryCollector continuous monitoring started (interval: %.1fs)", self.polling_interval)

    def stop(self) -> None:
        """Stop the continuous background telemetry loop."""
        with self._lock:
            if not self.is_running:
                return
            self.is_running = False
            self._stop_event.set()
            if self._thread and self._thread.is_alive():
                self._thread.join(timeout=2.0)
            self._thread = None
            logger.info("WindowsTelemetryCollector continuous monitoring stopped.")

    def _run_loop(self) -> None:
        """Background thread executing periodic collections."""
        # Initial snapshot to populate baseline process cache
        self.collect_processes()
        self.collect_system_metrics()
        self._init_temp_files_cache()

        while not self._stop_event.is_set():
            try:
                self.poll_once()
            except Exception as exc:
                self.last_error = f"Poll error: {str(exc)}"
                logger.error("Error in Windows telemetry background loop: %s", exc)

            self._stop_event.wait(timeout=self.polling_interval)

    def poll_once(self) -> list[dict[str, Any]]:
        """
        Execute one poll cycle:
          1. System CPU/memory metrics
          2. Process lifecycle & suspicious executions
          3. Network connections & listening ports
          4. User sessions
          5. Filesystem changes in temp directory
          6. Windows Event Logs
        """
        self.last_poll_time = datetime.datetime.now(timezone.utc)
        events: list[dict[str, Any]] = []

        # 1. Host resources
        self.collect_system_metrics()

        # 2. Process monitoring
        proc_events = self.collect_processes()
        events.extend(proc_events)

        # 3. Network connections
        net_events = self.collect_network_connections(max_connections=50)
        events.extend(net_events)

        # 4. Listening ports
        port_events = self.collect_listening_ports()
        events.extend(port_events)

        # 5. User sessions
        user_events = self.collect_logged_in_users()
        events.extend(user_events)

        # 6. Filesystem changes
        fs_events = self.collect_filesystem_changes()
        events.extend(fs_events)

        # 7. Windows Event Logs (only on Windows)
        if self.is_windows():
            log_events = self.collect_event_logs(max_records=25)
            events.extend(log_events)

        # Ingest and persist collected events
        if events:
            self._ingest_and_publish(events)

        return events

    # ── Metric & Resource Collection ──────────────────────────────────────────

    def collect_system_metrics(self) -> dict[str, Any]:
        """Collect real-time CPU, RAM, and uptime statistics."""
        if _HAS_PSUTIL:
            try:
                self.current_cpu_percent = psutil.cpu_percent(interval=None)
                vmem = psutil.virtual_memory()
                self.current_memory_percent = vmem.percent
                return {
                    "cpu_percent": self.current_cpu_percent,
                    "memory_percent": self.current_memory_percent,
                    "total_ram_mb": round(vmem.total / (1024 * 1024), 1),
                    "available_ram_mb": round(vmem.available / (1024 * 1024), 1),
                }
            except Exception as e:
                logger.debug("psutil metrics failed: %s", e)
        return {"cpu_percent": 0.0, "memory_percent": 0.0}

    # ── Process Monitoring & Creation/Termination Detection ────────────────────

    def collect_processes(self) -> list[dict[str, Any]]:
        """
        Enumerate running processes, identify newly spawned or terminated processes,
        and evaluate against suspicious process execution signatures.
        """
        new_events: list[dict[str, Any]] = []
        current_pids: dict[int, dict[str, Any]] = {}
        now_iso = datetime.datetime.now(timezone.utc).isoformat()

        if _HAS_PSUTIL:
            try:
                for proc in psutil.process_iter(['pid', 'name', 'cmdline', 'create_time', 'username']):
                    try:
                        pinfo = proc.info
                        pid = pinfo['pid']
                        name = pinfo['name'] or f"pid-{pid}"
                        cmdline_list = pinfo['cmdline'] or []
                        cmdline = " ".join(cmdline_list)
                        username = pinfo['username'] or "SYSTEM"
                        create_time = pinfo['create_time'] or time.time()

                        current_pids[pid] = {
                            "pid": pid,
                            "name": name,
                            "cmdline": sanitize_windows_text(cmdline),
                            "username": username,
                            "create_time": create_time,
                        }
                    except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                        continue
            except Exception as exc:
                logger.debug("psutil process_iter error: %s", exc)

        self.total_processes_monitored = len(current_pids)

        # Baseline initialization on first run
        if not self._known_processes:
            self._known_processes = current_pids
            return []

        # Detect newly created processes
        newly_spawned = {pid: info for pid, info in current_pids.items() if pid not in self._known_processes}
        for pid, info in newly_spawned.items():
            cmd = info["cmdline"]
            name = info["name"]
            is_suspicious = False
            technique = None
            tactic = "execution"
            reason = "Process creation"

            # Check suspicious patterns
            for pat, mitre_tech, desc in _SUSPICIOUS_CMD_PATTERNS:
                if pat.search(cmd) or pat.search(name):
                    is_suspicious = True
                    technique = mitre_tech
                    reason = desc
                    break

            action_name = "suspicious_process_launch" if is_suspicious else "process_creation"
            ev = {
                "source_type": "win_security",
                "type": "process_created",
                "action": action_name,
                "host": self.hostname,
                "user": info["username"],
                "TimeCreated": now_iso,
                "EventID": "4688",
                "raw": f"ProcessCreated: pid={pid} name={name} cmd={cmd[:300]} user={info['username']}",
                "data": {
                    "pid": pid,
                    "process_name": name,
                    "cmdline": cmd[:300],
                    "suspicious": is_suspicious,
                    "technique": technique,
                    "tactic": tactic,
                    "reason": reason,
                    "source": "windows_host",
                },
                "features": {
                    "pid": pid,
                    "process_name": name,
                    "cmdline": cmd[:300],
                    "command": cmd[:300],
                    "suspicious": is_suspicious,
                    "technique": technique,
                    "tactic": tactic,
                },
            }
            new_events.append(ev)

        # Detect terminated processes
        terminated = {pid: info for pid, info in self._known_processes.items() if pid not in current_pids}
        for pid, info in list(terminated.items())[:10]:  # limit batch
            ev = {
                "source_type": "win_security",
                "type": "process_terminated",
                "action": "process_termination",
                "host": self.hostname,
                "user": info["username"],
                "TimeCreated": now_iso,
                "EventID": "4689",
                "raw": f"ProcessTerminated: pid={pid} name={info['name']} user={info['username']}",
                "data": {
                    "pid": pid,
                    "process_name": info["name"],
                    "source": "windows_host",
                },
                "features": {
                    "pid": pid,
                    "process_name": info["name"],
                },
            }
            new_events.append(ev)

        # Update cache
        self._known_processes = current_pids
        return new_events

    # ── Active Network Connections & Listening Ports ──────────────────────────

    def collect_network_connections(self, max_connections: int = 50) -> list[dict[str, Any]]:
        """
        Collect active TCP connection metadata without inspecting payload.
        Uses psutil natively with fallback to PowerShell Get-NetTCPConnection.
        """
        results: list[dict[str, Any]] = []
        now_iso = datetime.datetime.now(timezone.utc).isoformat()

        if _HAS_PSUTIL:
            try:
                conns = psutil.net_connections(kind='inet')
                active_conns = [c for c in conns if c.raddr]
                self.total_active_connections = len(active_conns)

                for conn in active_conns[:max_connections]:
                    r_ip, r_port = conn.raddr.ip, conn.raddr.port
                    l_ip, l_port = conn.laddr.ip, conn.laddr.port

                    # Exclude loopback
                    if r_ip in ("127.0.0.1", "::1", "0.0.0.0", "::"):
                        continue

                    proc_name = "unknown"
                    if conn.pid:
                        try:
                            proc_name = psutil.Process(conn.pid).name()
                        except Exception:
                            proc_name = f"pid_{conn.pid}"

                    record = {
                        "source_type": "windows_network",
                        "type": "network_connection",
                        "src_ip": l_ip,
                        "dst_ip": r_ip,
                        "dst_port": r_port,
                        "host": self.hostname,
                        "action": f"tcp_connection_{str(conn.status).lower()}",
                        "outcome": "success",
                        "TimeCreated": now_iso,
                        "raw": f"TCP {l_ip}:{l_port} -> {r_ip}:{r_port} state={conn.status} pid={conn.pid} proc={proc_name}",
                        "features": {
                            "local_port": l_port,
                            "remote_port": r_port,
                            "process_name": proc_name,
                            "pid": conn.pid,
                            "state": conn.status,
                        },
                    }
                    results.append(record)

                if results:
                    return results
            except Exception as e:
                logger.debug("psutil net_connections error: %s", e)

        # Fallback to PowerShell if on Windows
        if self.is_windows():
            ps_script = f"""
            try {{
                $conns = Get-NetTCPConnection -State Established,SynSent -ErrorAction SilentlyContinue |
                    Select-Object -First {max_connections} LocalAddress, LocalPort, RemoteAddress, RemotePort, State, OwningProcess
                $conns | ForEach-Object {{
                    $procName = (Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue).ProcessName
                    [PSCustomObject]@{{
                        LocalAddress = $_.LocalAddress
                        LocalPort = $_.LocalPort
                        RemoteAddress = $_.RemoteAddress
                        RemotePort = $_.RemotePort
                        State = [string]$_.State
                        OwningProcess = $_.OwningProcess
                        ProcessName = $procName
                        Timestamp = (Get-Date).ToString('o')
                    }}
                }} | ConvertTo-Json -Compress
            }} catch {{}}
            """
            try:
                res = subprocess.run(
                    ["powershell", "-NoProfile", "-NonInteractive", "-Command", ps_script],
                    capture_output=True,
                    text=True,
                    timeout=5,
                )
                raw_out = res.stdout.strip()
                if raw_out:
                    data = json.loads(raw_out)
                    items = data if isinstance(data, list) else [data]
                    for item in items:
                        remote_ip = item.get("RemoteAddress")
                        if remote_ip in ("127.0.0.1", "::1", "0.0.0.0", "::", None):
                            continue
                        proc_name = item.get("ProcessName") or f"PID_{item.get('OwningProcess')}"
                        results.append({
                            "source_type": "windows_network",
                            "type": "network_connection",
                            "src_ip": item.get("LocalAddress"),
                            "dst_ip": remote_ip,
                            "dst_port": item.get("RemotePort"),
                            "host": self.hostname,
                            "action": f"tcp_connection_{str(item.get('State', 'ESTABLISHED')).lower()}",
                            "outcome": "success",
                            "TimeCreated": item.get("Timestamp") or now_iso,
                            "raw": json.dumps(item),
                            "features": {
                                "local_port": item.get("LocalPort"),
                                "remote_port": item.get("RemotePort"),
                                "process_name": proc_name,
                                "pid": item.get("OwningProcess"),
                                "state": item.get("State"),
                            },
                        })
            except Exception as exc:
                logger.debug("PowerShell net connection fallback error: %s", exc)

        return results

    def collect_listening_ports(self) -> list[dict[str, Any]]:
        """Collect local listening ports (TCP/UDP) and identifying processes."""
        results: list[dict[str, Any]] = []
        now_iso = datetime.datetime.now(timezone.utc).isoformat()

        if _HAS_PSUTIL:
            try:
                conns = psutil.net_connections(kind='inet')
                listeners = [c for c in conns if c.status == psutil.CONN_LISTEN or (c.type == socket.SOCK_DGRAM and not c.raddr)]
                self.total_listening_ports = len(listeners)

                # Sample subset for telemetry records if changed
                for conn in listeners[:15]:
                    l_ip, l_port = conn.laddr.ip, conn.laddr.port
                    proc_name = "unknown"
                    if conn.pid:
                        try:
                            proc_name = psutil.Process(conn.pid).name()
                        except Exception:
                            proc_name = f"PID_{conn.pid}"

                    # Only report non-ephemeral listeners
                    proto = "UDP" if conn.type == socket.SOCK_DGRAM else "TCP"
                    raw_str = f"PortListen: {proto} {l_ip}:{l_port} pid={conn.pid} proc={proc_name}"
                    h = hashlib.sha256(raw_str.encode()).hexdigest()
                    if h not in self._seen_hashes:
                        results.append({
                            "source_type": "windows_network",
                            "type": "port_listening",
                            "src_ip": l_ip,
                            "dst_port": l_port,
                            "host": self.hostname,
                            "action": "port_listen",
                            "outcome": "success",
                            "TimeCreated": now_iso,
                            "raw": raw_str,
                            "features": {
                                "protocol": proto,
                                "port": l_port,
                                "pid": conn.pid,
                                "process_name": proc_name,
                            },
                        })
            except Exception as e:
                logger.debug("Error collecting listening ports: %s", e)

        return results

    # ── User Sessions & Logged In Users ───────────────────────────────────────

    def collect_logged_in_users(self) -> list[dict[str, Any]]:
        """Enumerate active user sessions."""
        results: list[dict[str, Any]] = []
        now_iso = datetime.datetime.now(timezone.utc).isoformat()

        if _HAS_PSUTIL:
            try:
                current_users = psutil.users()
                curr_usernames = {u.name for u in current_users if u.name}

                # Detect newly appeared user sessions
                new_users = curr_usernames - self._known_users
                for u in current_users:
                    if u.name in new_users:
                        raw_str = f"UserSessionStarted: user={u.name} terminal={u.terminal} host={u.host or self.hostname} started={u.started}"
                        results.append({
                            "source_type": "win_security",
                            "type": "user_session",
                            "action": "user_session_start",
                            "host": self.hostname,
                            "user": u.name,
                            "TimeCreated": now_iso,
                            "EventID": "4624",
                            "raw": raw_str,
                            "features": {
                                "user": u.name,
                                "terminal": u.terminal,
                                "host": u.host,
                                "login_time": u.started,
                            },
                        })

                self._known_users = curr_usernames
            except Exception as e:
                logger.debug("Error collecting logged-in users: %s", e)

        return results

    # ── Filesystem & Persistence Changes ──────────────────────────────────────

    def _init_temp_files_cache(self) -> None:
        """Seed temp directory files cache."""
        try:
            temp_dir = tempfile.gettempdir()
            pattern = os.path.join(temp_dir, "*.*")
            self._known_temp_files = set(glob.glob(pattern)[:500])
        except Exception:
            pass

    def collect_filesystem_changes(self) -> list[dict[str, Any]]:
        """Identify new executable or script files dropped into temporary folders."""
        results: list[dict[str, Any]] = []
        now_iso = datetime.datetime.now(timezone.utc).isoformat()
        suspicious_exts = {".exe", ".bat", ".cmd", ".ps1", ".vbs", ".dll", ".hta"}

        try:
            temp_dir = tempfile.gettempdir()
            current_files = set(glob.glob(os.path.join(temp_dir, "*.*"))[:500])
            new_files = current_files - self._known_temp_files

            for fpath in new_files:
                ext = os.path.splitext(fpath)[1].lower()
                if ext in suspicious_exts:
                    fname = os.path.basename(fpath)
                    raw_str = f"SuspiciousFileDrop: path={fpath} ext={ext} host={self.hostname}"
                    results.append({
                        "source_type": "win_security",
                        "type": "file_created",
                        "action": "executable_dropped_in_temp",
                        "host": self.hostname,
                        "TimeCreated": now_iso,
                        "raw": raw_str,
                        "features": {
                            "filepath": fpath,
                            "filename": fname,
                            "extension": ext,
                            "technique": "T1105",
                            "tactic": "defense_evasion",
                        },
                    })

            self._known_temp_files = current_files
        except Exception as e:
            logger.debug("Error checking filesystem changes: %s", e)

        return results

    # ── Windows Event Log Collection ──────────────────────────────────────────

    def collect_event_logs(self, max_records: int = 25) -> list[dict[str, Any]]:
        """Query security-relevant event IDs from the Windows Event Log."""
        if not self.is_windows():
            return []

        ps_script = f"""
        $events = @()
        try {{
            $idFilter = @(4624, 4625, 4720, 4728, 4732, 7045, 4688)
            $events = Get-WinEvent -FilterHashtable @{{LogName='Security'; Id=$idFilter}} -MaxEvents {max_records} -ErrorAction SilentlyContinue |
                Select-Object Id, TimeCreated, MachineName, Message
        }} catch {{}}
        if (-not $events) {{
            try {{
                $events = Get-WinEvent -FilterHashtable @{{LogName='System'}} -MaxEvents {max_records} -ErrorAction SilentlyContinue |
                    Select-Object Id, TimeCreated, MachineName, Message
            }} catch {{}}
        }}
        $events | ForEach-Object {{
            [PSCustomObject]@{{
                EventID = $_.Id
                TimeCreated = $_.TimeCreated.ToString('o')
                Computer = $_.MachineName
                Message = $_.Message
            }}
        }} | ConvertTo-Json -Compress
        """

        try:
            res = subprocess.run(
                ["powershell", "-NoProfile", "-NonInteractive", "-Command", ps_script],
                capture_output=True,
                text=True,
                timeout=6,
            )
            raw_out = res.stdout.strip()
            if not raw_out:
                return []

            data = json.loads(raw_out)
            items = data if isinstance(data, list) else [data]
            results = []
            for item in items:
                msg = sanitize_windows_text(str(item.get("Message", "")))
                event_id = str(item.get("EventID", ""))
                ts_str = item.get("TimeCreated")

                record = {
                    "source_type": "win_security",
                    "EventID": event_id,
                    "TimeCreated": ts_str,
                    "Computer": item.get("Computer", self.hostname),
                    "raw": f"EventID={event_id} Time={ts_str} Computer={self.hostname} {msg[:250]}",
                    "data": {
                        "event_id": event_id,
                        "message_snippet": msg[:200],
                        "source": "windows_collector",
                    },
                }
                results.append(record)
            return results
        except Exception as exc:
            self.last_error = f"Event log query error: {str(exc)}"
            logger.debug(self.last_error)
            return []

    # ── Pipeline Ingestion & Normalization ────────────────────────────────────

    def _compute_hash(self, text: str) -> str:
        return hashlib.sha256(text.encode("utf-8")).hexdigest()

    def _ingest_and_publish(self, raw_items: list[dict[str, Any]]) -> None:
        """Normalize, deduplicate, persist, and publish live host events to EventBus."""
        db = SessionLocal()
        bus = get_event_bus()
        accepted = 0

        try:
            for item in raw_items:
                raw_str = item.get("raw") or json.dumps(item)
                raw_hash = self._compute_hash(raw_str)

                # Deduplicate within memory window
                if raw_hash in self._seen_hashes:
                    continue
                if len(self._seen_hashes) > 10000:
                    self._seen_hashes.clear()
                self._seen_hashes.add(raw_hash)

                now_utc = datetime.datetime.now(timezone.utc)
                source_type = item.get("source_type", "win_security")

                try:
                    if source_type == "windows_network":
                        event_id = f"EVT-WINNET-{uuid.uuid4().hex[:10]}"
                        event_obj = Event(
                            event_id=event_id,
                            ts=now_utc,
                            source_type=SourceType.windows_host,
                            host=self.hostname,
                            src_ip=item.get("src_ip", "127.0.0.1"),
                            dst_ip=item.get("dst_ip"),
                            dst_port=item.get("dst_port"),
                            user=item.get("user", "SYSTEM"),
                            action=item.get("action", "tcp_connect"),
                            raw=raw_str,
                            features=item.get("features", {}),
                            is_simulated=False,
                        )
                    else:
                        parsed = parse_win_security(item if isinstance(item, dict) else raw_str)
                        mapped = map_to_event(parsed, parser="win_security")
                        event_obj = enrich(mapped) if isinstance(mapped, Event) else None

                    if not event_obj:
                        continue

                    # Preserve granular attributes from direct collection
                    if isinstance(item, dict):
                        if item.get("action"):
                            event_obj.action = item["action"]
                        if item.get("user") and not event_obj.user:
                            event_obj.user = item["user"]
                        if item.get("features"):
                            event_obj.features = {**(event_obj.features or {}), **item["features"]}

                    event_obj.is_simulated = False
                    src_type_str = event_obj.source_type.value if hasattr(event_obj.source_type, "value") else str(event_obj.source_type)

                    # Persist EventORM
                    event_orm = EventORM(
                        event_id=event_obj.event_id,
                        ts=event_obj.ts or now_utc,
                        source_type=src_type_str,
                        host=event_obj.host or self.hostname,
                        src_ip=event_obj.src_ip,
                        dst_ip=event_obj.dst_ip,
                        dst_port=event_obj.dst_port,
                        user=event_obj.user,
                        action=event_obj.action,
                        outcome=event_obj.outcome.value if hasattr(event_obj.outcome, "value") else "success",
                        asset_criticality=event_obj.asset.criticality if event_obj.asset else 1,
                        asset_role=event_obj.asset.role if event_obj.asset else "workstation",
                        asset_owner=event_obj.asset.owner if event_obj.asset else "analyst",
                        user_privileged=event_obj.user_ctx.privileged if event_obj.user_ctx else False,
                        features=event_obj.features,
                        label=event_obj.label,
                        raw=raw_str,
                        repeat_count=1,
                        raw_hash=raw_hash,
                        is_simulated=False,
                    )
                    db.add(event_orm)
                    accepted += 1

                    # Publish to EventBus using thread-safe dispatcher
                    msg = StreamMessage(
                        topic="events",
                        event_type="event_ingested",
                        payload={"event": event_obj.model_dump(mode="json"), "source": "windows_host", "is_simulated": False},
                    )
                    bus.publish_threadsafe("events", msg)

                except Exception as inner_exc:
                    logger.debug("Failed parsing or persisting host event: %s", inner_exc)
                    continue

            db.commit()
            self.total_collected += len(raw_items)
            self.total_forwarded += accepted
            if accepted > 0:
                self.last_event_time = datetime.datetime.now(timezone.utc)
                self.last_event_summary = f"Forwarded {accepted} host telemetry events"
        except Exception as exc:
            db.rollback()
            self.last_error = f"Ingestion error: {str(exc)}"
            logger.error("Database persistence error in Windows collector: %s", exc)
        finally:
            db.close()


# Global Singleton
_windows_collector_instance: WindowsTelemetryCollector | None = None


def get_windows_collector() -> WindowsTelemetryCollector:
    """Return the global WindowsTelemetryCollector instance."""
    global _windows_collector_instance
    if _windows_collector_instance is None:
        _windows_collector_instance = WindowsTelemetryCollector()
    return _windows_collector_instance
