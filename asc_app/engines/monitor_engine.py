"""Performance Monitor Engine — Live CPU, RAM, Disk, Network Speed, Thermal & Top Processes.

Mirrors ASC 20 Monitor.exe + History.txt v20.0 (New Network Speed Monitoring + New Disk Temperature Monitoring).
"""

from __future__ import annotations

import copy
import threading
import time
from typing import Any

from ..config_store import PortableStore
from ..win_native import (
    format_bytes,
    get_logical_drives,
    get_memory_status,
    get_network_octets,
    get_system_cpu_times,
    list_processes,
    run_powershell_json,
    terminate_process,
)

# Cap anomalous counter jumps (e.g. NIC disconnect/reset) at 10 GB/s
MAX_PLAUSIBLE_BPS = 10 * 1024 * 1024 * 1024


class MonitorEngine:
    def __init__(self, store: PortableStore) -> None:
        self.store = store
        self._lock = threading.Lock()
        self._thermal_lock = threading.Lock()
        self._prev_cpu = get_system_cpu_times()
        self._prev_net = get_network_octets()
        self._prev_ts = time.monotonic()
        self._cached_temps: dict[str, Any] = {"checked_at": -1e9, "disks": [], "thermal_c": None}

    def _compute_cpu_pct(self) -> float:
        idle, kernel, user = get_system_cpu_times()
        p_idle, p_kernel, p_user = self._prev_cpu
        self._prev_cpu = (idle, kernel, user)
        d_idle = max(0, idle - p_idle)
        d_total = max(1, (kernel - p_kernel) + (user - p_user))
        busy = max(0, d_total - d_idle)
        return round(min(100.0, (busy / d_total) * 100.0), 1)

    def _compute_net_speed(self) -> dict[str, Any]:
        now = time.monotonic()
        sample = get_network_octets()
        if sample is None:
            # Transient API failure: keep _prev_net intact and report 0 B/s without spike
            return {"down_bps": 0, "up_bps": 0, "down_fmt": "0 B/s", "up_fmt": "0 B/s"}
        rx, tx = sample
        if self._prev_net is None:
            self._prev_net = (rx, tx)
            self._prev_ts = now
            return {"down_bps": 0, "up_bps": 0, "down_fmt": "0 B/s", "up_fmt": "0 B/s"}

        p_rx, p_tx = self._prev_net
        dt = max(0.2, now - self._prev_ts)
        self._prev_net = (rx, tx)
        self._prev_ts = now

        # If adapter count changed and total dropped sharply, treat delta as 0 instead of 4 GiB spike
        d_rx = (rx - p_rx) if rx >= p_rx else 0
        d_tx = (tx - p_tx) if tx >= p_tx else 0
        down_bps = min(MAX_PLAUSIBLE_BPS, int(d_rx / dt))
        up_bps = min(MAX_PLAUSIBLE_BPS, int(d_tx / dt))
        return {
            "down_bps": down_bps,
            "up_bps": up_bps,
            "down_fmt": f"{format_bytes(down_bps)}/s",
            "up_fmt": f"{format_bytes(up_bps)}/s",
        }

    def _get_thermals(self) -> dict[str, Any]:
        with self._thermal_lock:
            now = time.monotonic()
            if now - self._cached_temps["checked_at"] < 30.0:
                return copy.deepcopy(self._cached_temps)

            ps = r"""
$out = @{ disks = @(); thermal_c = $null }
try {
  $tz = Get-CimInstance -Namespace root/wmi -ClassName MSAcpi_ThermalZoneTemperature -ErrorAction SilentlyContinue | Select-Object -First 1
  if ($tz -and $tz.CurrentTemperature) { $out.thermal_c = [math]::Round(($tz.CurrentTemperature / 10.0) - 273.15, 1) }
} catch {}
try {
  $pds = Get-PhysicalDisk -ErrorAction SilentlyContinue
  foreach ($pd in $pds) {
    $rel = $pd | Get-StorageReliabilityCounter -ErrorAction SilentlyContinue
    $out.disks += [PSCustomObject]@{
      name = $pd.FriendlyName
      media = "$($pd.MediaType)"
      health = "$($pd.HealthStatus)"
      temp_c = if ($rel -and $rel.Temperature) { [int]$rel.Temperature } else { $null }
      wear = if ($rel -and $rel.Wear -ne $null) { [int]$rel.Wear } else { $null }
    }
  }
} catch {}
$out | ConvertTo-Json -Depth 4 -Compress
"""
            data = run_powershell_json(ps, timeout=6)
            disks = []
            thermal_c = None
            if isinstance(data, dict):
                thermal_c = data.get("thermal_c")
                raw_disks = data.get("disks") or []
                if isinstance(raw_disks, dict):
                    raw_disks = [raw_disks]
                disks = raw_disks
            self._cached_temps = {"checked_at": time.monotonic(), "disks": disks, "thermal_c": thermal_c}
            return copy.deepcopy(self._cached_temps)

    def get_snapshot(self, include_thermals: bool = False) -> dict[str, Any]:
        with self._lock:
            cpu_pct = self._compute_cpu_pct()
            net = self._compute_net_speed()
        mem = get_memory_status()
        drives = get_logical_drives()
        procs = list_processes()
        procs.sort(key=lambda p: p["ram_bytes"], reverse=True)
        if include_thermals:
            thermals = self._get_thermals()
        else:
            with self._thermal_lock:
                thermals = copy.deepcopy(self._cached_temps)
        return {
            "cpu_pct": cpu_pct,
            "memory": mem,
            "network": net,
            "drives": drives,
            "process_count": len(procs),
            "top_processes": procs[:25],
            "thermal_c": thermals.get("thermal_c"),
            "physical_disks": thermals.get("disks", []),
        }

    def end_task(self, pid: int) -> dict[str, Any]:
        res = terminate_process(pid)
        if res.get("ok"):
            self.store.log(f"Performance Monitor terminated PID {pid}")
        return res
