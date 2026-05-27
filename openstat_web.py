#!/usr/bin/env python3
"""OpenStat Web — live system monitor dashboard. Built by OPENCLAW."""

import json
import os
import platform
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import psutil


_last_net = {"t": time.time(), "rx": 0, "tx": 0}
_last_disk_io = {"t": time.time(), "r": 0, "w": 0}
_public_ip_cache = {"t": 0, "data": None}


def collect_stats() -> dict:
    now = time.time()
    io = psutil.net_io_counters()
    dt = max(now - _last_net["t"], 0.001)
    rx_rate = (io.bytes_recv - _last_net["rx"]) / dt if _last_net["rx"] else 0
    tx_rate = (io.bytes_sent - _last_net["tx"]) / dt if _last_net["tx"] else 0
    _last_net.update(t=now, rx=io.bytes_recv, tx=io.bytes_sent)

    dio = psutil.disk_io_counters()
    d_dt = max(now - _last_disk_io["t"], 0.001)
    read_rate = (dio.read_bytes - _last_disk_io["r"]) / d_dt if dio and _last_disk_io["r"] else 0
    write_rate = (dio.write_bytes - _last_disk_io["w"]) / d_dt if dio and _last_disk_io["w"] else 0
    if dio:
        _last_disk_io.update(t=now, r=dio.read_bytes, w=dio.write_bytes)

    vm = psutil.virtual_memory()
    sw = psutil.swap_memory()
    freq = psutil.cpu_freq()
    load = os.getloadavg() if hasattr(os, "getloadavg") else (0, 0, 0)

    disks = []
    for part in psutil.disk_partitions(all=False):
        try:
            u = psutil.disk_usage(part.mountpoint)
            disks.append({
                "mount": part.mountpoint,
                "percent": u.percent,
                "used_gb": u.used / 1e9,
                "total_gb": u.total / 1e9,
            })
        except PermissionError:
            continue

    procs = []
    for p in psutil.process_iter(["pid", "name", "cpu_percent", "memory_percent", "username"]):
        try:
            procs.append(p.info)
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            pass
    procs.sort(key=lambda x: x.get("cpu_percent") or 0, reverse=True)

    boot = datetime.fromtimestamp(psutil.boot_time())
    uptime = datetime.now() - boot
    hours = int(uptime.total_seconds() // 3600)
    mins = int((uptime.total_seconds() % 3600) // 60)

    battery = None
    try:
        b = psutil.sensors_battery()
        if b is not None:
            battery = {
                "percent": b.percent,
                "plugged": b.power_plugged,
                "secs_left": b.secsleft if b.secsleft > 0 else None,
            }
    except (AttributeError, NotImplementedError):
        pass

    temps = []
    try:
        t_data = psutil.sensors_temperatures()
        for label, entries in (t_data or {}).items():
            for e in entries:
                temps.append({"name": e.label or label, "current": e.current, "high": e.high})
    except (AttributeError, NotImplementedError):
        pass

    return {
        "host": socket.gethostname(),
        "platform": os.uname().sysname if hasattr(os, "uname") else "unknown",
        "time": datetime.now().strftime("%H:%M:%S"),
        "uptime": f"{hours}h {mins}m",
        "load": {"1m": load[0], "5m": load[1], "15m": load[2]},
        "cpu": {
            "cores": psutil.cpu_percent(percpu=True),
            "avg": psutil.cpu_percent(),
            "freq_mhz": freq.current if freq else None,
            "count": psutil.cpu_count(),
        },
        "memory": {
            "ram_percent": vm.percent,
            "ram_used_gb": vm.used / 1e9,
            "ram_total_gb": vm.total / 1e9,
            "ram_available_gb": vm.available / 1e9,
            "swap_percent": sw.percent,
            "swap_used_gb": sw.used / 1e9,
            "swap_total_gb": sw.total / 1e9,
        },
        "disks": disks,
        "disk_io": {
            "read_bytes_per_sec": read_rate,
            "write_bytes_per_sec": write_rate,
        },
        "network": {
            "rx_bytes_per_sec": rx_rate,
            "tx_bytes_per_sec": tx_rate,
            "rx_total_gb": io.bytes_recv / 1e9,
            "tx_total_gb": io.bytes_sent / 1e9,
        },
        "battery": battery,
        "temps": temps[:6],
        "processes": [
            {
                "pid": p["pid"],
                "name": (p["name"] or "?")[:30],
                "user": (p.get("username") or "")[:12],
                "cpu": p.get("cpu_percent") or 0,
                "mem": p.get("memory_percent") or 0,
            }
            for p in procs[:12]
        ],
    }


def collect_connections() -> dict:
    """Active TCP connections + listening ports. Per-process iteration to avoid sudo."""
    proc_names = {}
    for p in psutil.process_iter(["pid", "name"]):
        try:
            proc_names[p.info["pid"]] = p.info["name"] or "?"
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            pass

    established = []
    listening = []
    seen_listen = set()

    for p in psutil.process_iter(["pid", "name"]):
        try:
            for c in p.net_connections(kind="inet"):
                if c.status == psutil.CONN_LISTEN and c.laddr:
                    key = (c.laddr.ip, c.laddr.port, c.type)
                    if key in seen_listen:
                        continue
                    seen_listen.add(key)
                    listening.append({
                        "ip": c.laddr.ip,
                        "port": c.laddr.port,
                        "proto": "tcp" if c.type == socket.SOCK_STREAM else "udp",
                        "proc": p.info["name"] or "?",
                        "pid": p.info["pid"],
                    })
                elif c.status == psutil.CONN_ESTABLISHED and c.raddr:
                    established.append({
                        "laddr": f"{c.laddr.ip}:{c.laddr.port}" if c.laddr else "—",
                        "raddr": f"{c.raddr.ip}:{c.raddr.port}",
                        "remote_ip": c.raddr.ip,
                        "proc": p.info["name"] or "?",
                        "pid": p.info["pid"],
                    })
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            pass

    # group established by remote_ip to show top destinations
    from collections import Counter
    remote_counts = Counter((c["remote_ip"], c["proc"]) for c in established)
    top_remotes = [
        {"ip": ip, "proc": proc, "count": n}
        for (ip, proc), n in remote_counts.most_common(12)
    ]

    listening.sort(key=lambda x: x["port"])

    return {
        "established_count": len(established),
        "listening_count": len(listening),
        "top_remotes": top_remotes,
        "listening": listening[:20],
    }


def collect_docker() -> dict:
    if not shutil.which("docker"):
        return {"available": False, "containers": []}
    try:
        out = subprocess.run(
            ["docker", "ps", "-a", "--format", "{{json .}}"],
            capture_output=True, text=True, timeout=2,
        )
        if out.returncode != 0:
            return {"available": True, "error": "daemon not running", "containers": []}
        containers = []
        for line in out.stdout.strip().splitlines():
            try:
                c = json.loads(line)
                containers.append({
                    "id": c.get("ID", "")[:12],
                    "name": c.get("Names", ""),
                    "image": c.get("Image", ""),
                    "status": c.get("Status", ""),
                    "state": c.get("State", ""),
                    "ports": c.get("Ports", ""),
                })
            except json.JSONDecodeError:
                pass
        return {"available": True, "containers": containers}
    except (subprocess.TimeoutExpired, FileNotFoundError):
        return {"available": False, "containers": []}


def collect_sysinfo() -> dict:
    info = {
        "host": socket.gethostname(),
        "os": f"{platform.system()} {platform.release()}",
        "kernel": platform.version().split(":")[0] if ":" in platform.version() else platform.version()[:60],
        "arch": platform.machine(),
        "python": platform.python_version(),
        "cpu_model": platform.processor() or "—",
        "cores_logical": psutil.cpu_count(),
        "cores_physical": psutil.cpu_count(logical=False),
        "ram_total_gb": round(psutil.virtual_memory().total / 1e9, 1),
        "process_count": len(psutil.pids()),
        "user": os.environ.get("USER", "—"),
    }
    if platform.system() == "Darwin":
        try:
            out = subprocess.run(
                ["sysctl", "-n", "hw.model", "machdep.cpu.brand_string"],
                capture_output=True, text=True, timeout=1,
            )
            lines = out.stdout.strip().splitlines()
            if len(lines) >= 1:
                info["model"] = lines[0]
            if len(lines) >= 2:
                info["cpu_model"] = lines[1]
            mac_ver = subprocess.run(
                ["sw_vers", "-productVersion"], capture_output=True, text=True, timeout=1,
            )
            info["os"] = f"macOS {mac_ver.stdout.strip()}"
        except (subprocess.TimeoutExpired, FileNotFoundError):
            pass
    return info


def _mask_ip(ip: str) -> str:
    if not ip:
        return "—"
    if ":" in ip:
        parts = ip.split(":")
        return parts[0] + ":•••" if parts else "—"
    parts = ip.split(".")
    if len(parts) == 4:
        return f"{parts[0]}.•••.•••.•"
    return "•••"


def collect_public_ip() -> dict:
    if time.time() - _public_ip_cache["t"] < 300 and _public_ip_cache["data"]:
        return _public_ip_cache["data"]
    try:
        req = urllib.request.Request(
            "https://ipinfo.io/json",
            headers={"User-Agent": "openstat/1.0"},
        )
        with urllib.request.urlopen(req, timeout=3) as r:
            data = json.loads(r.read().decode())
        result = {
            "ip_masked": _mask_ip(data.get("ip", "")),
            "city": data.get("city"),
            "region": data.get("region"),
            "country": data.get("country"),
            "org": data.get("org"),
        }
        _public_ip_cache.update(t=time.time(), data=result)
        return result
    except Exception as e:
        return {"error": str(e)[:80]}


INDEX_HTML = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>OpenStat · live monitor</title>
<style>
  :root {
    --bg-0: #05070d;
    --bg-1: #0a0e1a;
    --glass: rgba(20, 26, 42, 0.55);
    --glass-edge: rgba(120, 180, 255, 0.12);
    --border: rgba(120, 180, 255, 0.18);
    --text: #e8edf7;
    --dim: #6b7794;
    --neon: #00f5d4;
    --neon-2: #7b61ff;
    --pink: #ff3d8a;
    --green: #2dd47f;
    --yellow: #ffd166;
    --red: #ff5c7c;
    --cyan: #4cc9f0;
    --blue: #5b8dff;
  }
  * { box-sizing: border-box; }
  html, body { height: 100%; }
  body {
    margin: 0;
    font-family: "SF Pro Display", -apple-system, BlinkMacSystemFont, "Inter", sans-serif;
    background:
      radial-gradient(900px circle at 15% -10%, rgba(123, 97, 255, 0.18), transparent 40%),
      radial-gradient(800px circle at 110% 10%, rgba(0, 245, 212, 0.12), transparent 40%),
      radial-gradient(900px circle at 50% 110%, rgba(255, 61, 138, 0.10), transparent 50%),
      linear-gradient(180deg, var(--bg-0), var(--bg-1));
    background-attachment: fixed;
    color: var(--text);
    padding: 20px;
    min-height: 100vh;
    overflow-x: hidden;
  }
  body::before {
    content: "";
    position: fixed; inset: 0;
    background-image:
      linear-gradient(rgba(120,180,255,0.04) 1px, transparent 1px),
      linear-gradient(90deg, rgba(120,180,255,0.04) 1px, transparent 1px);
    background-size: 32px 32px;
    pointer-events: none;
    mask-image: radial-gradient(ellipse at center, black 30%, transparent 80%);
    z-index: 0;
  }
  .wrap { position: relative; z-index: 1; max-width: 1500px; margin: 0 auto; }

  header {
    display: flex;
    justify-content: space-between;
    align-items: center;
    padding: 16px 22px;
    background: var(--glass);
    backdrop-filter: blur(14px) saturate(140%);
    -webkit-backdrop-filter: blur(14px) saturate(140%);
    border: 1px solid var(--glass-edge);
    border-radius: 16px;
    margin-bottom: 18px;
    box-shadow: 0 8px 32px rgba(0,0,0,0.35), inset 0 1px 0 rgba(255,255,255,0.04);
    flex-wrap: wrap; gap: 12px;
  }
  .brand {
    font-weight: 800;
    font-size: 22px;
    letter-spacing: 2px;
    display: flex; align-items: center; gap: 10px;
    text-shadow: 0 0 24px rgba(0,245,212,0.35);
  }
  .brand .logo {
    width: 28px; height: 28px;
    border-radius: 8px;
    background: conic-gradient(from 180deg, var(--neon), var(--neon-2), var(--pink), var(--neon));
    box-shadow: 0 0 16px var(--neon);
    animation: spin 6s linear infinite;
  }
  @keyframes spin { to { transform: rotate(360deg); } }
  .brand .accent {
    background: linear-gradient(90deg, var(--neon), var(--cyan));
    -webkit-background-clip: text; background-clip: text; color: transparent;
  }
  .meta { color: var(--dim); font-size: 13px; font-variant-numeric: tabular-nums; display:flex; gap:14px; align-items:center; flex-wrap:wrap; }
  .meta b { color: var(--text); }
  .meta .built { color: var(--neon); }
  .header-actions { display: flex; gap: 8px; align-items: center; }
  .iconbtn {
    background: rgba(255,255,255,0.04);
    border: 1px solid rgba(255,255,255,0.08);
    color: var(--text);
    padding: 7px 12px;
    border-radius: 9px;
    cursor: pointer;
    font-size: 12px;
    transition: all 0.15s ease;
    letter-spacing: 0.5px;
  }
  .iconbtn:hover { background: rgba(0,245,212,0.12); border-color: var(--neon); color: var(--neon); }
  .iconbtn.on { background: rgba(0,245,212,0.18); border-color: var(--neon); color: var(--neon); box-shadow: 0 0 12px rgba(0,245,212,0.3); }
  .dot {
    width: 8px; height: 8px; border-radius: 50%;
    display: inline-block; margin-right: 6px;
    background: var(--green);
    box-shadow: 0 0 10px var(--green);
    animation: pulse 1.6s infinite;
  }
  @keyframes pulse { 0%,100% { opacity:1; transform:scale(1); } 50% { opacity:0.4; transform:scale(0.85); } }

  .grid {
    display: grid;
    grid-template-columns: 2fr 1fr;
    gap: 18px;
  }
  @media (max-width: 1000px) { .grid { grid-template-columns: 1fr; } }
  .col { display: flex; flex-direction: column; gap: 18px; }

  .panel {
    position: relative;
    background: var(--glass);
    backdrop-filter: blur(14px) saturate(140%);
    -webkit-backdrop-filter: blur(14px) saturate(140%);
    border: 1px solid var(--glass-edge);
    border-radius: 16px;
    padding: 18px 20px;
    box-shadow: 0 8px 32px rgba(0,0,0,0.35), inset 0 1px 0 rgba(255,255,255,0.04);
    overflow: hidden;
  }
  .panel::before {
    content: ""; position: absolute; inset: 0;
    background: radial-gradient(600px circle at var(--mx,50%) var(--my,0%), rgba(123,97,255,0.06), transparent 40%);
    pointer-events: none;
  }
  .panel h2 {
    margin: 0 0 14px;
    font-size: 11px;
    text-transform: uppercase;
    letter-spacing: 2px;
    color: var(--dim);
    font-weight: 700;
    display: flex; justify-content: space-between; align-items: center;
  }
  .panel h2 .tag { color: var(--dim); text-transform: none; letter-spacing: 0.5px; font-weight: 500; font-size: 11px; }
  .panel h2 .glow { color: var(--neon); text-shadow: 0 0 12px rgba(0,245,212,0.5); font-variant-numeric: tabular-nums; }

  .cpu-top { display: flex; align-items: flex-end; gap: 18px; margin-bottom: 12px; }
  .big-num {
    font-size: 44px; font-weight: 800; line-height: 1;
    background: linear-gradient(180deg, #fff, #b9c5e2);
    -webkit-background-clip: text; background-clip: text; color: transparent;
    font-variant-numeric: tabular-nums;
  }
  .cpu-meta { color: var(--dim); font-size: 12px; line-height: 1.7; }
  .cpu-chart { height: 90px; width: 100%; }
  .hex-grid {
    display: grid;
    grid-template-columns: repeat(auto-fill, minmax(56px, 1fr));
    gap: 8px;
    margin-top: 14px;
  }
  .hex {
    aspect-ratio: 1;
    position: relative;
    display: flex; flex-direction: column;
    align-items: center; justify-content: center;
    clip-path: polygon(50% 0%, 95% 25%, 95% 75%, 50% 100%, 5% 75%, 5% 25%);
    background: linear-gradient(135deg, #161b2b, #0d1120);
    transition: background 0.4s ease, box-shadow 0.4s ease;
    font-variant-numeric: tabular-nums;
  }
  .hex .ci { font-size: 9px; color: var(--dim); letter-spacing: 0.5px; }
  .hex .cp { font-size: 14px; font-weight: 700; }

  .bar-row {
    display: grid;
    grid-template-columns: 64px 1fr 70px;
    align-items: center;
    gap: 12px;
    padding: 4px 0;
    font-size: 13px;
  }
  .bar-row .label { color: var(--dim); text-align: right; letter-spacing: 0.5px; }
  .bar {
    height: 10px;
    background: rgba(255,255,255,0.04);
    border-radius: 6px;
    overflow: hidden;
    position: relative;
    border: 1px solid rgba(255,255,255,0.04);
  }
  .bar > div {
    height: 100%;
    border-radius: 6px;
    transition: width 0.5s cubic-bezier(.2,.7,.3,1), background 0.4s ease, box-shadow 0.4s ease;
    background-image: linear-gradient(90deg, rgba(255,255,255,0.18), rgba(255,255,255,0) 40%);
    background-blend-mode: overlay;
  }
  .pct { font-variant-numeric: tabular-nums; text-align: right; font-weight: 700; font-size: 13px; }
  .sub { color: var(--dim); font-size: 11px; padding-left: 76px; padding-bottom: 6px; letter-spacing: 0.3px; }

  table { width: 100%; border-collapse: collapse; font-size: 13px; }
  th, td {
    text-align: left;
    padding: 9px 10px;
    border-bottom: 1px solid rgba(255,255,255,0.05);
    font-variant-numeric: tabular-nums;
  }
  th { color: var(--dim); font-weight: 600; font-size: 10px; text-transform: uppercase; letter-spacing: 1.5px; }
  tr:last-child td { border-bottom: none; }
  td.num { text-align: right; }
  tr.proc:hover, tr.conn:hover { background: rgba(123, 97, 255, 0.06); }
  .killbtn {
    background: rgba(255,92,124,0.12);
    color: var(--red);
    border: 1px solid rgba(255,92,124,0.3);
    border-radius: 6px;
    padding: 3px 8px;
    font-size: 10px;
    font-weight: 700;
    cursor: pointer;
    letter-spacing: 0.5px;
    transition: all 0.15s ease;
  }
  .killbtn:hover { background: var(--red); color: #fff; box-shadow: 0 0 12px rgba(255,92,124,0.5); }

  .net-grid {
    display: grid;
    grid-template-columns: 1fr 1fr;
    gap: 10px;
  }
  .net-cell {
    background: rgba(255,255,255,0.025);
    padding: 12px 14px;
    border-radius: 10px;
    border: 1px solid rgba(255,255,255,0.04);
  }
  .net-cell .l { color: var(--dim); font-size: 10px; text-transform: uppercase; letter-spacing: 1px; }
  .net-cell .v { font-size: 20px; font-weight: 800; margin-top: 4px; font-variant-numeric: tabular-nums; }
  .net-chart { height: 60px; margin-top: 10px; }

  .batt-row { display: flex; align-items: center; gap: 14px; }
  .batt-shape {
    width: 56px; height: 28px;
    border: 2px solid var(--text);
    border-radius: 5px;
    position: relative; padding: 2px;
  }
  .batt-shape::after {
    content: "";
    position: absolute;
    right: -6px; top: 8px;
    width: 4px; height: 12px;
    background: var(--text); border-radius: 0 2px 2px 0;
  }
  .batt-fill { height: 100%; border-radius: 2px; transition: width 0.5s ease, background 0.4s ease; }
  .batt-text { font-size: 22px; font-weight: 700; font-variant-numeric: tabular-nums; }
  .batt-sub { color: var(--dim); font-size: 11px; }

  .temp-row { display: flex; gap: 8px; flex-wrap: wrap; }
  .temp-pill {
    background: rgba(255,255,255,0.04);
    border: 1px solid rgba(255,255,255,0.06);
    padding: 6px 10px; border-radius: 8px;
    font-size: 11px;
    font-variant-numeric: tabular-nums;
  }
  .temp-pill b { color: var(--text); font-weight: 700; }

  .toast {
    position: fixed; bottom: 24px; left: 50%;
    transform: translateX(-50%) translateY(20px);
    background: var(--glass);
    backdrop-filter: blur(14px);
    border: 1px solid var(--glass-edge);
    padding: 12px 20px; border-radius: 12px;
    font-size: 13px;
    opacity: 0; pointer-events: none;
    transition: opacity 0.25s ease, transform 0.25s ease;
    z-index: 100;
    box-shadow: 0 8px 32px rgba(0,0,0,0.5);
  }
  .toast.show { opacity: 1; transform: translateX(-50%) translateY(0); }

  /* sysinfo bar */
  .sysinfo-grid {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(140px, 1fr));
    gap: 10px;
  }
  .sysinfo-cell {
    background: rgba(255,255,255,0.025);
    border: 1px solid rgba(255,255,255,0.04);
    border-radius: 10px;
    padding: 10px 12px;
  }
  .sysinfo-cell .l { color: var(--dim); font-size: 10px; text-transform: uppercase; letter-spacing: 1px; margin-bottom: 4px; }
  .sysinfo-cell .v { font-size: 13px; font-weight: 600; font-variant-numeric: tabular-nums; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .sysinfo-cell .v.small { font-size: 11px; font-weight: 400; color: var(--dim); }

  /* connections list */
  .conn-list {
    max-height: 280px; overflow-y: auto;
    font-size: 12px;
  }
  .conn-list::-webkit-scrollbar { width: 6px; }
  .conn-list::-webkit-scrollbar-thumb { background: rgba(120,180,255,0.2); border-radius: 3px; }
  .port-pill {
    display: inline-block;
    background: rgba(0,245,212,0.08);
    color: var(--neon);
    border: 1px solid rgba(0,245,212,0.2);
    padding: 2px 7px; border-radius: 5px;
    font-size: 11px; font-weight: 700;
    font-variant-numeric: tabular-nums;
    margin-right: 6px;
  }
  .ip-mono { font-family: "SF Mono", ui-monospace, monospace; color: var(--cyan); font-size: 12px; }

  /* docker */
  .docker-row {
    display: flex; align-items: center; gap: 10px;
    padding: 8px 10px;
    border-bottom: 1px solid rgba(255,255,255,0.04);
    font-size: 12px;
  }
  .docker-state {
    width: 8px; height: 8px; border-radius: 50%;
    box-shadow: 0 0 8px currentColor;
  }
  .docker-state.running { background: var(--green); color: var(--green); }
  .docker-state.exited { background: var(--red); color: var(--red); }
  .docker-state.paused { background: var(--yellow); color: var(--yellow); }

  /* public ip */
  .pip { display: flex; flex-direction: column; gap: 4px; }
  .pip-ip { font-size: 18px; font-weight: 800; font-variant-numeric: tabular-nums; color: var(--neon); text-shadow: 0 0 12px rgba(0,245,212,0.4); }
  .pip-loc { color: var(--dim); font-size: 12px; }
  .pip-isp { color: var(--text); font-size: 12px; }

  .modal-bg {
    position: fixed; inset: 0;
    background: rgba(0,0,0,0.7);
    backdrop-filter: blur(8px);
    display: none;
    align-items: center; justify-content: center;
    z-index: 200;
  }
  .modal-bg.show { display: flex; }
  .modal {
    background: var(--bg-1);
    border: 1px solid var(--glass-edge);
    border-radius: 16px;
    padding: 20px;
    max-width: 90vw; max-height: 90vh;
    box-shadow: 0 20px 60px rgba(0,0,0,0.6);
  }
  .modal img { max-width: 100%; max-height: 70vh; border-radius: 8px; display: block; }
  .modal .modal-actions { display: flex; gap: 10px; margin-top: 12px; justify-content: flex-end; }
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div class="brand"><div class="logo"></div>OPEN<span class="accent">STAT</span></div>
    <div class="meta">
      <span class="dot"></span><b id="host">—</b> · <span id="time">--:--:--</span> · uptime <span id="uptime">—</span> · load <span id="load">—</span> · built by <span class="built">OPENCLAW</span>
    </div>
    <div class="header-actions">
      <button class="iconbtn" id="notif-btn" title="Toggle browser notifications">🔔 alerts off</button>
      <button class="iconbtn" id="screen-btn" title="Capture host screen">📸 screenshot</button>
    </div>
  </header>

  <div class="grid">
    <div class="col">
      <div class="panel" id="cpu-panel">
        <h2>CPU <span class="tag" id="cpu-tag"></span></h2>
        <div class="cpu-top">
          <div class="big-num" id="cpu-avg">0%</div>
          <div class="cpu-meta">
            <div><span id="cpu-cores">—</span> cores · <span id="cpu-freq">—</span></div>
            <div>60s history</div>
          </div>
        </div>
        <canvas class="cpu-chart" id="cpu-chart"></canvas>
        <div class="hex-grid" id="cpu-hex"></div>
      </div>

      <div class="panel">
        <h2>Top Processes <span class="tag">click ✕ to kill</span></h2>
        <table>
          <thead><tr><th>PID</th><th>Process</th><th>User</th><th class="num">CPU</th><th class="num">MEM</th><th></th></tr></thead>
          <tbody id="procs"></tbody>
        </table>
      </div>

      <div class="panel">
        <h2>Network Connections <span class="tag"><span class="glow" id="conn-est">0</span> established · <span class="glow" id="conn-lis">0</span> listening</span></h2>
        <div class="conn-list" id="conns"></div>
      </div>

      <div class="panel" id="docker-panel" style="display:none">
        <h2>Docker <span class="tag" id="docker-tag">—</span></h2>
        <div id="docker"></div>
      </div>
    </div>

    <div class="col">
      <div class="panel">
        <h2>System <span class="tag" id="sys-model">—</span></h2>
        <div class="sysinfo-grid" id="sysinfo"></div>
      </div>

      <div class="panel">
        <h2>Memory <span class="glow" id="mem-glow">—</span></h2>
        <div id="mem"></div>
      </div>

      <div class="panel">
        <h2>Network <span class="tag" id="net-tag">live</span></h2>
        <div class="net-grid">
          <div class="net-cell"><div class="l">↓ Down</div><div class="v" id="rx" style="color: var(--green)">—</div></div>
          <div class="net-cell"><div class="l">↑ Up</div><div class="v" id="tx" style="color: var(--pink)">—</div></div>
        </div>
        <canvas class="net-chart" id="net-chart"></canvas>
        <div class="net-grid" style="margin-top:10px">
          <div class="net-cell"><div class="l">Total ↓</div><div class="v" id="rx-total" style="font-size:14px;color:var(--dim)">—</div></div>
          <div class="net-cell"><div class="l">Total ↑</div><div class="v" id="tx-total" style="font-size:14px;color:var(--dim)">—</div></div>
        </div>
      </div>

      <div class="panel" id="pip-panel">
        <h2>Public IP <span class="tag">cached 5m</span></h2>
        <div class="pip" id="pip"><div class="pip-loc">loading…</div></div>
      </div>

      <div class="panel">
        <h2>Listening Ports</h2>
        <div class="conn-list" id="ports"></div>
      </div>

      <div class="panel" id="batt-panel" style="display:none">
        <h2>Battery <span class="tag" id="batt-plug"></span></h2>
        <div class="batt-row">
          <div class="batt-shape"><div class="batt-fill" id="batt-fill"></div></div>
          <div>
            <div class="batt-text" id="batt-text">—</div>
            <div class="batt-sub" id="batt-sub">—</div>
          </div>
        </div>
      </div>

      <div class="panel" id="temp-panel" style="display:none">
        <h2>Sensors</h2>
        <div class="temp-row" id="temps"></div>
      </div>

      <div class="panel">
        <h2>Disks <span class="tag">I/O <span id="disk-io" class="glow">—</span></span></h2>
        <div id="disks"></div>
      </div>
    </div>
  </div>
</div>

<div class="modal-bg" id="modal-bg">
  <div class="modal">
    <img id="modal-img" alt="screenshot" />
    <div class="modal-actions">
      <a class="iconbtn" id="modal-dl" download="openstat-screenshot.png">⬇ download</a>
      <button class="iconbtn" onclick="document.getElementById('modal-bg').classList.remove('show')">close</button>
    </div>
  </div>
</div>

<div class="toast" id="toast"></div>

<script>
const COLOR_GREEN = '#2dd47f', COLOR_YELLOW = '#ffd166', COLOR_RED = '#ff5c7c';
function colorFor(pct) {
  if (pct < 50) return COLOR_GREEN;
  if (pct < 80) return COLOR_YELLOW;
  return COLOR_RED;
}
function barRow(label, pct, sub, color) {
  const c = color || colorFor(pct);
  const subHtml = sub ? `<div class="sub">${sub}</div>` : '';
  return `
    <div class="bar-row">
      <div class="label">${label}</div>
      <div class="bar"><div style="width:${pct.toFixed(1)}%;background:${c};box-shadow:0 0 12px ${c}66"></div></div>
      <div class="pct" style="color:${c}">${pct.toFixed(1)}%</div>
    </div>${subHtml}
  `;
}
function fmtRate(b) {
  if (b > 1e9) return (b/1e9).toFixed(2) + ' GB/s';
  if (b > 1e6) return (b/1e6).toFixed(2) + ' MB/s';
  if (b > 1e3) return (b/1e3).toFixed(1) + ' KB/s';
  return Math.max(0, b).toFixed(0) + ' B/s';
}
function showToast(msg) {
  const t = document.getElementById('toast');
  t.textContent = msg;
  t.classList.add('show');
  clearTimeout(showToast._t);
  showToast._t = setTimeout(() => t.classList.remove('show'), 2400);
}

document.addEventListener('mousemove', e => {
  document.querySelectorAll('.panel').forEach(p => {
    const r = p.getBoundingClientRect();
    p.style.setProperty('--mx', (e.clientX - r.left) + 'px');
    p.style.setProperty('--my', (e.clientY - r.top) + 'px');
  });
});

class Sparkline {
  constructor(canvas, maxPoints = 60) {
    this.canvas = canvas;
    this.ctx = canvas.getContext('2d');
    this.max = maxPoints;
    this.series = [];
    this.resize();
    window.addEventListener('resize', () => this.resize());
  }
  resize() {
    const dpr = window.devicePixelRatio || 1;
    const w = this.canvas.clientWidth, h = this.canvas.clientHeight;
    this.canvas.width = w * dpr; this.canvas.height = h * dpr;
    this.ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    this.w = w; this.h = h;
  }
  setSeries(series) { this.series = series; }
  draw() {
    const { ctx, w, h } = this;
    ctx.clearRect(0, 0, w, h);
    ctx.strokeStyle = 'rgba(120,180,255,0.05)';
    ctx.lineWidth = 1;
    for (let i = 0; i < 4; i++) {
      const y = (h / 4) * i + 0.5;
      ctx.beginPath(); ctx.moveTo(0, y); ctx.lineTo(w, y); ctx.stroke();
    }
    this.series.forEach(s => this.drawLine(s));
  }
  drawLine({ data, color, fill, max }) {
    if (!data.length) return;
    const { ctx, w, h } = this;
    const mx = max || 100;
    const step = w / (this.max - 1);
    ctx.beginPath();
    data.forEach((v, i) => {
      const x = i * step;
      const y = h - (Math.min(v, mx) / mx) * h;
      if (i === 0) ctx.moveTo(x, y); else ctx.lineTo(x, y);
    });
    if (fill) {
      const grad = ctx.createLinearGradient(0, 0, 0, h);
      grad.addColorStop(0, color + '55');
      grad.addColorStop(1, color + '00');
      ctx.lineTo(w, h); ctx.lineTo(0, h); ctx.closePath();
      ctx.fillStyle = grad; ctx.fill();
      ctx.beginPath();
      data.forEach((v, i) => {
        const x = i * step;
        const y = h - (Math.min(v, mx) / mx) * h;
        if (i === 0) ctx.moveTo(x, y); else ctx.lineTo(x, y);
      });
    }
    ctx.strokeStyle = color;
    ctx.lineWidth = 1.8;
    ctx.shadowColor = color; ctx.shadowBlur = 8;
    ctx.stroke();
    ctx.shadowBlur = 0;
  }
}

const cpuChart = new Sparkline(document.getElementById('cpu-chart'));
const netChart = new Sparkline(document.getElementById('net-chart'));
const cpuHist = [];
const rxHist = [], txHist = [];
let netMax = 1e5;
let notifOn = false;
let lastAlert = { cpu: 0, mem: 0 };

async function killProc(pid, name) {
  if (!confirm(`Kill process ${name} (PID ${pid})?`)) return;
  try {
    const r = await fetch('/api/kill?pid=' + pid, { method: 'POST' });
    const j = await r.json();
    showToast(j.ok ? `Killed ${name}` : `Failed: ${j.error || 'unknown'}`);
  } catch (e) {
    showToast('Error: ' + e.message);
  }
}
window.killProc = killProc;

document.getElementById('notif-btn').addEventListener('click', async () => {
  if (!('Notification' in window)) { showToast('Notifications not supported'); return; }
  if (Notification.permission !== 'granted') {
    const r = await Notification.requestPermission();
    if (r !== 'granted') { showToast('Notifications denied'); return; }
  }
  notifOn = !notifOn;
  const btn = document.getElementById('notif-btn');
  btn.textContent = notifOn ? '🔔 alerts on' : '🔔 alerts off';
  btn.classList.toggle('on', notifOn);
});

document.getElementById('screen-btn').addEventListener('click', async () => {
  showToast('Capturing screen…');
  try {
    const r = await fetch('/api/screenshot', { method: 'POST' });
    if (!r.ok) { const j = await r.json(); showToast('Failed: ' + (j.error || r.status)); return; }
    const blob = await r.blob();
    const url = URL.createObjectURL(blob);
    document.getElementById('modal-img').src = url;
    document.getElementById('modal-dl').href = url;
    document.getElementById('modal-bg').classList.add('show');
  } catch (e) { showToast('Error: ' + e.message); }
});
document.getElementById('modal-bg').addEventListener('click', e => {
  if (e.target.id === 'modal-bg') e.target.classList.remove('show');
});

function maybeAlert(d) {
  if (!notifOn || Notification.permission !== 'granted') return;
  const now = Date.now();
  if (d.cpu.avg > 90 && now - lastAlert.cpu > 60000) {
    new Notification('🔥 CPU spike', { body: `CPU at ${d.cpu.avg.toFixed(0)}% on ${d.host}`, silent: false });
    lastAlert.cpu = now;
  }
  if (d.memory.ram_percent > 90 && now - lastAlert.mem > 60000) {
    new Notification('💾 Memory pressure', { body: `RAM at ${d.memory.ram_percent.toFixed(0)}% on ${d.host}`, silent: false });
    lastAlert.mem = now;
  }
}

async function tick() {
  try {
    const r = await fetch('/api/stats');
    const d = await r.json();

    document.getElementById('host').textContent = d.host;
    document.getElementById('time').textContent = d.time;
    document.getElementById('uptime').textContent = d.uptime;
    document.getElementById('load').textContent =
      `${d.load['1m'].toFixed(2)} ${d.load['5m'].toFixed(2)} ${d.load['15m'].toFixed(2)}`;

    document.getElementById('cpu-avg').textContent = d.cpu.avg.toFixed(0) + '%';
    document.getElementById('cpu-cores').textContent = d.cpu.count;
    document.getElementById('cpu-freq').textContent = d.cpu.freq_mhz ? d.cpu.freq_mhz.toFixed(0) + ' MHz' : '—';
    document.getElementById('cpu-tag').textContent = d.platform;
    cpuHist.push(d.cpu.avg);
    while (cpuHist.length > 60) cpuHist.shift();
    cpuChart.setSeries([{ data: cpuHist, color: '#00f5d4', fill: true, max: 100 }]);
    cpuChart.draw();

    document.getElementById('cpu-hex').innerHTML = d.cpu.cores.map((p, i) => {
      const c = colorFor(p);
      return `<div class="hex" style="background:linear-gradient(135deg, ${c}33, ${c}11);box-shadow:inset 0 0 12px ${c}44, 0 0 ${Math.max(2, p/8)}px ${c}55">
        <div class="ci">C${i}</div><div class="cp" style="color:${c}">${p.toFixed(0)}</div>
      </div>`;
    }).join('');

    document.getElementById('mem-glow').textContent = d.memory.ram_percent.toFixed(0) + '%';
    document.getElementById('mem').innerHTML =
      barRow('RAM', d.memory.ram_percent, `${d.memory.ram_used_gb.toFixed(1)} / ${d.memory.ram_total_gb.toFixed(1)} GB · ${d.memory.ram_available_gb.toFixed(1)} GB free`) +
      barRow('Swap', d.memory.swap_percent, `${d.memory.swap_used_gb.toFixed(1)} / ${d.memory.swap_total_gb.toFixed(1)} GB`);

    document.getElementById('disks').innerHTML = d.disks.map(dk =>
      barRow(dk.mount.length > 10 ? '…' + dk.mount.slice(-9) : dk.mount, dk.percent, `${dk.used_gb.toFixed(0)} / ${dk.total_gb.toFixed(0)} GB`)
    ).join('') || '<div class="sub">no disks</div>';
    document.getElementById('disk-io').textContent =
      `${fmtRate(d.disk_io.read_bytes_per_sec)} R · ${fmtRate(d.disk_io.write_bytes_per_sec)} W`;

    document.getElementById('rx').textContent = fmtRate(d.network.rx_bytes_per_sec);
    document.getElementById('tx').textContent = fmtRate(d.network.tx_bytes_per_sec);
    document.getElementById('rx-total').textContent = d.network.rx_total_gb.toFixed(2) + ' GB';
    document.getElementById('tx-total').textContent = d.network.tx_total_gb.toFixed(2) + ' GB';
    rxHist.push(d.network.rx_bytes_per_sec);
    txHist.push(d.network.tx_bytes_per_sec);
    while (rxHist.length > 60) rxHist.shift();
    while (txHist.length > 60) txHist.shift();
    const peak = Math.max(...rxHist, ...txHist, 1e5);
    netMax = netMax * 0.9 + peak * 0.1;
    netChart.setSeries([
      { data: rxHist, color: '#2dd47f', fill: true, max: netMax },
      { data: txHist, color: '#ff3d8a', fill: true, max: netMax },
    ]);
    netChart.draw();
    document.getElementById('net-tag').textContent = 'peak ' + fmtRate(netMax);

    if (d.battery) {
      document.getElementById('batt-panel').style.display = '';
      const bc = colorFor(100 - d.battery.percent);
      document.getElementById('batt-fill').style.width = d.battery.percent.toFixed(1) + '%';
      document.getElementById('batt-fill').style.background = bc;
      document.getElementById('batt-fill').style.boxShadow = '0 0 12px ' + bc + '88';
      document.getElementById('batt-text').textContent = d.battery.percent.toFixed(0) + '%';
      document.getElementById('batt-plug').textContent = d.battery.plugged ? '⚡ plugged' : '🔋 on battery';
      let sub = d.battery.plugged ? 'charging / full' : 'discharging';
      if (d.battery.secs_left) {
        const h = Math.floor(d.battery.secs_left / 3600);
        const m = Math.floor((d.battery.secs_left % 3600) / 60);
        sub = `${h}h ${m}m remaining`;
      }
      document.getElementById('batt-sub').textContent = sub;
    }

    if (d.temps && d.temps.length) {
      document.getElementById('temp-panel').style.display = '';
      document.getElementById('temps').innerHTML = d.temps.map(t => {
        const high = t.high || 90;
        const c = colorFor((t.current / high) * 100);
        return `<div class="temp-pill"><b style="color:${c}">${t.current.toFixed(0)}°</b> ${t.name}</div>`;
      }).join('');
    }

    document.getElementById('procs').innerHTML = d.processes.map(p => `
      <tr class="proc">
        <td style="color:var(--dim)">${p.pid}</td>
        <td><b>${p.name}</b></td>
        <td style="color:var(--dim)">${p.user || '—'}</td>
        <td class="num" style="color:var(--cyan)">${p.cpu.toFixed(1)}</td>
        <td class="num" style="color:var(--neon-2)">${p.mem.toFixed(1)}</td>
        <td class="num"><button class="killbtn" onclick="killProc(${p.pid},'${(p.name||'').replace(/'/g,'')}')">✕</button></td>
      </tr>
    `).join('');

    maybeAlert(d);
  } catch (e) { console.error(e); }
}

async function tickConn() {
  try {
    const r = await fetch('/api/connections');
    const d = await r.json();
    document.getElementById('conn-est').textContent = d.established_count;
    document.getElementById('conn-lis').textContent = d.listening_count;
    document.getElementById('conns').innerHTML = d.top_remotes.length ? d.top_remotes.map(c => `
      <div class="docker-row">
        <span class="port-pill">×${c.count}</span>
        <span class="ip-mono">${c.ip}</span>
        <span style="color:var(--dim);margin-left:auto">${c.proc}</span>
      </div>
    `).join('') : '<div class="sub" style="padding-left:0">no outbound connections</div>';
    document.getElementById('ports').innerHTML = d.listening.length ? d.listening.map(l => `
      <div class="docker-row">
        <span class="port-pill">${l.port}</span>
        <span style="color:var(--dim)">${l.proto.toUpperCase()}</span>
        <span class="ip-mono" style="font-size:11px">${l.ip}</span>
        <span style="color:var(--text);margin-left:auto"><b>${l.proc}</b></span>
      </div>
    `).join('') : '<div class="sub" style="padding-left:0">no listening ports</div>';
  } catch (e) { console.error(e); }
}

async function tickDocker() {
  try {
    const r = await fetch('/api/docker');
    const d = await r.json();
    if (!d.available) return;
    const panel = document.getElementById('docker-panel');
    panel.style.display = '';
    document.getElementById('docker-tag').textContent =
      d.containers.length + ' containers · ' + d.containers.filter(c => c.state === 'running').length + ' running';
    document.getElementById('docker').innerHTML = d.containers.length ? d.containers.map(c => `
      <div class="docker-row">
        <span class="docker-state ${c.state}"></span>
        <span style="font-weight:700">${c.name}</span>
        <span style="color:var(--dim);font-size:11px">${c.image}</span>
        <span style="color:var(--dim);margin-left:auto;font-size:11px">${c.status}</span>
      </div>
    `).join('') : '<div class="sub" style="padding-left:0">no containers</div>';
  } catch (e) {}
}

async function loadSysinfo() {
  try {
    const r = await fetch('/api/sysinfo');
    const d = await r.json();
    document.getElementById('sys-model').textContent = d.model || d.arch;
    const cells = [
      ['OS', d.os],
      ['Kernel', d.kernel],
      ['Arch', d.arch],
      ['CPU', d.cpu_model],
      ['Cores', `${d.cores_physical}p / ${d.cores_logical}l`],
      ['RAM', d.ram_total_gb + ' GB'],
      ['Python', d.python],
      ['User', d.user],
      ['Processes', d.process_count],
    ];
    document.getElementById('sysinfo').innerHTML = cells.map(([l, v]) =>
      `<div class="sysinfo-cell"><div class="l">${l}</div><div class="v" title="${v}">${v}</div></div>`
    ).join('');
  } catch (e) {}
}

async function loadPublicIp() {
  try {
    const r = await fetch('/api/publicip');
    const d = await r.json();
    if (d.error) {
      document.getElementById('pip').innerHTML = `<div class="pip-loc">⚠ ${d.error}</div>`;
      return;
    }
    document.getElementById('pip').innerHTML = `
      <div class="pip-ip">${d.ip_masked || '—'}</div>
      <div class="pip-loc">${[d.city, d.region, d.country].filter(Boolean).join(', ') || '—'}</div>
      <div class="pip-isp">${d.org || ''}</div>
    `;
  } catch (e) {
    document.getElementById('pip').innerHTML = `<div class="pip-loc">⚠ ${e.message}</div>`;
  }
}

tick(); loadSysinfo(); loadPublicIp(); tickConn(); tickDocker();
setInterval(tick, 1000);
setInterval(tickConn, 3000);
setInterval(tickDocker, 5000);
setInterval(loadPublicIp, 300000);
</script>
</body>
</html>
"""


class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        pass

    def _json(self, status, payload):
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path in ("/", "/index.html"):
            body = INDEX_HTML.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif self.path == "/api/stats":
            self._json(200, collect_stats())
        elif self.path == "/api/connections":
            self._json(200, collect_connections())
        elif self.path == "/api/docker":
            self._json(200, collect_docker())
        elif self.path == "/api/sysinfo":
            self._json(200, collect_sysinfo())
        elif self.path == "/api/publicip":
            self._json(200, collect_public_ip())
        else:
            self.send_error(404)

    def do_POST(self):
        if self.path.startswith("/api/kill"):
            try:
                from urllib.parse import urlparse, parse_qs
                qs = parse_qs(urlparse(self.path).query)
                pid = int(qs.get("pid", [0])[0])
                if pid <= 1:
                    self._json(400, {"ok": False, "error": "invalid pid"})
                    return
                os.kill(pid, signal.SIGTERM)
                self._json(200, {"ok": True, "pid": pid})
            except ProcessLookupError:
                self._json(404, {"ok": False, "error": "no such process"})
            except PermissionError:
                self._json(403, {"ok": False, "error": "permission denied"})
            except Exception as e:
                self._json(500, {"ok": False, "error": str(e)})
        elif self.path == "/api/screenshot":
            try:
                if not shutil.which("screencapture"):
                    self._json(400, {"ok": False, "error": "screencapture not available (macOS only)"})
                    return
                tmp = tempfile.NamedTemporaryFile(suffix=".png", delete=False)
                tmp.close()
                subprocess.run(["screencapture", "-x", tmp.name], check=True, timeout=5)
                with open(tmp.name, "rb") as f:
                    data = f.read()
                os.unlink(tmp.name)
                self.send_response(200)
                self.send_header("Content-Type", "image/png")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)
            except subprocess.TimeoutExpired:
                self._json(500, {"ok": False, "error": "timeout"})
            except Exception as e:
                self._json(500, {"ok": False, "error": str(e)})
        else:
            self.send_error(404)


def main():
    psutil.cpu_percent(percpu=True)
    psutil.cpu_percent()
    host, port = "0.0.0.0", 8008
    server = ThreadingHTTPServer((host, port), Handler)
    print(f"openstat-web listening on http://{host}:{port}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("openstat-web closed.")


if __name__ == "__main__":
    main()
