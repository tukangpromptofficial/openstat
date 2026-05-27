#!/usr/bin/env python3
"""OpenStat — live system monitor TUI. Built by OPENCLAW."""

import time
from datetime import datetime

import psutil
from rich.console import Console
from rich.layout import Layout
from rich.live import Live
from rich.panel import Panel
from rich.progress_bar import ProgressBar
from rich.table import Table
from rich.text import Text
from rich.align import Align


console = Console()


def color_for(pct: float) -> str:
    if pct < 50:
        return "green"
    if pct < 80:
        return "yellow"
    return "red"


def bar(pct: float, width: int = 30) -> Text:
    filled = int(width * pct / 100)
    color = color_for(pct)
    t = Text()
    t.append("█" * filled, style=color)
    t.append("░" * (width - filled), style="grey37")
    t.append(f" {pct:5.1f}%", style=f"bold {color}")
    return t


def cpu_panel() -> Panel:
    per_core = psutil.cpu_percent(percpu=True)
    freq = psutil.cpu_freq()
    table = Table.grid(padding=(0, 1))
    table.add_column(justify="right", style="cyan")
    table.add_column()
    for i, pct in enumerate(per_core):
        table.add_row(f"Core {i}", bar(pct))
    title = f"[bold cyan]CPU[/bold cyan]  [dim]{len(per_core)} cores"
    if freq:
        title += f" · {freq.current:.0f} MHz[/dim]"
    return Panel(table, title=title, border_style="cyan")


def mem_panel() -> Panel:
    vm = psutil.virtual_memory()
    sw = psutil.swap_memory()
    table = Table.grid(padding=(0, 1))
    table.add_column(justify="right", style="magenta")
    table.add_column()
    table.add_row("RAM", bar(vm.percent))
    table.add_row("", Text(f"{vm.used/1e9:.1f} / {vm.total/1e9:.1f} GB", style="dim"))
    table.add_row("Swap", bar(sw.percent))
    table.add_row("", Text(f"{sw.used/1e9:.1f} / {sw.total/1e9:.1f} GB", style="dim"))
    return Panel(table, title="[bold magenta]MEMORY[/bold magenta]", border_style="magenta")


def disk_panel() -> Panel:
    table = Table.grid(padding=(0, 1))
    table.add_column(justify="right", style="yellow")
    table.add_column()
    for part in psutil.disk_partitions(all=False):
        try:
            u = psutil.disk_usage(part.mountpoint)
        except PermissionError:
            continue
        table.add_row(part.mountpoint[:14], bar(u.percent))
        table.add_row("", Text(f"{u.used/1e9:.0f} / {u.total/1e9:.0f} GB", style="dim"))
    return Panel(table, title="[bold yellow]DISK[/bold yellow]", border_style="yellow")


_last_net = {"t": time.time(), "rx": 0, "tx": 0}


def net_panel() -> Panel:
    now = time.time()
    io = psutil.net_io_counters()
    dt = max(now - _last_net["t"], 0.001)
    rx_rate = (io.bytes_recv - _last_net["rx"]) / dt if _last_net["rx"] else 0
    tx_rate = (io.bytes_sent - _last_net["tx"]) / dt if _last_net["tx"] else 0
    _last_net.update(t=now, rx=io.bytes_recv, tx=io.bytes_sent)

    def fmt(b):
        if b > 1e6:
            return f"{b/1e6:.2f} MB/s"
        if b > 1e3:
            return f"{b/1e3:.1f} KB/s"
        return f"{b:.0f} B/s"

    table = Table.grid(padding=(0, 1))
    table.add_column(justify="right", style="blue")
    table.add_column(style="bold")
    table.add_row("↓ Down", Text(fmt(rx_rate), style="bold green"))
    table.add_row("↑ Up", Text(fmt(tx_rate), style="bold red"))
    table.add_row("Total ↓", Text(f"{io.bytes_recv/1e9:.2f} GB", style="dim"))
    table.add_row("Total ↑", Text(f"{io.bytes_sent/1e9:.2f} GB", style="dim"))
    return Panel(table, title="[bold blue]NETWORK[/bold blue]", border_style="blue")


def proc_panel() -> Panel:
    procs = []
    for p in psutil.process_iter(["pid", "name", "cpu_percent", "memory_percent"]):
        try:
            procs.append(p.info)
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            pass
    procs.sort(key=lambda x: x.get("cpu_percent") or 0, reverse=True)
    top = procs[:8]

    table = Table(show_header=True, header_style="bold white on red", expand=True)
    table.add_column("PID", justify="right", style="dim", width=7)
    table.add_column("Process", style="bold")
    table.add_column("CPU %", justify="right", style="cyan", width=8)
    table.add_column("MEM %", justify="right", style="magenta", width=8)
    for p in top:
        cpu = p.get("cpu_percent") or 0
        mem = p.get("memory_percent") or 0
        table.add_row(
            str(p["pid"]),
            (p["name"] or "?")[:30],
            f"{cpu:.1f}",
            f"{mem:.1f}",
        )
    return Panel(table, title="[bold red]TOP PROCESSES[/bold red]", border_style="red")


def header_panel() -> Panel:
    boot = datetime.fromtimestamp(psutil.boot_time())
    uptime = datetime.now() - boot
    hours = int(uptime.total_seconds() // 3600)
    mins = int((uptime.total_seconds() % 3600) // 60)
    now = datetime.now().strftime("%H:%M:%S")
    text = Text()
    text.append("⚡ OPENSTAT ", style="bold white on red")
    text.append(f"  {now}  ", style="bold")
    text.append(f"·  uptime {hours}h {mins}m  ", style="dim")
    text.append("·  built by OPENCLAW", style="bold cyan")
    return Panel(Align.center(text), border_style="white")


def build_layout() -> Layout:
    layout = Layout()
    layout.split_column(
        Layout(name="header", size=3),
        Layout(name="body"),
        Layout(name="procs", size=12),
    )
    layout["body"].split_row(
        Layout(name="cpu", ratio=2),
        Layout(name="right"),
    )
    layout["right"].split_column(
        Layout(name="mem"),
        Layout(name="disk"),
        Layout(name="net"),
    )
    return layout


def render(layout: Layout) -> Layout:
    layout["header"].update(header_panel())
    layout["cpu"].update(cpu_panel())
    layout["mem"].update(mem_panel())
    layout["disk"].update(disk_panel())
    layout["net"].update(net_panel())
    layout["procs"].update(proc_panel())
    return layout


def main() -> None:
    layout = build_layout()
    psutil.cpu_percent(percpu=True)
    try:
        with Live(render(layout), console=console, refresh_per_second=2, screen=True) as live:
            while True:
                time.sleep(0.5)
                live.update(render(layout))
    except KeyboardInterrupt:
        console.print("[bold cyan]openstat closed.[/bold cyan]")


if __name__ == "__main__":
    main()
