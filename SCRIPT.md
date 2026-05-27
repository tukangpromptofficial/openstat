# Project-008: OpenStat — Live System Monitor TUI

## Hook
"Chatbot lain cuma bisa kasih kode system monitor. OPENCLAW langsung jalanin di terminal — live, full color, real-time."

## Concept
Terminal dashboard yang nge-monitor sistem komputer secara real-time. Per-core CPU, memory, swap, disk per-partition, network throughput, top processes — semua nge-update 2x per detik dengan warna dinamis (hijau/kuning/merah).

## Tech
- Python 3
- `psutil` — system metrics
- `rich` — TUI rendering (panels, progress bars, live refresh)
- Zero config, satu file (`openstat.py`)

## Features
- Per-core CPU bars dengan color threshold (50% / 80%)
- RAM + Swap usage dengan absolute values (GB)
- Disk usage per mount point
- Network rate (download/upload per detik + total transfer)
- Top 8 processes sorted by CPU
- Header dengan jam + uptime
- Full-screen live mode (Ctrl+C to exit)

## Script (TikTok format)

**[Face hook — close-up]**
"Lo pernah ngerasa htop tuh ngebosenin? Hitam putih, gitu doang."

**[Cut — flip camera ke terminal]**
"Gue suruh OPENCLAW bikin system monitor versi sendiri. Bukan kasih tutorial — langsung jalanin."

**[Show terminal — openstat running]**
"Liat nih. CPU per-core, real-time. Warna ganti otomatis: ijo aman, kuning siaga, merah panik."

**[Pan ke memory + network section]**
"Memory, swap, disk, network throughput — semua nge-update tiap setengah detik."

**[Trigger CPU load — kasih buat bars naik]**
"Coba kasih beban — bars langsung naik. Ini bukan mockup, ini live data dari sistem gue."

**[Cut — face]**
"Chatbot lain bakal kasih lo 200 baris kode terus suruh debug sendiri. OPENCLAW: bikin, jalanin, kasih liat hasilnya. Bedanya disitu."

## CTA
"Mau bot yang bisa jalanin kode sendiri di mesin lo? Link di bio."

## Run Command
```bash
cd projects/Project-008
python3 openstat.py
```

## Tags
#openclaw #terminal #python #systemmonitor #devtools #automation
