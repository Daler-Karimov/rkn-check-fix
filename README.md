# RKN Check & Fix

Network diagnostics tool for Windows. Written in Python, no pip dependencies — stdlib only.

Originally built to figure out why Steam was lagging, SpeedTest was hanging for 5 seconds on start, and Discord kept dropping on a gigabit connection. Grew from there into a general-purpose network troubleshooter.

## What it checks

- **Windows TCP stack** — Auto-Tuning, ECN, heuristics. You'd be surprised how often someone ran `netsh int tcp set global autotuninglevel=disabled` years ago following some random guide and forgot about it.
- **Adapter metrics** — catches the situation where Radmin VPN or Amnezia silently hijacks all traffic because their interface metric is lower than Ethernet.
- **WPAD / proxy** — WPAD auto-detect is a common cause of the infamous 5-second SpeedTest freeze.
- **DNS** — resolves domains via system DNS and DoH (Google, Cloudflare) in parallel, compares results. If IPs don't match, your ISP is rewriting records. Also checks DoT (port 853) and direct resolvers on UDP 53.
- **ICMP** — pings 8.8.8.8, 1.1.1.1, google.com, yandex. Calculates jitter.
- **IPv6 black holes** — if AAAA records resolve but TCP over IPv6 times out, browsers waste 3-5 seconds on Happy Eyeballs fallback. Very common with Russian ISPs.
- **Cold start** — 8 TCP connections in a row + 5 second pause + one more. If the first connection is 3x+ slower than the rest, NAT/DPI is dropping session state.
- **HTTP phases** — breaks down an HTTPS request into phases (DNS → TCP → TLS → TTFB → Download) and shows where the time is actually spent.
- **DPI and blocking** — tests blocked domains (discord.com, instagram.com, etc.):
  - Direct TLS handshake
  - ClientHello fragmentation (SNI filter bypass)
  - HTTP Host Case Bypass (`hOsT:` instead of `Host:`)
  - HTTP Packet Split (send `G` + delay + `ET /...`)
  - L4-25 fragmentation (2-byte chunks)
  - TCP POST payload (32-64KB body)
- **Steam CM** — connects to Steam Connection Managers over TCP and UDP, checks reachability.
- **MTU** — binary search for optimal MTU via `ping -f -l`.
- **Traceroute / MTR** — trace to Steam and Google with per-hop loss stats.
- **Download speed** — downloads test files from several CDNs, plots the speed curve.
- **Bufferbloat** — pings during download to catch latency spikes under load.
- **VPN and bypass tools** — detects running GoodbyeDPI, zapret, Amnezia, Radmin, etc.

## How to run

```
python main.py
```

Or use `start.bat` — it just runs `python main.py` with the correct codepage.

It'll ask for a language (Russian/English) on start, then run all tests sequentially. Takes about 3-5 minutes.

## Output

1. **Console log** with results for each test (`[OK]`, `[!!]`, `[??]`)
2. **`diag_<timestamp>.txt`** — full copy of the console output
3. **`repair_network.ps1`** — PowerShell script with fixes tailored to your specific system. Generated dynamically based on what the diagnostics actually found. Only includes fixes you actually need.

## Repair script

`repair_network.ps1` is auto-generated and may include:

- Disabling WPAD
- Enabling TCP Auto-Tuning
- Disabling ECN
- Adjusting VPN adapter metrics
- Optimizing MTU
- Flushing DNS cache
- Disabling IPv6 (if a black hole is detected)

Two ways to run it:
- Accept the prompt at the end of diagnostics
- Run `run_repair.bat` manually any time — it handles UAC elevation on its own

## Project structure

```
main.py        — entry point, test orchestrator
utils.py       — shared helpers, constants, logging
probes.py      — all diagnostic tests
reporter.py    — final report and repair script generator
start.bat      — launches diagnostics
run_repair.bat — launches repair script with admin elevation
```

## Requirements

- Windows 10/11
- Python 3.8+
- No pip dependencies — stdlib only

Will run on Linux/macOS, but Windows-specific tests (netsh, powershell, registry) will be skipped.

## Notes

- Nothing is sent anywhere. All requests go to public DNS, test endpoints, and Steam API only.
- Best to run without a VPN for an accurate picture of what your ISP is actually doing.
- `repair_network.ps1` is overwritten on every diagnostic run, so it always contains up-to-date fixes.
