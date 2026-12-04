#!/usr/bin/env python3
"""
broker_monitor.py - log Mosquitto and Raspberry Pi resource usage (no extra packages needed).

Run on the Raspberry Pi during the MQTT experiment:
    python3 broker_monitor.py --out broker_usage.csv
Stop with Ctrl+C after the publisher prints "# END".

Columns:
    pi_time            Unix time (s) on the Pi clock
    mosq_cpu_percent   CPU used by the mosquitto process (% of ONE core)
    mosq_rss_kb        resident memory of mosquitto (kB)
    mosq_threads       number of threads
    sys_cpu_percent    whole-system CPU utilisation (% of all cores)
    sys_mem_used_kb    used system memory (MemTotal - MemAvailable)
    load1              1-minute load average
    cpu_temp_c         SoC temperature
    net_rx_bytes / net_tx_bytes   cumulative bytes on the active network interface
"""
import argparse
import os
import subprocess
import sys
import time

CLK_TCK = os.sysconf(os.sysconf_names["SC_CLK_TCK"])


def find_pid():
    try:
        out = subprocess.check_output(["pidof", "mosquitto"], text=True).split()
        return int(out[0])
    except Exception:
        return None


def proc_times(pid):
    with open(f"/proc/{pid}/stat") as fh:
        fields = fh.read().rsplit(")", 1)[1].split()
    return int(fields[11]) + int(fields[12])  # utime + stime (ticks)


def proc_status(pid):
    rss = threads = 0
    with open(f"/proc/{pid}/status") as fh:
        for line in fh:
            if line.startswith("VmRSS:"):
                rss = int(line.split()[1])
            elif line.startswith("Threads:"):
                threads = int(line.split()[1])
    return rss, threads


def sys_cpu():
    with open("/proc/stat") as fh:
        vals = list(map(int, fh.readline().split()[1:]))
    idle = vals[3] + vals[4]
    return sum(vals), idle


def mem_used():
    info = {}
    with open("/proc/meminfo") as fh:
        for line in fh:
            k, v = line.split(":", 1)
            info[k] = int(v.split()[0])
    return info["MemTotal"] - info.get("MemAvailable", info["MemFree"])


def cpu_temp():
    try:
        with open("/sys/class/thermal/thermal_zone0/temp") as fh:
            return int(fh.read()) / 1000
    except Exception:
        return float("nan")


def net_bytes(iface):
    try:
        with open(f"/sys/class/net/{iface}/statistics/rx_bytes") as a, open(f"/sys/class/net/{iface}/statistics/tx_bytes") as b:
            return int(a.read()), int(b.read())
    except Exception:
        return 0, 0


def default_iface():
    try:
        out = subprocess.check_output(["ip", "route", "show", "default"], text=True).split()
        return out[out.index("dev") + 1]
    except Exception:
        return "wlan0"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="broker_usage.csv")
    ap.add_argument("--interval", type=float, default=1.0)
    ap.add_argument("--iface", default=None)
    args = ap.parse_args()

    pid = find_pid()
    if pid is None:
        sys.exit("mosquitto is not running. Start it with: sudo systemctl start mosquitto")
    iface = args.iface or default_iface()
    with open("/proc/cpuinfo") as fh:
        model = [l.split(":", 1)[1].strip() for l in fh if l.startswith("Model")]
    ncpu = os.cpu_count()
    print(f"Monitoring mosquitto pid={pid} on {model[0] if model else 'unknown'} ({ncpu} cores), iface={iface}")
    print(f"Writing {args.out} every {args.interval}s - press Ctrl+C to stop")

    with open(args.out, "w") as out:
        out.write(f"# device,{model[0] if model else 'unknown'},cores,{ncpu},iface,{iface},pid,{pid}\n")
        out.write("pi_time,mosq_cpu_percent,mosq_rss_kb,mosq_threads,sys_cpu_percent,sys_mem_used_kb,load1,cpu_temp_c,net_rx_bytes,net_tx_bytes\n")
        p_prev, (s_tot_prev, s_idle_prev), t_prev = proc_times(pid), sys_cpu(), time.monotonic()
        try:
            while True:
                time.sleep(args.interval)
                now_m = time.monotonic()
                try:
                    p_now = proc_times(pid)
                    rss, threads = proc_status(pid)
                except FileNotFoundError:
                    pid = find_pid()
                    if pid is None:
                        print("mosquitto stopped")
                        break
                    p_prev = proc_times(pid)
                    continue
                s_tot, s_idle = sys_cpu()
                dt = now_m - t_prev
                mosq_cpu = 100.0 * (p_now - p_prev) / CLK_TCK / dt
                sys_cpu_pct = 100.0 * (1 - (s_idle - s_idle_prev) / max(1, s_tot - s_tot_prev))
                rx, tx = net_bytes(iface)
                with open("/proc/loadavg") as fh:
                    load1 = float(fh.read().split()[0])
                out.write(f"{time.time():.3f},{mosq_cpu:.2f},{rss},{threads},{sys_cpu_pct:.2f},{mem_used()},{load1:.2f},{cpu_temp():.1f},{rx},{tx}\n")
                out.flush()
                p_prev, s_tot_prev, s_idle_prev, t_prev = p_now, s_tot, s_idle, now_m
        except KeyboardInterrupt:
            pass
    print("Stopped.")


if __name__ == "__main__":
    main()
