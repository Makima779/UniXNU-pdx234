#!/usr/bin/env python3
"""Standardized 20s BENCH_SWIPE runner over usbmuxd port 27027.
Runs N iterations (default 3), checks mid-run d0 freq & GPU level=8 to catch empty swipes,
computes exact flip deltas / 20.0s, GPU avg us, fault counters, and median FPS.
"""
import argparse
import json
import plistlib
import re
import socket
import statistics
import struct
import sys
import time
from pathlib import Path


def rx(s, n):
    b = bytearray()
    while len(b) < n:
        c = s.recv(n - len(b))
        if not c:
            raise EOFError
        b += c
    return bytes(b)


def rpc(s, p):
    d = plistlib.dumps(p)
    s.sendall(struct.pack("<IIII", 16 + len(d), 1, 8, 1) + d)
    ln = struct.unpack("<IIII", rx(s, 16))[0]
    return plistlib.loads(rx(s, ln - 16))


def conn():
    s = socket.create_connection(("127.0.0.1", 27015), 2)
    devs = rpc(s, {"MessageType": "ListDevices", "ClientVersionString": "b", "ProgName": "b"}).get("DeviceList", [])
    s.close()
    if not devs:
        return None
    s = socket.create_connection(("127.0.0.1", 27015), 2)
    r = rpc(s, {"MessageType": "Connect", "DeviceID": devs[0]["DeviceID"], "PortNumber": socket.htons(27027), "ClientVersionString": "b", "ProgName": "b"})
    if r.get("Number") != 0:
        s.close()
        return None
    return s


def send(cmd, wait=2.5):
    s = conn()
    if not s:
        raise RuntimeError(f"27027 connect failed for {cmd}")
    s.sendall((cmd + "\n").encode())
    end = time.time() + wait
    s.settimeout(0.8)
    out = []
    while time.time() < end:
        try:
            c = s.recv(65536)
            if not c:
                break
            out.append(c)
        except socket.timeout:
            if out:
                break
    s.close()
    return b"".join(out).decode("utf-8", "replace")


def parse_perf(text):
    d = {}
    m = re.search(r"swap:.*?copy=(\d+).*?blank=(\d+).*?flips=(\d+)", text)
    if m:
        d["copy"], d["blank"], d["flips"] = map(int, m.groups())
    m = re.search(r"gpu_jobs: timed=(\d+).*?>8ms=(\d+).*?>16ms=(\d+).*?sum_us=(\d+)", text)
    if m:
        d["gpu_jobs"], d["gpu_gt8"], d["gpu_gt16"], d["gpu_sum_us"] = map(int, m.groups())
    m = re.search(r"gpu_recovery: hangs=(\d+) restarts=(\d+) failed=(\d+).*?faults=(\d+)", text)
    if m:
        d["gpu_faults"] = sum(map(int, m.groups()))
    m = re.search(r"panel_dsi:.*?error=(\d+).*?observed_hz=(\d+).*?failures=(\d+) poisoned=(\d+).*?te=(\d+/\d+)", text)
    if m:
        d["panel_err"] = int(m.group(1)) + int(m.group(3)) + int(m.group(4))
        d["hz"] = int(m.group(2))
        d["te"] = m.group(5)
    m = re.search(r"d0:e1 c(\d+) v\d+@(\d+)", text)
    if m:
        d["d0_cur_mhz"], d["d0_vote_mhz"] = map(int, m.groups())
    m = re.search(r"dcvs_detail: busy=(\d+)% level=(\d+)", text)
    if m:
        d["gpu_busy_pct"], d["gpu_level"] = map(int, m.groups())
    m = re.search(r"disp_pm: sleep=(\d+) sleeping=(\d+) wake=(\d+)", text)
    if m:
        d["sleep"], d["sleeping"], d["wake"] = map(int, m.groups())
    return d


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--runs", type=int, default=3)
    ap.add_argument("--out", default=None, help="Optional directory to save raw logs and summary JSON")
    args = ap.parse_args()

    out_dir = Path(args.out) if args.out else None
    if out_dir:
        out_dir.mkdir(parents=True, exist_ok=True)

    results = []
    for i in range(1, args.runs + 1):
        # Ensure previous gesture is idle
        for _ in range(10):
            gs = send("GESTURE_STATUS", 1.5)
            if "active=0" in gs:
                break
            time.sleep(1.0)

        before_raw = send("PERF", 2.5)
        before = parse_perf(before_raw)
        q = send("BENCH_SWIPE", 2.0).strip()
        t0 = time.time()

        # Mid-window check at ~10s to verify live d0 boost & GPU level=8
        time.sleep(10.0)
        mid_raw = send("PERF", 2.5)
        mid = parse_perf(mid_raw)

        # Wait for full 20s gesture to finish + settle
        rem = 21.2 - (time.time() - t0)
        if rem > 0:
            time.sleep(rem)
        for _ in range(10):
            gs = send("GESTURE_STATUS", 1.5)
            if "active=0" in gs:
                break
            time.sleep(0.5)

        after_raw = send("PERF", 2.5)
        after = parse_perf(after_raw)

        flips = after.get("flips", 0) - before.get("flips", 0)
        jobs = after.get("gpu_jobs", 0) - before.get("gpu_jobs", 0)
        sum_us = after.get("gpu_sum_us", 0) - before.get("gpu_sum_us", 0)
        fps = flips / 20.0
        gpu_avg = (sum_us / jobs) if jobs > 0 else 0.0
        valid = (flips >= 100) and (mid.get("gpu_level", 0) >= 6 or mid.get("d0_cur_mhz", 0) >= 1000)

        row = {
            "run": i,
            "queued": q,
            "flips": flips,
            "fps_20s": round(fps, 2),
            "gpu_jobs": jobs,
            "gpu_avg_us": round(gpu_avg, 1),
            "mid_d0_mhz": mid.get("d0_cur_mhz"),
            "mid_gpu_level": mid.get("gpu_level"),
            "mid_gpu_busy_pct": mid.get("gpu_busy_pct"),
            "gpu_faults": after.get("gpu_faults", 0),
            "panel_err": after.get("panel_err", 0),
            "te": after.get("te"),
            "valid": valid,
        }
        results.append(row)
        print(
            f"[Run {i}/{args.runs}] flips={flips} fps={fps:.2f} gpu_avg={gpu_avg:.0f}us "
            f"mid_d0={row['mid_d0_mhz']}MHz mid_gpu=L{row['mid_gpu_level']}/{row['mid_gpu_busy_pct']}% "
            f"faults={row['gpu_faults']}/{row['panel_err']} te={row['te']} valid={valid}"
        )
        if out_dir:
            (out_dir / f"bench-run{i}.log").write_text(
                f"=== BEFORE ===\n{before_raw}\n=== QUEUE ===\n{q}\n=== MID ===\n{mid_raw}\n=== AFTER ===\n{after_raw}\n",
                encoding="utf-8",
            )
        if i < args.runs:
            time.sleep(2.0)

    valid_fps = [r["fps_20s"] for r in results if r["valid"]]
    summary = {
        "runs": results,
        "valid_count": len(valid_fps),
        "median_fps": round(statistics.median(valid_fps), 2) if valid_fps else 0.0,
    }
    print(f"SUMMARY: valid={summary['valid_count']}/{args.runs} median_fps={summary['median_fps']:.2f}")
    if out_dir:
        (out_dir / "bench-summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
