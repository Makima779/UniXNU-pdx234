#!/usr/bin/env python3
"""设备信任状态探测（自造轮子，不依赖第三方库）。
经 AMDS usbmuxd(27015) 读主机配对记录 → 连设备 lockdown(62078) → StartSession：
  trusted   设备已信任本机（会话建立）
  untrusted 设备不认本机 HostID（信任弹窗未点或点了不信任）
  nopair    主机没有该设备的配对记录
  down      连不上
  python trust.py            打印状态
"""
import plistlib
import socket
import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import bench  # noqa: E402


def _mux(msg):
    s = socket.create_connection(("127.0.0.1", 27015), 3)
    r = bench.rpc(s, {"ClientVersionString": "t", "ProgName": "t", **msg})
    return s, r


def device():
    s, r = _mux({"MessageType": "ListDevices"})
    s.close()
    d = r.get("DeviceList", [])
    return d[0] if d else None


def pair_record(udid):
    s, r = _mux({"MessageType": "ReadPairRecord", "PairRecordID": udid})
    s.close()
    data = r.get("PairRecordData")
    return plistlib.loads(data) if data else None


def _ld(s, msg):
    d = plistlib.dumps(msg)
    s.sendall(struct.pack(">I", len(d)) + d)
    n = struct.unpack(">I", bench.rx(s, 4))[0]
    return plistlib.loads(bench.rx(s, n))


def status():
    try:
        dev = device()
    except OSError:
        return "down", None
    if not dev:
        return "down", None
    udid = dev["Properties"]["SerialNumber"]
    rec = pair_record(udid)
    if not rec:
        return "nopair", udid
    s, r = _mux({"MessageType": "Connect", "DeviceID": dev["DeviceID"], "PortNumber": socket.htons(62078)})
    if r.get("Number") != 0:
        s.close()
        return "down", udid
    s.settimeout(5)
    try:
        q = _ld(s, {"Label": "t", "Request": "QueryType"})
        r = _ld(s, {"Label": "t", "Request": "StartSession", "HostID": rec["HostID"], "SystemBUID": rec["SystemBUID"]})
    finally:
        s.close()
    if r.get("SessionID"):
        return "trusted", udid
    return "untrusted:" + str(r.get("Error")), udid


if __name__ == "__main__":
    print(*status())
