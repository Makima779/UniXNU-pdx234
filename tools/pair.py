#!/usr/bin/env python3
"""lockdown 配对 + 自动点"信任"（自造轮子：只用 cryptography）。
设备为 ephemeral 存储，每次开机都会忘记配对，需要重新 Pair 并点信任。

  python pair.py try           发一次 Pair，打印结果（ok / pending / denied / 其他错误）
  python pair.py ensure        解锁 → Pair → 若 pending 点已校准的"信任"坐标（无则自动校准）→ 确认 ok
  python pair.py calib         仅做坐标校准（弹窗须由 Pair 触发）
主机身份与证书保存在 bin/pair/host.json（HostID/SystemBUID/根与主机私钥）。
"""
import base64
import datetime
import json
import plistlib
import socket
import struct
import sys
import time
import uuid
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID  # noqa: F401

sys.path.insert(0, str(Path(__file__).resolve().parent))
import bench  # noqa: E402

DIR = Path(__file__).resolve().parent / "pair"
HOST = DIR / "host.json"
TAPS = DIR / "trust_tap.json"


def _mux(msg):
    s = socket.create_connection(("127.0.0.1", 27015), 3)
    return s, bench.rpc(s, {"ClientVersionString": "p", "ProgName": "p", **msg})


def _dev():
    s, r = _mux({"MessageType": "ListDevices"})
    s.close()
    d = r.get("DeviceList", [])
    return d[0] if d else None


def _ld_open(dev):
    s, r = _mux({"MessageType": "Connect", "DeviceID": dev["DeviceID"], "PortNumber": socket.htons(62078)})
    if r.get("Number") != 0:
        s.close()
        raise RuntimeError("lockdown 连接失败")
    s.settimeout(8)
    return s


def _ld(s, msg):
    d = plistlib.dumps(msg)
    s.sendall(struct.pack(">I", len(d)) + d)
    n = struct.unpack(">I", bench.rx(s, 4))[0]
    return plistlib.loads(bench.rx(s, n))


def _pem_cert(c):
    return c.public_bytes(serialization.Encoding.PEM)


def _pem_key(k):
    return k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL,
                           serialization.NoEncryption())


def _cert(subject_pub, issuer_key, ca, ski=False):
    now = datetime.datetime(2020, 1, 1)
    b = (x509.CertificateBuilder().subject_name(x509.Name([])).issuer_name(x509.Name([]))
         .public_key(subject_pub).serial_number(1).not_valid_before(now)
         .not_valid_after(now + datetime.timedelta(days=3650 * 3))
         .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True))
    if not ca:
        b = b.add_extension(x509.KeyUsage(True, False, True, False, False, False, False, False, False), critical=True)
    if ski:
        b = b.add_extension(x509.SubjectKeyIdentifier.from_public_key(subject_pub), critical=False)
    return b.sign(issuer_key, hashes.SHA256())


def host_identity():
    DIR.mkdir(exist_ok=True)
    if HOST.exists():
        h = json.loads(HOST.read_text())
        root_key = serialization.load_pem_private_key(h["root_key"].encode(), None)
        host_key = serialization.load_pem_private_key(h["host_key"].encode(), None)
        return h, root_key, host_key
    root_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    host_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    h = {"HostID": str(uuid.uuid4()).upper(), "SystemBUID": str(uuid.uuid4()).upper(),
         "root_key": _pem_key(root_key).decode(), "host_key": _pem_key(host_key).decode()}
    HOST.write_text(json.dumps(h, indent=1))
    return h, root_key, host_key


def pair_once():
    """返回 (结果, 原始错误)；结果 ∈ ok/pending/denied/err"""
    dev = _dev()
    if not dev:
        return "err", "无设备"
    h, root_key, host_key = host_identity()
    s = _ld_open(dev)
    try:
        r = _ld(s, {"Label": "p", "Request": "GetValue", "Key": "DevicePublicKey"})
        dpub = serialization.load_pem_public_key(r["Value"])
        root = _cert(root_key.public_key(), root_key, True)
        hostc = _cert(host_key.public_key(), root_key, False)
        devc = _cert(dpub, root_key, False, ski=True)
        rec = {"DeviceCertificate": _pem_cert(devc), "HostCertificate": _pem_cert(hostc),
               "RootCertificate": _pem_cert(root), "HostID": h["HostID"], "SystemBUID": h["SystemBUID"]}
        r = _ld(s, {"Label": "p", "Request": "Pair", "PairRecord": rec, "ProtocolVersion": "2",
                    "PairingOptions": {"ExtendedPairingErrors": True}})
    finally:
        s.close()
    err = r.get("Error")
    if not err:
        full = dict(rec, HostPrivateKey=_pem_key(host_key), RootPrivateKey=_pem_key(root_key),
                    EscrowBag=r.get("EscrowBag", b""), WiFiMACAddress="")
        try:  # 存进 AMDS，供 trust.py / 其他工具使用
            s2, _ = _mux({"MessageType": "SavePairRecord", "PairRecordID": dev["Properties"]["SerialNumber"],
                          "PairRecordData": plistlib.dumps(full)})
            s2.close()
        except OSError:
            pass
        return "ok", None
    if "Pending" in err:
        return "pending", err
    if "Denied" in err:
        return "denied", err
    return "err", err


def tap(x, y):
    bench.send(f"GESTURE {x} {y} {x} {y} 90", 1.5)
    time.sleep(1.2)


def unlock():
    import cycle
    cycle.home()


def calibrate():
    """弹窗已由 Pair 触发：按候选点逐个点，Pair 结果告诉我们点中了什么。"""
    ys = list(range(2000, 2700, 90))
    xs = [540, 1100]  # 左/右按钮中心（触摸坐标 1644x3840）
    for x in xs:
        for y in ys:
            tap(x, y)
            res, err = pair_once()
            print(f"  点 ({x},{y}) → {res} {err or ''}", flush=True)
            if res == "ok":
                TAPS.write_text(json.dumps({"x": x, "y": y}))
                return x, y
            if res == "denied":  # 点中"不信任"：另一个按钮才是信任，换列，弹窗已被 Pair 重新触发
                break
            if res == "err":
                return None
    return None


def ensure(tries=4):
    """ok / denied（设备已拒绝，需重启清除）/ 失败原因。调用前应已解锁到主页。"""
    t = json.loads(TAPS.read_text(encoding="utf-8")) if TAPS.exists() else {"x": 1100, "y": 2150}
    res, err = "err", None
    for _ in range(tries):
        res, err = pair_once()
        if res in ("ok", "denied"):
            return res
        if res == "pending":
            tap(t["x"], t["y"])
            continue
        time.sleep(2)
    return f"失败 {res} {err}"


if __name__ == "__main__":
    cmd = sys.argv[1] if len(sys.argv) > 1 else "try"
    if cmd == "try":
        print(*pair_once())
    elif cmd == "calib":
        print(calibrate())
    elif cmd == "ensure":
        print(ensure())
