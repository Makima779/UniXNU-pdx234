#!/usr/bin/env python3
"""lockdown syslog_relay 实时抓取（NM-R50 c28；复用 pair.py 的主机身份，需先 `python pair.py ensure`）。

  python syslog.py <秒数> <输出文件> [过滤正则]
全量写入输出文件；屏幕只打印匹配过滤正则（默认音频相关）的行，最多 60 行。
"""
import os
import re
import socket
import ssl
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import pair  # noqa: E402

DEFAULT = r"ShengAudio|VirtualAudio|audiomxd|mediaserverd|HALS_|AudioSession|AVAudio|route|Route|CoreAudio"


def _ssl_wrap(sock, cert_pem, key_pem):
    d = tempfile.mkdtemp()
    c, k = os.path.join(d, "c.pem"), os.path.join(d, "k.pem")
    open(c, "wb").write(cert_pem)
    open(k, "wb").write(key_pem)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        ctx.set_ciphers("ALL:@SECLEVEL=0")
    except ssl.SSLError:
        pass
    ctx.load_cert_chain(c, k)
    return ctx.wrap_socket(sock)


def open_service(name):
    dev = pair._dev()
    if not dev:
        raise RuntimeError("无设备")
    h, root_key, host_key = pair.host_identity()
    hostc = pair._pem_cert(pair._cert(host_key.public_key(), root_key, False))
    key = pair._pem_key(host_key)
    s = pair._ld_open(dev)
    r = pair._ld(s, {"Label": "p", "Request": "StartSession", "HostID": h["HostID"], "SystemBUID": h["SystemBUID"]})
    if "Error" in r:
        raise RuntimeError(f"StartSession: {r['Error']}")
    if r.get("EnableSessionSSL"):
        s = _ssl_wrap(s, hostc, key)
    r = pair._ld(s, {"Label": "p", "Request": "StartService", "Service": name})
    if "Error" in r:
        raise RuntimeError(f"StartService: {r['Error']}")
    port = r["Port"]
    ms, mr = pair._mux({"MessageType": "Connect", "DeviceID": dev["DeviceID"], "PortNumber": socket.htons(port)})
    if mr.get("Number") != 0:
        raise RuntimeError(f"服务端口 {port} 连接失败")
    if r.get("EnableServiceSSL"):
        ms = _ssl_wrap(ms, hostc, key)
    return ms, s


def main():
    secs, out = float(sys.argv[1]), sys.argv[2]
    pat = re.compile(sys.argv[3] if len(sys.argv) > 3 else DEFAULT)
    ms, keep = open_service("com.apple.syslog_relay")
    ms.settimeout(1.0)
    end, buf, shown, total = time.time() + secs, b"", 0, 0
    with open(out, "wb") as f:
        while time.time() < end:
            try:
                d = ms.recv(65536)
            except (socket.timeout, TimeoutError):
                continue
            if not d:
                break
            f.write(d)
            buf += d
            *lines, buf = buf.split(b"\x00")
            for raw in lines:
                for line in raw.decode("utf-8", "replace").splitlines():
                    total += 1
                    if pat.search(line) and shown < 60:
                        print(line[:220])
                        shown += 1
    print(f"-- {total} 行，匹配显示 {shown}，全量: {out}")
    keep.close()


if __name__ == "__main__":
    main()
