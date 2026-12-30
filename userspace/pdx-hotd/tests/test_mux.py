"""--auto-key as used with the phone, against a stand-in usbmuxd on a random loopback port: key over 27027 FGET, service over 27028,
new key after a service restart, refusals, and the console transport. test_mux.py <kind>"""
import plistlib, socket, socketserver, struct, sys, threading
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from lab import Lab
import hotlib, hotd28
from device import exact
kind=sys.argv[1]
class Mux(socketserver.ThreadingTCPServer):
    daemon_threads=True
    def __init__(self,lab):self.lab=lab; self.log=[]; self.key=None; self.refuse=0; super().__init__(('127.0.0.1',0),Handler); threading.Thread(target=self.serve_forever,daemon=True).start()
class Handler(socketserver.BaseRequestHandler):
    def handle(self):
        s,m=self.request,self.server
        while True:
            try:n,v,k,tag=struct.unpack('<4I',exact(s,16)); q=plistlib.loads(exact(s,n-16))
            except EOFError:return
            def answer(d):b=plistlib.dumps(d); s.sendall(struct.pack('<4I',16+len(b),1,8,tag)+b)
            if q['MessageType']=='ListDevices':answer(dict(DeviceList=[dict(DeviceID=7,MessageType='Attached',Properties=dict(ConnectionType='USB',DeviceID=7,SerialNumber='X'))])); continue
            port=socket.ntohs(q['PortNumber']); assert q['MessageType']=='Connect' and q['DeviceID']==7; m.log.append(port)
            if m.refuse and port==27028:m.refuse-=1; answer(dict(MessageType='Result',Number=3)); return
            answer(dict(MessageType='Result',Number=0))
            if port==27027:
                line=b''
                while not line.endswith(b'\n'):line+=exact(s,1)
                assert line==b'FGET /private/var/tmp/pdx_hotd.key 0\n',line; key=m.key or m.lab.key; s.sendall(b'FGET err=0 size=32 off=0 len=32\n'+key[:5]); s.sendall(key[5:]); return
            with socket.create_connection(('127.0.0.1',m.lab.port)) as out:
                def pump(a,b):
                    try:
                        while d:=a.recv(65536):b.sendall(d)
                        b.shutdown(socket.SHUT_WR)
                    except OSError:
                        for x in (a,b):
                            try:x.shutdown(socket.SHUT_RDWR)
                            except OSError:pass
                t=threading.Thread(target=pump,args=(s,out)); t.start(); pump(out,s); t.join()
            return
with Lab(kind) as lab:
    m=Mux(lab); port=m.server_address[1]; h=hotlib.Hotd(auto_key=True,mux_port=port)
    assert h.ping()['version']==3 and m.log==[27027,27028]; h.ping(); assert m.log==[27027,27028,27028] # the key is read once
    lab.stop(); lab.p.stdout.close(); lab.start(); m.log.clear(); assert h.ping()['version']==3 and m.log==[27028,27027,27028],m.log # restarted: refused, new key, once more
    m.refuse=1; assert h.ping()['version']==3
    m.key=b'\1'*31+b'\2'; m.log.clear(); fresh=hotlib.Hotd(auto_key=True,mux_port=port)
    try:fresh.ping(); raise SystemExit('wrong key accepted')
    except ValueError as e:assert 'authentication' in str(e) and m.log==[27027,27028],(e,m.log)
    m.key=None; t=hotd28.Transport(auto_key=True); t.service.a.mux_port=port; g=t.stream(4,30); [next(g) for _ in range(5)]; g.close(); assert t.panel('ping')['version']==3 and not t.local
    print('usbmux stand-in: key over 27027, service over 27028, restart with a new key, connection refused once, wrong key, console stream PASS',kind)
