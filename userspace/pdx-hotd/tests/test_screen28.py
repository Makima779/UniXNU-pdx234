"""pdx-hotd (stand-in frameworks) -> pdx_screen.py --mode hotd28 -> agent_ctl.py and WebSocket. Runs inside Linux.
test_screen28.py <kind>            HTTP, WebSocket and command line checks
test_screen28.py <kind> --serve    phone side only, for browser28.py on Windows"""
import base64, hashlib, http.client, json, os, re, signal, socket, struct, subprocess as sp, sys, threading, time, zlib
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from lab import Lab, TOP
from mock27 import Mock
import codec, hot
from device import exact
from test_v3 import expect, helpers, gone, settle

class Console:
    def __init__(self,lab,mock):
        self.p=sp.Popen([sys.executable,'-B',str(TOP/'screen/host/pdx_screen.py'),'--mode','hotd28','--port','0','--hotd-host','127.0.0.1','--hotd-port',str(lab.port),'--key-file',str(lab.work/'key'),'--control-port',str(mock.server_address[1])],stdout=sp.PIPE,text=True)
        self.url=self.p.stdout.readline().split()[0]; self.port=int(self.url.rsplit(':',1)[1])
    def stop(self):self.p.terminate(); self.p.wait(8); self.p.stdout.close()
    def call(self,path,data=None,code=200):
        c=http.client.HTTPConnection('127.0.0.1',self.port,timeout=30); c.request('GET' if data is None else 'POST','/api/'+path,None if data is None else json.dumps(data),{'Content-Type':'application/json'})
        r=c.getresponse(); b=r.read(); c.close(); assert r.status==code,(path,r.status,b[:200]); return b if path.endswith('.png') else json.loads(b)
    def cli(self,*a):return sp.check_output([sys.executable,'-B',str(TOP/'screen/host/agent_ctl.py'),'--port',str(self.port),*a],timeout=20)
    def socket(self):
        s=socket.create_connection(('127.0.0.1',self.port),20); key=base64.b64encode(os.urandom(16))
        s.sendall(f'GET /ws HTTP/1.1\r\nHost: 127.0.0.1:{self.port}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: '.encode()+key+b'\r\n\r\n')
        head=b''
        while not head.endswith(b'\r\n\r\n'):head+=exact(s,1)
        assert b'101' in head; return s
def packet(s):
    while True:
        a,b=exact(s,2); n=b if b<126 else int.from_bytes(exact(s,2 if b==126 else 8),'big'); data=exact(s,n)
        if a&15==2:return data
def pixels(png):
    w,h=struct.unpack_from('>II',png,16); i=8; data=b''
    while i<len(png):
        n,=struct.unpack_from('>I',png,i); k=png[i+4:i+8]; assert zlib.crc32(png[i+4:i+8+n])==struct.unpack_from('>I',png,i+8+n)[0]
        if k==b'IDAT':data+=png[i+8:i+8+n]
        i+=12+n
    rows=zlib.decompress(data); bpp=png[25]==6 and 4 or 3; assert len(rows)==(w*bpp+1)*h and not any(rows[::w*bpp+1])
    out=bytearray(b'\xff'*(4*w*h)); px=b''.join(rows[k*(w*bpp+1)+1:(k+1)*(w*bpp+1)] for k in range(h)); out[2::4],out[1::4],out[0::4]=px[0::bpp],px[1::bpp],px[2::bpp]
    return w,h,bytes(out)
def frame_id(bgra):return struct.unpack_from('<I',bgra)[0]&0xffffff
def eventually(f,limit=8):
    t=time.time()
    while time.time()-t<limit:
        try:
            v=f()
            if v:return v
        except AssertionError:pass
        time.sleep(.05)
    raise AssertionError('timeout')

def lazy(lab):
    prev=full=None; import hotd28 # the lazy form equals the full decoder
    for i,p in zip(range(12),lab.client().stream(3,60)):
        prev=hotd28.apply(p,prev); full=codec.decode(p,full); assert tuple(prev[2])==full[2] and prev[2][5]==full[2][5] and codec.decode(hotd28.snapshot(prev[2],3,9))[2]==full[2]
        for bad in (p[:-1],p+b'x',p[:40]+bytes([p[40]^1])+p[41:]):
            try:hotd28.apply(bad,None); raise SystemExit('accepted a damaged packet')
            except ValueError:pass
    settle(lab); print('lazy tiles equal the full decoder PASS')
def checks(lab,mock,c):
    c.call('config',dict(fps_limit=8))
    st=eventually(lambda:(lambda s:s['connected'] and s)(c.call('status'))); assert st['mode']=='hotd28' and st['step']==2
    s=c.socket(); base=None; seen=0; t=time.time()
    while seen<40:
        p=packet(s); base=codec.decode(p,base); px=codec.flatten(base[2],2); n=frame_id(px); assert px==expect(n,2),n; seen+=1
    print(f'WebSocket: {seen} pictures exact, {seen/(time.time()-t):.1f}/s with full checking')
    for _ in range(5):w,h,px=pixels(c.call('frame.png')); assert (w,h)==(548,1280) and px==expect(frame_id(px),2)
    t=time.time(); [c.call('frame.png') for _ in range(20)]; print(f'hot PNG cache {(time.time()-t)*50:.1f} ms per request')
    # other scale: key picture first, then exact again
    for step in (4,1,3,2):
        c.call('config',dict(step=step))
        while True:
            p=packet(s); seq,st_,key,*_=codec.header(p); base=codec.decode(p,base)
            if st_==step:break
        assert key==1
        for _ in range(3 if step>1 else 2):
            px=codec.flatten(base[2],step); assert px==expect(frame_id(px),step),step; base=codec.decode(packet(s),base)
    w,h,px=pixels(c.call('original.png')); assert (w,h)==(1096,2560) and px==expect(frame_id(px),1)
    lab.mode('still 9'); px=expect(9,2); eventually(lambda:pixels(c.call('frame.png'))[2]==px); s.close(); s=c.socket(); base=codec.decode(packet(s)); sizes=[len(packet(s)) for _ in range(30)]; assert set(sizes)=={36}
    print('scale changes 4/1/3/2, full-size export, still picture 36 bytes PASS')
    # agent commands arrive as port 27027 commands
    assert json.loads(c.cli('tap','541','780'))['ok'] and mock.seen[-1]=='GESTURE 812 1170 812 1170 110 0',mock.seen
    mock.busy=2; assert json.loads(c.cli('swipe','100','2000','100','500'))['ok']; assert json.loads(c.cli('pinch','110','240'))['ok']; assert json.loads(c.cli('key','home'))['ok'] and json.loads(c.cli('key','power'))['ok'] and json.loads(c.cli('key','vol+'))['ok'] and json.loads(c.cli('backlight','1'))['ok']
    assert [x.split()[0] for x in mock.seen]==['GESTURE']*4+['PWR','BTN','BL'] and mock.seen[-2:]==['BTN 4 100','BL 1'],mock.seen
    f=lab.work/'agent.png'; c.cli('frame',str(f)); assert pixels(f.read_bytes())[2]==px; assert json.loads(c.cli('status'))['mode']=='hotd28'
    from concurrent.futures import ThreadPoolExecutor
    n=len(mock.seen)
    with ThreadPoolExecutor(6) as pool:assert all(r['ok'] for r in pool.map(lambda i:c.call('tap',dict(x=i,y=i)),range(6)))
    assert len(mock.seen)==n+6; c.call('tap',dict(x=-1,y=0),400)
    print('agent_ctl.py unchanged: status, frame, tap, swipe, pinch, keys, backlight, busy retry, 6 queued gestures PASS')
    assert c.call('hotd/ping')['version']==3 and c.call('hotd/telem')['hotd']['streaming'] is True and c.call('hotd/crashes')['total']==0 and c.call('hotd/hotlist')['entries']==0; c.call('hotd/none',code=404); c.call('respring',{},400); assert 'error' in c.call('respring',{'confirm':True},409)
    # the service goes away and comes back with a new key file
    s.close(); lab.mode('anim'); old=lab.port; seq=c.call('status')['seq']; kid,=helpers(lab)
    lab.p.kill(); lab.p.wait(); gone(kid,2); eventually(lambda:not c.call('status')['connected']); assert c.call('tap',dict(x=1,y=1),503)
    print('service killed: capture process gone, console reports no picture, gestures refused PASS')
def reconnect(lab,mock):
    """The renderer crashes once; the console recovers on the same page with a new key picture."""
    c=Console(lab,mock)
    try:
        eventually(lambda:c.call('status')['connected']); s=c.socket(); base=codec.decode(packet(s)); r0=c.call('status')['resyncs']
        lab.mode('crash'); eventually(lambda:'helper-died' in c.call('status')['last_error']); lab.mode('anim')
        c.call('config',dict(fps_limit=8)) # this reader checks every pixel, so let it keep up
        for _ in range(25):base=codec.decode(packet(s),base); px=codec.flatten(base[2],2); assert px==expect(frame_id(px),2)
        s.close(); assert c.call('status')['resyncs']==r0==0; print('renderer crash: stream reopened, browser connection kept, 0 forced resyncs PASS')
    finally:c.stop()
    settle(lab); print('console stopped: no capture process left PASS')
if __name__=='__main__':
    kind=sys.argv[1]; mock=Mock()
    if '--serve' in sys.argv: # only the phone side; browser28.py runs the console and Chrome on Windows
        with Lab(kind) as lab:
            print(json.dumps(dict(port=lab.port,key=lab.key.hex())),flush=True)
            for line in sys.stdin:
                if line.startswith('mode '):lab.mode(line[5:].strip())
                elif line.startswith('quit'):break
                print('ok',flush=True)
            kids=helpers(lab); lab.stop(); [gone(k) for k in kids] # the console is still connected
        print('clean',flush=True); sys.exit()
    with Lab(kind) as lab:lazy(lab); reconnect(lab,mock)
    lab=Lab(kind).start(); c=Console(lab,mock)
    try:checks(lab,mock,c)
    finally:c.stop(); lab.p.poll() is None and lab.p.kill(); lab.log.close()
    print('PASS',kind)
