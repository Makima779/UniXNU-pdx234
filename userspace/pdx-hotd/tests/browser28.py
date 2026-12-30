"""Full chain on Windows: pdx-hotd in WSL -> port 27028 protocol -> pdx_screen.py (hotd28) -> headless Chrome WebGL2 readPixels.
Every compared picture is checked against the scene file, not against the received packet. No phone, no USB."""
import gzip, json, os, shutil, subprocess as sp, sys, tempfile, threading
from pathlib import Path
os.environ['PDX_OFFLINE']='1'
TOP=Path(__file__).resolve().parents[1]; sys.path.insert(0,str(TOP/'screen/host'))
import pdx_screen as server, hotd28
from mock27 import Mock
script='/mnt/'+TOP.drive[0].lower()+TOP.as_posix()[2:]+'/tests/test_screen28.py'
wsl=sp.Popen(['wsl','-d','Ubuntu-24.04','-u','root','-e','python3','-Bu',script,sys.argv[1] if sys.argv[1:] else 'O2','--serve'],stdin=sp.PIPE,stdout=sp.PIPE,text=True)
info=json.loads(wsl.stdout.readline()); (TOP/'.tmp').mkdir(exist_ok=True); tmp=Path(tempfile.mkdtemp(prefix='hotd28-',dir=TOP/'.tmp')); (tmp/'key').write_bytes(bytes.fromhex(info['key']))
scene=gzip.decompress((TOP/'screen/host/home.gz').read_bytes()); done=threading.Event(); result=['']; mock=Mock()
class Handler(server.Handler):
    def do_GET(self):
        if self.path=='/test':return self.reply(200,(server.web/'index.html').read_bytes().replace(b'</head>',b'<script defer src="/browser28.js"></script></head>'),'text/html; charset=utf-8')
        if self.path=='/browser28.js':return self.reply(200,(TOP/'tests/browser28.js').read_bytes(),'text/javascript')
        if self.path=='/scene':return self.reply(200,scene,'application/octet-stream')
        super().do_GET()
    def do_POST(self):
        if self.path not in ('/result','/mode'):return super().do_POST()
        text=self.rfile.read(int(self.headers['Content-Length'])).decode()
        if self.path=='/mode':wsl.stdin.write('mode '+text+'\n'); wsl.stdin.flush(); wsl.stdout.readline()
        else:result[0]=text; done.set()
        self.reply(200,{'seen':mock.seen})
srv=server.ThreadingHTTPServer(('127.0.0.1',0),Handler); sys.setswitchinterval(.002)
server.bridge=server.Bridge('hotd28',link=hotd28.Transport('127.0.0.1',info['port'],tmp/'key',controls=mock.server_address[1])); server.start(srv.serve_forever)
url=f'http://127.0.0.1:{srv.server_port}/'
def chrome(name,*args):
    return sp.Popen([r'C:\Program Files\Google\Chrome\Application\chrome.exe','--headless=new',f'--user-data-dir={tmp/name}','--disable-background-networking','--disable-component-update','--disable-sync','--disable-breakpad',
        '--disable-crash-reporter','--no-first-run','--no-default-browser-check','--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1','--no-proxy-server','--disable-extensions','--enable-unsafe-swiftshader','--use-angle=swiftshader',
        '--window-size=1440,1250','--force-device-scale-factor=1',*args],stdout=sp.DEVNULL,stderr=sp.DEVNULL)
code=1
try:
    p=chrome('test',url+'test')
    ok=done.wait(75); p.terminate(); p.wait(10); print(result[0] or 'no result from the page'); print('console:',{k:v for k,v in server.bridge.status().items() if k in ('mode','fps','mbps','sample_ms','ratio','resyncs','last_error')})
    assert ok and result[0].endswith('\nPASS')
    if '--picture' in sys.argv:
        p=chrome('shot',f'--screenshot={TOP/"logs/console-hotd28.png"}','--timeout=6000',url); assert p.wait(40)==0 and (TOP/'logs/console-hotd28.png').stat().st_size>100000
    code=0
finally:
    srv.shutdown()
    wsl.stdin.write('quit\n'); wsl.stdin.close()
    try:print('phone side:',wsl.stdout.read().strip() or 'no answer',wsl.wait(20))
    except sp.TimeoutExpired:wsl.kill(); code=1
    shutil.rmtree(tmp,ignore_errors=True)
sys.stdout.flush(); os._exit(code or wsl.returncode)
