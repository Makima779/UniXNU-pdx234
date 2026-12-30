"""Client of pdx-hotd version 3 (port 27028). Everything goes through hot.py's authenticated channel.

Hotd(tcp='127.0.0.1:PORT', key_file=...)   local test service
Hotd(auto_key=True)                        phone over USBMux, key read through port 27027
"""
import argparse, contextlib, hashlib, json, os, re, struct, sys, time, zlib
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
import hot
from hot import Refused

KEYFILE='/private/var/tmp/pdx_hotd.key'
ROOTS={'lib':'/private/var/ngpu/display-lib/','bin':'/private/var/ngpu/display-bin/','video':'/private/var/ngpu/video-dec/',
       'fp':'/private/var/ngpu/fp-ta/','tmp':'/private/var/tmp/'}

def body(**fields):
    lines=[]
    for k,v in fields.items():
        if v is None:continue
        v=str(int(v)) if isinstance(v,bool) else str(v)
        if any(ord(c)<32 or ord(c)==127 for c in v):raise ValueError(k+': control character')
        lines.append(k+'='+v)
    return '\n'.join(lines).encode('utf-8')

class Hotd:
    def __init__(self,tcp=None,key=None,key_file=None,auto_key=False,timeout=12,device_id=None,udid=None,mux_port=27015):
        self.a=argparse.Namespace(usbmux=tcp is None,tcp_direct=tcp,timeout=timeout,key=key,mux_port=mux_port,retries=2,
                                  mux_timeout=timeout,device_id=device_id,udid=udid,pinned=None)
        self.auto=auto_key
        if key_file:self.a.key=Path(key_file).read_bytes()
        if self.a.key is None and not auto_key:raise ValueError('no key: use a key file, a pipe or --auto-key')
        if self.a.key is not None and (len(self.a.key)!=32 or len(set(self.a.key))==1):raise ValueError('expected a 32-byte key')

    def fetch_key(self):
        """The service writes a new key at every start. It is readable only by root and over the 27027 development port."""
        with hot.mux_open(self.a,27027) as s:
            s.sendall(f'FGET {KEYFILE} 0\n'.encode())
            data=b''
            while len(data)<4096:
                c=s.recv(4096)
                if not c:break
                data+=c
                m=re.match(rb'FGET err=0 size=32 off=0 len=32\n',data)
                if m and len(data)>=m.end()+32:break
        m=re.match(rb'FGET err=0 size=32 off=0 len=32\n',data)
        if not m or len(data)!=m.end()+32:raise ValueError('27027 did not return the service key (is pdx-hotd running?)')
        self.a.key=data[m.end():]

    @contextlib.contextmanager
    def request(self,op,data=b''):
        fresh=self.a.key is None
        if fresh:self.fetch_key()
        manager=hot.request(self.a,op,data)
        try:value=manager.__enter__()
        except ValueError as e:
            # Only this failure is certain to have sent no request. The usual cause is a restarted service with a new key.
            if not self.auto or fresh or not str(e).startswith('PDX2 authentication failed'):raise
            self.fetch_key()
            manager=hot.request(self.a,op,data)
            value=manager.__enter__()
        try:yield value
        except BaseException:
            if not manager.__exit__(*sys.exc_info()):raise
        else:manager.__exit__(None,None,None)

    def json(self,op,**fields):
        with self.request(op,body(**fields)) as (_,reply):return json.loads(bytes(reply))

    def blob(self,op,**fields):
        """(greeting, bytes, closing) of a request that streams DATA."""
        with self.request(op,body(**fields)) as (s,reply):
            data=bytearray()
            while True:
                kind,part=hot.receive(s,(hot.DATA,hot.END))
                if kind==hot.END:return decode(reply),bytes(data),decode(part)
                data+=part

    def rows(self,op,**fields):
        _,data,end=self.blob(op,**fields)
        return [json.loads(line) for line in data.splitlines()],end

    def send(self,op,stream,size,sha=None,**fields):
        """Upload size bytes. The closing reply is JSON."""
        with self.request(op,body(size=size,sha256=sha,**fields)) as (s,_):
            left=size
            try:
                while left:
                    part=stream.read(min(left,hot.CHUNK))
                    if not part:raise EOFError('source shrank')
                    s.sendall(hot.packet(hot.DATA,part))
                    left-=len(part)
                s.sendall(hot.packet(hot.END))
            except (ConnectionError,TimeoutError):pass # the reason is waiting to be read
            return decode(hot.receive(s,hot.END))

    def ping(self):return self.json(hot.PING)

    def shot(self,step=2,fmt='zbgra',probe=False,source=None):
        """(width, height, step, BGRA bytes, greeting)"""
        hello,data,_=self.blob(hot.SCREEN_SHOT,step=step,fmt=fmt,probe=int(probe),source=source)
        if fmt=='zbgra':data=zlib.decompress(data)
        if fmt!='gsc2' and len(data)!=hello['w']*hello['h']*4:raise ValueError('picture size')
        return hello['w'],hello['h'],hello['step'],data,hello

    def stream(self,step=2,fps=30,source=None,opened=None):
        """Yields complete GSC2 packets until the caller stops. Closing the generator ends the phone's capture at once."""
        with self.request(hot.SCREEN_STREAM,body(step=step,fps=fps,source=source)) as (s,reply):
            if opened:opened(s,decode(reply))
            packet=bytearray()
            while True:
                kind,part=hot.receive(s,(hot.DATA,hot.END))
                if kind==hot.END:
                    if packet:raise ValueError('stream ended inside a picture')
                    return decode(part)
                packet+=part
                if len(packet)<36:raise ValueError('short picture header')
                need=36+struct.unpack_from('<I',packet,28)[0]
                if len(packet)>need or need>36+4*1096*2560+4*2800:raise ValueError('picture length')
                if len(packet)==need:
                    yield bytes(packet)
                    packet=bytearray()

    def pull(self,remote,out,offset=0,length=None):
        """Copy a remote file into an open binary file, checking size and SHA-256."""
        sha,total=hashlib.sha256(),0
        with self.request(hot.FS_GET,body(path=remote,offset=offset,length=length)) as (s,reply):
            info=decode(reply)
            while True:
                kind,part=hot.receive(s,(hot.DATA,hot.END))
                if kind==hot.END:break
                out.write(part); sha.update(part); total+=len(part)
        if total!=info['length'] or sha.hexdigest()!=decode(part)['sha256']:raise ValueError('content check failed')
        return info

    def file(self,remote,limit=64*1024*1024):
        import io
        f=io.BytesIO(); self.pull(remote,f,length=limit); return f.getvalue()

def decode(reply):
    return json.loads(bytes(reply)) if reply else {}

def remote_name(text,local=None):
    """lib:x, bin:x, video:x, fp:x and tmp:x name the pushable directories. A trailing / takes the local file name."""
    head,colon,tail=text.partition(':')
    if colon and head in ROOTS:text=ROOTS[head]+tail
    if text.endswith('/') and local:text+=Path(local).name
    return text

def file_sha(path):
    h=hashlib.sha256()
    with open(path,'rb') as f:
        while part:=f.read(1<<20):h.update(part)
    return h.hexdigest()

def png(w,h,bgra,grid=None):
    """RGB PNG. grid is the distance of the guide lines in pixels (shot.py colours)."""
    rgb=bytearray(3*w*h)
    rgb[0::3],rgb[1::3],rgb[2::3]=bgra[2::4],bgra[1::4],bgra[0::4]
    if grid:
        for x in range(0,w,grid):
            rgb[3*x::3*w],rgb[3*x+1::3*w],rgb[3*x+2::3*w]=b'\0'*h,b'\xff'*h,b'\xff'*h
        for y in range(0,h,grid):rgb[3*w*y:3*w*(y+1)]=b'\xff\0\xff'*w
    rows=b''.join(b'\0'+rgb[k:k+3*w] for k in range(0,len(rgb),3*w))
    def chunk(k,b):return struct.pack('>I',len(b))+k+b+struct.pack('>I',zlib.crc32(b,zlib.crc32(k)))
    return b'\x89PNG\r\n\x1a\n'+chunk(b'IHDR',struct.pack('>IIBBBBB',w,h,8,2,0,0,0))+chunk(b'IDAT',zlib.compress(rows,1))+chunk(b'IEND',b'')

PRIVATE=re.compile(r'(?i)("(?:crashReporterKey|incident|incident_id|bootSessionUUID|sleepWakeUUID|deviceIdentifierForVendor|storeInfo|itemID|serial\w*|udid)"\s*:\s*)(?:"[^"]*"|\d+|\{[^{}]*\})')
PRIVATE_LINE=re.compile(r'(?im)^((?:CrashReporter Key|Incident Identifier|Serial Number|Beta Identifier):\s*).*$')
def clean_report(data):
    """Removes the identifiers of the phone and of this report from an .ips or .crash file."""
    text=data.decode('utf-8','replace')
    return PRIVATE_LINE.sub(r'\1<removed>',PRIVATE.sub(r'\1"<removed>"',text)).encode()
