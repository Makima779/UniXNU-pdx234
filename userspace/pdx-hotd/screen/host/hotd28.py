"""27028 transport for the screen console: pictures from pdx-hotd version 3, touch and keys still over port 27027."""
import json, os, re, sys, threading, time
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[2]/'host'))
import hot, hotlib
from hotlib import Refused
from codec import H,R,header,grid
import struct, zlib

class Tile:
    """One tile as received. The console forwards packets as they are, so pixels are only unpacked for PNG files and snapshots."""
    __slots__=('data','size','raw')
    def __init__(self,data,size):self.data=data; self.size=size; self.raw=data if len(data)==size else None
    def pixels(self):
        if self.raw is None:
            b,n,size=self.data,len(self.data),self.size
            if n==4:self.raw=b*(size//4)
            else:
                out=[]; j=got=0
                while j<n:
                    tag=b[j]; run=(tag&127)+1; z=4 if tag&128 else run*4; got+=run*4
                    if j+1+z>n or got>size:raise ValueError('run')
                    out.append(b[j+1:j+1+z]*run if tag&128 else b[j+1:j+1+z]); j+=1+z
                if got!=size:raise ValueError('pixels')
                self.raw=b''.join(out)
        return self.raw

class Tiles:
    """Looks like codec's tuple of tiles. Unchanged tiles are the same objects from picture to picture, so slices compare quickly."""
    def __init__(self,items):self.items=items
    def __len__(self):return len(self.items)
    def __iter__(self):return (t.pixels() for t in self.items)
    def __getitem__(self,i):return tuple(self.items[i]) if isinstance(i,slice) else self.items[i].pixels()

def snapshot(t,step,seq,us=0):
    """A complete picture as one packet, reusing the received tile bytes."""
    w,h,g=grid(step)
    body=b''.join(part for i,tile in enumerate(t.items) for part in (R.pack(i,len(tile.data)),tile.data))
    head=H.pack(b'GSC2',seq,w,h,step,1,us,len(g),w*h*4,len(body),0)[:32]
    return head+struct.pack('<I',zlib.crc32(body,zlib.crc32(head)))+body

def apply(packet,base):
    """The checks of codec.decode() except the contents of a tile, which Tile.pixels() checks. base: (seq, step, Tiles) or None."""
    seq,step,key,_,count,n,crc=header(packet)
    if n+36!=len(packet) or crc!=zlib.crc32(memoryview(packet)[36:],zlib.crc32(packet[:32])):raise ValueError('CRC/size')
    if not key and (not base or (base[0]+1)&0xffffffff!=seq or base[1]!=step):raise ValueError('gap')
    g=grid(step)[2]; items=[None]*len(g) if key else list(base[2].items); k=36; last=-1
    for _ in range(count):
        if k+4>len(packet):raise ValueError('short tile')
        i,m=R.unpack_from(packet,k); k+=4
        if not last<i<len(g) or k+m>len(packet):raise ValueError('index')
        size=g[i][2]*g[i][3]*4
        if not 4<=m<=size:raise ValueError('length')
        items[i]=Tile(packet[k:k+m],size); k+=m; last=i
    if k!=len(packet):raise ValueError('trailing')
    return seq,step,Tiles(items)

class Transport:
    """connect/stream/query/send have the same meaning as in device.py."""
    def __init__(self,host='127.0.0.1',port=None,key_file=None,auto_key=False,controls=None):
        # port None: USBMux. A local test service never gets touches on 27027 unless a mock controller port is given.
        self.local=port is not None
        self.service=hotlib.Hotd(f'{host}:{port}' if self.local else None,key_file=key_file,auto_key=auto_key,timeout=12)
        self.controls=controls
        self.info={}
        self.lock=threading.Lock()
        self.last={}

    def stream(self,step,fps):
        """Generator of (tiles, packet). Closing it ends the capture on the phone."""
        packets=self.service.stream(step,fps,opened=lambda s,hello:self.info.update(hello,first=time.time()))
        base=None
        try:
            for packet in packets:
                if header(packet)[1]!=step:raise ValueError('unexpected scale')
                base=apply(packet,base)
                yield base[2],packet
        finally:packets.close()
        raise EOFError('stream ended')

    def query(self,cmd):
        if not self.local:
            import device
            return device.query(cmd)
        if self.controls is None:raise OSError('no control channel in local mode')
        import socket
        with socket.create_connection(('127.0.0.1',self.controls),5) as s:
            s.sendall((cmd+'\n').encode('ascii'))
            with s.makefile('rb') as f:return f.readline(256).decode('ascii').strip()

    def send(self,cmd):
        for _ in range(10):
            reply=self.query(cmd)
            if reply!='ERR GESTURE rc=-2':break
            time.sleep(.06)
        verb=cmd.split()[0]
        if not reply.startswith('OK '+verb+' ') or ('sent=1' not in reply if verb in ('BTN','PWR') else verb=='BL' and 'rc=0 ' not in reply):
            raise OSError(verb+' rejected')

    # The quick panel. One request at a time, telemetry at most once a second however many pages are open.
    def panel(self,name,data=None):
        with self.lock:
            if name=='ping':return self.service.ping()
            if name=='telem':
                at,value=self.last.get(name,(0,None))
                if time.monotonic()-at>1:
                    value=self.service.json(hot.TELEM,sample_ms=50); self.last[name]=(time.monotonic(),value)
                return value
            if name=='crashes':
                rows,end=self.service.rows(hot.CRASH_LIST,n=10); return dict(end,rows=rows)
            if name=='hotlist':
                rows,end=self.service.rows(hot.HOTLIST); return dict(end,rows=rows)
            if name=='respring':
                if data!={'confirm':True}:raise ValueError('confirm')
                return self.service.json(hot.PROC_KILL,name='SpringBoard',sig='TERM',wait_ms=15000)
        raise ValueError('panel')
