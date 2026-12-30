"""Authenticated PDX2 diagnostics over explicit local TCP or USBMux. Key via stdin."""
import argparse
import contextlib
import copy
from concurrent.futures import ThreadPoolExecutor
import fnmatch
import hmac
import hashlib
import json
import stat
import secrets
import os
import plistlib
from pathlib import Path
import re
import socket
import signal
import struct
import sys
import tempfile
import time
import zlib

CHUNK=262144
AUTH,PING,LS,STAT,GET,PUT,TX,RX,DATA,END,OK,ERROR,SYSREAD,PS=range(1,15)
RPUT,RGET,CHECKPOINT,SPUT,SGET,RUN=15,16,17,18,19,20
SYSLOG=21
# Version 3 requests: key=value lines in, JSON out. hotlib.py has the client.
(SCREEN_SHOT,SCREEN_STREAM,HOTPUSH,HOTREVERT,HOTLIST,PROC_KILL,PROC_INFO,APP_OPEN,FS_LS,FS_STAT,FS_GET,FS_PUT,FS_RM,FS_MKDIR,
 FS_CHMOD,FS_DF,TELEM,SYSCTL_RW,CRASH_LIST,LOG_TAIL)=range(22,42)
LIMIT=256*1024*1024

class Refused(ValueError):
    """The authenticated service answered with a reason."""

def packet(op,body=b''):
    if len(body)>CHUNK:
        raise ValueError('frame too large')
    h=struct.pack('!4sII',b'PDX2',op,len(body))
    return h+struct.pack('!I',zlib.crc32(body,zlib.crc32(h)))+body

def exact(s,size):
    buf=bytearray(size)
    view=memoryview(buf)
    while view:
        n=s.recv_into(view)
        if not n:
            raise EOFError('truncated stream')
        view=view[n:]
    return buf

class Channel:
    def __init__(self,raw,key):
        if len(key)!=32 or len(set(key))==1:
            raise ValueError('expected a random 32-byte key')
        self.raw=raw
        self.key=key
        nonce=secrets.token_bytes(32)
        raw.sendall(nonce)
        self.context=nonce+exact(raw,32)
        self.seq=0

    def tag(self,direction,data):
        auth=hmac.new(self.key,self.context+direction+struct.pack('!I',self.seq),'sha256')
        auth.update(data)
        self.seq+=1
        return auth.digest()

    def sendall(self,data):
        self.raw.sendall(data+self.tag(b'C',data))

    def authenticate(self):
        self.sendall(packet(AUTH))
        if receive(self,OK):
            raise ValueError('unexpected authentication payload')
        return self

    def __enter__(self):
        return self

    def __exit__(self,*args):
        self.raw.close()

def receive(s,expected):
    h=exact(s.raw,16)
    magic,op,n,crc=struct.unpack('!4sIII',h)
    if magic!=b'PDX2' or n>CHUNK:
        raise ValueError('invalid header')
    body=exact(s.raw,n)
    tag=exact(s.raw,32)
    if not hmac.compare_digest(s.tag(b'S',h+body),tag):
        raise ValueError('server authentication failed')
    if zlib.crc32(body,zlib.crc32(h[:12]))!=crc:
        raise ValueError('CRC mismatch')
    if op not in (expected if isinstance(expected,tuple) else (expected,)):
        if op==ERROR and body==b'no-consent':
            raise ValueError('application log channel missing, denied or timed out')
        if op==ERROR and body in (b'busy',b'source-changed',b'digest-mismatch',b'prefix-mismatch',
                                  b'metadata-corrupt',b'no-space',b'commit-uncertain',
                                  b'chunk-mismatch',b'repair-target'):
            raise Refused('resume refused: '+body.decode('ascii')) if body!=b'busy' else Refused('busy')
        if op==ERROR and body not in (b'',b'rejected') and re.fullmatch(rb'[ -~]{1,300}',body):
            raise Refused(body.decode('ascii'))
        raise ValueError('object request rejected' if op==ERROR else 'unexpected reply')
    return (op,body) if isinstance(expected,tuple) else body

MUX_HEADER=struct.Struct('<IIII')
MUX_LIMIT=1024*1024
HOT_PORT=27028

class MuxRetry(Exception):
    """A temporary failure before a tunnel has been established."""

def remaining(deadline):
    seconds=deadline-time.monotonic()
    if seconds<=0:
        raise TimeoutError('USBMux negotiation timed out')
    return seconds

def mux_read(sock,n,deadline):
    buf=bytearray(n)
    view=memoryview(buf)
    while view:
        sock.settimeout(remaining(deadline))
        size=sock.recv_into(view)
        if not size:
            raise EOFError('USBMux reply truncated')
        view=view[size:]
    return buf

def mux_rpc(sock,deadline,method,**fields):
    payload=plistlib.dumps(dict(MessageType=method,ClientVersionString='pdx2',
                               ProgName='hot.py',**fields))
    # Each RPC uses a new socket and a single tag, as in r74_ctrl.py.
    sock.settimeout(remaining(deadline))
    sock.sendall(MUX_HEADER.pack(16+len(payload),1,8,1)+payload)
    size,version,kind,tag=MUX_HEADER.unpack(mux_read(sock,16,deadline))
    if not 16<size<=MUX_LIMIT or (version,kind,tag)!=(1,8,1):
        raise ValueError(f'USBMux {method}: invalid reply header')
    data=mux_read(sock,size-16,deadline)
    try:
        reply=plistlib.loads(bytes(data))
    except Exception as e:
        raise ValueError(f'USBMux {method}: invalid plist') from e
    if not isinstance(reply,dict):
        raise ValueError(f'USBMux {method}: expected a dictionary')
    return reply

def mux_select(args,reply):
    entries=reply.get('DeviceList')
    if not isinstance(entries,list):
        raise ValueError('USBMux ListDevices: missing DeviceList')
    candidates=[]
    ids=set()
    for item in entries:
        if not isinstance(item,dict) or not isinstance(item.get('Properties',{}),dict):
            raise ValueError('USBMux ListDevices: invalid entry')
        props=item.get('Properties',{})
        if props.get('ConnectionType',item.get('ConnectionType','USB'))!='USB':
            continue
        did=item.get('DeviceID')
        serial=props.get('SerialNumber','')
        if (type(did) is not int or not 0<did<=0xffffffff or did in ids
                or not isinstance(serial,str)):
            raise ValueError('USBMux ListDevices: invalid or duplicate USB identifier')
        ids.add(did)
        if args.device_id is not None and did!=args.device_id:
            continue
        if args.udid is not None and serial!=args.udid:
            continue
        if args.pinned is not None:
            old_id,old_serial=args.pinned
            same_target=(serial==old_serial) if old_serial else (did==old_id)
            if not same_target:
                continue
        candidates.append((did,serial))
    if not candidates:
        raise MuxRetry('no matching USB device')
    if len(candidates)!=1:
        options=', '.join(str(i) for i,_ in candidates[:16])
        raise ValueError('USBMux ListDevices: ambiguous USB devices (IDs '+options+
                         '), select --device-id or --udid')
    args.pinned=candidates[0]
    return args.pinned[0]

def mux_open(args,port=HOT_PORT):
    if os.environ.get('PDX_OFFLINE')=='1' and args.mux_port==27015:
        raise ValueError('PDX_OFFLINE=1: the phone must not be touched')
    endpoint=('127.0.0.1',args.mux_port)
    for attempt in range(args.retries+1):
        stage='ListDevices'
        deadline=time.monotonic()+args.mux_timeout
        try:
            with socket.create_connection(endpoint,timeout=remaining(deadline)) as listing:
                did=mux_select(args,mux_rpc(listing,deadline,stage))
            stage='Connect'
            raw=socket.create_connection(endpoint,timeout=remaining(deadline))
            try:
                reply=mux_rpc(raw,deadline,stage,DeviceID=did,PortNumber=socket.htons(port))
                number=reply.get('Number')
                if type(number) is not int or reply.get('MessageType','Result')!='Result':
                    raise ValueError('USBMux Connect: invalid result')
                if number==3:
                    raise MuxRetry('Number=3 (connection refused before PDX2 authentication)')
                if number!=0:
                    raise ValueError(f'USBMux Connect: Number={number}, no tunnel')
                raw.settimeout(args.timeout)
                return raw
            except BaseException:
                raw.close()
                raise
        except (MuxRetry,ConnectionError,TimeoutError,EOFError) as e:
            reason='timed out' if isinstance(e,TimeoutError) else str(e)
            msg=f'USBMux {stage} attempt {attempt+1}/{args.retries+1}: {reason}'
            if attempt==args.retries:
                raise ValueError(msg) from e
            print(msg+', retrying',file=sys.stderr)
            time.sleep(min(0.1*2**attempt,1.0))

def open_transport(args):
    if args.usbmux:
        return mux_open(args)
    host,_,port=args.tcp_direct.partition(':')
    if host!='127.0.0.1' or not (int(port)==HOT_PORT or 32768<=int(port)<=65535):
        raise ValueError('expected a loopback endpoint')
    return socket.create_connection((host,int(port)),timeout=args.timeout)

@contextlib.contextmanager
def request(args,op,body=b''):
    # Never retry authentication or any operation once Connect succeeded.
    with open_transport(args) as raw:
        raw.setsockopt(socket.IPPROTO_TCP,socket.TCP_NODELAY,1)
        try:
            s=Channel(raw,args.key).authenticate()
        except (EOFError,OSError,ValueError) as exc:
            raise ValueError(f'PDX2 authentication failed ({exc}). No request sent.') from exc
        s.sendall(packet(op,body))
        yield s,receive(s,OK)

def query(a,op,body=b''):
    with request(a,op,body) as (_,reply):
        return reply.decode('utf-8')

def filename(name):
    if not re.fullmatch(r'[a-zA-Z0-9_-][a-zA-Z0-9_.-]{0,95}',name) or '..' in name:
        raise ValueError('expected a single safe object name')
    if name.split('.')[0].upper() in {'CON','PRN','AUX','NUL',*('COM%d'%i for i in range(10)),*('LPT%d'%i for i in range(10))} or name.endswith('.'):
        raise ValueError('reserved local filename')
    return name.encode('ascii')

def transfer(a,op,size,stream=None,name='',offset=0):
    start=last=time.perf_counter()
    body=struct.pack('!II',offset,size)+filename(name) if name else struct.pack('!I',size)
    sending=op in (PUT,RX)
    total=0
    label={GET:'pull',PUT:'push',TX:'server-tx',RX:'server-rx'}[op]
    def report():
        seconds=max(time.perf_counter()-start,1e-9)
        print(f'{label} {total}/{size} bytes {total/seconds/1e6:.2f} MB/s',file=sys.stderr)
    with request(a,op,body) as (s,reply):
        if not sending:
            announced,=struct.unpack('!I',reply)
            if announced>min(size,LIMIT) or (op==TX and announced!=size):
                raise ValueError('unexpected length')
            size=announced
        zeros=bytes(CHUNK)
        while total<size:
            k=min(CHUNK,size-total)
            if sending:
                data=stream.read(k) if stream else zeros[:k]
                if len(data)!=k:
                    raise EOFError('source shrank')
                s.sendall(packet(DATA,data))
            else:
                data=receive(s,DATA)
                if not 0<len(data)<=k:
                    raise ValueError('invalid data length')
                if stream:
                    stream.write(data)
            total+=len(data)
            if time.perf_counter()-last>=1:
                report()
                last=time.perf_counter()
        if sending:
            s.sendall(packet(END))
        if receive(s,END):
            raise ValueError('invalid end')
    report()

def digest_file(f,limit):
    f.seek(0)
    hasher=hashlib.sha256()
    while limit:
        chunk=f.read(min(CHUNK,limit))
        if not chunk:
            raise ValueError('source-changed: file shortened')
        hasher.update(chunk)
        limit-=len(chunk)
    return hasher.digest()

def chunk_hashes(stream,size):
    stream.seek(0)
    hashes=[]
    for pos in range(0,size,CHUNK):
        n=min(CHUNK,size-pos)
        data=stream.read(n)
        if len(data)!=n:
            raise ValueError('source-changed: short chunk')
        hashes.append(hashlib.sha256(data).digest())
    return hashes

def resumed(a,offset,total,sha,indices=()):
    repaired=[i for i in indices if i*CHUNK<offset]
    payload=sum(min(CHUNK,total-i*CHUNK) for i in indices)
    print(f'{a.cmd} resume offset={offset} transferred={payload} total={total} '
          f'sha256={sha.hex()}',file=sys.stderr)
    print(f'{a.cmd} DATA frames={len(indices)} repaired={len(repaired)} '
          f'indices={",".join(map(str,repaired)) or "-"}',file=sys.stderr)

def resume_push(a):
    name=filename(a.remote)
    with a.local.open('rb') as src:
        st=os.fstat(src.fileno())
        size=st.st_size
        if not stat.S_ISREG(st.st_mode) or size>LIMIT:
            raise ValueError('expected regular file <=256 MiB')
        sha=digest_file(src,size)
        hashes=chunk_hashes(src,size)
        req=struct.pack('!I32sI',size,sha,int(a.repair))+b''.join(hashes)+name
        with request(a,SPUT,req) as (s,reply):
            if len(reply)!=4+(len(hashes)+7)//8:
                raise ValueError('invalid upload bitmap length')
            offset=struct.unpack_from('!I',reply)[0]
            bits=int.from_bytes(reply[4:],'little')
            if offset>size or (offset!=size and offset%CHUNK) or bits>>len(hashes):
                raise ValueError('invalid upload bitmap')
            indices=[i for i in range(len(hashes)) if (bits>>i)&1]
            if any(not ((bits>>i)&1) for i in range((offset+CHUNK-1)//CHUNK,len(hashes))):
                raise ValueError('missing block omitted by receiver')
            print(f'push authenticated offset={offset}',file=sys.stderr)
            for i in indices:
                src.seek(i*CHUNK)
                n=min(CHUNK,size-i*CHUNK)
                data=src.read(n)
                if len(data)!=n or hashlib.sha256(data).digest()!=hashes[i]:
                    raise ValueError('source-changed: upload block')
                s.sendall(packet(DATA,data))
            if (not os.path.samestat(st,a.local.stat()) or
                    os.fstat(src.fileno()).st_size!=size or digest_file(src,size)!=sha):
                raise ValueError('source-changed: commit withheld')
            s.sendall(packet(END))
            if receive(s,END)!=sha:
                raise ValueError('final upload digest mismatch')
    resumed(a,offset,size,sha,indices)

def sync_dir(folder):
    if os.name!='nt':
        fd=os.open(folder,os.O_RDONLY|os.O_DIRECTORY)
        try: os.fsync(fd)
        finally: os.close(fd)

@contextlib.contextmanager
def local_lock(part):
    # Use a byte outside the payload range on Windows. Closing releases a crash-stale lock.
    with part.open('r+b') as f:
        if os.name=='nt':
            import msvcrt
            f.seek(LIMIT+1)
            msvcrt.locking(f.fileno(),msvcrt.LK_NBLCK,1)
        else:
            import fcntl
            fcntl.flock(f,fcntl.LOCK_EX|fcntl.LOCK_NB)
        f.seek(0)
        yield f

def check_local(folder,linked=None):
    if folder.is_symlink() or getattr(os.path,'isjunction',lambda _:False)(folder) or not folder.is_dir():
        raise ValueError('unsafe checkpoint directory')
    files=list(folder.iterdir())
    for p in files:
        st=p.lstat()
        if (p.name not in ('state','state.bak','state.new','data') or not stat.S_ISREG(st.st_mode)
                or st.st_size>(LIMIT if p.name=='data' else 1024)
                or (st.st_nlink!=1 and not (linked and p.name=='data' and st.st_nlink==2
                                             and p.samefile(linked)))):
            raise ValueError('unsafe checkpoint file')
    return files

def save_record(folder,path,record):
    temp=folder/'state.new'
    temp.unlink(missing_ok=True)
    with temp.open('xb') as f:
        f.write(record)
        f.flush()
        os.fsync(f.fileno())
    os.replace(temp,path)
    sync_dir(folder)

def clear_local(folder,linked=None):
    files=check_local(folder,linked)
    for p in sorted(files,key=lambda p:p.name!='data'):
        p.unlink()
    folder.rmdir()
    sync_dir(folder.parent)

def manage(a):
    if a.action=='discard' and bool(a.name)==bool(a.local):
        raise ValueError('specify a remote name or --local destination for discard')
    if a.action!='discard' and a.name is not None:
        raise ValueError('only discard takes a remote name')
    if a.action=='list' and a.apply: raise ValueError('list is read-only')
    if not 1<=a.hours<=87600: raise ValueError('hours must be in 1..87600')
    if a.local:
        query(a,PING)
        folder=a.local.with_name(a.local.name+'.pdx2-part')
        if not os.path.lexists(folder):
            print('{"state":"absent","action":"kept"}')
            return
        files=check_local(folder)
        if not any(p.name in ('state','state.bak','state.new') for p in files):
            raise ValueError('unrecognized partial directory')
        part=folder/'data'
        age=max(0,int(time.time()-max(p.stat().st_mtime for p in files)))
        exists=part.exists()
        result=dict(state='local',bytes=part.stat().st_size if exists else 0,age_s=age,action='kept')
        if a.action=='discard' or (a.action=='prune' and age>=a.hours*3600):
            result['action']='would-remove'
            if a.apply:
                if exists:
                    with local_lock(part): pass
                clear_local(folder)
                result['action']='removed'
        print(json.dumps(result))
        return
    action=('list','prune','discard').index(a.action)
    data=struct.pack('!BBI',action,a.apply,a.hours*3600)+(filename(a.name) if a.name else b'')
    reply=query(a,CHECKPOINT,data)
    print(reply,end='')
    if any(json.loads(row)['action']=='failed' for row in reply.splitlines()):
        raise ValueError('checkpoint cleanup incomplete')

def resume_pull(a):
    if a.offset or a.length!=LIMIT:
        raise ValueError('--resume requires a whole single file')
    name=filename(a.remote)
    dst=a.local/a.remote if a.local.is_dir() else a.local
    if dst.is_symlink(): raise ValueError('unsafe output')
    meta=json.loads(query(a,STAT,bytes(8)+name))
    size=meta['size']
    sha=bytes.fromhex(meta['sha256'])
    if not 0<=size<=LIMIT or len(sha)!=32:
        raise ValueError('invalid remote metadata')
    # A fresh authenticated STAT and SGET determine the authoritative contents.
    ident=(a.pinned[1] or str(a.pinned[0])) if a.usbmux else 'loopback'
    content=struct.pack('!I',size)+sha
    binding=b'PDX2 pull checkpoint\0'+ident.encode()+b'\0'+name+b'\0'+content
    record=content+b'RSM2'+hashlib.sha256(binding).digest()
    folder=dst.with_name(dst.name+'.pdx2-part')
    state,part=folder/'state',folder/'data'
    backup=folder/'state.bak'
    prior=None
    if dst.exists():
        st=dst.lstat()
        if not stat.S_ISREG(st.st_mode) or st.st_size!=size:
            raise ValueError('output already exists')
        with dst.open('rb') as f:
            matched=digest_file(f,size)==sha
        if matched:
            if os.path.lexists(folder):
                check_local(folder,dst)
                if part.exists() and part.samefile(dst):
                    clear_local(folder,dst)
            resumed(a,size,size,sha)
            return
        if not getattr(a,'repair',False) or st.st_nlink!=1:
            raise ValueError('output already exists')
        prior=st
    elif getattr(a,'repair',False):
        raise ValueError('--repair requires an existing file of the same length')
    if not os.path.lexists(folder):
        folder.mkdir(mode=0o700)
        sync_dir(folder.parent)
    check_local(folder)
    copies=[p.read_bytes() if p.exists() else b'' for p in (state,backup)]
    old=binding if a.usbmux else binding.replace(b'loopback',a.tcp_direct.encode(),1)
    legacy=content+hmac.digest(a.key,old,'sha256')
    if part.exists() or any(copies):
        if record not in copies and legacy not in copies:
            if any(len(v)==72 and v[36:40]==b'RSM2' and v[:36]!=content for v in copies):
                raise ValueError('source-changed: refused download')
            raise ValueError('checkpoint identity mismatch')
    for path,saved in zip((state,backup),copies):
        if saved!=record: save_record(folder,path,record)
    if not part.exists():
        with part.open('xb'): pass
        sync_dir(folder)
    with local_lock(part) as f:
        st=os.fstat(f.fileno())
        offset=st.st_size
        if offset>size or st.st_nlink!=1 or not os.path.samestat(st,part.lstat()):
            raise ValueError('invalid partial file')
        if offset!=size and offset%CHUNK:
            offset-=offset%CHUNK
            f.truncate(offset)
        if prior is not None and offset<size:
            with dst.open('rb') as base:
                base.seek(offset)
                f.seek(offset)
                while offset<size:
                    n=min(CHUNK,size-offset)
                    chunk=base.read(n)
                    if len(chunk)!=n: raise ValueError('repair target changed')
                    f.write(chunk)
                    offset+=n
            f.flush()
        local=chunk_hashes(f,offset)
        req=content+struct.pack('!I',offset)+b''.join(local)+name
        with request(a,SGET,req) as (s,reply):
            if len(reply)!=32*((size+CHUNK-1)//CHUNK):
                raise ValueError('invalid chunk digest vector')
            hashes=[reply[i:i+32] for i in range(0,len(reply),32)]
            indices=[i for i,digest in enumerate(hashes) if i>=len(local) or digest!=local[i]]
            print(f'pull authenticated offset={offset}',file=sys.stderr)
            for count,i in enumerate(indices,1):
                data=receive(s,DATA)
                if len(data)!=min(CHUNK,size-i*CHUNK) or hashlib.sha256(data).digest()!=hashes[i]:
                    raise ValueError('chunk-mismatch: refused download block')
                f.seek(i*CHUNK)
                f.write(data)
                if count%16==0:
                    f.flush()
                    os.fsync(f.fileno())
            if receive(s,END)!=sha: raise ValueError('invalid end digest')
        f.flush()
        if os.fstat(f.fileno()).st_size!=size or digest_file(f,size)!=sha:
            raise ValueError('final download digest mismatch')
        os.fsync(f.fileno())
    if not os.path.samestat(st,part.lstat()) or part.lstat().st_nlink!=1:
        raise ValueError('checkpoint file replaced')
    if prior is None:
        os.link(part,dst)
    else:
        current=dst.lstat()
        if (not os.path.samestat(prior,current) or current.st_nlink!=1 or
                current.st_size!=prior.st_size or current.st_mtime_ns!=prior.st_mtime_ns):
            raise ValueError('repair target changed before publication')
        os.replace(part,dst)
    sync_dir(dst.parent)
    clear_local(folder,dst)
    resumed(a,offset,size,sha,indices)

def resume_batch(a):
    run=resume_push if a.cmd=='push' else resume_pull
    items=[a]
    for left,right in a.also:
        item=copy.copy(a)
        item.local,item.remote=(Path(left),right) if a.cmd=='push' else (Path(right),left)
        items.append(item)
    if len(items)>16:
        raise ValueError('maximum 16 transfers per batch')
    targets=set()
    for item in items:
        filename(item.remote)
        if a.cmd=='push':
            target=item.remote.casefold()
        else:
            dst=item.local/item.remote if item.local.is_dir() else item.local
            target=str(dst.resolve()).casefold()
        if target in targets:
            raise ValueError('duplicate batch destination')
        targets.add(target)
    if len(items)==1:
        return run(a)
    if a.usbmux:
        query(a,PING)  # pin all workers to the same authenticated endpoint
        for item in items: item.pinned=a.pinned
    errors=[]
    with ThreadPoolExecutor(max_workers=a.jobs) as pool:
        futures=[pool.submit(run,item) for item in items]
        for i,future in enumerate(futures,1):
            try: future.result()
            except (OSError,EOFError,ValueError,struct.error) as exc:
                errors.append(f'file {i} failed ({exc})')
    if errors:
        raise ValueError(' / '.join(errors))

def pull(a):
    batch=a.remote in ('.','/') or any(ch in a.remote for ch in '*?[')
    if batch:
        pattern='*' if a.remote in ('.','/') else a.remote
        names=sorted(fnmatch.filter(query(a,LS).splitlines(),pattern))
        if not names or len(set(n.casefold() for n in names))!=len(names):
            raise ValueError('no matches or ambiguous output names')
        a.local.mkdir(exist_ok=True)
    else:
        names=[a.remote]
    for name in names:
        filename(name)
        dst=a.local/name if a.local.is_dir() else a.local
        if dst.exists() or dst.is_symlink():
            raise ValueError('output already exists')
        tmp=tempfile.NamedTemporaryFile(dir=dst.parent,delete=False)
        try:
            with tmp:
                transfer(a,GET,a.length,tmp,name,a.offset)
            os.link(tmp.name,dst)
        finally:
            os.unlink(tmp.name)

def number(s):
    v=int(s)
    if not 0<=v<=LIMIT:
        raise argparse.ArgumentTypeError('value outside 0..268435456')
    return v

def syslog_body(a):
    if not 0<=a.secs<=3600:
        raise ValueError('secs outside 0..3600')
    fields=[f'secs={a.secs}',f'level={a.level}',f'flags={a.flags}']
    for key,limit in [('proc',96),('substr',128)]:
        value=getattr(a,key)
        if value is not None:
            if not value or len(value.encode())>limit or any(ord(c)<32 or ord(c)==127 for c in value):
                raise ValueError(f'invalid {key}')
            fields.append(f'{key}={value}')
    return '\n'.join(fields).encode()

def syslog_stream(a):
    body=syslog_body(a)
    try:
        pat=re.compile(a.regex) if a.regex is not None else None
    except re.error as exc:
        raise ValueError(f'invalid regex: {exc}') from exc
    count=shown=0
    with contextlib.ExitStack() as stack:
        s,hello=stack.enter_context(request(a,SYSLOG,body))
        expected=b'fixture-v1' if a.fixture else b'app-log-v1'
        if hello!=expected:
            raise ValueError('unexpected SYSLOG source')
        f=stack.enter_context(a.out.open('xb')) if a.out else None
        # Half-close without interrupting frame parsing or advancing the MAC counter.
        stopping=False
        def stop_stream(signum,frame):
            nonlocal stopping
            if stopping:
                raise KeyboardInterrupt
            stopping=True
            with contextlib.suppress(OSError):
                s.raw.shutdown(socket.SHUT_WR)
        stack.callback(signal.signal,signal.SIGINT,signal.signal(signal.SIGINT,stop_stream))
        s.raw.settimeout(max(a.timeout,a.secs+2) if a.secs else None)
        print(expected.decode('ascii')+' ready',file=sys.stderr,flush=True)
        while True:
            op,data=receive(s,(DATA,END))
            if op==END:
                match=re.fullmatch(rb'lines=([0-9]+) dropped=([0-9]+)',data)
                if not match or int(match[1])!=count:
                    raise ValueError('invalid final counters')
                print(f'{data.decode("ascii")} shown={shown}',file=sys.stderr,flush=True)
                return
            if not data or not data.endswith(b'\n'):
                raise ValueError('missing line boundary')
            if f:
                f.write(data)
                f.flush()
            count+=data.count(b'\n')
            for line in data.decode('utf-8','replace').splitlines():
                if (a.show_limit is None or shown<a.show_limit) and (not pat or pat.search(line)):
                    print(line,flush=True)
                    shown+=1

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__,allow_abbrev=False)
    mode=p.add_mutually_exclusive_group(required=True)
    mode.add_argument('--tcp-direct',metavar='127.0.0.1:PORT')
    mode.add_argument('--usbmux',action='store_true',help='use the local USBMux plist service')
    p.add_argument('--mux-port',type=int,help='local USBMux port (default 27015)')
    pick=p.add_mutually_exclusive_group()
    pick.add_argument('--device-id',type=int,help='USBMux numeric device ID')
    pick.add_argument('--udid',help='exact USB serial match')
    p.add_argument('--timeout',type=float,default=12,help='PDX2 socket timeout in seconds')
    p.add_argument('--mux-timeout',type=float,help='seconds per negotiation attempt (default --timeout)')
    p.add_argument('--retries',type=int,help='extra pre-authentication attempts (default 2, max 5)')
    sub=p.add_subparsers(dest='cmd',required=True)
    log=sub.add_parser('syslog',help='subscribe to explicitly approved application logs',allow_abbrev=False)
    log.add_argument('--fixture',action='store_true',help='expect Linux synthetic source on a local high port')
    log.add_argument('--secs',type=int,default=0)
    log.add_argument('--out',type=Path)
    log.add_argument('--proc')
    log.add_argument('--substr')
    log.add_argument('--regex')
    log.add_argument('--level',choices=['default','info','debug'],default='default')
    log.add_argument('--flags',choices=['0'],default='0')
    log.add_argument('--show-limit',type=int)
    sub.add_parser('ping')
    sub.add_parser('ps')
    admin=sub.add_parser('checkpoints',help='inspect or remove unfinished transfers')
    admin.add_argument('action',choices=('list','prune','discard'))
    admin.add_argument('name',nargs='?')
    admin.add_argument('--local',type=Path,metavar='DEST',help='single local download destination')
    admin.add_argument('--hours',type=int,default=168,help='prune only after this many hours')
    admin.add_argument('--apply',action='store_true',help='perform removal; otherwise preview only')
    sub.add_parser('sysctl').add_argument('name',choices=[
        'kern.ostype','kern.osrelease','hw.machine','hw.ncpu','hw.pagesize','hw.memsize'])
    sub.add_parser('ls').add_argument('folder',nargs='?',default='.',choices=['.','/'])
    job=sub.add_parser('run',help='start one of the two deployed test tools')
    job.add_argument('tool',choices=('iris_enc_test','iris_dec_test'))
    job.add_argument('argv',nargs=argparse.REMAINDER)
    sub.add_parser('stat').add_argument('remote')
    get=sub.add_parser('pull')
    get.add_argument('remote')
    get.add_argument('local',type=Path)
    get.add_argument('--offset',type=number,default=0)
    get.add_argument('--length',type=number,default=LIMIT)
    get.add_argument('--resume',action='store_true',help='continue a single full download after reauthentication')
    put=sub.add_parser('push')
    put.add_argument('local',type=Path)
    put.add_argument('remote')
    put.add_argument('--resume',action='store_true',help='continue a persistent staged upload')
    for subparser in (get,put):
        subparser.add_argument('--repair',action='store_true',
            help='repair an existing same-size destination from this source (implies --resume)')
        subparser.add_argument('--also',nargs=2,action='append',default=[],metavar=('SOURCE','DEST'),
                               help='additional --resume pair, in the same order as the first')
        subparser.add_argument('--jobs',type=int,choices=range(1,5),help='parallel transfers, default 4')
    sub.add_parser('bench').add_argument('--mb',type=int,default=64)
    a=p.parse_args(argv)
    if a.cmd=='syslog':
        if a.fixture and (a.usbmux or not re.fullmatch(r'127\.0\.0\.1:[0-9]{5}',a.tcp_direct or '') or
                          not 32768<=int(a.tcp_direct.split(':')[1])<=65535):
            p.error('fixture requires an ephemeral loopback port')
        syslog_body(a)
        if a.show_limit is not None and a.show_limit<0:
            p.error('negative display limit')
    if not 0<a.timeout<=600:
        p.error('timeout must be in (0,600]')
    if not a.usbmux and any(x is not None for x in (a.device_id,a.udid,a.mux_port,a.mux_timeout,a.retries)):
        p.error('USBMux options require --usbmux')
    if a.usbmux:
        a.pinned=None
        if a.mux_port is None: a.mux_port=27015
        if a.retries is None: a.retries=2
        if a.mux_timeout is None: a.mux_timeout=a.timeout
        if a.mux_port!=27015 and not 32768<=a.mux_port<=65535:
            p.error('expected local USBMux port or a high mock port')
        if not 0<=a.retries<=5 or not 0<a.mux_timeout<=600:
            p.error('invalid retry count or negotiation timeout')
        if a.udid=='' or (a.device_id is not None and not 0<a.device_id<=0xffffffff):
            p.error('invalid device selector')
    if sys.stdin.isatty():
        p.error('pass 32 random key bytes through a private pipe')
    a.key=sys.stdin.buffer.read(33)
    if len(a.key)!=32 or len(set(a.key))==1:
        p.error('expected exactly 32 random key bytes on stdin')
    if getattr(a,'repair',False): a.resume=True
    if a.cmd in ('pull','push') and (a.also or a.jobs) and not a.resume:
        p.error('--also and --jobs require --resume')
    if getattr(a,'resume',False):
        a.jobs=a.jobs or 4
        try:
            resume_batch(a)
        except (ConnectionError,EOFError,TimeoutError) as e:
            raise ValueError('connection interrupted during resume. Check destination before retrying.') from e
    elif a.cmd=='checkpoints':
        manage(a)
    elif a.cmd=='syslog':
        syslog_stream(a)
    elif a.cmd=='ping':
        print(query(a,PING))
    elif a.cmd=='sysctl':
        print(query(a,SYSREAD,a.name.encode('ascii')))
    elif a.cmd=='ps':
        with request(a,PS) as (s,_):
            while True:
                op,data=receive(s,(DATA,END))
                if op==END:
                    if data: raise ValueError('invalid end')
                    break
                if not data: raise ValueError('empty PS frame')
                print(data.decode('ascii'),end='')
    elif a.cmd=='run':
        a.timeout=600
        with request(a,RUN,'\n'.join([a.tool]+a.argv).encode('ascii')) as (s,_):
            while True:
                op,data=receive(s,(DATA,END))
                sys.stdout.write(data.decode('utf-8','replace')); sys.stdout.flush()
                if op==END:
                    print()
                    sys.exit(0 if data.startswith(b'exit=0 ') else 1)
    elif a.cmd=='ls':
        print(query(a,LS),end='')
    elif a.cmd=='stat':
        print(query(a,STAT,bytes(8)+filename(a.remote)))
    elif a.cmd=='push':
        with a.local.open('rb') as f:
            n=os.fstat(f.fileno()).st_size
            if not a.local.is_file() or n>LIMIT:
                raise ValueError('expected regular file <=256 MiB')
            transfer(a,PUT,n,f,a.remote)
    elif a.cmd=='pull':
        pull(a)
    elif a.cmd=='bench':
        if not 1<=a.mb<=256:
            raise ValueError('use 1..256 MiB')
        for op in (TX,RX):
            transfer(a,op,a.mb*1024**2)

if __name__=='__main__':
    try:
        main()
    except (EOFError,OSError,ValueError,struct.error) as e:
        sys.exit(str(e))
