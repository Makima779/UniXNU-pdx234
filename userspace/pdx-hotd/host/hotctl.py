#!/usr/bin/env python3
"""pdx-hotd (27028) control: screen, hot push, processes, files, telemetry.

  python hotctl.py --auto-key ping                                    phone over USB
  python hotctl.py --auto-key shot out.png --step 2 --grid
  python hotctl.py --auto-key push build/UniXNUCam.dylib lib: --restart cameracaptured
  python hotctl.py --tcp 127.0.0.1:PORT --key-file key.bin telem      local test service
"""
import argparse, json, os, sys, time
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
import hot, hotlib
from hotlib import Refused, remote_name

def show(value):print(json.dumps(value,ensure_ascii=False,separators=(', ',': ')),flush=True)
def size_text(n):
    for unit in ('B','KiB','MiB','GiB'):
        if n<1024 or unit=='GiB':return f'{n:.0f} {unit}' if unit=='B' else f'{n:.1f} {unit}'
        n/=1024
def save(path,data,force):
    path=Path(path)
    if path.exists() and not force:raise ValueError(f'{path} exists, use --force')
    tmp=path.with_name(path.name+f'.part{os.getpid()}')
    try:tmp.write_bytes(data);os.replace(tmp,path)
    finally:tmp.unlink(missing_ok=True)

def do_telem(h,a):
    t=h.json(hot.TELEM,sample_ms=a.sample_ms)
    if a.json:return show(t)
    m,d,c=t['memory'] or {},t['disk'] or {},t['cpu'] or {}
    print(f"up {t['uptime']//3600}h{t['uptime']%3600//60:02}m  load {' '.join(map(str,t['loadavg']))}  cpu busy {100-c.get('idle',100):.1f}% of {t['cpus']} cores")
    print('memory '+'  '.join(f'{k} {size_text(v)}' for k,v in m.items() if not k.startswith('swap')))
    print('compressor '+json.dumps(t['compressor'])+'  freezer '+json.dumps(t['freezer']))
    if d:print(f"disk {size_text(d['available'])} available of {size_text(d['total'])}")
    print(f"processes {t['processes']['total']}: "+', '.join(f"{p['name']}[{p['pid']}] {size_text(p['rss'])}" for p in t['processes']['top_rss']))
    print(f"crashes {t['crashes']['total']} total, {t['crashes']['last_24h']} in 24 h, newest {t['crashes']['newest']}")
    print('hotd '+json.dumps(t['hotd'])+'  hotload '+json.dumps(t['hotload']))

def restart(h,name,ms):
    r=h.json(hot.PROC_KILL,name=name,sig='TERM',wait_ms=ms,all=1)
    if not r['gone']:r=h.json(hot.PROC_KILL,name=name,sig='KILL',wait_ms=ms,all=1)
    show(r)
    return 0 if r['gone'] else 1
def file_hash(h,path):
    try:return h.json(hot.FS_STAT,path=path,sha=1).get('sha256')
    except Refused as e:
        if str(e)!='not-found':raise
def visible_check(h,name,want,old):
    """The name programs really use (/usr/lib, /usr/libexec), as the service reports it, must lead to the new contents. want=None: the
    file is gone; a sealed system file of that name may show again, the removed one (old) may not. Red line and False if it does not."""
    if not name:
        print('visible name unknown: this service is older than v3.2, a replaced file may still be the old one',file=sys.stderr); return True
    now=file_hash(h,name)
    if now==want if want else now is None or now!=old:
        print(f"visible {name} {now[:16] if now else 'not-found'} OK",file=sys.stderr); return True
    print(f"\033[1;31mSTALE {name}: programs still get {now or 'not-found'}, expected {want or 'not-found'}. Nothing was restarted; do not trust tests of this file.\033[0m",file=sys.stderr)
    return False
def do_push(h,a):
    remote=remote_name(a.remote,a.local); n=a.local.stat().st_size
    with a.local.open('rb') as f:
        r=h.send(hot.HOTPUSH,f,n,hotlib.file_sha(a.local),path=remote,mode=a.mode,cdhash=int(not a.no_cdhash),force=int(a.force) or None)
    show(r)
    if not visible_check(h,r.get('visible'),r['sha256'],None):return 4
    if not a.restart:return 0
    if r['macho'] and not r['cdhash_reg'] and not a.force_restart:
        print(f"not restarting {a.restart}: the kernel does not know this code hash ({r['reason']}), so the new code would be refused at load.\n"
              'If the hash is already in the owner trust bundle, repeat with --force-restart. To undo: hotctl revert '+remote,file=sys.stderr)
        return 3
    return restart(h,a.restart,a.wait_ms)
def do_revert(h,a):
    names=[remote_name(p) for p in a.remote]
    if a.all:names=[r['path'] for r in h.rows(hot.HOTLIST)[0]]
    if not names:
        print('nothing to revert',file=sys.stderr);return 0 if a.all else 2
    good=True
    for name in names:
        old=file_hash(h,name); r=h.json(hot.HOTREVERT,path=name); show(r); good=visible_check(h,r.get('visible'),file_hash(h,name),old) and good
    if not good:return 4
    return restart(h,a.restart,a.wait_ms) if a.restart else 0
def do_hotlist(h,a):
    rows,end=h.rows(hot.HOTLIST)
    if a.json:
        for r in rows:show(r)
    else:
        for r in rows:print(f"{r['state']:9} orig={'yes' if r['orig'] else 'no ':3} slot={'yes' if r['slot'] else 'no ':3} {(r['sha256'] or '-')[:16]} cdhash={r['cdhash'] or '-'} {r['path']}")
    show(end)
def do_shot(h,a):
    t=time.perf_counter()
    w,hh,step,data,hello=h.shot(a.step,'zbgra',a.probe,a.source)
    if hello['blank']:print('warning: the picture is completely black. If the display is on, the binary lacks com.apple.QuartzCore.global-capture.',file=sys.stderr)
    if not hello.get('settled',True):print('warning: the picture may be incomplete, the GPU did not finish in time',file=sys.stderr)
    save(a.out,hotlib.png(w,hh,data,max(1,round(200/1.5/step)) if a.grid else None),True)
    print(f'{a.out} {w}x{hh} step={step} {time.perf_counter()-t:.2f}s (touch = pixel x {1.5*step:g})')
    if a.probe:show(hello)
def do_stream(h,a):
    sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'screen/host'))
    import codec
    f=open(a.out,'xb') if a.out else None
    frames=size=still=0; base=None; hello={}; first=None; samples=[]
    pictures=h.stream(a.step,a.fps,a.source,lambda s,j:hello.update(j)); t0=time.perf_counter()
    try:
        for p in pictures:
            now=time.perf_counter(); first=first or now
            seq,step,key,us,count,n,crc=codec.header(p)
            if a.verify:base=codec.decode(p,base)
            elif seq!=frames or key!=(not frames):raise ValueError('sequence')
            if f:f.write(p)
            frames+=1; size+=len(p); still+=not count; samples.append(us)
            if now-first>=a.secs or frames==a.frames:break
    finally:
        pictures.close()
        if f:f.close()
    span=max(time.perf_counter()-first,1e-9); samples.sort()
    show(dict(hello,frames=frames,seconds=round(span,2),rate=round((frames-1)/span,1),mb_s=round(size/span/1e6,2),bytes=size,still=still,
              first_ms=round((first-t0)*1000),sample_us_median=samples[len(samples)//2],verified=bool(a.verify)))
def do_ps(h,a):
    with h.request(hot.PS) as (s,_):
        while True:
            op,data=hot.receive(s,(hot.DATA,hot.END))
            if op==hot.END:break
            for line in data.decode().splitlines():
                if not a.match or a.match.lower() in line.lower():print(line)
def do_kill(h,a):
    who={'pid':a.target} if a.target.isdigit() else {'name':a.target}
    r=h.json(hot.PROC_KILL,sig=a.sig,wait_ms=a.wait_ms if a.wait_respawn or a.wait else 0,all=int(a.all),**who)
    show(r)
    return int((a.wait or a.wait_respawn) and not r['gone'] or a.wait_respawn and r['new_pid'] is None)
def do_pinfo(h,a):
    for r in h.rows(hot.PROC_INFO,**({'pid':a.target} if a.target.isdigit() else {'name':a.target}))[0]:show(r)
def do_ls(h,a):
    rows,end=h.rows(hot.FS_LS,path=remote_name(a.path))
    for r in sorted(rows,key=lambda r:r['name']):
        if a.json:show(r)
        else:print(f"{r['type']:6} {r['mode']} {r['uid']:4} {r['size']:11} {time.strftime('%m-%d %H:%M',time.localtime(r['mtime']))} {r['name']}"+(' -> '+r['target'] if 'target' in r else ''))
    print(f"{end['entries']} entries",file=sys.stderr)
def do_get(h,a):
    remote=remote_name(a.remote); dst=a.local or Path(remote.rsplit('/',1)[1])
    if dst.is_dir():dst=dst/remote.rsplit('/',1)[1]
    if dst.exists() and not a.force:raise ValueError(f'{dst} exists, use --force')
    tmp=dst.with_name(dst.name+f'.part{os.getpid()}')
    try:
        with tmp.open('xb') as f:info=h.pull(remote,f,a.offset,a.length)
        os.replace(tmp,dst)
    finally:tmp.unlink(missing_ok=True)
    print(f"{dst} {info['length']} bytes, SHA-256 checked")
def do_put(h,a):
    with a.local.open('rb') as f:show(h.send(hot.FS_PUT,f,a.local.stat().st_size,hotlib.file_sha(a.local),path=remote_name(a.remote,a.local),mode=a.mode))
def do_mkdir(h,a):
    path=remote_name(a.path).rstrip('/'); todo=[path]
    while a.parents and todo[-1].count('/')>1:todo.append(todo[-1].rsplit('/',1)[0])
    for p in reversed(todo):
        try:h.json(hot.FS_MKDIR,path=p,mode=a.mode)
        except Refused as e:
            if not a.parents or str(e) not in ('exists','path-not-allowed') or (p==path and str(e)!='exists'):raise
def do_crashes(h,a):
    rows,end=h.rows(hot.CRASH_LIST,n=a.n)
    for r in rows:
        if a.json:show(r)
        else:print(time.strftime('%Y-%m-%d %H:%M:%S',time.localtime(r['mtime'])),f"{r['size']:9}",r['name'])
    show(end)
    if a.pull_latest is None:return 0
    if not rows:raise ValueError('no crash reports')
    data=h.file(rows[0]['path']); dst=Path(a.pull_latest)/rows[0]['name']
    if not a.raw:data=hotlib.clean_report(data)
    save(dst,data,a.force); print(dst)
def do_tail(h,a):
    fields={'offset':a.offset} if a.offset is not None else {'lines':a.lines}
    while True:
        hello,data,end=h.blob(hot.LOG_TAIL,path=remote_name(a.path),limit=a.limit,**fields)
        if hello['restarted']:print('--- file was replaced or cut ---',file=sys.stderr)
        sys.stdout.write(data.decode('utf-8','replace')); sys.stdout.flush()
        if not a.follow:return print(json.dumps(dict(hello,**end)),file=sys.stderr)
        fields={'offset':end['next'],'ino':hello['ino']}
        if end['next']>=hello['size']:time.sleep(a.interval)
def do_run(h,a):
    words=([f'@timeout={a.seconds}'] if a.seconds else [])+[a.tool]+a.argv
    h.a.timeout=(a.seconds or 600)+20
    with h.request(hot.RUN,'\n'.join(words).encode('ascii')) as (s,_):
        while True:
            op,data=hot.receive(s,(hot.DATA,hot.END))
            sys.stdout.write(bytes(data).decode('utf-8','replace')); sys.stdout.flush()
            if op==hot.END:
                print()
                return 0 if data.startswith(b'exit=0 ') else 1
def do_syslog(h,a):
    if h.a.key is None:h.fetch_key()
    for k in ('usbmux','tcp_direct','key','mux_port','retries','mux_timeout','device_id','udid','pinned','timeout'):setattr(a,k,getattr(h.a,k))
    a.flags='0'; hot.syslog_stream(a)
def do_bench(h,a):
    if h.a.key is None:h.fetch_key()
    for op in (hot.TX,hot.RX):hot.transfer(h.a,op,a.mb<<20)

def parser():
    p=argparse.ArgumentParser(description=__doc__,formatter_class=argparse.RawDescriptionHelpFormatter,allow_abbrev=False)
    p.add_argument('--tcp','--tcp-direct',metavar='127.0.0.1:PORT',help='local service instead of USB')
    key=p.add_mutually_exclusive_group()
    key.add_argument('--key-file',type=Path); key.add_argument('--auto-key',action='store_true',help='read the key over USB port 27027')
    p.add_argument('--device-id',type=int); p.add_argument('--udid'); p.add_argument('--timeout',type=float,default=12)
    sub=p.add_subparsers(dest='cmd',required=True)
    def add(name,func,text):
        q=sub.add_parser(name,help=text,allow_abbrev=False); q.set_defaults(func=func); return q
    add('ping',lambda h,a:show(h.ping()),'version, features, hash table state')
    q=add('telem',do_telem,'one health snapshot'); q.add_argument('--json',action='store_true'); q.add_argument('--sample-ms',type=int,default=100)
    q=add('push',do_push,'replace one file, keeping the original'); q.add_argument('local',type=Path); q.add_argument('remote',help='lib:NAME bin:NAME video:NAME fp:NAME tmp:NAME or a full path')
    q.add_argument('--restart',metavar='PROCESS'); q.add_argument('--force-restart',action='store_true'); q.add_argument('--no-cdhash',action='store_true'); q.add_argument('--mode')
    q.add_argument('--force',action='store_true',help='accept an unsigned or damaged Mach-O'); q.add_argument('--wait-ms',type=int,default=10000)
    q=add('revert',do_revert,'put originals back'); q.add_argument('remote',nargs='*'); q.add_argument('--all',action='store_true'); q.add_argument('--restart',metavar='PROCESS'); q.add_argument('--wait-ms',type=int,default=10000)
    q=add('hotlist',do_hotlist,'files that differ from the original'); q.add_argument('--json',action='store_true')
    q=add('shot',do_shot,'save one PNG'); q.add_argument('out',nargs='?',default='shot.png'); q.add_argument('--step',type=int,default=2,choices=(1,2,3,4)); q.add_argument('--grid',action='store_true')
    q.add_argument('--probe',action='store_true',help='also report IOMobileFramebuffer access'); q.add_argument('--source',metavar='WxH',help='size the render server draws, default 1096x2560')
    q=add('stream',do_stream,'measure the picture stream'); q.add_argument('--step',type=int,default=2,choices=(1,2,3,4)); q.add_argument('--fps',type=int,default=30); q.add_argument('--secs',type=float,default=5)
    q.add_argument('--frames',type=int); q.add_argument('--out',help='raw GSC2 packets'); q.add_argument('--verify',action='store_true',help='decode every picture'); q.add_argument('--source',metavar='WxH')
    q=add('ps',do_ps,'process list'); q.add_argument('match',nargs='?')
    q=add('kill',do_kill,'end a process by exact name or number'); q.add_argument('target'); q.add_argument('--sig',choices=('TERM','KILL'),default='TERM'); q.add_argument('--wait',action='store_true')
    q.add_argument('--wait-respawn',action='store_true'); q.add_argument('--wait-ms',type=int,default=10000); q.add_argument('--all',action='store_true')
    q=add('respring',lambda h,a:restart(h,'SpringBoard',a.wait_ms),'restart SpringBoard'); q.add_argument('--wait-ms',type=int,default=15000)
    add('pinfo',do_pinfo,'details of a process').add_argument('target')
    q=add('open',lambda h,a:show(h.json(hot.APP_OPEN,**({'url':a.what} if ':' in a.what else {'bundle':a.what}))),'open an app or a URL'); q.add_argument('what')
    q=add('ls',do_ls,'list a directory'); q.add_argument('path'); q.add_argument('--json',action='store_true')
    q=add('stat',lambda h,a:show(h.json(hot.FS_STAT,path=remote_name(a.path),sha=int(not a.no_sha))),'one file'); q.add_argument('path'); q.add_argument('--no-sha',action='store_true')
    q=add('get',do_get,'download'); q.add_argument('remote'); q.add_argument('local',type=Path,nargs='?'); q.add_argument('--offset',type=int,default=0); q.add_argument('--length',type=int); q.add_argument('--force',action='store_true')
    q=add('put',do_put,'upload without hash handling'); q.add_argument('local',type=Path); q.add_argument('remote'); q.add_argument('--mode')
    add('rm',lambda h,a:[h.json(hot.FS_RM,path=remote_name(p)) for p in a.path] and None,'remove files or empty directories').add_argument('path',nargs='+')
    q=add('mkdir',do_mkdir,'make a directory'); q.add_argument('path'); q.add_argument('-p','--parents',action='store_true'); q.add_argument('--mode',default='755')
    q=add('chmod',lambda h,a:show(h.json(hot.FS_CHMOD,mode=a.mode,path=remote_name(a.path))),'change permission bits'); q.add_argument('mode'); q.add_argument('path')
    add('df',lambda h,a:show(h.json(hot.FS_DF,path=a.path)),'free space').add_argument('path',nargs='?')
    q=add('crashes',do_crashes,'newest crash reports'); q.add_argument('-n',type=int,default=20); q.add_argument('--json',action='store_true'); q.add_argument('--pull-latest',nargs='?',const='.',metavar='DIR')
    q.add_argument('--raw',action='store_true',help='keep device identifiers in the pulled report'); q.add_argument('--force',action='store_true')
    q=add('tail',do_tail,'end of a log file'); q.add_argument('path'); q.add_argument('-n','--lines',type=int,default=100); q.add_argument('--offset',type=int); q.add_argument('-f','--follow',action='store_true')
    q.add_argument('--interval',type=float,default=.5); q.add_argument('--limit',type=int,default=4194304)
    q=add('syslog',do_syslog,'approved application log stream'); q.add_argument('--secs',type=int,default=0); q.add_argument('--out',type=Path); q.add_argument('--proc'); q.add_argument('--substr'); q.add_argument('--regex')
    q.add_argument('--level',choices=('default','info','debug'),default='default'); q.add_argument('--show-limit',type=int); q.add_argument('--fixture',action='store_true',help=argparse.SUPPRESS)
    q=add('sysctl',lambda h,a:show(h.json(hot.SYSCTL_RW,name=a.name,value=a.value)),'read or set a kernel value'); q.add_argument('name'); q.add_argument('value',nargs='?')
    q=add('run',do_run,'start a fixed test tool'); q.add_argument('--timeout',type=int,dest='seconds'); q.add_argument('tool'); q.add_argument('argv',nargs=argparse.REMAINDER)
    q=add('bench',do_bench,'raw channel speed'); q.add_argument('--mb',type=int,default=64)
    return p

def main(argv=None):
    p=parser(); a=p.parse_args(argv); key=None
    if not a.key_file and not a.auto_key:
        if sys.stdin.isatty():p.error('give --auto-key, --key-file, or 32 key bytes through a pipe')
        key=sys.stdin.buffer.read(33)
    h=hotlib.Hotd(a.tcp,key,a.key_file,a.auto_key,a.timeout,a.device_id,a.udid)
    return a.func(h,a) or 0

if __name__=='__main__':
    for stream in (sys.stdout,sys.stderr):
        if hasattr(stream,'reconfigure'):stream.reconfigure(encoding='utf-8',errors='replace')
    try:sys.exit(main())
    except KeyboardInterrupt:sys.exit(130)
    except (EOFError,OSError,ValueError) as e:sys.exit(f'hotctl: {e}')
