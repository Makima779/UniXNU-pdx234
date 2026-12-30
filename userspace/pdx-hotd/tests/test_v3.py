"""Version 3 service tests, Linux only. test_v3.py <O2|asan|tsan> [group ...]"""
import concurrent.futures as cf, functools, gzip, hashlib, io, json, os, re, secrets, socket, struct, subprocess as sp, sys, threading, time, zlib
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from lab import Lab, SCENES, TOP, BASE
import hot, hotlib, codec
from hotlib import Refused, body
KIND=sys.argv[1] if sys.argv[1:] else "O2"; SLOW={"O2":1,"asan":3,"tsan":6}[KIND]
def say(*a):print(f'[{KIND}]',*a,flush=True)
def refused(want,f,*a,**k):
    try:f(*a,**k)
    except (Refused,ValueError) as e:
        assert str(e)==want or (want=='rejected' and str(e)=='object request rejected'),(str(e),want)
        return
    raise AssertionError('accepted, expected '+want)
def raw(lab,op,data):
    """One request with arbitrary bytes: ('ok'|'error'|'closed', reply)."""
    s=socket.create_connection(('127.0.0.1',lab.port),30)
    with hot.Channel(s,lab.key).authenticate() as c:
        c.sendall(hot.packet(op,data))
        try:kind,b=hot.receive(c,(hot.OK,hot.ERROR))
        except EOFError:return 'closed',b''
        return ('ok' if kind==hot.OK else 'error'),bytes(b)
def gone(pid,limit=1.0):
    t=time.time()
    while time.time()-t<limit:
        if not Path(f'/proc/{pid}').exists() or 'Z' in Path(f'/proc/{pid}/stat').read_text().split(')')[1][:3]:return (time.time()-t)*1000
        time.sleep(.001)
    raise AssertionError(f'process {pid} still there after {limit} s')
def helpers(lab):
    out=sp.run(['ps','-eo','pid=,ppid=,stat=,args='],capture_output=True,text=True).stdout.splitlines()
    return [int(l.split()[0]) for l in out if l.split()[1]==str(lab.p.pid)]
def settle(lab,limit=3):
    t=time.time()
    while helpers(lab):
        assert time.time()-t<limit,helpers(lab); time.sleep(.01)

def wire(lab):
    h=lab.client(); p=h.ping()
    assert p['version']==3 and p['pid']==lab.p.pid and p['caps']&32767==32767 and p['caps']==(1<<36)-1 and p['hotload']=={'enabled':False,'reason':'kernel_disabled'} and not p['streaming'] and len(p['features'])==24,p
    for args in (['ping'],['ps'],['ls'],['sysctl','hw.ncpu'],['bench','--mb','8']):
        r=sp.run([sys.executable,'-B',str(TOP/'host/hot.py'),'--tcp-direct',lab.tcp,*args],input=lab.key,capture_output=True); assert r.returncode==0,(args,r)
    # wrong key, reused frame, changed bytes, wrong sequence, request without authentication
    bad=hotlib.Hotd(lab.tcp,secrets.token_bytes(32))
    try:bad.ping(); raise SystemExit('wrong key accepted')
    except ValueError as e:assert 'authentication failed' in str(e)
    def session():
        s=socket.create_connection(('127.0.0.1',lab.port),10); return hot.Channel(s,lab.key)
    def silent(c):
        try:assert not c.raw.recv(1)
        except ConnectionError:pass
        c.raw.close()
    c=session(); f=hot.packet(hot.AUTH); tag=c.tag(b'C',f); c.raw.sendall(f+tag); hot.receive(c,hot.OK); c.raw.sendall(f+tag); silent(c) # replay inside a session
    c2=session(); c2.raw.sendall(f+tag); silent(c2) # replay in another session
    c=session(); c.authenticate(); f=hot.packet(hot.TELEM,b'sample_ms=0'); t=c.tag(b'C',f); c.raw.sendall(f[:-1]+b'1'+t); silent(c)
    c=session(); c.authenticate(); c.seq+=1; c.sendall(hot.packet(hot.PING)); silent(c)
    c=session(); c.sendall(hot.packet(hot.PING)); silent(c)
    c=session(); c.authenticate(); bad_crc=bytearray(hot.packet(hot.PING)); bad_crc[13]^=1; c.sendall(bytes(bad_crc)); silent(c)
    c=session(); c.authenticate(); c.sendall(struct.pack('!4sII',b'PDX2',42,0)+struct.pack('!I',zlib.crc32(struct.pack('!4sII',b'PDX2',42,0)))); silent(c)
    # every v3 request with malformed arguments
    junk=[b'\n',b'=',b'a',b'a=1\n',b'path=/x\npath=/y',b'path=\x00',b'path=/usr\x7f',b'nope=1',b'step=9',b'step=-1',b'fps=61\nstep=1',b'size=99999999999999999999',b'x='+b'y'*4094,b'z='+b'y'*5000,
          b'path='+b'/a'*2000,b'name='+b'%n%s'*20,b'\n'.join(b'k%d=1'%i for i in range(17)),'path=/usr/\u202e'.encode(),b'path=/usr/\xff\xfe']
    count=0
    for op in range(hot.SCREEN_SHOT,hot.LOG_TAIL+1):
        for j in junk:
            kind,b=raw(lab,op,j); count+=1
            assert kind=='error' and re.fullmatch(rb'[a-z-]+',b),(op,j,kind,b)
    for op in range(1,hot.LOG_TAIL+1):
        for size in (0,1,7,300):raw(lab,op,secrets.token_bytes(size)); count+=1
    assert lab.p.poll() is None and h.ping()['version']==3
    say(f'wire: v2 client, wrong key, 6 forged or replayed frames, {count} malformed requests PASS')

def runs(lab):
    h=lab.client()
    def run(*words,close=None):
        t=time.time()
        with h.request(hot.RUN,'\n'.join(words).encode()) as (s,reply):
            pid,=struct.unpack('!I',reply); out=b''
            if close is not None:time.sleep(close); s.raw.close(); return pid
            while True:
                op,b=hot.receive(s,(hot.DATA,hot.END))
                if op==hot.END:return pid,out.decode(),bytes(b).decode(),time.time()-t
                out+=b
    _,out,end,_=run('iris_enc_test','ok'); assert end=='exit=0 sig=0 late=0' and 'ok' in out
    assert run('iris_dec_test','code')[2]=='exit=7 sig=0 late=0'
    _,out,end,_=run('pdx-diag-demo','fds'); assert re.findall(r'fd (\d+)',out)==['0','1','2'],out
    # UL3: output closed but still running, ignoring SIGTERM
    pid,out,end,t=run('@timeout=2','iris_enc_test','closed-sleep'); assert end=='exit=-1 sig=9 late=1' and 1.9<t<3.5+SLOW/2,(end,t); gone(pid); say(f'UL3: stdout closed, sleeping child killed at its limit after {t:.2f} s')
    pid,_,end,t=run('iris_enc_test','closed-exit'); assert end=='exit=5 sig=0 late=0' and t<1+SLOW,(end,t)
    pid=run('iris_enc_test','closed-sleep',close=.3); ms=gone(pid,1+SLOW); say(f'UL3: disconnect with stdout closed, child gone after {ms:.0f} ms')
    pid=run('iris_enc_test','sleep',close=.1); gone(pid,1+SLOW)
    pid,out,end,t=run('iris_enc_test','family'); child=int(re.search(r'child (\d+)',out)[1]); assert end=='exit=3 sig=0 late=0' and t<2+SLOW,(end,t); gone(child); say(f'UL3: grandchild holding the pipe ended with its group, {t:.2f} s')
    pid=run('iris_enc_test','flood',close=.2); gone(pid,6+SLOW)
    pid=run('pdx-run','--serve',close=.1); gone(pid,1+SLOW)
    for words in (['other-tool','ok'],['pdx-diag-../x','ok'],['../usr/libexec/iris_enc_test','ok'],['iris_enc_test'],['pdx-run','ok'],['iris_enc_test','a;b'],['iris_enc_test','$(id)'],['sh','-c'],
                  ['@timeout=0','iris_enc_test','ok'],['@timeout=600','iris_enc_test','ok'],['iris_enc_test','--serve'],['pdx-diag-'],['pdx-diag-X','a'],['@timeout=5']):refused('rejected',run,*words)
    refused('spawn errno=2',run,'pdx-diag-absent','ok')
    # service stop with a stuck child
    with cf.ThreadPoolExecutor(1) as pool:
        def hold():
            try:return run('iris_enc_test','closed-sleep')
            except (EOFError,OSError,ValueError):return None
        f=pool.submit(hold); time.sleep(.5); kids=helpers(lab); assert len(kids)==1
        t=lab.stop(); gone(kids[0]); f.result(); say(f'RUN: whitelist, no shell, descriptors 0-2 only; stop with a stuck child {t:.2f} s PASS')
    lab.start()

scene=functools.lru_cache(None)(lambda name='home':gzip.open(SCENES/(name+'.gz')).read())
def expect(n,step):
    data=scene(); out=bytearray(); w=1096//step
    for y in range(2560//step):
        at=(y*step+8*n)%2560*4384; row=bytearray(data[at:at+4384])
        if y*step<32:row[:128]=struct.pack('<I',0xff000000|n)*32
        out+=memoryview(row).cast('I')[::step][:w].tobytes() if step>1 else row
    out[3::4]=b'\xff'*(len(out)//4)
    return bytes(out)
def screen(lab):
    h=lab.client(); lab.mode('still 5')
    for step in (1,2,3,4):
        want=expect(5,step)
        for fmt in ('bgra','zbgra','gsc2'):
            w,hh,st,data,hello=h.shot(step,fmt)
            if fmt=='gsc2':data=codec.flatten(codec.decode(data)[2],step)
            assert (w,hh,st)==(1096//step,2560//step,step) and data==want and not hello['blank'],(step,fmt)
    hello=h.shot(4,'zbgra',True)[4]; assert hello['iomfb']['reason']=='not-permitted' and hello['iomfb']['available'] is False,hello
    w,hh,_,data,hello=h.shot(2,source='1644x3840'); assert hello['source']==[1644,3840] and (w,hh)==(548,1280)
    lab.mode('blank'); assert h.shot(4)[4]['blank'] is True
    lab.mode('fail'); refused('render-refused',h.shot,4)
    lab.mode('crash'); refused('helper-died',h.shot,4)
    for bad in (dict(step=5),dict(step=0),dict(step=2,fmt='png'),dict(step=2,source='100x100'),dict(step=2,source='1096x'),dict(step=2,source='9000x9000')):refused('bad-arguments',h.shot,**bad)
    say('shot: steps 1-4 x bgra/zbgra/gsc2 exact, source reduction, IOMFB probe, blank, refused and crashed renderer PASS')
    lab.mode('anim'); settle(lab)
    # moving pictures, every pixel
    for step,count in ((1,4 if KIND=='tsan' else 6),(2,20 if KIND=='O2' else 8),(4,20)):
        base=None; hello={}
        g=h.stream(step,60,opened=lambda s,j:hello.update(j))
        for i,p in zip(range(count),g):
            seq,st,key,us,dirty,n,crc=codec.header(p); assert (seq,st,key)==(i,step,int(not i))
            base=codec.decode(p,base); assert codec.flatten(base[2],step)==expect(i,step),(step,i)
        g.close(); assert hello['fps']==60 and hello['step']==step
    settle(lab)
    # still pictures: header only
    lab.mode('still 3'); g=h.stream(2,60); sizes=[len(next(g)) for _ in range(30)]; assert sizes[0]>10000 and set(sizes[1:])=={36},sizes
    refused('busy',lambda:next(h.stream(2,30))); assert h.ping()['streaming'] is True; assert h.shot(4)[3]==expect(3,4)
    pid,=helpers(lab); g.close(); ms=gone(pid,1); settle(lab); assert h.ping()['streaming'] is False
    say(f'stream: every pixel exact, 36-byte still pictures, second stream busy, shot during stream; helper gone {ms:.0f} ms after close PASS')
    # half close: closing statistics; reset: no wait
    lab.mode('anim')
    for how in ('half','reset','stalled'):
        with h.request(hot.SCREEN_STREAM,body(step=1,fps=60)) as (s,_):
            hot.receive(s,hot.DATA); pid,=helpers(lab)
            if how=='half':
                s.raw.shutdown(socket.SHUT_WR); frames=0
                while True:
                    op,b=hot.receive(s,(hot.DATA,hot.END))
                    if op==hot.END:break
                stats=json.loads(bytes(b)); assert stats['frames']>=1 and stats['bytes']>1000,stats; ms=gone(pid,1)
            elif how=='reset':
                s.raw.setsockopt(socket.SOL_SOCKET,socket.SO_LINGER,struct.pack('ii',1,0)); s.raw.close(); ms=gone(pid,1)
            else: # a reader that stopped reading, then left
                time.sleep(1); assert helpers(lab)==[pid]; s.raw.setsockopt(socket.SOL_SOCKET,socket.SO_LINGER,struct.pack('ii',1,0)); s.raw.close(); ms=gone(pid,1)
        settle(lab); say(f'stream: {how}, helper gone after {ms:.0f} ms')
    lab.mode('anim'); g=h.stream(2,60); next(g); lab.mode('crash')
    try:
        for _ in range(100):next(g)
        raise AssertionError
    except Refused as e:assert str(e)=='helper-died'
    lab.mode('hang'); t=time.time(); refused('screen-timeout',h.shot,2); t=time.time()-t; assert 9<t<13,t; settle(lab)
    lab.mode('anim'); assert h.shot(4)[4]['blank'] is False
    say(f'stream: crashed renderer reported, hung renderer killed after {t:.1f} s, next shot works PASS')
    for _ in range(12):
        g=h.stream(4,60); next(g); g.close()
    settle(lab)
    assert len(os.listdir(f'/proc/{lab.p.pid}/fd'))<=14,os.listdir(f'/proc/{lab.p.pid}/fd')

def late(lab):
    # drawn by another process after the call has returned, first incomplete: neither a picture nor a stream may show that
    h=lab.client(); n=20 if KIND=='O2' else 8
    for step in (1,2,4):
        lab.mode('late still 5'); want=expect(5,step)
        for i in range(n):
            data,hello=h.shot(step)[3:]; assert data==want and hello['settled'] and hello['settle_us']>4000,(step,i,hello)
    lab.mode('late still 3'); want=expect(3,2); base=None; sizes=[]; g=h.stream(2,30)
    for _,p in zip(range(3*n),g):base=codec.decode(p,base); sizes.append(len(p)); assert codec.flatten(base[2],2)==want,len(sizes)
    g.close(); assert set(sizes[1:])=={36},sizes; settle(lab)
    lab.mode('late'); base=None; g=h.stream(4,30)
    for i,p in zip(range(2*n),g):base=codec.decode(p,base); assert codec.flatten(base[2],4)==expect(i,4),i
    g.close(); settle(lab)
    # a surface that is never or not completely drawn: reported after two tries, no marker in the picture, streams go on
    for mode in ('never','part 5'):
        lab.mode(mode); t=time.time(); data,hello=h.shot(1,'bgra')[3:]; t=time.time()-t
        assert not hello['settled'] and .4<t<3 and {v&0xffffff for y in range(0,2560) for v in memoryview(data).cast('I')[y*1096+(822 if mode!='never' else 0):(y+1)*1096]}=={0},(mode,t,hello)
        g=h.stream(4,30); next(g); t=time.time(); [next(g) for _ in range(20)]; t=time.time()-t; g.close(); settle(lab); assert t<3,t
    say(f'late drawing: {3*n} pictures and {5*n} stream frames complete, 36-byte still pictures; undrawn surface reported PASS')
def macho(text,kind=2,damage=False,sign=True,cpu=0x0100000c,alternate=False):
    """Smallest signed thin Mach-O: header, LC_CODE_SIGNATURE, contents."""
    size=(32+16+len(text)+15)&~15; code=bytearray(size)
    def cd(kind):
        full={1:20,2:32,3:20,4:48}[kind]; fn={1:hashlib.sha1,2:hashlib.sha256,3:hashlib.sha256,4:hashlib.sha384}[kind]
        pages=[fn(bytes(code[i:i+4096])).digest()[:full] for i in range(0,size,4096)]; name=b'test\0'; at=44+len(name)
        return struct.pack('>7IIIBBBBI',0xfade0c02,at+full*len(pages),0x20001,2,at,44,0,len(pages),size,full,kind,0,12,0)+name+b''.join(pages),fn
    kinds=[1,kind] if alternate else [kind]
    n=sum(len(cd(k)[0]) for k in kinds)+12+8*len(kinds)
    code[:32]=struct.pack('<8I',0xfeedfacf,cpu,2,6,int(sign),16*sign,0,0)
    if sign:code[32:48]=struct.pack('<4I',0x1d,16,size,n)
    code[48:48+len(text)]=text
    if not sign:return bytes(code),None
    index=b''; blobs=b''; at=12+8*len(kinds)
    for i,k in enumerate(kinds):
        b,fn=cd(k); index+=struct.pack('>II',0 if not i else 0x1000,at+len(blobs)); blobs+=b; digest=fn(b).hexdigest()[:40]
    if damage:code[60]^=1
    return bytes(code)+struct.pack('>3I',0xfade0cc0,n,len(kinds))+index+blobs,digest
def push(h,path,data,**k):return h.send(hot.HOTPUSH,io.BytesIO(data),len(data),hashlib.sha256(data).hexdigest(),path=hotlib.remote_name(path),**k)
def hotp(_):
    with Lab(KIND,dict(PDX_TEST_HOTLOAD='1'),store=secrets.token_hex(16)) as lab:
        hot_checks(lab)
def hot_checks(lab):
    h=lab.client(); lib=lab.root/'private/var/ngpu/display-lib'; f=lib/'a.dylib'
    f.write_bytes(b'original'); os.chmod(f,0o744)
    a,ha=macho(b'version A'); b,hb=macho(b'version B'*2000); slots=lambda:h.ping()['hotload']['used']
    r=push(h,'lib:a.dylib',a); assert r['cdhash']==ha and r['cdhash_reg'] and r['orig'] and not r['new'] and r['visible']==r['path'] and r['visible_ok'] and r['flush_errno']==0 and slots()==1,r
    assert f.read_bytes()==a and (lib/'a.dylib.orig').read_bytes()==b'original' and f.stat().st_mode&0o777==0o744
    r=push(h,'lib:a.dylib',b,mode='755'); assert r['cdhash']==hb and slots()==1 and f.stat().st_mode&0o777==0o755 and (lib/'a.dylib.orig').read_bytes()==b'original'
    r=push(h,'lib:a.dylib',b); assert r['unchanged'] and slots()==1
    r=push(h,'bin:new-tool',a); assert r['new'] and not r['orig'] and slots()==2 and (lab.root/'private/var/ngpu/display-bin/new-tool').stat().st_mode&0o777==0o755
    r=push(h,'tmp:plain.txt',b'text'); assert r['cdhash'] is None and r['cdhash_reg'] is False and r['reason']=='not-macho' and not r['macho']
    rows,end=h.rows(hot.HOTLIST); assert end=={'entries':3,'hotload':{'enabled':True,'slots':16,'used':2}} and {r['state'] for r in rows}=={'active'} and [r['slot'] for r in rows]==[True,True,False],rows
    # the kernel rewrites its built-in files at start: the new built-in is the original from then on
    f.write_bytes(b'built-in 2'); assert [r['state'] for r in h.rows(hot.HOTLIST)[0]][0]=='replaced'
    push(h,'lib:a.dylib',a); assert (lib/'a.dylib.orig').read_bytes()==b'built-in 2'
    assert h.json(hot.HOTREVERT,path=hotlib.remote_name('lib:a.dylib'))['action']=='restored' and f.read_bytes()==b'built-in 2' and not (lib/'a.dylib.orig').exists() and slots()==1
    push(h,'lib:a.dylib',b); f.write_bytes(b'built-in 3'); assert h.json(hot.HOTREVERT,path=hotlib.remote_name('lib:a.dylib'))['action']=='already-replaced' and f.read_bytes()==b'built-in 3' and not (lib/'a.dylib.orig').exists()
    assert h.json(hot.HOTREVERT,path=hotlib.remote_name('bin:new-tool'))['action']=='removed' and slots()==0; refused('not-overlaid',h.json,hot.HOTREVERT,path=hotlib.remote_name('bin:new-tool'))
    (lib/'loose.dylib').write_bytes(b'x'); (lib/'loose.dylib.orig').write_bytes(b'y'); (lib/'sub').mkdir(); (lib/'sub/deep.orig').write_bytes(b'z')
    states={r['path'].rsplit('/',1)[1]:r['state'] for r in h.rows(hot.HOTLIST)[0]}; assert states=={'plain.txt':'active','loose.dylib':'untracked','deep':'missing'},states
    assert h.json(hot.HOTREVERT,path=hotlib.remote_name('lib:loose.dylib'))['action']=='restored' and (lib/'loose.dylib').read_bytes()==b'y'
    # records survive a restart, the hash table does not
    push(h,'lib:a.dylib',b); lab.stop(); lab.start(); h=lab.client(); assert slots()==0 and [r['slot'] for r in h.rows(hot.HOTLIST)[0] if r['path'].endswith('a.dylib')]==[False]
    assert push(h,'lib:a.dylib',b)['cdhash_reg'] and slots()==1
    # hash types and damage
    for kind in (3,4):
        m,hh=macho(b'k%d'%kind,kind); assert push(h,'lib:k.dylib',m)['cdhash']==hh
    m,hh=macho(b'alt',2,alternate=True); assert push(h,'lib:k.dylib',m)['cdhash']==hh
    for want,m in (('page-hash-mismatch',macho(b'x'*9000,damage=True)[0]),('unsigned',macho(b'x',sign=False)[0]),('wrong-architecture',macho(b'x',cpu=0x01000007)[0]),('unsupported-hash',macho(b'x',1)[0]),('fat-macho',b'\xca\xfe\xba\xbe'+bytes(60)),
                   ('bad-macho',macho(b'x')[0][:20]+b'\xff\xff\xff\x7f'+macho(b'x')[0][24:])):
        refused(want,push,h,'lib:bad.dylib',m); assert not (lib/'bad.dylib').exists()
    r=push(h,'lib:bad.dylib',macho(b'x',sign=False)[0],force=1); assert not r['cdhash_reg'] and r['reason']=='unsigned'
    good=macho(b'fuzz'*3000)[0]
    for i in range(60): # damaged signatures: refused or the page check still holds, never a crash
        m=bytearray(good); at=secrets.randbelow(200)+(0 if i%2 else len(good)-300); m[at]=secrets.randbelow(256)
        try:push(h,'lib:fuzz.dylib',bytes(m))
        except Refused:pass
    # a full table refuses the push and leaves the old file
    n=slots()
    for i in range(n,16):push(h,f'lib:fill{i}.dylib',macho(b'fill%d'%i)[0])
    refused('cdhash-slots-full',push,h,'lib:a.dylib',macho(b'one more')[0]); assert f.read_bytes()==b and slots()==16
    assert push(h,'lib:a.dylib',macho(b'one more')[0],cdhash=0)['reason']=='not_requested' and slots()==15
    # paths, links and interrupted uploads
    for bad in ('/usr/lib/x','/private/var/mobile/x','/private/var/ngpu/display-lib/../x','/private/var/ngpu/display-lib','relative','/private/var/tmp/pdx_hotd.key','/private/var/tmp/pdx_hotd_off','/private/var/tmp/pdx-hotd-files/x','lib:a.dylib.orig','lib:.hot-1'):
        try:push(h,bad,b'x'); raise SystemExit('accepted '+bad)
        except Refused as e:assert str(e) in ('path-not-allowed','bad-path'),e
    outside=lab.work/'outside'; outside.mkdir(); (outside/'t').write_bytes(b'safe')
    (lib/'link').symlink_to(outside); (lib/'file-link').symlink_to(outside/'t')
    for name in ('lib:link/t','lib:file-link'):
        try:push(h,name,b'x'); raise SystemExit('followed a link')
        except Refused as e:assert str(e) in ('not-a-directory','symlink-refused','not-a-regular-file'),e
    assert (outside/'t').read_bytes()==b'safe'
    refused('sha256-mismatch',h.send,hot.HOTPUSH,io.BytesIO(b'abc'),3,'0'*64,path=hotlib.remote_name('lib:a.dylib'))
    with h.request(hot.HOTPUSH,body(path=hotlib.remote_name('lib:a.dylib'),size=1000000,sha256='0'*64)) as (s,_):s.sendall(hot.packet(hot.DATA,b'x'*1000))
    time.sleep(.3); assert not list(lib.glob('.hot-*'))
    # eight pushes to one name at once: one of them wins completely
    many=[macho(b'p%d'%i*500)[0] for i in range(4)]
    with cf.ThreadPoolExecutor(4) as pool:list(pool.map(lambda m:push(h,'lib:race.dylib',m,cdhash=0),many*3))
    assert (lib/'race.dylib').read_bytes() in many
    for r in h.rows(hot.HOTLIST)[0]:h.json(hot.HOTREVERT,path=r['path'])
    rows,end=h.rows(hot.HOTLIST); assert not rows and end['hotload']['used']==0,(rows,end)
    say('hot push: original kept, revert, new file removal, restored built-ins, record after restart, 16 slots, SHA-256/384/truncated hashes, damage, links, races PASS')

def files(lab):
    h=lab.client(); var=lab.root/'private/var'
    big=secrets.token_bytes(3*1024*1024+17)
    put=lambda path,data,**k:h.send(hot.FS_PUT,io.BytesIO(data),len(data),hashlib.sha256(data).hexdigest(),path=path,**k)
    r=put('/var/tmp/big.bin',big); assert not r['replaced'] and (var/'tmp/big.bin').stat().st_mode&0o777==0o644
    assert put('/tmp/big.bin',big[:100],mode='600')['replaced'] and (var/'tmp/big.bin').stat().st_mode&0o777==0o600; put('/tmp/big.bin',big); assert h.file('/private/var/tmp/big.bin')==big
    f=io.BytesIO(); h.pull('/private/var/tmp/big.bin',f,1000,300000); assert f.getvalue()==big[1000:301000]
    f=io.BytesIO(); h.pull('/private/var/tmp/big.bin',f,len(big)); assert not f.getvalue(); refused('bad-offset',h.pull,'/private/var/tmp/big.bin',f,len(big)+1)
    put('/tmp/empty',b''); assert h.file('/tmp/empty')==b''
    s=h.json(hot.FS_STAT,path='/tmp/big.bin',sha=1); assert s['sha256']==hashlib.sha256(big).hexdigest() and s['type']=='file' and s['size']==len(big)
    prefs=var/'mobile/Library/Preferences'; os.chown(prefs,501,501); put('/private/var/mobile/Library/Preferences/x.plist',b'1'); assert (prefs/'x.plist').stat().st_uid==501
    h.json(hot.FS_MKDIR,path='/tmp/dir',mode='750'); assert (var/'tmp/dir').stat().st_mode&0o777==0o750; refused('exists',h.json,hot.FS_MKDIR,path='/tmp/dir')
    put('/tmp/dir/a b\u4e2d.txt'.replace('\u4e2d',''),b'1'); refused('directory-not-empty',h.json,hot.FS_RM,path='/tmp/dir')
    (var/'tmp/dir/quote"\\\n\u4e2d').write_bytes(b''); (var/'tmp/dir/link').symlink_to('/etc/passwd'); os.mkfifo(var/'tmp/dir/pipe'); os.mknod(os.fsencode(var/'tmp/dir')+b'/\xff\xfe') if False else open(os.fsencode(var/'tmp/dir')+b'/\xff\xfe','w').close()
    rows,end=h.rows(hot.FS_LS,path='/tmp/dir'); assert end['entries']==5 and {r['name'] for r in rows}=={'a b.txt','quote"\\\n\u4e2d','link','pipe','\ufffd\ufffd'},rows
    assert next(r for r in rows if r['name']=='link')['target']=='/etc/passwd'
    h.json(hot.FS_CHMOD,path='/tmp/dir/a b.txt',mode='400'); assert (var/'tmp/dir/a b.txt').stat().st_mode&0o777==0o400
    for i in range(3000):(var/f'tmp/many-{i:04}').touch()
    rows,end=h.rows(hot.FS_LS,path='/tmp'); assert end['entries']==len(rows)>3000
    d=h.json(hot.FS_DF); assert d['total']>d['available']>0 and h.json(hot.FS_DF,path='/usr')['total']
    # links are never followed and secrets never leave
    refused('symlink-refused',h.file,'/tmp/dir/link'); refused('not-a-regular-file',h.file,'/tmp/dir/pipe'); (var/'tmp/jump').symlink_to(lab.work)
    for op in (hot.FS_LS,hot.FS_STAT,hot.FS_GET):
        kind,b=raw(lab,op,body(path='/tmp/jump/key')); assert kind=='error' and b in (b'not-a-directory',b'symlink-refused'),b
    kind,b=raw(lab,hot.FS_LS,body(path='/tmp/jump')); assert kind=='error' and b in (b'not-a-directory',b'symlink-refused'),b
    refused('symlink-refused',h.json,hot.FS_CHMOD,path='/tmp/dir/link',mode='777')
    (var/'tmp/pdx_hotd.key').write_bytes(b'k'*32); os.link(var/'tmp/pdx_hotd.key',var/'tmp/other-name'); (var/'Keychains/keychain-2.db').write_bytes(b'x')
    refused('not-a-regular-file',h.file,'/tmp/other-name'); refused('permission-denied',h.json,hot.FS_CHMOD,path='/tmp/other-name',mode='644')
    for p in ('/tmp/pdx_hotd.key','/private/var/Keychains','/private/var/Keychains/keychain-2.db','/var/keychains/x','/etc/passwd','/private/etc/passwd','/','/private','/dev/null','/usr/../etc/passwd','/usr/./lib','/usr//lib','/root/x'):
        for op in (hot.FS_LS,hot.FS_STAT,hot.FS_GET,hot.LOG_TAIL):
            kind,b=raw(lab,op,body(path=p)); assert kind=='error' and b in (b'path-not-allowed',b'bad-path'),(p,op,b)
    for p in ('/usr/lib/x','/System/x','/private/var/x','/private/var/tmp','/private/var/ngpu','/tmp/pdx_hotd.key','/tmp/pdx_hotd_off','/tmp/PDX_HOTD_OFF','/tmp/pdx-hotd-files/a','/private/var/mobile/Library/Caches','/tmp/\u212aeychains','/private/var/mobile/Library/Keychains/x'):
        for op,k in ((hot.FS_PUT,dict(size=1)),(hot.FS_RM,{}),(hot.FS_MKDIR,{}),(hot.FS_CHMOD,dict(mode='777'))):
            kind,b=raw(lab,op,body(path=p,**k)); assert kind=='error' and b in (b'path-not-allowed',b'bad-path'),(p,op,b)
    refused('bad-arguments',h.json,hot.FS_CHMOD,path='/tmp/empty',mode='4755'); refused('not-found',h.json,hot.FS_RM,path='/tmp/none')
    with h.request(hot.FS_PUT,body(path='/tmp/partial',size=100)) as (s,_):s.sendall(hot.packet(hot.DATA,b'x'*10))
    time.sleep(.3); assert not (var/'tmp/partial').exists() and not list((var/'tmp').glob('.hot-*'))
    # log tail
    log=var/'mobile/Library/Logs/t.log'; log.write_bytes(b''.join(b'line %06d\n'%i for i in range(60000))); path='/private/var/mobile/Library/Logs/t.log'
    for n in (1,3,40000,60000,70000):
        hello,data,end=h.blob(hot.LOG_TAIL,path=path,lines=n); assert data.count(b'\n')==min(n,60000) and data.endswith(b'line 059999\n') and end['next']==log.stat().st_size,(n,data.count(b'\n'))
    with log.open('ab') as g:g.write(b'more')
    hello,data,end2=h.blob(hot.LOG_TAIL,path=path,offset=end['next'],ino=hello['ino']); assert data==b'more' and not hello['restarted']
    hello,data,_=h.blob(hot.LOG_TAIL,path=path,lines=2); assert data==b'line 059999\nmore'
    log.write_bytes(b'new\n'); hello,data,_=h.blob(hot.LOG_TAIL,path=path,offset=end2['next'],ino=hello['ino']); assert data==b'new\n' and hello['restarted']
    log.unlink(); log.write_bytes(b''); assert h.blob(hot.LOG_TAIL,path=path)[1]==b''
    for i in range(3):h.json(hot.FS_RM,path=f'/tmp/many-{i:04}')
    say('files: upload, ranges, ownership, 3000-entry listing, odd names, links, hard-linked key, 13+12 forbidden paths, partial upload, log tail PASS')

def system(lab):
    h=lab.client(); logs=lab.root/'private/var/mobile/Library/Logs/CrashReporter'; other=lab.root/'private/var/Logs/CrashReporter'
    for i in range(30):
        f=(logs if i%2 else other)/f'App{i:02}-2026.ips'; f.write_text('{}'); os.utime(f,(time.time()-i*7200,)*2)
    (logs/'note.txt').touch(); (logs/'x.crash').symlink_to('/etc/passwd')
    rows,end=h.rows(hot.CRASH_LIST,n=5); assert [r['name'][:5] for r in rows]==['App%02d'%i for i in range(5)] and end['total']==30 and end['last_24h'] in (12,13),(rows,end)
    sy=lab.root/'lab-sysctl'
    for k,v in {'vm.compressor.mode':'4','hw.machine':'iPhone14,7','kern.maxvnodes':'10000','debug.pdx_test':'1','kern.odd':'id 01234567-89ab-cdef-0123-456789abcdef','kern.mac':'aa:bb:cc:dd:ee:ff','kern.serialnumber':'x','vm.swapusage':'total 0'}.items():(sy/k).write_text(v)
    get=lambda n,**k:h.json(hot.SYSCTL_RW,name=n,**k)
    assert get('hw.machine')['value']=='iPhone14,7' and get('vm.compressor.mode')['value']==4
    r=get('kern.maxvnodes',value=20000); assert r['value']==20000 and r['before']==10000; assert get('debug.pdx_test',value=0)['value']==0
    for n in ('kern.odd','kern.mac'):r=get(n); assert r['private'] and r['value'] is None
    for n in ('kern.serialnumber','hw.serialnumber','kern.uuid','kern.hostname','kern.bootargs','kern.proc.all','net.link.x','machdep.UniqueChipID','kern.bootsessionuuid'):refused('private-key',get,n)
    for n in ('hw.machine','kern.osversion','vm.swapusage','kern.max','debug.other'):refused('write-not-allowed',get,n,value=1)
    refused('bad-value',get,'kern.maxvnodes',value='1x'); refused('not-found',get,'no.such')
    t=h.json(hot.TELEM); assert t['compressor']['mode']==4 and t['crashes']['total']==30 and t['crashes']['newest'].startswith('App00') and len(t['processes']['top_rss'])==10 and t['disk']['total']>0 and t['hotd']['version']==3 and abs(sum(t['cpu'].values())-100)<1,t
    rss=[p['rss'] for p in t['processes']['top_rss']]; assert rss==sorted(rss,reverse=True) and t['uptime']>0 and t['memory']['total']>t['memory']['free']>0
    # processes: only stubs of this test
    tool=lab.work/f'{KIND}-victim-tool-with-long-name'; tool.write_bytes((BASE/'bin/stub').read_bytes()); tool.chmod(0o755)
    def victim(*a):return sp.Popen([str(tool),*(a or ('sleep',))],stdout=sp.DEVNULL)
    v=victim(); time.sleep(.1); i,=h.rows(hot.PROC_INFO,name=tool.name)[0]; assert i['pid']==v.pid and i['ppid']==os.getpid() and i['path']==str(tool) and i['uid']==0 and i['rss']>0,i
    respawned=[]
    def launchd():v.wait(); time.sleep(.2); respawned.append(victim())
    th=threading.Thread(target=launchd); th.start(); r=h.json(hot.PROC_KILL,name=tool.name,wait_ms=5000); th.join(); assert r['gone'] and r['pids']==[v.pid] and r['new_pid']==respawned[0].pid and 150<r['waited_ms']<3000,r
    w=victim(); time.sleep(.1); refused('ambiguous-name',h.json,hot.PROC_KILL,name=tool.name); reap=[threading.Thread(target=x.wait) for x in (w,respawned[0])]; [x.start() for x in reap]
    r=h.json(hot.PROC_KILL,name=tool.name,all=1,wait_ms=500); assert r['gone'] and len(r['pids'])==2 and r['new_pid'] is None
    d=victim('closed-sleep'); time.sleep(.2); threading.Thread(target=d.wait).start(); r=h.json(hot.PROC_KILL,pid=d.pid,sig='TERM',wait_ms=200); assert not r['gone']; assert h.json(hot.PROC_KILL,pid=d.pid,sig='KILL',wait_ms=2000)['gone']
    for who in (dict(pid=0),dict(pid=1),dict(pid=lab.p.pid),dict(name='launchd'),dict(name='kernel_task'),dict(name='pdx-hotd')):refused('protected-process',h.json,hot.PROC_KILL,**who)
    refused('outside-lab',h.json,hot.PROC_KILL,pid=os.getpid()); refused('no-such-process',h.json,hot.PROC_KILL,name='nobody-here'); refused('bad-arguments',h.json,hot.PROC_KILL,pid=5,name='x')
    o=lambda **k:h.json(hot.APP_OPEN,**k)
    assert o(bundle='com.apple.Preferences')=={'opened':True,'method':'openApplicationWithBundleID:'} and o(url='prefs:root=WIFI')['method']=='openSensitiveURL:withOptions:'
    refused('app-not-installed',o,bundle='org.none'); refused('open-refused: openApplicationWithBundleID:',o,bundle='com.apple.locked'); refused('open-refused: openSensitiveURL:withOptions:',o,url='odd:x')
    for k in (dict(bundle='a b'),dict(url='nourl'),dict(url='1x:y'),dict(bundle='a',url='b:c'),{},dict(url='x:a b')):refused('bad-arguments',o,**k)
    settle(lab); say('system: crash list, sysctl filters, telemetry, kill with respawn, protected processes, app open PASS')

def crowd(lab):
    """A stream runs while three other workers serve everything else."""
    h=lab.client(); stop=threading.Event(); frames=[0]; errors=[]
    def watch():
        try:
            base=None
            for p in h.stream(2,60):
                base=codec.decode(p,base); frames[0]+=1
                if stop.is_set():break
        except Exception as e:errors.append(repr(e))
    t=threading.Thread(target=watch); t.start()
    while not frames[0] and not errors:time.sleep(.01)
    big=secrets.token_bytes(700000); done=[]; end=time.time()+(5 if KIND=='O2' else 8)
    (lab.root/'private/var/tmp/g').write_bytes(big)
    def client(i):
        n=0; r=lambda:lab.client()
        while time.time()<end:
            k=(n+i)%6; c=r()
            if k==0:c.ping()
            elif k==1:
                with c.request(hot.PS) as (s,_):
                    while hot.receive(s,(hot.DATA,hot.END))[0]!=hot.END:pass
            elif k==2:assert c.file('/tmp/g')==big
            elif k==3:push(c,f'tmp:push{i}',big[:100000+n])
            elif k==4:c.shot(4) if i==0 else c.json(hot.TELEM,sample_ms=0)
            else:c.rows(hot.HOTLIST)
            n+=1
        done.append(n)
    with cf.ThreadPoolExecutor(3) as pool:[f.result() for f in [pool.submit(client,i) for i in range(3)]]
    stop.set(); t.join(); assert not errors and frames[0]>10,(errors,frames); settle(lab)
    say(f'crowd: {frames[0]} decoded pictures while 3 clients made {sum(done)} requests PASS')

def idle(lab):
    """No wakeup of any service thread while nothing is connected, before and after all kinds of work."""
    def wakes():
        per={int(t.name):sum(int(l.split()[1]) for l in (t/'status').read_text().splitlines() if 'ctxt_switches' in l) for t in Path(f'/proc/{lab.p.pid}/task').iterdir()}
        if KIND=='tsan':del per[sorted(per)[1]] # the sanitizer's own thread
        assert len(per)==5,per
        return per
    h=lab.client(); time.sleep(.5); a=wakes(); time.sleep(3); assert wakes()==a
    g=h.stream(2,30); [next(g) for _ in range(3)]; g.close(); h.shot(4); h.json(hot.TELEM); push(h,'tmp:x',b'1'); h.rows(hot.HOTLIST); settle(lab); time.sleep(.5)
    a=wakes(); time.sleep(3); assert wakes()==a
    rss=h.ping()['rss']; say(f'idle: 0 wakeups in 3 s before and after work, RSS {rss/1048576:.1f} MiB')
    held=h.stream(1,60); next(held); kids=helpers(lab); t=lab.stop(); gone(kids[0]); held.close(); assert t<1+SLOW,t; say(f'stop during a stream: {t:.2f} s, helper gone')
    lab.start(); h=lab.client(); off=lab.work/'pdx_hotd_off'; off.touch()
    try:h.ping(); raise SystemExit('served while disabled')
    except (OSError,EOFError,ValueError):pass
    assert lab.p.wait(5)==0; off.unlink(); lab.p.stdout.close(); lab.start(); h=lab.client()
    g=h.stream(4,30); next(g); kid,=helpers(lab); t=time.time(); off.touch()
    try:
        for _ in g:pass
    except (OSError,EOFError,ValueError):pass
    assert lab.p.wait(5)==0; gone(kid); t=time.time()-t; assert t<1+SLOW; off.unlink(); lab.p.stdout.close(); lab.start(); say(f'idle: off switch ends the service at the next connection, and a running screen stream in {t:.2f} s PASS')

GROUPS=dict(late=late,wire=wire,runs=runs,screen=screen,hot=hotp,files=files,system=system,crowd=crowd,idle=idle)
if __name__=='__main__':
    for name in sys.argv[2:] or GROUPS:
        t=time.time()
        if name=='hot':hotp(None)
        else:
            with Lab(KIND) as lab:GROUPS[name](lab)
        say(f'{name} {time.time()-t:.1f} s')
