"""Patches 02 and 03, on Windows, no phone. 02: PNG pixels of the fallback; 03: argument passing with stand-in tools.
usage: test_patches.py"""
import contextlib, io, json, os, re, shutil, struct, subprocess as sp, sys, tempfile, types, zlib
from pathlib import Path
TOP=Path(__file__).resolve().parents[1]; (TOP/'.tmp').mkdir(exist_ok=True); tmp=Path(tempfile.mkdtemp(prefix='hotd28-p-',dir=TOP/'.tmp')); W=lambda p:'/mnt/'+str(p)[0].lower()+Path(p).as_posix()[2:]
wsl=lambda *a,**k:sp.run(['wsl','-d','Ubuntu-24.04','-u','root','-e',*a],capture_output=True,text=True,encoding='utf-8',**k)
code=1
try:
    # the patches apply to fresh copies of the originals and give exactly patched-bin/
    (tmp/'bin').mkdir()
    for n in ('shot.py','build_and_pack.sh','run_cycle_brief.py'):shutil.copy(TOP/'bin-before'/n,tmp/'bin')
    for p in ('02-shot-py-27028-fallback.patch','03-pack-data-seed-passthrough.patch'):
        r=wsl('patch','--binary','--fuzz=0','-d',W(tmp),'-p1','-i',W(TOP/'patches'/p)); assert r.returncode==0,r.stdout+r.stderr
    for n in ('shot.py','build_and_pack.sh','run_cycle_brief.py'):assert (tmp/'bin'/n).read_bytes()==(TOP/'patched-bin'/n).read_bytes(),n
    for n in ('shot.py','build_and_pack.sh','run_cycle_brief.py'):assert (Path(r'tools')/n).read_bytes()==(tmp/'bin'/n).read_bytes(),n
    print('patches 02 and 03 apply to the originals (bin-before) without fuzz; ${PDX_HOME}\\bin holds exactly the result')
    # ---- 02
    phone=sp.Popen(['wsl','-d','Ubuntu-24.04','-u','root','-e','python3','-Bu',W(TOP/'tests/test_screen28.py'),'O2','--serve'],stdin=sp.PIPE,stdout=sp.PIPE,text=True)
    info=json.loads(phone.stdout.readline()); (tmp/'key').write_bytes(bytes.fromhex(info['key']))
    def mode(m):phone.stdin.write('mode '+m+'\n'); phone.stdin.flush(); assert phone.stdout.readline()=='ok\n'
    os.environ.update(PDX_OFFLINE='1',PDX_HOTD28_HOST=str(TOP/'host'),PDX_HOTD_TCP=f"127.0.0.1:{info['port']}",PDX_HOTD_KEY_FILE=str(tmp/'key'))
    class Fake: # stand-in for the 27027 socket of bench.py
        replies=[]; asked=0
        def __init__(self):Fake.asked+=1; self.data=io.BytesIO(Fake.replies.pop(0) if len(Fake.replies)>1 else Fake.replies[0])
        def sendall(self,b):assert re.fullmatch(rb'SHOT [124]\n',b)
        def settimeout(self,t):pass
        def recv(self,n):return self.data.read(n)
        def close(self):pass
    sys.modules['bench']=types.SimpleNamespace(conn=Fake); sys.path.insert(0,str(tmp/'bin')); sys.dont_write_bytecode=True; import shot; shot.time=types.SimpleNamespace(sleep=lambda s:None,time=__import__('time').time)
    def run(*a):
        out,err=io.StringIO(),io.StringIO(); sys.argv=['shot.py','--out',str(tmp/'s.png'),*a]
        with contextlib.redirect_stdout(out),contextlib.redirect_stderr(err):shot.main()
        png=(tmp/'s.png').read_bytes(); w,h=struct.unpack_from('>II',png,16); n,=struct.unpack_from('>I',png,33); raw=zlib.decompress(png[41:41+n]); return w,h,[raw[y*(3*w+1)+1:(y+1)*(3*w+1)] for y in range(h)],err.getvalue()
    import gzip; scene=gzip.decompress((TOP/'screen/host/home.gz').read_bytes()); mode('still 6')
    def want(step,n=6):
        w,h=1096//step,2560//step; rows=[]
        for y in range(h):
            line=scene[(y*step+8*n)%2560*4384:][:4384]; px=bytearray(b''.join(line[4*step*x:4*step*x+4] for x in range(w)))
            if y*step<32:px[:4*len(range(0,32,step))]=struct.pack('<I',0xff000000|n)*len(range(0,32,step))
            r=bytearray(3*w); r[0::3],r[1::3],r[2::3]=px[2::4],px[1::4],px[0::4]; rows.append(bytes(r))
        return w,h,rows
    Fake.replies=[b'SHOT busy outstanding=1\n']
    for step in (1,2,4):
        Fake.asked=0; got=run('--step',str(step)); assert got[:3]==want(step) and Fake.asked==1 and not got[3],step
    Fake.asked=0; assert run('--via','27028','--step','2')[:3]==want(2) and Fake.asked==0
    w,h,rows=want(2); g=67; rows=[b'\xff\0\xff'*w if y%g==0 else b''.join(b'\0\xff\xff' if x%g==0 else r[3*x:3*x+3] for x in range(w)) for y,r in enumerate(rows)]
    assert run('--grid')[:3]==(w,h,rows)
    print('02: SHOT busy -> 27028 at once; steps 1/2/4, --via 27028 and --grid: PNG equals the scene in every pixel')
    old=bytes(range(256))*(548*1280*4//256+1); old=old[:548*1280*4]; ok=b'SHOT ok w=548 h=1280 step=2\n'+old; Fake.replies=[ok]; a=run(); b=run('--via','27027'); assert a==b and a[2][0][:3]==bytes((old[2],old[1],old[0]))
    Fake.replies=[b'SHOT busy\n',b'SHOT busy\n',ok]; Fake.asked=0; mode('fail'); r=run(); assert r[:3]==a[:3] and Fake.asked==3 and '27028' in r[3]
    Fake.replies=[b'SHOT busy\n',ok]; mode('blank'); r=run(); assert r[:3]==a[:3] and '全黑' in r[3]
    Fake.replies=[b'SHOT busy\n',ok]; Fake.asked=0; mode('still 6'); assert run('--via','27027')[:3]==a[:3] and Fake.asked==2
    Fake.replies=[b'ERR unknown or disabled command\n']; assert run()[:3]==want(2)
    try:run('--via','27027'); raise SystemExit('27027 only must fail')
    except RuntimeError:pass
    print('02: 27027 answer kept unchanged; old retry when 27028 fails or is black; --via 27027 never uses 27028')
    phone.stdin.write('quit\n'); phone.stdin.close(); assert phone.stdout.read().strip()=='clean' and phone.wait(20)==0
    # ---- 03: stand-ins for the kernel build and for pack_and_verify.py show the exact command lines
    seed='${PDX_RUNS_DIR}/nm-persist-dpu4-g/seed48/scratch-data-skip-setup-zh.img'; lab='${PDX_WORK_ROOT}/nm-heal8-perf-hotd32/p03'
    text=(tmp/'bin/build_and_pack.sh').read_text(encoding='utf-8'); text2=text.replace('tools/pack_and_verify.py',lab+'/pack.py').replace('LOGS="${PDX_RUNS_DIR}/$RUN/logs"',f'LOGS="{lab}/logs"'); assert text2.count(lab)==2
    (tmp/'b.sh').write_bytes(text2.encode()); (tmp/'pack.py').write_text('import sys;print("PACK",*sys.argv[1:])'); (tmp/'build.py').write_text('import sys;print("BUILD")')
    r=wsl('bash','-c',f'rm -rf {lab}; mkdir -p {lab}/k/stage3; cd {lab}; cp {W(tmp)}/b.sh {W(tmp)}/pack.py .; cp {W(tmp)}/build.py k/build-clean-stage3-kernel.py; touch add trust; bash -n b.sh && ls -L {seed}'); assert r.returncode==0,r.stderr
    def pack(*a):return wsl('env','PDX_KDIR='+lab+'/k','bash',lab+'/b.sh','r','c','--addon',lab+'/add','--trust',lab+'/trust','--addon-entries','18',*a)
    plain=pack(); r=pack('--data-seed',seed,'--skip-build'); base=f'PACK --run r --cand c --addon {lab}/add --trust {lab}/trust --addon-entries 18'
    assert base+'\n' in plain.stdout and base+f' --data-seed {seed}\n' in r.stdout,(plain.stdout,plain.stderr,r.stdout,r.stderr)
    assert pack('--data-seed','/none').returncode==2 and pack('--data-seed',lab+'/add').returncode==2 and pack('--data-seed').returncode==2
    import importlib; brief=importlib.import_module('run_cycle_brief'); seen=[]; brief._ensure_logs=lambda run:tmp; brief.subprocess=types.SimpleNamespace(run=lambda c,**k:(seen.append(c),types.SimpleNamespace(returncode=0,stdout='ok'))[1],PIPE=-1,STDOUT=-2)
    for extra in ([],['--data-seed',seed]):
        sys.argv=['x','build','r','c','--kdir','/k','--cam-dylib','none','--addon','/a','--trust','/t','--addon-entries','18',*extra]
        with contextlib.redirect_stdout(io.StringIO()):brief.main()
    a,b=(c[-1] for c in seen); assert '--data-seed' not in a and b==a+' --data-seed '+seed,(a,b)
    print('03: default command line unchanged; --data-seed reaches pack_and_verify.py; missing or misnamed seeds are refused; shell and Python syntax PASS')
    # dry run of the last step: the real pack_and_verify.py accepts the option
    r=wsl('python3','-B','tools/pack_and_verify.py','--help'); assert '--data-seed' in r.stdout
    print('PASS'); code=0
finally:
    with contextlib.suppress(Exception):phone.stdin.close(); phone.wait(20)
    shutil.rmtree(tmp,ignore_errors=True)
sys.exit(code)
