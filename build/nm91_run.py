"""One candidate. All validation before a single boot_a flash. Park in FB unless NM_KEEP=1."""
from pathlib import Path
import os,re,time,sys,subprocess,hashlib
k=Path(__file__).resolve().parent
v=sys.argv[1]
assert not sys.flags.optimize and re.fullmatch('c[0-9]{2,3}',v) and int(v[1:])>=91
sys.path.insert(0,'bin')
import cycle as c
r=Path('runs/nm-r72');d=r/v;o=d/'live'
assert c.SER and c.SER!='YOUR_DEVICE_SERIAL'
def gate():
    assert c.in_fastboot() and 'current-slot: a' in c.fb('getvar','current-slot')[1]
    assert not (o/'single-use').exists()
    tests=(d/'test.log').read_text()
    for name in ('nm90_test.cpp','nm91_lifecycle.cpp','nm91_pump.cpp'):
        assert 'PASS ASan UBSan '+name in tests and 'PASS clang '+name in tests
    build=(r/'logs'/('brief-build-'+v+'.log')).read_text()
    assert 'ALL GATES PASSED:' in build and '(--vroot)' in build and '--kernel-args' not in build
    kernel=(k/'stage3/kernel.macho').read_bytes()
    assert b'c91 sync=' in kernel and b'c90 rf=' in kernel and b'udidVer88' in kernel
    assert hashlib.sha256(kernel).hexdigest() in build
    if int(v[1:])>=94:
        assert b'session94 reopen=' in kernel
    if int(v[1:])>=97:assert b"route97 peak=" in kernel
    if int(v[1:])>=95:assert b'link95 ended=' in kernel
    if v=='c93' or int(v[1:])>=95:
        assert b'empty93-once' in kernel and b'once93 arm=' in kernel
        assert not (d/'session-grant-used').exists()
def run(name,py,*args,timeout=360):
    with (d/(name+'.log')).open('xb') as f:
        z=subprocess.run([sys.executable,'-B','-u',str(k/py),*args],stdout=f,stderr=subprocess.STDOUT,timeout=timeout)
        return z.returncode
def safe(name,cmd):
    z=c.bench.send(cmd,4)
    if not z or z.startswith('ERR'):raise RuntimeError(name)
    (o/(name+'.log')).write_text(z,encoding='utf-8')
    return z
def proof(tag):
    z=safe(tag+'-proof','MODEM proof79')
    s=safe(tag+'-life','MODEM bb c76 9200')
    b=safe(tag+'-bridge','MODEM bb c76')
    a=safe(tag+'-auto','MODEM auto')
    ch=safe(tag+'-channels','MODEM bb c73')
    if int(v[1:])>=94:safe(tag+'-bsp','MODEM bb c74')
    if int(v[1:])>=92:safe(tag+'-sim','MODEM bb c76 9300')
    safe(tag+'-rf','MODEM bb c76 9000')
    safe(tag+'-ef','MODEM bb c76 9100')
    print(tag,z.splitlines()[0],s.splitlines()[:3],b.splitlines()[7:9],flush=True)
    sys.path.insert(0,str(r/'c53prep'))
    import check53
    msg,rc=check53.display(safe(tag+'-perf','PERF'),safe(tag+'-cb5','DPU_CB5'))
    print(msg,flush=True)
    assert not rc
    return (z.startswith('proof79 state=0') and 'halt=0 ' in s and 'sahOpen=1' in ch.split() and
        all(p in a.split() for p in ('start=1','auto=0','wds=0','fatal=0','fail=0','busy=0','installed=0','reg=0','runtime=0','default=0','handle=0')) and
        all(p in b.split() for p in ('pending=0','drop=0/0','bad=0','auto=0')))
def z93healthy():
    return (int(v[1:])>=93 and (o/'first-proof.log').read_text().startswith('proof79 state=0') and
        'bad=0' in (o/'first-bridge.log').read_text().split() and
        'fatal=0' in (o/'first-auto.log').read_text().split())
def park():
    c.to_fastboot()
    rc,z=c.fb('getvar','current-slot')
    assert not rc and 'current-slot: a' in z and c.in_fastboot()
    (d/'park.log').write_text('USB FASTBOOT OK\n'+z)
    print('PARKED FASTBOOT a',flush=True)
def after():
    with (d/'baselines-end.log').open('wb') as f:
        subprocess.run([sys.executable,'-B','bin/check_baselines.py'],stdout=f,check=True)
gate()
if len(sys.argv)>2 and sys.argv[2]=='gate':
    print('host and prelink checks passed');sys.exit()
try:
    assert run('flash','nm72_validate.py','flash',v,timeout=540)==0
    ok=proof('first')
    if not ok:
        print('early incident',flush=True)
        if z93healthy() and 'halt=0' in (o/'first-life.log').read_text().split():
            time.sleep(72)
            proof('latecheck')
        if z93healthy() and (not (o/'latecheck-auto.log').exists() or 'fatal=0' in (o/'latecheck-auto.log').read_text().split()):
            try:
                run('home','nm90_collect.py','home',v,'home',timeout=40)
                run('wake','nm90_collect.py','wake',v,'wake',timeout=40)
            except Exception as exc:print('screen checks',type(exc).__name__,flush=True)
        try:run('incident-pages','nm90_collect.py','pages',v,'incident',timeout=12)
        except subprocess.TimeoutExpired:print('metadata timeout')
        try:
            run('signals','nm90_collect.py','flags',v,'flags',timeout=37)
        except subprocess.TimeoutExpired:print('bounded trace timeout')
        sys.exit(2)
    assert run('details','nm90_collect.py','pages',v,'detail',timeout=60)==0
    res=run('observe','nm72_validate.py','observe',v,timeout=420)
    if not c.in_fastboot() and proof('lastcheck'):
        run('signals','nm90_collect.py','flags',v,'flags',timeout=100)
        if not res or z93healthy():
            assert run('home','nm90_collect.py','home',v,'home',timeout=70)==0
            assert run('wake','nm90_collect.py','wake',v,'wake',timeout=70)==0
            assert proof('end')
    sys.exit(res)
finally:
    # c98+: NM_KEEP=1 leaves the phone booted for the operator (no park).
    try:
        if os.environ.get('NM_KEEP')=='1':print('KEEP BOOTED (no park)',flush=True)
        else:park()
    finally:after()
