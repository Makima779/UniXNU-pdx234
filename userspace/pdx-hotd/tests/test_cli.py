"""hotctl.py: every subcommand against a local service. test_cli.py <kind>"""
import json, os, secrets, struct, subprocess as sp, sys, threading, time
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from lab import Lab, TOP, BASE
from test_v3 import macho, expect
from test_screen28 import pixels
kind=sys.argv[1]; ran=set()
with Lab(kind,dict(PDX_TEST_HOTLOAD='1',PDX_PATTERN='steady'),store=secrets.token_hex(16)) as lab, open(lab.work/'out','wb') as sink:
    W=lab.work
    def ctl(*a,code=0,err=None):
        ran.add(a[0]); r=sp.run([sys.executable,'-B',str(TOP/'host/hotctl.py'),'--tcp',lab.tcp,'--key-file',str(W/'key'),*map(str,a)],capture_output=True,text=True,timeout=60,cwd=W)
        assert r.returncode==code and (err is None or err in r.stderr),(a,r.returncode,r.stdout[-500:],r.stderr[-900:]); return r.stdout
    J=lambda *a,**k:json.loads(ctl(*a,**k))
    assert J('ping')['version']==3 and 'cpu busy' in ctl('telem') and json.loads(ctl('telem','--json'))['hotload']['enabled']
    lab.mode('still 4'); ctl('shot','a.png'); assert pixels((W/'a.png').read_bytes())==(548,1280,expect(4,2)); ctl('shot','b.png','--step','4','--grid','--probe')
    g=pixels((W/'b.png').read_bytes())[2]; assert g[:4]==b'\xff\0\xff\xff' and g[274*4*1:274*4+4]==b'\xff\xff\0\xff' and g[4*(274+34):4*(274+34)+3]==expect(4,4)[4*(274+34):4*(274+34)+3],g[:8]
    lab.mode('never'); ctl('shot','n.png',err='may be incomplete'); lab.mode('blank'); ctl('shot','c.png',err='completely black'); lab.mode('anim')
    s=J('stream','--secs','1','--fps','60','--verify','--step','4','--out','s.gsc2'); assert s['frames']>5 and s['verified'] and (W/'s.gsc2').stat().st_size==s['bytes']
    s=J('stream','--frames','30','--fps','60'); print('stream',s)
    TOOL='demo-'+kind.lower(); tool=W/TOOL; tool.write_bytes((BASE/'bin/stub').read_bytes()); tool.chmod(0o755); m,cd=macho(b'cli'); (W/'x.dylib').write_bytes(m); (W/'old').write_bytes(b'old'); (W/'raw.dylib').write_bytes(macho(b'n',sign=False)[0])
    ctl('put','old','/private/var/ngpu/display-lib/x.dylib')
    p=sp.Popen([str(tool),'sleep'],stdout=sp.DEVNULL); alive=[]
    def respawn():p.wait(); alive.append(sp.Popen([str(tool),'sleep'],stdout=sp.DEVNULL))
    t=threading.Thread(target=respawn); t.start(); out=ctl('push','x.dylib','lib:','--restart',TOOL).splitlines(); t.join(); assert json.loads(out[0])['cdhash']==cd and json.loads(out[1])['new_pid']==alive[0].pid
    ctl('push','x.dylib','lib:','--no-cdhash','--restart',TOOL,code=3,err='not restarting'); assert alive[0].poll() is None
    ctl('push','raw.dylib','lib:',code=1,err='unsigned'); assert 'active' in ctl('hotlist') and json.loads(ctl('hotlist','--json').splitlines()[-1])['entries']==1
    ctl('revert','lib:x.dylib'); assert (lab.root/'private/var/ngpu/display-lib/x.dylib').read_bytes()==b'old'; ctl('push','x.dylib','tmp:sub.dylib'); ctl('revert','--all'); assert not (lab.root/'private/var/tmp/sub.dylib').exists(); ctl('revert',code=2,err='nothing')
    assert TOOL in ctl('ps',TOOL) and J('pinfo',TOOL)['path']==str(tool)
    q=alive[0]; t=threading.Thread(target=lambda:(q.wait(),alive.append(sp.Popen([str(tool),'sleep'],stdout=sp.DEVNULL)))); t.start(); assert J('kill',TOOL,'--wait-respawn')['new_pid']; t.join()
    q=alive[-1]; t=threading.Thread(target=q.wait); t.start(); J('kill',q.pid,'--sig','KILL','--wait'); t.join(); ctl('kill','launchd',code=1,err='protected-process'); ctl('respring',code=1,err='no-such-process')
    ctl('open','com.apple.Preferences'); ctl('open','https://example.invalid/'); ctl('open','org.none',code=1,err='app-not-installed')
    ctl('mkdir','-p','tmp:a/b/c'); (W/'u.bin').write_bytes(os.urandom(700000)); ctl('put','u.bin','tmp:a/b/'); assert 'u.bin' in ctl('ls','tmp:a/b') and J('stat','tmp:a/b/u.bin')['size']==700000
    ctl('get','tmp:a/b/u.bin','back.bin'); assert (W/'back.bin').read_bytes()==(W/'u.bin').read_bytes(); ctl('get','tmp:a/b/u.bin','back.bin',code=1,err='--force'); ctl('chmod','600','tmp:a/b/u.bin'); ctl('rm','tmp:a/b/u.bin','tmp:a/b/c','tmp:a/b','tmp:a'); J('df')
    c=lab.root/'private/var/mobile/Library/Logs/CrashReporter/Demo-1.ips'; c.write_text('{"app_name":"Demo","incident_id":"0A1B2C3D-0000-0000-0000-000000000000"}\n{"crashReporterKey":"abcdef","incident":"0A1B","faultingThread":0,"procName":"Demo"}')
    assert 'Demo-1' in ctl('crashes','--pull-latest','.'); text=(W/'Demo-1.ips').read_text(); assert '0A1B' not in text and 'abcdef' not in text and '"procName":"Demo"' in text
    log=lab.root/'private/var/mobile/Library/Logs/l.log'; log.write_bytes(b'1\n2\n3\n'); L='/private/var/mobile/Library/Logs/l.log'; assert ctl('tail',L,'-n','2')=='2\n3\n'
    f=sp.Popen([sys.executable,'-Bu',str(TOP/'host/hotctl.py'),'--tcp',lab.tcp,'--key-file',str(W/'key'),'tail',L,'-n','1','-f','--interval','.05'],stdout=sp.PIPE,text=True); assert f.stdout.readline()=='3\n'
    with log.open('ab') as h:h.write(b'4\n')
    assert f.stdout.readline()=='4\n'; log.write_bytes(b'n\n'); assert f.stdout.readline()=='n\n'; f.terminate(); f.wait(); f.stdout.close()
    assert 'fixture' in ctl('syslog','--fixture','--secs','1','--show-limit','3'); (lab.root/'lab-sysctl/kern.maxfiles').write_text('5'); assert J('sysctl','kern.maxfiles','6')=={'name':'kern.maxfiles','type':'number','size':1,'private':False,'value':6,'before':5} and J('sysctl','kern.maxfiles')['value']==6
    assert 'exit=0' in ctl('run','iris_enc_test','ok'); ctl('run','--timeout','1','iris_enc_test','closed-sleep',code=1); ctl('bench','--mb','8')
    r=sp.run([sys.executable,'-B',str(TOP/'host/hotctl.py'),'--auto-key','ping'],capture_output=True,text=True); assert r.returncode==1 and 'must not be touched' in r.stderr,r
    import hotctl, io, contextlib # the check behind push and revert, with a service whose visible name is stale
    class Stale:
        def __init__(self,now):self.now=now
        def json(self,op,**k):
            if self.now is None:raise hotctl.Refused('not-found')
            return {'sha256':self.now}
    for now,want,old,good in (('b','b',None,1),('a','b',None,0),(None,'b',None,0),(None,None,'a',1),('a',None,'a',0),('sys',None,'a',1)):
        with contextlib.redirect_stderr(io.StringIO()) as e:assert hotctl.visible_check(Stale(now),'/usr/lib/x',want,old)==bool(good) and ('STALE' in e.getvalue())!=bool(good)
    names=set(sp.run([sys.executable,'-B',str(TOP/'host/hotctl.py'),'-h'],capture_output=True,text=True).stdout.split('{')[1].split('}')[0].split(',')); assert names==ran,names^ran
    r=sp.run([sys.executable,'-B',str(TOP/'host/syslog28.py'),'1',str(W/'sl'),'demo','--tcp-direct',lab.tcp],input=lab.key,capture_output=True); assert r.returncode and b'unexpected SYSLOG source' in r.stderr # the phone source is required there; app_tests covers the good case
    print(len(ran),'subcommands PASS',kind)
