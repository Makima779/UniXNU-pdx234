"""Starts one private Linux test service with its own directory tree, key and loopback port."""
import os, secrets, shutil, signal, subprocess as sp, sys, time
from pathlib import Path
HERE=Path(__file__).resolve().parent; TOP=HERE.parent
BASE=Path('${PDX_WORK_ROOT}/nm-heal8-perf-hotd32')
sys.path.insert(0,str(TOP/'host')); sys.path.insert(0,str(TOP/'screen/host'))
os.environ['PDX_OFFLINE']='1'
import hotlib
SCENES=TOP/'screen/host'

class Lab:
    def __init__(self,kind='O2',env=None,store=None,name=None):
        self.kind=kind; self.work=BASE/'labs'/(name or f'{kind}-{os.getpid()}-{secrets.token_hex(3)}'); self.root=self.work/'root'
        self.work.mkdir(parents=True,exist_ok=True); os.chmod(self.work,0o700)
        for d in ('usr/lib','usr/libexec','System/Library','Library','private/etc','lab-sysctl','private/var/tmp','private/var/Logs/CrashReporter','private/var/mobile/Library/Logs/CrashReporter',
                  'private/var/mobile/Library/Preferences','private/var/mobile/Library/Caches','private/var/Keychains','private/var/ngpu/display-lib','private/var/ngpu/display-bin','private/var/ngpu/video-dec','private/var/ngpu/fp-ta'):
            (self.root/d).mkdir(parents=True,exist_ok=True)
        for t in ('iris_enc_test','iris_dec_test','pdx-run','pdx-diag-demo','other-tool'):shutil.copy(BASE/'bin/stub',self.root/'usr/libexec'/t)
        self.ctl=self.work/'ctl'; self.mode('anim')
        self.binary=BASE/'bin'/('hotd-'+kind); self.log=open(self.work/'stderr.txt','ab')
        self.env=dict(os.environ,PDX_LAB_WORK=str(self.work),PDX_LAB_ROOT=str(self.root),PDX_FAKE_FW=str(BASE/'bin/fake_fw.so'),PDX_FAKE_CTL=str(self.ctl),
                      PDX_FAKE_SCENE=str(SCENES/'home.gz'),ASAN_OPTIONS=f'detect_leaks=1:log_path={self.work}/san',UBSAN_OPTIONS=f'halt_on_error=1:print_stacktrace=1:log_path={self.work}/san',
                      TSAN_OPTIONS=f'halt_on_error=1:second_deadlock_stack=1:log_path={self.work}/san',**(env or {}))
        if store:self.env['PDX_LAB_STORE']=store; (self.work/('persist-'+store)).mkdir(mode=0o700)
        self.p=None
    def mode(self,text):
        t=self.ctl.with_suffix('.new'); t.write_text(text+'\n'); os.replace(t,self.ctl)
    def start(self,*args):
        self.key=secrets.token_bytes(32); (self.work/'key').write_bytes(self.key)
        self.p=sp.Popen([str(self.binary),'--enable',*args],stdin=sp.PIPE,stdout=sp.PIPE,stderr=self.log,env=self.env)
        self.p.stdin.write(self.key); self.p.stdin.close()
        line=self.p.stdout.readline(); assert line.strip().isdigit(),(line,(self.work/'stderr.txt').read_text()[-2000:])
        self.port=int(line); self.tcp=f'127.0.0.1:{self.port}'
        return self
    def client(self,timeout=60):return hotlib.Hotd(self.tcp,self.key,timeout=timeout)
    def children(self):
        out=sp.run(['ps','-eo','pid=,ppid=,stat=,args='],capture_output=True,text=True).stdout
        return [l.strip() for l in out.splitlines() if str(self.work) in l or l.split()[1]==str(self.p.pid)] if self.p else []
    def stop(self,expect=0):
        t=time.time(); self.p.send_signal(signal.SIGTERM); rc=self.p.wait(15); self.p.stdout.close()
        text=(self.work/'stderr.txt').read_text(errors='replace')
        reports=[f.read_text(errors='replace')[:4000] for f in self.work.glob('san*')] # service and helper processes
        assert rc==expect and not text and not reports,(rc,text[-2000:],reports)
        return time.time()-t
    def __enter__(self):return self.start() if not self.p else self
    def __exit__(self,kind,*rest):
        if self.p.poll() is None:
            if kind:self.p.kill(); self.p.wait(); [print(f.read_text(errors='replace')[:4000]) for f in self.work.glob('san*')]; print((self.work/'stderr.txt').read_text(errors='replace')[-3000:])
            else:self.stop()
        self.log.close()
        if not kind:shutil.rmtree(self.work)
