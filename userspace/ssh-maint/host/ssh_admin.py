"""Offline-testable PDX SSH installation lifecycle. No device I/O on import."""
import base64
import contextlib
import hashlib
import io
import re
import time
from pathlib import Path
from types import SimpleNamespace

TOP = Path(__file__).resolve().parents[1]
BASE = '/private/var/ngpu/ssh'
BIN = BASE+'/bin'
STAGE = '/private/var/ngpu/display-bin/'
SEEN = '/usr/libexec/'
OFF = '/private/var/tmp/pdx_ssh_off'
LOCK = '/private/var/tmp/pdx_ssh_deploy.lock'
AUTH, HOST, WIFI, PID = [BASE+'/'+n for n in ('authorized_keys','host_ed25519.key','wifi_enable','pid')]
FILES = {'dropbearmulti':'pdx-ssh-dropbear','sftp-server':'pdx-ssh-sftp','pdx-shbox':'pdx-ssh-shbox'}
LINKS = {n:('dropbearmulti' if i<4 else 'pdx-shbox') for i,n in enumerate(
    re.findall(r'^"([a-z0-9_-]+)",$',(TOP/'logs/links.txt').read_text(),re.M))}
MARK = b'pdx-ssh-admin-v1 stopped\n'
OWN = BASE+'/.pdx-ssh-managed'
OWNER = b'pdx-ssh-admin-v1\n'
def sha(data):
    return hashlib.sha256(data).hexdigest()

class Refusal(RuntimeError):
    pass

def require(cond,msg):
    if not cond:
        raise Refusal(msg)

def public(data):
    lines=data.strip().splitlines()
    require(len(lines)==1 and len(data)<=8192 and b'\0' not in data,'Expected one public key')
    fields=lines[0].split()
    require(len(fields)>=2 and fields[0] in (b'ssh-ed25519',b'ssh-rsa'),'Expected SSH Ed25519 or RSA public key')
    raw=base64.b64decode(fields[1],validate=True)
    def take():
        nonlocal raw
        n=int.from_bytes(raw[:4],'big')
        require(0<n<=len(raw)-4,'Invalid key length')
        value,raw=raw[4:4+n],raw[4+n:]
        return value
    require(take()==fields[0],'Key type mismatch')
    if fields[0]==b'ssh-ed25519':
        point=take()
        require(len(point)==32 and any(point),'Invalid Ed25519 public key')
    else:
        e,m=take(),take()
        require(len(e)<=8 and int.from_bytes(e,'big')>=3 and e[-1]&1 and not e[0]&128,
                'Invalid RSA exponent')
        require(not m[0]&128 and len(m)<=2049 and 2048<=int.from_bytes(m,'big').bit_length()<=16384 and m[-1]&1,
                'Invalid RSA modulus')
    require(not raw,'Extra key data')
    return b' '.join(fields[:2])+b'\n'

def images():
    require(len(LINKS)==55 and LINKS.get('dropbear')=='dropbearmulti' and LINKS.get('sh')=='pdx-shbox','Bad applet manifest')
    result={}
    for name in FILES:
        data=(TOP/'device'/name).read_bytes()
        log=(TOP/'logs'/('verify-'+name+'.txt')).read_text()
        cd=re.search(r'^cdhash ([0-9a-f]{40}) ',log,re.M)
        require(cd and 'sha256 '+sha(data) in log,'Local signature record mismatch: '+name)
        result[name]=(data,sha(data),cd[1])
    return result

class Service:
    def __init__(self,ctl,h):
        self.ctl,self.h,self.op=ctl,h,ctl.hot
        self.img=images()

    def stat(self,path,hash_file=False):
        try:
            return self.h.json(self.op.FS_STAT,path=path,sha=int(hash_file))
        except self.ctl.Refused as exc:
            if str(exc)=='not-found':return None
            raise

    def ls(self,path):
        rows,end=self.h.rows(self.op.FS_LS,path=path)
        require(end['entries']==len(rows),'Incomplete directory listing')
        return {v['name']:v for v in rows}

    def hotlist(self):
        rows,end=self.h.rows(self.op.HOTLIST)
        require(end['entries']==len(rows),'Incomplete hotlist')
        return {v['path']:v for v in rows},end['hotload']

    def put(self,path,data,executable=False,static=False):
        kw=dict(path=path,mode='755' if executable else '600')
        if executable:kw.update(cdhash=int(not static))
        out=self.h.send(self.op.HOTPUSH if executable else self.op.FS_PUT,io.BytesIO(data),len(data),sha(data),**kw)
        require(out.get('sha256')==sha(data),'Upload digest mismatch')
        return out

    def rm(self,path):
        if self.stat(path):self.h.json(self.op.FS_RM,path=path)

    def run(self,action):
        # hotd 3.2 accepts only diagnostic names for administrative operations.
        tool='pdx-diag-ssh-maint'
        path=STAGE+tool
        data,digest,cd=self.img['pdx-shbox']
        require(path not in self.hotlist()[0] and not any(self.stat(x) for x in
                (path,path+'.orig',SEEN+tool)),'Management alias collision')
        result=self.put(path,data,True,True)
        try:
            self.visible(path,result,digest)
            require(result.get('cdhash')==cd,'Helper identity mismatch')
            out=io.StringIO()
            with contextlib.redirect_stdout(out):
                rc=self.ctl.do_run(self.h,SimpleNamespace(tool=tool,argv=[action],seconds=18))
            m=re.search(r'exit=(-?\d+) sig=(\d+) late=(\d+)',out.getvalue())
            require(rc==0 and m and m.groups()==('0','0','0'),'RUN '+action+' failed')
        finally:
            self.visible(path,self.h.json(self.op.HOTREVERT,path=path),None)

    def marker(self):
        v=self.stat(OFF)
        if not v:return 'clear'
        if (v['type'],v['uid'],v['mode'],v['nlink'],v['size'])==('file',0,'0600',1,len(MARK)) and self.stat(OFF,True)['sha256']==sha(MARK):
            return 'managed'
        return 'manual'

    def safe_file(self,path):
        v=self.stat(path)
        if v:require((v['type'],v['uid'],v['mode'],v['nlink'])==('file',0,'0600',1),'Unsafe file: '+path)
        return v

    def pinfo(self,who):
        try:return self.h.rows(self.op.PROC_INFO,**({'pid':who} if isinstance(who,int) else {'name':who}))[0]
        except self.ctl.Refused as exc:
            if str(exc)=='no-such-process':return []
            raise

    def endpoint(self,proc):
        path=proc.get('path') or ''
        if path.startswith('/var/'):path='/private'+path
        return proc['uid']==0 and path in {BIN+'/dropbear',BIN+'/dropbearmulti',STAGE+FILES['dropbearmulti'],'/usr/libexec/'+FILES['dropbearmulti']}

    def listener(self):
        v=self.safe_file(PID)
        if not v:return None
        require(1<=v['size']<=16,'Invalid PID record')
        try:val=self.h.file(PID,16).strip()
        except self.ctl.Refused as exc:
            if str(exc)=='not-found' and not self.stat(PID):return None
            raise
        require(val.isdigit() and 1<int(val)<=2147483647,'Invalid PID record')
        rows=self.pinfo(int(val))
        if not rows:return 0
        require(len(rows)==1 and rows[0]['pid']==int(val) and self.endpoint(rows[0]),
                'PID belongs to another executable or is not identifiable; no signal sent')
        return int(val)

    def stop(self):
        if self.marker()=='clear':self.put(OFF,MARK)
        until=time.monotonic()+8
        while self.listener():
            require(time.monotonic()<until,'Listener did not acknowledge off; retained marker, no files replaced')
            time.sleep(.15)
        # Never signal by name or by an untrusted PID. Surviving sessions must finish before replacement.
        while True:
            busy=False
            for name in ('dropbear','dropbearmulti','pdx-ssh-dropbear'):
                if any(self.endpoint(r) or not r.get('path') for r in self.pinfo(name)):
                    busy=True
                    break
            if not busy:break
            require(time.monotonic()<until,'SSH sessions still present; close them and retry')
            time.sleep(.25)
        if self.listener()==0:self.rm(PID)
        require(not self.stat(PID) and self.marker()!='clear','Stop not confirmed')

    def validate_tree(self):
        for p in (BASE,BIN):
            v=self.stat(p)
            if v:require((v['type'],v['uid'],v['mode'])==('dir',0,'0700'),'Unsafe directory: '+p)
        if not self.stat(BASE):return
        if self.stat(OWN):
            self.safe_file(OWN)
            require(self.stat(OWN,True)['sha256']==sha(OWNER),'Unrecognized ownership record')
        elif not self.stat(BIN):
            raise Refusal('No managed tree')
        for p in (HOST,AUTH,WIFI,PID):self.safe_file(p)
        if self.stat(BIN):
            files=self.ls(BIN)
            legacy=0
            for n,v in files.items():
                if n in LINKS:
                    require(v['type']=='link' and v.get('target')==LINKS[n] and v['uid']==0,'Unexpected symlink: '+n)
                elif n in FILES:
                    if v['type']=='link' and v.get('target')==SEEN+FILES[n] and v['uid']==0:continue
                    stage='pdx-diag-ssh' if n=='pdx-shbox' else FILES[n]
                    old=self.stat(STAGE+stage,True)
                    expected=self.img[n][1] if n!='pdx-shbox' else (
                        '083bc2e8ad99f076b6a2d0005158853da1c6e43dd7c4f16699a5d8918ca011f5'
                        if v['type']=='file' else '193fdb8fa236efd0c985a47cfffd0158b430c49c1fb4ff452b529e13ae0b39d8')
                    require(old and old['type']=='file' and old['uid']==v['uid']==0 and old['mode']=='0755'
                            and old.get('sha256')==expected,'Foreign legacy image')
                    if v['type']=='file':
                        require(v['ino']==old['ino'] and v['mode']=='0755' and old['nlink']==2,'Bad legacy inode')
                        legacy+=1
                    else:require(n=='pdx-shbox' and v['type']=='link' and v.get('target')==SEEN+stage,'Foreign link')
                else:raise Refusal('Unmanaged file in SSH bin')
            require(legacy in (0,3),'Mixed legacy layout')
            if legacy or not self.stat(OWN):
                require(set(files)==set(FILES)|set(LINKS) and (legacy or self.stat(OWN)),'Incomplete legacy layout')
        require(set(self.ls(BASE))<={'bin','authorized_keys','host_ed25519.key','wifi_enable','pid','.pdx-ssh-managed'},
                'Unmanaged files under SSH root; no recursive deletion')

    def check_overlays(self,rows):
        for n,stage in FILES.items():
            path=STAGE+stage
            ent=rows.get(path)
            require(not (ent and ent.get('orig')) and not self.stat(path+'.orig'),'Existing overlay backup; refusing collision')
            f=self.stat(path,True)
            if f:require(f.get('sha256')==self.img[n][1] and f['uid']==0 and f['type']=='file' and f['mode']=='0755','Foreign overlay: '+stage)
            if ent:require(ent['cdhash']==self.img[n][2] and ent['state'] in ('missing','active'),'Foreign hotlist record: '+stage)

    def visible(self,path,out,digest):
        name='/usr/libexec/'+path.rsplit('/',1)[-1]
        require(out.get('visible')==name and out.get('visible_ok') is True and out.get('flush_errno')==0,
                'Overlay refresh not confirmed: '+name)
        now=self.stat(name,True)
        require((now or {}).get('sha256')==digest if digest else not now,'Visible overlay mismatch: '+name)

    def same_overlay(self,stage,digest):
        src=self.stat(STAGE+stage)
        dst=self.stat('/usr/libexec/'+stage,True)
        return bool(src and dst and dst['type']=='file' and src['ino']==dst['ino'] and dst.get('sha256')==digest)

    def restore(self,static):
        rows,_=self.hotlist()
        self.check_overlays(rows)
        for n,stage in FILES.items():
            path=STAGE+stage
            data,digest,cd=self.img[n]
            r=rows.get(path,{})
            if static and not r and self.stat(path):
                require(self.same_overlay(stage,digest),'Existing static overlay not visible')
                continue
            if (r.get('state')=='active' and (static or r.get('slot')) and
                    self.same_overlay(stage,digest)):
                continue
            # hotd does not journal a byte-identical push with no previous row.
            if path not in rows and self.stat(path):self.rm(path)
            out=self.put(path,data,True,static)
            require(out['macho'] and out['cdhash']==cd and (static or out['cdhash_reg']),'Registration refused: '+stage)
            self.visible(path,out,digest)
        rows,_=self.hotlist()
        for n,stage in FILES.items():
            ent=rows.get(STAGE+stage,{})
            if static and not ent and self.same_overlay(stage,self.img[n][1]):continue
            require(ent.get('state')=='active' and ent.get('cdhash')==self.img[n][2] and (static or ent['slot']),
                    'Missing active record or slot: '+stage)
        files=self.ls(BIN)
        if set(files)!=set(FILES)|set(LINKS) or any(
                files[n].get('target')!=SEEN+stage for n,stage in FILES.items()):
            self.run('links')
        self.verify_links()

    def verify_links(self):
        files=self.ls(BIN)
        require(set(files)==set(FILES)|set(LINKS),'Incomplete installation')
        self.validate_tree()
        for n,stage in FILES.items():
            require(files[n].get('target')==SEEN+stage and self.same_overlay(stage,self.img[n][1]),'Program link broken: '+n)

    def uninstall(self):
        rows,_=self.hotlist()
        self.check_overlays(rows)
        # FS_RM works even when all volatile trust slots have vanished after reboot.
        for n,stage in FILES.items():
            path=STAGE+stage
            if path not in rows and self.stat(path):
                # Lost journal. Restore a removable journal entry for our own verified image.
                # Do not request a trust slot or run any program during removal.
                self.rm(path)
                out=self.put(path,self.img[n][0],True,True)
                self.visible(path,out,self.img[n][1])
        rows,before=self.hotlist()
        self.check_overlays(rows)
        targets={STAGE+n for n in FILES.values()}
        shared={r.get('cdhash') for p,r in rows.items() if p not in targets}
        release={r['cdhash'] for p,r in rows.items() if p in targets and r.get('slot')}-shared
        if self.stat(BIN):
            for name in self.ls(BIN):self.rm(BIN+'/'+name)
            self.rm(BIN)
        for stage in reversed(list(FILES.values())):
            p=STAGE+stage
            if p in rows:
                result=self.h.json(self.op.HOTREVERT,path=p)
                self.visible(p,result,None)
            elif self.stat(p):
                # A surviving file without a journal needs a tracked publish to flush its union name.
                raise Refusal('Overlay journal lost; use --reregister before removal')
        rows,after=self.hotlist()
        require(all(STAGE+s not in rows and not self.stat(STAGE+s) and not self.stat(STAGE+s+'.orig')
                    and not self.stat('/usr/libexec/'+s) for s in FILES.values()),'Overlay cleanup incomplete')
        if before.get('enabled'):
            require(after.get('enabled') and after['used']==before['used']-len(release),
                    'Unexpected slot count after removal; verify concurrent changes')
        for p in (WIFI,AUTH,HOST,OWN,BASE):self.rm(p)
        require(not self.stat(BASE),'Installation directory still present')
        if self.marker()=='managed':self.rm(OFF)
        require(self.marker()!='managed','Managed stop marker still present')

    def start(self):
        require(self.marker()=='managed','External off switch or lost guard')
        self.rm(OFF)
        try:
            self.run('start')
            pid=self.listener()
            require(pid and self.safe_file(HOST) and self.stat(HOST)['size']>0,'No live listener or host key')
            time.sleep(.3)
            require(self.listener()==pid and self.marker()=='clear','Listener exited after RUN')
        except BaseException:
            self.stop()
            raise

    def apply(self,action,key=None,wifi=None,owner=False):
        require(action in ('status','stop','install','start','restart','uninstall','reregister','migrate'),'Unknown action')
        ping=self.h.ping()
        require(ping.get('version')==3 and {'hotpush','hotlist','run','fs_ls','proc_info'}<=set(ping.get('features',[])),'Incompatible hotd')
        require(action in ('status','stop') or ping.get('build')=='3.2','Requires verified hotd 3.2 overlay receipts')
        if action=='status':
            rows,table=self.hotlist()
            registered=0
            for n,stage in FILES.items():
                r=rows.get(STAGE+stage,{})
                if r.get('slot') and r.get('state')=='active' and r.get('cdhash')==self.img[n][2]:
                    registered+=1
            return dict(build=ping.get('build'),locked=bool(self.stat(LOCK)),listener=self.listener(),guard=self.marker(),
                        wifi_marker=bool(self.stat(WIFI)),registered=registered,hotload=table)
        self.h.json(self.op.FS_MKDIR,path=LOCK,mode='700')
        try:
            if action=='stop':
                self.stop()
                return
            if action=='migrate':
                require(owner and self.stat(BASE) and self.marker()=='clear' and not self.stat(WIFI),'Requires managed USB-only installation')
            self.validate_tree()
            rows,table=self.hotlist()
            self.check_overlays(rows)
            if not self.stat(BASE):
                require(not any(STAGE+n in rows or self.stat(STAGE+n) for n in FILES.values()),
                        'Unowned overlay without SSH installation')
            if action=='uninstall':
                if self.stat(BASE) and any(STAGE+n in rows or self.stat(STAGE+n) for n in FILES.values()):
                    require(table['enabled'],'Overlay flush unavailable; retain files and stop separately')
                self.stop()
                self.uninstall()
                return
            require(self.marker()!='manual','External off switch present')
            if key is None:
                require(self.safe_file(AUTH),'Supply --pubkey for first install')
                public(self.h.file(AUTH,8193))
            else:key=public(key)
            require(table['enabled'],'No dynamic trust or overlay flush; owner trust alone cannot refresh names')
            for path in ('/private/var','/private/var/ngpu',STAGE.rstrip('/')):
                d=self.stat(path)
                require(d and d['type']=='dir' and d['uid']==0 and not int(d['mode'],8)&0o022,
                        'Unsafe parent directory: '+path)
            static=owner
            if not static:
                need=sum(not rows.get(STAGE+s,{}).get('slot') for s in FILES.values())
                require(table['slots']-table['used']>=need,'Insufficient dynamic trust slots')
            if action=='start' and self.listener():
                require(self.marker()=='clear','Stop still pending')
                for n,stage in FILES.items():
                    r=rows.get(STAGE+stage,{})
                    require(r.get('state')=='active' and (static or r.get('slot')) and
                            self.same_overlay(stage,self.img[n][1]),
                            'Running installation needs --restart')
                self.verify_links()
                require(self.safe_file(HOST),'Missing host key')
                return
            if action=='reregister':require(not self.listener(),'Stop the running listener before re-registering')
            self.stop()
            if not self.stat(BASE):self.h.json(self.op.FS_MKDIR,path=BASE,mode='700')
            if not self.stat(OWN):
                try:self.put(OWN,OWNER)
                except Exception:
                    if not self.ls(BASE):self.rm(BASE)
                    raise
            if not self.stat(BIN):self.h.json(self.op.FS_MKDIR,path=BIN,mode='700')
            self.validate_tree()
            self.restore(static)
            if key:self.put(AUTH,key)
            if wifi is True:self.put(WIFI,b'1\n')
            if wifi is False:self.rm(WIFI)
            self.validate_tree()
            require(self.safe_file(AUTH) and (key is None or self.stat(AUTH,True)['sha256']==sha(key)),'Authorization readback failed')
            if action=='migrate':
                require(self.marker()=='managed' and self.hotlist()[1]['used']==0,'Check guard and static trust')
                self.rm(OFF) # launchd only, never RUN start
            elif action!='reregister':self.start()
        finally:
            self.rm(LOCK)

