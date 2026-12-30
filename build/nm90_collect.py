# Windows host, run from ${PDX_HOME}. No raw traces, arguments, or unredacted full frames.
import sys,re,time
from pathlib import Path
mode,v,tag=sys.argv[1:]
assert re.fullmatch(r'c[0-9]{2,3}',v) and int(v[1:])>=90 and tag.isalpha()
r=Path('runs/nm-r72')
sys.argv=['validation',v]
src=(r/'c87/observe.py').read_text(encoding='utf-8-sig').split("if __name__")[0].replace("assert v=='c87'","assert v=="+repr(v))
src=src[:src.index('def rollback():')]+src[src.index('def sample(tag):'):]
exec(compile(src,'helpers','exec'))
def pages():
    z=c.bench.send('MODEM bb c76',6)
    assert 'c90 rf=' in z
    lines=z.splitlines()
    print(*[l for l in lines if l.startswith(('early=','slot=','c89 ','c90 ','ext='))],sep='\n')
    for prefix,base,name,step in [('rf ',9000,'rf',12),('ef ',9100,'efN',12),('meta ',10000,'used',12),('',0,'used',20)]:
        count=int(re.search(r'\b'+name+r'=(\d+)',z)[1])
        rows=[]
        for i in range(0,count,step):
            data=c.bench.send('MODEM bb c76 '+str(base+i),6)
            rows.extend(l for l in data.splitlines() if (l.startswith(prefix) if prefix else re.match(r'^\d+ s=',l)))
        if len(rows)<count:print('short',name,len(rows),count)
        if base in (9000,9100):print(*rows[:10],sep='\n')
        (o/(tag+'-'+(prefix.strip() or 'wire')+'.log')).write_text('\n'.join(rows)+'\n')
def screen(name):
    import shot
    w,h,st,data=shot.grab(step=1)
    assert st==1 and w<h and len(data)==4*w*h
    rows=shot.to_rgb_rows(w,h,data)
    assert any(max(x)>40 for x in rows[:w//8])
    shot.write_png(o/(name+'-status.png'),w,w//8,rows[:w//8])
    for i in range(h*29//100 if name!='home' else w//8,h*92//100 if name!='home' else h*91//100):
        rows[i]=bytes(w*3)
    shot.write_png(o/(name+'-redacted.png'),w,h,rows)
    print(name,w,h,st)
def flags():
    sys.path[:0]=[str((r/x).resolve()) for x in ('c85','c83')]
    import probe85 as p
    p.marks.update({0x1ef9929:'NO_SIM_ONLINE',0x1ef632b:'PROVISION_CHANGE',0x1ee95a0:'SERVICE_CHANGE',0x1f0bffe:'AIRPLANE_CHANGE',0x1eefe89:'AIRPLANE_SKIP',0x1ef00b9:'AIRPLANE_RADIO',0x1f3e298:'AIRPLANE_BRANCH',0x1eee4aa:'GW_NOT_READY',0x1eeaf73:'ID_NOT_READY',0x1ef55a0:'SMS_WAIT_ACT',0x1f3df3c:'TICKET_RECHECK',0x1ee8dd5:'OPERATOR_WAIT_PROVISION',0x1f08fdc:'NO_PERSONALITY',0x1e86d54:'CARRIER_INIT',0x1dfec96:'BOOT_AIRPLANE',0x1dfecd4:'EXIT_AIRPLANE',0x1ee9547:'EVAL_OPERATOR'})
    p.extra.update({0x248819abb:'UIM_CARD_RESP',0x248819ae1:'UIM_OFFLINE',0x248819b0b:'UIM_ERROR',0x248821e6f:'DMS_ID_ERROR',0x2488103f3:'BSP_SEGMENT_ERR',0x24881eb0c:'BSP_TRANSFER'})
    sites={(0x1e97bc1,0xe87f04):('BB_ACTIVATION',(4,)),(0x1ecd55c,0x13584c8):('SIM_IMEI_COUNT',(8,8)),(0x1eeaf73,0x1527d74):('ID_READY',(4,8)),(0x1e390f1,0x8cabfc):('RF_DISABLED',(4,))}
    p.marks.update({0x1eedc5a:'RESET_AUTO_SELECTION_FAILED',0x1e87146:'RESET_AFTER_PUSH',0x1e1faae:'RESET_OTA_ATTACH',0x1d655e7:'RESET_OTA_APN',0x1f20530:'SERVING_SELECTION_FAIL',0x1ea0e9a:'RESET_TIMER_IGNORED',0x1eeddc6:'SELECTION',0x1eede13:'ACTIVE_SELECTION',0x1e97acc:'READY_TO_NOT_READY',0x1ebb782:'IGNORED_BB_RESET'})
    p.extra[0x248819b34]='UIM_CARD_IND'
    p.marks.update({0x1d6caa9:'BUNDLE_PUSH_FAIL',0x1daac7a:'RESET_ATTACH_APN_PUSH',0x1daafb5:'RESET_PUSH_FAILURE',0x1daaff0:'PUSH_FAILURE_HANDLED',0x1e2a911:'RESET_REQUEST',0x1e2a951:'RESET_REQUEST_IGNORED',0x1e2a968:'RESET_SILENT',0x1e38df7:'FILES_PUSH_DONE',0x1e398f3:'FILE_PUSH_FAIL',0x1e39a8c:'RESET_BCAM',0x1e5baf2:'RESET_APN',0x1e5bec2:'RESET_MULTICLIENT',0x1ea0d78:'RESET_DATA_TIMER',0x1edaa4a:'SETTINGS_PUSH_FAIL',0x1ef9b0d:'BB_RESET_REQUEST',0x1efa07d:'RESET_TICKET',0x1efa126:'RESET_FETCHED_TICKET',0x1f3dcad:'TICKET_TIMEOUT'})
    p.marks.update({0x1ecefa1:'FILE_SUCCEEDED',0x1ecefcb:'FILE_FAILED',0x1ecfd87:'FILE_EXPIRED',0x1ed1be0:'FILE_TRANSITION',0x1ed1d26:'FILE_COMPLETED',0x1ed1d68:'FILE_TIMER_START',0x1ed1d9f:'FILE_TIMER_FIRED',0x1ed1dda:'FILE_TIMER_MISSING',0x1ed1e12:'FILE_PROGRESS_DONE',0x1f23c70:'PRI_BAD_SLOT',0x1f3f7d5:'PRI_SKIP',0x1f3f84b:'PRI_FORCE',0x1f3f8e5:'PRI_MISMATCH',0x1f3f9f7:'PRI_MISSING',0x1dd2c77:'IMEI_CHANGED',0x1ecd8f4:'IMEI_STORED'})
    orig=p.decode
    def decode(h,z):
        k=orig(h,z)
        if len(h)!=8 or h[0]!=4 or len(z)<8:return k
        row=sites.get((int.from_bytes(h[4:],'little'),int.from_bytes(z[:4],'little')))
        if not row:return k
        at=8;vals=[]
        for n in row[1]:
            if z[at:at+2]!=bytes([0,n]) or at+2+n>len(z):return k
            val=int.from_bytes(z[at+2:at+2+n],'little')
            if val> (4 if row[0]=='SIM_IMEI_COUNT' else 1):return k
            vals.append(str(val));at+=2+n
        return row[0]+' '+','.join(vals)
    p.decode=decode
    (o/tag).mkdir()
    p.collect(o/tag)
if mode=='rollback' and v=='c90':
    assert (o/'rollback-post.log').exists() and 'flash 0' in (o/'rollback.log').read_text()
    o=o/'r71c8'
    o.mkdir(exist_ok=True)
    old.obs.o=o
    assert c.usb_up()
    old.obs.health(tag+'initial')
    def power():
        val=c.bench.send('PERF',5)
        return next(l for l in val.splitlines() if l.startswith('disp_pm:'))
    if 'sleeping=1' in power():
        assert 'OK PWR' in c.bench.send('PWR',2)
        time.sleep(4)
    screen('lock')
    c.home()
    time.sleep(5)
    old.obs.health(tag+'home')
    screen('home')
    before=power()
    if 'sleeping=0' in before:
        assert 'OK PWR' in c.bench.send('PWR',2)
        time.sleep(4)
    asleep=power()
    if 'sleeping=1' in asleep:
        assert 'OK PWR' in c.bench.send('PWR',2)
        time.sleep(5)
    after=power()
    assert 'sleeping=0' in after
    (o/'power.log').write_text('\n'.join((before,asleep,after)))
    print(before,asleep,after)
    old.obs.health(tag+'awake')
    screen('wake' if 'sleeping=1' in asleep else 'relock')
elif mode=='flags':flags()
elif mode=='pages':pages()
elif mode=='long':
    snap(tag);pages()
elif mode=='home':
    c.home()
    time.sleep(4);health(tag);screen('home');sample(tag)
elif mode=='wake':
    perf=lambda:c.bench.send('PERF',5)
    before=perf()
    if 'sleeping=1' not in before:
        assert 'OK PWR' in c.bench.send('PWR',2)
        time.sleep(4)
    asleep=perf()
    assert 'sleeping=1' in asleep
    assert 'OK PWR' in c.bench.send('PWR',2)
    time.sleep(5);after=perf()
    assert 'sleeping=0' in after
    (o/'power.log').write_text('\n'.join(l for z in (before,asleep,after) for l in z.splitlines() if l.startswith(('disp_pm:','swap:','panel:'))))
    health(tag);screen('wake');sample(tag)
else:raise ValueError()
