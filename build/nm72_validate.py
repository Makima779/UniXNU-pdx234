from pathlib import Path
import sys,re
_,mode,v=sys.argv
assert re.fullmatch(r'c[0-9]{2,3}',v) and int(v[1:])>=88 and mode in ['flash','observe','test','extra']
r=Path('runs/nm-r72')
sys.argv=['validation',v]
if mode=='flash':
 src=(r/'c87/flash.py').read_text(encoding='utf-8-sig').replace("'c87'",repr(v))
 if v=='c93' or int(v[1:])>=95:
  # Preserve the original flash and 181s dwell. One host-side authorization
  # marker, never replayed. Only the kernel can construct this request.
  once=r/v/"session-grant-used"
  assert not once.exists()
  def once93():
   start=time.monotonic()
   time.sleep(61)
   try:
    if not c.wait(c.usb_up,6):
     print('once93 USB unavailable, no action',flush=True)
     return
    z=c.bench.send('MODEM bb c76 9300',3)
    life=c.bench.send('MODEM bb c76 9200',3)
    mode=c.bench.send('MODEM bb c76',3)
    (o/'before93.log').write_text(z+life+'\n'.join(mode.splitlines()[:9]))
    required=['firstGW=1','secondGW=1','type=2','state=1','usim=1','eligible=1','apps=1']
    if not (all(k in z.splitlines()[0].split() for k in required) and
            'currentGW=1' in z.split() and 'stage=0' in z.split() and
            'resetReq=0' in z.split() and 'halt=0' in life.split() and
            'mode=0' in mode.split() and 'auto=0' in mode.split() and
            'proof79 state=0' in c.bench.send('MODEM proof79',2)):
     print('once93 ineligible, no action',flush=True)
     return
    once.touch(exist_ok=False)
    z=c.bench.send('MODEM bb empty93-once',3)
    print(z.strip() if z.startswith('once93 accepted=') else 'no confirmation',flush=True)
    time.sleep(9)
    for label,cmd in [('sim','MODEM bb c76 9300'),('life','MODEM bb c76 9200'),('bridge','MODEM bb c76'),('rf','MODEM bb c76 9000'),('proof','MODEM proof79')]:
     (o/('online-'+label+'.log')).write_text(c.bench.send(cmd,3))
   except Exception as exc:print('once93',type(exc).__name__,flush=True)
   finally:
    fatal=False
    if int(v[1:])>=97:
     for sec in (83,128,166):
      time.sleep(max(0,sec-(time.monotonic()-start)))
      try:
       for label,cmd in [('proof','MODEM proof79'),('sim','MODEM bb c76 9300'),('life','MODEM bb c76 9200'),('bridge','MODEM bb c76')]:
        z=c.bench.send(cmd,3)
        if not z or z.startswith('ERR'):break
        (o/('at%d-%s.log'%(sec,label))).write_text(z)
        if label=='proof' and z.startswith('proof79 state=2'):
         fatal=True
         break
       if fatal:break
       if sec>=128:
        import shot
        w,h,st,data=shot.grab(step=1)
        if st==1 and w<h and len(data)==4*w*h:
         rows=shot.to_rgb_rows(w,h,data)[:w//8]
         if any(max(row)>40 for row in rows):shot.write_png(o/('at%d-status.png'%sec),w,w//8,rows)
         del rows
        del data
      except Exception as exc:print('bounded snapshot',type(exc).__name__,flush=True)
    if not fatal:time.sleep(max(0,181-(time.monotonic()-start)))
  source=(r/'c69'/'flash.py').read_text(encoding='utf-8-sig')
  assert source.count('time.sleep(181)')==1
  src=src.replace("exec(compile(script.replace", "script=script.replace('time.sleep(181)','once93()')\nexec(compile(script.replace")
  assert "once93()" in src
 exec(compile(src,'flash','exec'))
 sys.exit()
src=(r/'c87/observe.py').read_text(encoding='utf-8-sig')
src=src.replace("assert v=='c87'","assert v=="+repr(v)).replace('c87 hard',v+' hard').replace('c87 left',v+' left')
src=src.replace("rows[-1][1]==19 and rows[-1][2]>5","sum(b[0]>a[0] for a,b in zip(rows,rows[1:]))>=2 and all(b[0]>=a[0] for a,b in zip(rows,rows[1:])) and max(rows[-1][3:])<97")
src=src.replace("flags['sbTree87']=bool(re.search(r'\\bsbTree87=[1-9]',diag))","flags['identity']='udidVer88=2' in diag.split() and 'sbTree87' not in diag")
src=src.replace('def bt86(tag):',"def bt86(tag,proc='SpringBoard'):")
src=src.replace("send('BT SpringBoard',8)","send('BT '+proc,8).replace(proc,'SpringBoard')")
src=src.replace("tag+'-sb-symbols.log'","tag+'-'+proc+'-symbols.log'").replace("return len([l for l in out","return (proc!='SpringBoard' or 'CFRunLoop' in out) and len([l for l in out")
src=src.replace("flags={'perf':perfok(rows)}","""print('raw perf flips,dp_set,poster,d0,d1',rows,flush=True)
 flags={'perf':perfok(rows),'TE':all('te=119/119' in read(t+'-perf') for t in tags)}
 try: once87('owner')
 except Exception as e: print('owner',type(e).__name__)
 try: flags['lockdownd']=bt86('final','lockdownd')
 except Exception as e: print('lockdownd',type(e).__name__);flags['lockdownd']=False""")
src=src.replace("time.sleep(max(0,70-","time.sleep(max(0,128-").replace("   health('last')","   time.sleep(12)\n   health('last')")
src=src.replace("  if isinstance(exc,SystemExit) or str(exc) in ('fatal snapshot','modem health'):rollback()","  if isinstance(exc,SystemExit) or str(exc)=='fatal snapshot':rollback()")
assert "==19 and" not in src and "udidVer88=2" in src
if int(v[1:])>=89:
 src=src.replace("  snap('initial')","  snap('initial')\n  screen86()\n  for f in ('lock-redacted.png','status.png','shot.log'):(o/f).rename(o/('early-'+f))")
 src=src.replace(" flags['screen']=screen86()", """ if 'sleeping=1' in old.obs.bench.send('PERF',5):
  assert 'OK PWR' in old.obs.bench.send('PWR',2)
  time.sleep(6)
  health('awake')
 flags['screen']=screen86() and 'sleeping=0' in old.obs.bench.send('PERF',5)""")
 src=src.replace("  import probe85 as probe81","""  import probe85 as probe81
  probe81.marks.update({0x1ef9929:'NO_SIM_ONLINE',0x1ef632b:'PROVISION_CHANGE',0x1ee95a0:'SERVICE_CHANGE',0x1f0bffe:'AIRPLANE_CHANGE',0x1eefe89:'AIRPLANE_SKIP',0x1ef00b9:'AIRPLANE_RADIO',0x1f3e298:'AIRPLANE_BRANCH',0x1eee4aa:'GW_NOT_READY',0x1eeaf73:'ID_NOT_READY',0x1ef55a0:'SMS_WAIT_ACT',0x1f3df3c:'TICKET_RECHECK'})
  probe81.extra.update({0x248819abb:'UIM_CARD_RESP',0x248819ae1:'UIM_OFFLINE',0x248819b0b:'UIM_ERROR',0x248816d25:'ACT_NOT_READY',0x248821e6f:'DMS_ID_ERROR',0x2488103f3:'BSP_SEGMENT_ERR',0x24881eb0c:'BSP_TRANSFER'})""")
 src=src.replace("RESET|Resetting|FS_FAIL|HardReset","RESET|Resetting|FS_FAIL|HardReset|HARD_OTHER|FS_START_FAIL|FS_CREATE_FAIL|CRASH")
if int(v[1:])>=90:
 # c90 postmortem: save scalar-only pages within the existing incident read,
 # without touching rollback conditions or starting any extra modem transaction.
 src=src.replace("('bridge','MODEM bb c76'),('smem'", "('bridge','MODEM bb c76'),('rf','MODEM bb c76 9000'),('ef','MODEM bb c76 9100'),('smem'")
 src=src.replace('z=old.obs.bench.send(cmd,3)',"z=old.obs.bench.send(cmd,0.5 if name in ('rf','ef') else 3)")
 assert 'MODEM bb c76 9000' in src and 'MODEM bb c76 9100' in src
if int(v[1:])>=91:
 # New instruction: never invoke automatic rollback after c90.
 src=src[:src.index('def rollback():')]+"def park91():\n c.to_fastboot()\n"+src[src.index('def sample(tag):'):]
 src=src.replace('rollback()', 'park91()')
 assert 'rollback(' not in src
compile(src,'obs','exec')
if mode=='observe':exec(compile(src,'obs','exec'))
else:
 exec(src.split("if __name__")[0])
 if mode=='test':
  rows=[perf86((r/'c87/live'/(t+'-perf.log')).read_text()) for t in ('initial','mid','after','final','last')]
  print(rows,perfok(rows));assert perfok(rows) and not perfok(rows[:1]*5)
  assert not perfok([(*x[:3],99,100) for x in rows])
 else:
  snap('long')
  print(bt86('long'),bt86('long','lockdownd'))
  once87('long-once')
