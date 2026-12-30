"""Negative control: the same test bench must turn red when a bug is planted in a copy of the service or its helper."""
import shutil, subprocess as sp, sys, threading
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from lab import Lab, TOP, BASE
P=BASE/'planted'; shutil.rmtree(P,ignore_errors=True); shutil.copytree(TOP/'device',P)
f=P/'pdx-hotd.c'; f.write_text(f.read_text().replace('nm-hotd28-gsc2-offline',BASE.name)) # the directory a test build accepts, as in build.sh
main,helper=(P/'pdx-hotd.c').read_text(),(P/'helper.h').read_text()
MARK='    if(op==PING && !s->n) { ping(s); return; }\n'; HELP='static int helper_main(int argc,char **argv) {\n'; assert main.count(MARK)==1 and helper.count(HELP)==1
SAN={'asan':['-O1','-g','-fsanitize=address,undefined,leak','-fno-sanitize-recover=undefined'],'tsan':['-O1','-g','-fsanitize=thread']}
CASES=[('overflow','asan','main','volatile char *z=malloc(8); z[8]=1; free((void *)z);','heap-buffer-overflow'),('leak','asan','main','void *volatile z=malloc(77); z=NULL; (void)z;','detected memory leaks'),
       ('undefined','asan','main','volatile int z=2147483647; z=z+1;','signed integer overflow'),('race','tsan','main','static int z; for(int i=0;i<2000;i++) { z++; __asm__ volatile("":::"memory"); }','data race'),
       ('helper','asan','helper','volatile char *z=malloc(8); z[9]=1; free((void *)z);','heap-buffer-overflow')]
def build(c):
    n,k,where,bug,_=c; d=P/n; shutil.copytree(TOP/'device',d); (d/'pdx-hotd.c').write_text(main)
    f,t,m=(d/'pdx-hotd.c',main,MARK) if where=='main' else (d/'helper.h',helper,HELP); f.write_text(t.replace(m,m+'    { '+bug+' }\n' if where=='helper' else '    { '+bug+' }\n'+m))
    sp.run(['clang-21','-w',*SAN[k],str(d/'pdx-hotd.c'),'-DPDX_FIXTURE','-pthread','-lz','-lcrypto','-o',str(BASE/'bin'/('hotd-planted-'+n))],check=True)
ts=[threading.Thread(target=build,args=(c,)) for c in CASES]; [t.start() for t in ts]; [t.join() for t in ts]
for n,k,where,_,want in CASES:
    lab=Lab('planted-'+n).start(); h=lab.client()
    def use():
        for _ in range(5):
            try:h.ping(); where=='helper' and h.shot(4)
            except (OSError,EOFError,ValueError):pass
    ts=[threading.Thread(target=use) for _ in range(4)]; [t.start() for t in ts]; [t.join() for t in ts]
    try:lab.stop()
    except AssertionError as e:assert want in str(e) or 'signed integer' in want and 'runtime error' in str(e),(n,str(e)[:600])
    else:raise SystemExit('planted bug not reported: '+n)
    print('planted',n,'reported:',want)
print('NEGATIVE CONTROL PASS')
