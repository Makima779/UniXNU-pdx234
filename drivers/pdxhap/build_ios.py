from pathlib import Path
import hashlib,sys

def build(root,out,kc,rec,c_rec,make,run):
    src=Path(__file__).parent/'ioa2'
    dst=out/'obj'
    log=out/'logs'
    result=[]
    # Refuse to use absolute IOAudio2 thunks on a different kernelcache.
    if hashlib.sha256(kc.read_bytes()).hexdigest() != 'c28f4fc9b83cde00087e81f890c82d566b9e98b5ac228dfecd83afdf34070445':
        raise RuntimeError('PDX234 IOAudio2 requires the audited D27 24A446 kernelcache')
    for file in ['NativeIOA2Core.c','NativeIOA2Audio.cpp','IOAudio2Bindings.S']:
        stem=Path(file).stem
        obj=dst/(stem+'.o')
        if file.endswith('.S'):
            assembly=src/file
        else:
            cpp=file.endswith('.cpp')
            r=rec if cpp else c_rec
            raw=dst/(stem+'.raw.s')
            args=['-fstack-usage','-mgeneral-regs-only','-Wno-unused-parameter','-Wno-shadow-header']
            cmd=make(r,src/file,raw if cpp else obj,[],{},args)
            if cpp:
                cmd[cmd.index('-c')]='-S'
            run(cmd,Path(r['directory']),log/(stem+'.log'))
            if not cpp:
                result.append(str(obj))
                continue
            assembly=dst/(stem+'.s')
            run([sys.executable,str(src/'patch_ioa2_asm.py'),'--in',str(raw),
                 '--out',str(assembly),'--vtable-va','0xfffffff007fbab08','--kernelcache',str(kc)],root,log/'ioa2-verify.log')
        run(['/opt/unixnu-linux/llvm/bin/clang-24','--target=arm64e-apple-ios27.0','-c',
             str(assembly),'-o',str(obj)],root,log/(stem+'-asm.log'))
        result.append(str(obj))
    return result
