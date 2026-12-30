"""Build-local, SHA-pinned Sony inputs. Do not put TA images or blobs in patches."""
import os, hashlib
from pathlib import Path
files = {
 'cs40l25a_a2h.wmfw': '9766c75ca9ffc5a9290a464fc9c6e356ed0e6838da5a09a6addfa93ce08ccb07',
 'cs40l20.bin': 'b3234926236a45c8d5cf03e8ad741a67c947baf17c4e5115954a3ece8270ea09',
 'cs40l25a_a2h.bin': '30ec30d2bf3ded116a7d876b1efc587fd0a274b5567a9b940bdd5d0c295ba04a',
 'cs40l25a_cal.bin': '964f49447124b6ab73a083b5c469e144e6845685735b46f42546c6f7b820ed21'}
def prepare(out):
    mode = int(os.getenv('PDX_HAP_MODE','0'))
    if mode not in range(4): raise ValueError('PDX_HAP_MODE')
    flags = ['-DPDX_HAP_MODE='+str(mode)]
    if os.getenv('PDX_HAP_ID_ONLY','0')=='1':
        if mode!=1 or os.getenv('PDX_HAP_IOS_BRIDGE','0')!='0': raise ValueError('PDX_HAP_ID_ONLY needs mode 1, no bridge')
        flags.append('-DPDX_HAP_ID_ONLY=1')
    if os.getenv('PDX_HAP_FW_ONLY','0')=='1':
        if mode!=2 or os.getenv('PDX_HAP_IOS_BRIDGE','0')!='0': raise ValueError('PDX_HAP_FW_ONLY needs mode 2, no bridge')
        flags.append('-DPDX_HAP_FW_ONLY=1')
    if mode<2: return flags
    src = Path(os.environ['PDX_HAP_FW'])
    out.mkdir(parents=True, exist_ok=True)
    rows = []
    for name,symbol in zip(files,('image','waves','audio','cal')):
        data=(src/name).read_bytes()
        if hashlib.sha256(data).hexdigest()!=files[name]: raise ValueError(name)
        if symbol=='cal': continue # different algorithms, never load into A2H
        rows.append('static const uint8_t '+symbol+'[]={')
        rows.extend(','.join(str(x) for x in data[i:i+32])+',' for i in range(0,len(data),32))
        rows.append('};')
    # Only the two externally verified scalar LE32 units, never TA.img.
    for name,lo,hi in [('f0',0x27c000,0x2cc000),('redc',0x49c20,0x63fba)]:
        value=0
        if mode==3 and os.getenv('PDX_HAP_UNITS'):
            path=Path(os.environ['PDX_HAP_UNITS'])/(name+'.le32')
            if path.stat().st_size!=4: raise ValueError(name)
            value=int.from_bytes(path.read_bytes(),'little')
            if not lo<=value<=hi: raise ValueError(name)
        rows.append('static volatile const uint32_t unit_'+name+'='+str(value)+';')
    (out/'Pinned.inc').write_text('\n'.join(rows)+'\n')
    return flags+['-I',str(out)]
