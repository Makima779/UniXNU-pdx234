"""C49 integration. Only the BT translation units get these flags."""
from pathlib import Path
import os

def options():
    mode = os.getenv("PDX_BT_MODE", "0")
    if mode not in ("0","1","2","3"):
        raise ValueError("PDX_BT_MODE must be 0..3")
    return int(mode)

def hook(text, root):
    mode = options()
    marker = '\tnative_cryptex_os_view(p, scratch);'
    if text.count(marker) != 1:
        raise ValueError("C49 mount anchor")
    runtime = root / 'runtime.inc'
    if mode == 3 and not runtime.exists():
        raise ValueError("Mode 3 requires patch 02")
    if not mode:
        return text
    extra = runtime.read_text() if mode == 3 else ''
    return text.replace(marker, extra + '\t{ extern void pdx_bt_start(void); pdx_bt_start(); }\n' + marker)

def objects(root, output, cpp, bsd, command, run, extra=()):
    dest = output / "pdxbt"
    dest.mkdir(parents=True, exist_ok=True)
    mode = options()
    files = [root / "PdxBt.cpp", root / "Firmware.c"]
    c49 = os.getenv('PDX_BT_C49_FILES', '0')
    if c49 not in ('0', '1'):
        raise ValueError('invalid firmware set')
    if (root/"diag.c").exists():
        files.append(root/"diag.c")
    if mode == 3:
        files.append(root/"qbt_transport.c")
    result = []
    for f in files:
        rec = cpp if f.suffix == '.cpp' else bsd
        obj = dest / (f.stem + ".o")
        flags = ["-DPDX_BT_C49_FILES="+c49, "-DPDX_BT_MODE="+str(mode), "-DPDX_DEV_DIAG="+os.getenv("PDX_DEV_DIAG","1"), "-mgeneral-regs-only", "-fstack-usage",
                 "-Wno-shadow-header", "-fno-vectorize", "-fno-slp-vectorize", *extra]
        includes = ["-I"+str(root/"include"), "-I"+str(root.parent/"source/package/selected071/radio")]
        cmd = command(rec, f, obj, includes, {}, flags)
        run(cmd, Path(rec['directory']), obj.with_suffix('.log'))
        result.append(str(obj))
    return result
