#!/usr/bin/env python3
"""Comprehensive Offline 16K Stage 1+2 Gate Auditor for PDX234."""
import hashlib
import json
import pathlib
import re
import struct
import subprocess as sp
import sys
import zlib

WT = pathlib.Path(os.environ.get('PDX_REPO_ROOT', '.'))
KDIR = WT / 'kernel'
STAGE3 = KDIR / 'stage3'
KERN = STAGE3 / 'mach.development.bcm2837.stage3'
PRELINK_KERN = STAGE3 / 'kernel.macho'
XNU16 = pathlib.Path(os.environ.get('PDX_XNU_16K_BASE', 'xnu-16k-base'))
RUN_DIR = pathlib.Path(os.environ.get('PDX_RUN_DIR', 'out/run'))
LOGS = RUN_DIR / 'logs'
import shutil
LLVM_NM = shutil.which('llvm-nm') or '/opt/unixnu-linux/llvm/bin/llvm-nm'
LLVM_SIZE = shutil.which('llvm-size') or '/usr/bin/llvm-size'
LLVM_OBJDUMP = shutil.which('llvm-objdump') or '/usr/bin/llvm-objdump'

DISPLAY069_SHA = 'e0d9d74f7bbd60488ba79c4d86b50974c165e48281c438c7a22b9b4485564ac1'
ADDON_PATH = pathlib.Path(os.environ.get('PDX_GPU_ADDON', 'inputs/kernel.macho.gpuaddon'))
BASE_TRUST_PATH = pathlib.Path(os.environ.get('PDX_BASE_TRUST', 'inputs/owner-trust.bundle'))
CAM_PATH = pathlib.Path(os.environ.get('PDX_CAM_DYLIB', 'inputs/UniXNUCam.dylib'))
CAL_BIN = pathlib.Path(os.environ.get('PDX_HAP_CAL_BIN', 'inputs/cs40l25a_cal.bin'))

def sha256_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()

def sha256_file(p: pathlib.Path) -> str:
    return sha256_bytes(p.read_bytes())

def cdhash_bytes(b: bytes) -> bytes:
    assert b[:4] == b'\xcf\xfa\xed\xfe'
    nc = struct.unpack_from('<I', b, 16)[0]
    o = 32
    for _ in range(nc):
        c, n = struct.unpack_from('<2I', b, o)
        if c == 0x1d:
            off, sz = struct.unpack_from('<2I', b, o + 8)
            sb = b[off:off + sz]
            _, _, cnt = struct.unpack_from('>3I', sb)
            best = None
            for i in range(cnt):
                slot, x = struct.unpack_from('>2I', sb, 12 + 8 * i)
                if slot == 0 and struct.unpack_from('>I', sb, x)[0] == 0xfade0c02:
                    L = struct.unpack_from('>I', sb, x + 4)[0]
                    ht = sb[x + 37]
                    best = (ht, sb[x:x + L])
            assert best is not None
            return (hashlib.sha256 if best[0] == 2 else hashlib.sha1)(best[1]).digest()[:20]
        o += n
    raise RuntimeError('no LC_CODE_SIGNATURE')

def parse_trust_hashes(b: bytes) -> set:
    n = struct.unpack_from('<I', b, 0)[0]
    offs = list(struct.unpack_from(f'<{n}I', b, 4)) + [len(b)]
    out = set()
    for i in range(n):
        m = b[offs[i]:offs[i + 1]]
        cnt = struct.unpack_from('<I', m, 20)[0]
        for k in range(cnt):
            out.add(m[24 + 24 * k:44 + 24 * k])
    return out

def main():
    if len(sys.argv) < 3:
        raise SystemExit('Usage: gate-16k.py <candA|candB> <expected_persist:0|2> [boot_img_path]')
    tag = sys.argv[1]
    exp_persist = int(sys.argv[2])
    img_path = pathlib.Path(sys.argv[3]) if len(sys.argv) > 3 else None

    bad = []
    report = {'tag': tag, 'expected_persist': exp_persist}

    # 1. Prelink strictness
    pinfo = json.loads((STAGE3 / 'prelink/kernel.json').read_text())
    missing = pinfo.get('missing', {})
    stubbed = pinfo.get('stubbed', {})
    report['strict_unresolved'] = len(missing)
    report['strict_stubs'] = len(stubbed)
    if missing or stubbed:
        bad.append(f'prelink missing={len(missing)} stubbed={len(stubbed)}')
    seg_layout = pinfo.get('statistics', {}).get('segment_layout', {})
    report['prelink_segment_layout'] = seg_layout
    # Check __TEXT_EXEC headroom below 24A446 __DATA VA (0xfffffff00ac74000) and 0xb0c000 budget
    sec = {}
    for l in sp.check_output([LLVM_SIZE, '-m', str(KERN)], text=True).splitlines():
        if l.startswith('Segment '):
            seg = l.split()[1][:-1]
            sec[seg] = int(l.split()[-1])
        elif l.strip().startswith('Section '):
            sec[seg + ',' + l.split()[1][:-1]] = int(l.split()[-1])
    report['segments'] = {
        '__TEXT_EXEC': hex(sec['__TEXT_EXEC']),
        '__TEXT_EXEC_bytes': sec['__TEXT_EXEC'],
        '__TEXT_EXEC_room_vs_0xb0c000_KiB': round((0xb0c000 - sec['__TEXT_EXEC']) / 1024.0, 2),
        '__text': hex(sec.get('__TEXT_EXEC,__text', 0)),
        '__hib_text': sec.get('__HIB,__text', 0),
        '__DATA_CONST': hex(sec.get('__DATA_CONST', 0)),
        '__DATA': hex(sec.get('__DATA', 0)),
        '__DATA_bytes': sec.get('__DATA', 0),
    }
    if sec['__TEXT_EXEC'] > 0xb0c000:
        bad.append(f"__TEXT_EXEC {hex(sec['__TEXT_EXEC'])} > 0xb0c000")
    if '__TEXT_EXEC' in seg_layout:
        te_va = int(seg_layout['__TEXT_EXEC']['new'], 16)
        te_sz = int(seg_layout['__TEXT_EXEC']['size'], 16)
        te_end = te_va + te_sz
        kld_sz = int(seg_layout.get('__KLD', {}).get('size', '0x0'), 16)
        kc_data_va = 0xfffffff00ac74000
        report['prelink_text_exec_va'] = hex(te_va)
        report['prelink_text_exec_end'] = hex(te_end)
        report['prelink_kld_end'] = hex(te_end + kld_sz)
        report['kc_data_va'] = hex(kc_data_va)
        report['headroom_below_kc_data_KiB'] = round((kc_data_va - (te_end + kld_sz)) / 1024.0, 2)
        if te_end + kld_sz > kc_data_va:
            bad.append(f'__TEXT_EXEC+__KLD end {hex(te_end + kld_sz)} > KC __DATA VA {hex(kc_data_va)}')

    # 2. Undefined symbols
    und = sp.check_output([LLVM_NM, '-u', str(KERN)], text=True).strip()
    report['undefined_symbols'] = len(und.split()) if und else 0
    if und:
        bad.append(f'undefined symbols: {und[:200]}')

    # 3. 16K Granule & Zero-4K-Contamination Audit
    nm_lines = sp.check_output([LLVM_NM, str(KERN)], text=True).splitlines()
    syms = {l.split()[-1] for l in nm_lines if l.strip()}

    ps_mode = (XNU16 / 'build/xnu/ios-obj/DEVELOPMENT_ARM64_BCM2837/.page-size-mode').read_text().strip()
    assym = (XNU16 / 'build/xnu/ios-obj/DEVELOPMENT_ARM64_BCM2837/osfmk/DEVELOPMENT/assym.s').read_text()
    pgshift_m = re.search(r'#define\s+PGSHIFT\s+(\d+)', assym)
    pgbytes_m = re.search(r'#define\s+PGBYTES\s+(\d+)', assym)

    # Disassemble common_start to verify TCR_EL1_BOOT (0x000800226519a511 -> low40 0x226519a511: TG0=2, TG1=1, T0SZ=17, T1SZ=25)
    start_dis = sp.check_output([LLVM_OBJDUMP, '-d', '--disassemble-symbols=common_start', str(KERN)], text=True)
    tcr_chunks_ok = (
        '#0xa511' in start_dis
        and '#0x6519, lsl #16' in start_dis
        and '#0x22, lsl #32' in start_dis
        and 'msr\tTCR_EL1, x1' in start_dis
    )
    # Also verify exact OSMetaClassBase::~OSMetaClassBase() vptr poison
    osmc_dis = sp.check_output([LLVM_OBJDUMP, '-d', '--disassemble-symbols=__ZN15OSMetaClassBaseD2Ev', str(KERN)], text=True)
    osmc_poison_ok = ('mov\tx8, #-0x1' in osmc_dis and 'str\tx8, [x0]' in osmc_dis)

    # Check link.filelist & link.command.json for zero 4K paths
    filelist = (STAGE3 / 'link.filelist').read_text().splitlines()
    link_cmd = (STAGE3 / 'link.command.json').read_text()
    bad_4k_objs = [p for p in filelist if '/unixnu-clean/' in p or 'pdx234_native27_probe' in p or 'dev-v2-clean-stage3' in p]
    bad_4k_cmd = [tok for tok in json.loads(link_cmd) if isinstance(tok, str) and ('/unixnu-clean/out/' in tok or 'pdx234_native27_probe' in tok)]

    # Check 16K granule check in NativeAdrenoQueryCpu4K disassembly (0x4000)
    qcpu_sym = next((s for s in syms if 'NativeAdrenoQueryCpu4K' in s), None)
    qcpu_dis = sp.check_output([LLVM_OBJDUMP, '-d', f'--disassemble-symbols={qcpu_sym}', str(KERN)], text=True) if qcpu_sym else ''
    qcpu_has_16k = ('#0x4000' in qcpu_dis or '#0x4, lsl #12' in qcpu_dis)

    granule_audit = {
        'page_size_mode_file': ps_mode,
        'assym_PGSHIFT': int(pgshift_m.group(1)) if pgshift_m else None,
        'assym_PGBYTES': int(pgbytes_m.group(1)) if pgbytes_m else None,
        'start_has_TCR_EL1_BOOT_0x226519a511': tcr_chunks_ok,
        'bcm2837_16k_kernel_pt_attr_present': '_bcm2837_16k_kernel_pt_attr' in syms,
        'pmap_pt_attr_16k_present': '_pmap_pt_attr_16k' in syms,
        'cs_native4k_prepare_absent': '_cs_native4k_prepare' not in syms,
        'pmap_pt_attr_4k_user_absent': '_pmap_pt_attr_4k_user' not in syms,
        'osmetaclass_vptr_poison_ok': osmc_poison_ok,
        'adreno_query_cpu_has_16k': qcpu_has_16k,
        'link_filelist_count': len(filelist),
        'zero_4k_objs_in_filelist': len(bad_4k_objs) == 0,
        'bad_4k_objs': bad_4k_objs[:10],
        'zero_4k_refs_in_link_cmd': len(bad_4k_cmd) == 0,
        'bad_4k_cmd': bad_4k_cmd[:10],
    }
    report['granule_16k_audit'] = granule_audit
    for k in ('start_has_TCR_EL1_BOOT_0x226519a511', 'bcm2837_16k_kernel_pt_attr_present',
              'pmap_pt_attr_16k_present', 'cs_native4k_prepare_absent', 'pmap_pt_attr_4k_user_absent',
              'osmetaclass_vptr_poison_ok', 'zero_4k_objs_in_filelist', 'zero_4k_refs_in_link_cmd'):
        if not granule_audit[k]:
            bad.append(f'16K audit failed: {k}')
    if granule_audit['assym_PGSHIFT'] != 14 or granule_audit['assym_PGBYTES'] != 16384:
        bad.append('assym PGSHIFT/PGBYTES != 14/16384')

    # Check cs-lazy=1 absent from staged BootWatchdogPolicy.c
    bwp = (STAGE3 / 'src/BootWatchdogPolicy.c').read_text() if (STAGE3 / 'src/BootWatchdogPolicy.c').exists() else ''
    report['boot_watchdog_has_cs_lazy'] = ('cs-lazy=1' in bwp)
    if report['boot_watchdog_has_cs_lazy']:
        bad.append('cs-lazy=1 still present in staged BootWatchdogPolicy.c')

    # 4. brk #0xbffe, FP/SIMD, and stack audit
    p = sp.Popen([LLVM_OBJDUMP, '-d', '--no-show-raw-insn', str(KERN)], stdout=sp.PIPE)
    fp_re = re.compile(rb'(?<![a-z0-9_])[vqdsbh][0-9]+\b|^f(?!lag)|^simd')
    sub_re = re.compile(rb'(?:sp, sp, #|\[sp, #-)(0x[\da-f]+|\d+)(?:\]!|$|, lsl #12)')
    name = ''
    F = {}
    for l in p.stdout:
        if l.endswith(b'>:\n'):
            name = l.split(b'<', 1)[1][:-3].decode(errors='replace')
            st = F.setdefault(name, [0, 0, 0, 0])
            continue
        if not name or b'\t' not in l:
            continue
        ins = l.split(b'\t', 1)[1].split(b' <')[0].strip()
        st[0] += 1
        if ins.startswith(b'brk') and b'0xbffe' in ins:
            st[2] += 1
        if fp_re.search(ins):
            st[3] += 1
        if b'sp,' in ins and ins.startswith((b'sub\tsp,', b'stp', b'str')):
            m = sub_re.search(ins)
            if m:
                st[1] += int(m[1], 0) * (4096 if b'lsl #12' in ins else 1)
    assert p.wait() == 0

    max_stack_val, max_stack_fn = max((v[1], k) for k, v in F.items())
    su_entries = [
        (int(v[1]), v[0].split(':')[-1], q.name)
        for q in STAGE3.rglob('*.su')
        for v in [x.split('\t') for x in q.read_text(errors='replace').splitlines()]
        if len(v) == 3 and v[1].isdigit()
    ]
    su_max = max(su_entries) if su_entries else (0, '', '')
    dyn_su = sorted({
        (q.name, v[0].split(':')[-1])
        for q in STAGE3.rglob('*.su')
        for v in [x.split('\t') for x in q.read_text(errors='replace').splitlines()]
        if len(v) == 3 and 'dynamic' in v[2] and 'bounded' not in v[2]
    })

    # Check Adreno / pdx functions for any brk #0xbffe or FP/SIMD
    adreno_brk = [(k, v[2]) for k, v in F.items() if 'Adreno' in k and v[2] > 0]
    adreno_fp = [(k, v[3]) for k, v in F.items() if 'Adreno' in k and v[3] > 0]
    report['code_audit'] = {
        'total_functions': len(F),
        'total_brk_0xbffe': sum(v[2] for v in F.values()),
        'total_fp_simd_insns': sum(v[3] for v in F.values()),
        'adreno_brk_0xbffe': adreno_brk,
        'adreno_fp_simd': adreno_fp,
        'max_disasm_stack': [max_stack_val, max_stack_fn],
        'top5_disasm_stack': sorted([(v[1], k) for k, v in F.items()], reverse=True)[:5],
        'max_su_stack': list(su_max),
        'dynamic_su_count': len(dyn_su),
        'dynamic_su': dyn_su,
    }
    if max(max_stack_val, su_max[0]) >= 3072:
        bad.append(f'stack >= 3072: disasm={max_stack_val} ({max_stack_fn}), su={su_max}')
    if adreno_brk:
        bad.append(f'Adreno brk #0xbffe: {adreno_brk}')
    if adreno_fp:
        bad.append(f'Adreno FP/SIMD: {adreno_fp}')

    # 5. commcenter4 symbols
    cc4 = {k: (k in syms) for k in ('_pdx_cc_amfi130b', '_pdx_cc_env130b', '_pdx_cc_pid71', '_pdx_cc_start61')}
    report['commcenter4'] = cc4
    if not all(cc4.values()):
        bad.append(f'missing commcenter4: {cc4}')

    # 6. 190-slot PAC IOBlockStorageDevice vtable check (count chained PAC slots via Mach-O fixups in prelink/kc_image)
    sys.path.insert(0, str(STAGE3 / 'XnuPrelink'))
    from kc_image import Image as KcImage
    nat_img = KcImage(KERN.read_bytes())
    nat_fixups = nat_img.fixups()
    blk_vtables = {}
    vtable_slots = {}
    nm_map = {}
    for l in sp.check_output([LLVM_NM, '-n', str(KERN)], text=True).splitlines():
        parts = l.split()
        if len(parts) >= 3 and re.fullmatch(r'[0-9a-fA-F]+', parts[0]):
            nm_map[parts[2]] = int(parts[0], 16)
    for vt in ('__ZTV20IOBlockStorageDevice', '__ZTV14NativeUfsBlock', '__ZTV14NativeRamBlock'):
        blk_vtables[vt] = (vt in nm_map)
        if vt in nm_map:
            base = nm_map[vt]
            slots = 0
            for off in range(16, 4096, 8):
                fx = nat_fixups.get(base + off)
                if not fx or fx[1:3] != (1, 0):
                    break
                slots += 1
            vtable_slots[vt] = {'addr': hex(base), 'pac_slots': slots}
    report['block_storage_vtables'] = {'present': blk_vtables, 'measured': vtable_slots}
    for vt in ('__ZTV20IOBlockStorageDevice', '__ZTV14NativeUfsBlock', '__ZTV14NativeRamBlock'):
        if vt not in vtable_slots or vtable_slots[vt]['pac_slots'] != 190:
            bad.append(f'{vt} pac_slots != 190: {vtable_slots.get(vt)}')

    # 7. Haptics Mode 3 gate
    hap_ok = True
    hap_details = {}
    hap_details['publish_actuator_present'] = any('publish_actuator' in s for s in syms)
    hap_o = STAGE3 / 'obj/pdx_hap.o'
    if hap_o.exists():
        hap_dis = sp.check_output([LLVM_OBJDUMP, '-d', '--no-show-raw-insn', str(hap_o)], text=True)
        hap_details['has_0x3321'] = bool(re.search(r'#0x3321\b', hap_dis))
        hap_details['has_0x3300'] = bool(re.search(r'#0x3300\b', hap_dis))
    pinned_p = STAGE3 / 'headers/pdxhap/Pinned.inc'
    if pinned_p.exists():
        pt = pinned_p.read_text()
        f0 = int(re.search(r'unit_f0=(\d+)', pt).group(1))
        redc = int(re.search(r'unit_redc=(\d+)', pt).group(1))
        hap_details['unit_f0'] = hex(f0)
        hap_details['unit_redc'] = hex(redc)
        hap_details['units_ok'] = (0x27c000 <= f0 <= 0x2cc000 and 0x49c20 <= redc <= 0x63fba and (f0, redc) == (0x2a66d1, 0x53f45))
    kern_bytes = KERN.read_bytes()
    hap_details['cal_bin_absent'] = (CAL_BIN.read_bytes() not in kern_bytes) if CAL_BIN.exists() else True
    report['hapgate'] = hap_details
    for k in ('publish_actuator_present', 'has_0x3321', 'has_0x3300', 'units_ok', 'cal_bin_absent'):
        if not hap_details.get(k):
            bad.append(f'hapgate failed: {k}')

    # 8. OLED 8/8 & Display069.c exact SHA-256
    ref_oled = pathlib.Path(os.environ.get('PDX_REF_OLED', 'board/oled'))
    ref_files = sorted(p.name for p in ref_oled.iterdir() if p.is_file())
    oled_ok = (len(ref_files) == 8)
    for sub in ('source/drivers/SonyOledBacklight/platform069', 'source/package/selected071/oled'):
        for fn in ref_files:
            if (KDIR / sub / fn).read_bytes() != (ref_oled / fn).read_bytes():
                oled_ok = False
                bad.append(f'OLED mismatch: {sub}/{fn}')
    disp_sha = sha256_file(KDIR / 'source/package/selected071/oled/Display069.c')
    report['oled'] = {'count': len(ref_files), 'all_8_identical': oled_ok, 'Display069_sha256': disp_sha}
    if disp_sha != DISPLAY069_SHA:
        bad.append(f'Display069 sha mismatch: {disp_sha}')

    # 9. Trust & Userland dylib check (against freshly built stage3/owner-trust.bundle + 19d7e70 addon)
    trust_bytes = (STAGE3 / 'owner-trust.bundle').read_bytes()
    trusted_set = parse_trust_hashes(trust_bytes)
    prelink_bytes = PRELINK_KERN.read_bytes()
    addon_bytes = ADDON_PATH.read_bytes()

    # Check key userland Mach-Os in stage3 + cam + addon
    want_stage3 = {
        'UniXNULayout.dylib': (STAGE3 / 'UniXNULayout.dylib', 'c2f9ce36a9c2a54d9de82b6af0733f2514be3232664c160626d90b42b828b725'),
        'UniXNUBB.dylib': (STAGE3 / 'UniXNUBB.dylib', ''),
        'UniXNUFP.dylib': (STAGE3 / 'UniXNUFP.dylib', ''),
        'UniXNUBacklight.dylib': (STAGE3 / 'UniXNUBacklight.dylib', ''),
        'libBKDM1.dylib': (STAGE3 / 'libBKDM1.dylib', ''),
        'UniXNUCam.dylib': (CAM_PATH, ''),
        'pdx-hotd': (KDIR / 'pdxvpu/bin/pdx-hotd', ''),
    }
    trust_report = {'stage3_trust_bundle_sha256': sha256_bytes(trust_bytes), 'stage3_trust_total_hashes': len(trusted_set), 'items': {}}
    for label, (fpath, want_sha) in want_stage3.items():
        b = fpath.read_bytes()
        h = sha256_bytes(b)
        cd = cdhash_bytes(b)
        in_trust = (cd in trusted_set)
        in_kern = (b in prelink_bytes or zlib.compress(b, 9) in prelink_bytes)
        trust_report['items'][label] = {
            'sha256': h,
            'cdhash': cd.hex(),
            'trusted': in_trust,
            'embedded_in_kernel': in_kern,
        }
        if want_sha and h != want_sha:
            bad.append(f'{label} sha mismatch: {h}')
        if not in_trust:
            bad.append(f'{label} cdhash {cd.hex()} NOT in trust bundle')

    # Verify NativeAdrenoMetal & ShengAudio inside 19d7e70 addon
    cnt, flags, tsz = struct.unpack_from('<IIQ', addon_bytes, 8)
    off = 24
    addon_check = {}
    for _ in range(cnt):
        plen, mode, rsz, csz = struct.unpack_from('<IIQQ', addon_bytes, off)
        off += 24
        rel = addon_bytes[off:off + plen].decode('utf-8', 'replace').rstrip('\x00')
        off = (off + plen + 7) & ~7
        raw = zlib.decompress(addon_bytes[off:off + csz])
        off = (off + csz + 7) & ~7
        if raw[:4] == b'\xcf\xfa\xed\xfe':
            cd = cdhash_bytes(raw)
            h = sha256_bytes(raw)
            ok = (cd in trusted_set)
            if not ok:
                bad.append(f'addon Mach-O untrusted: {rel} ({cd.hex()})')
            if 'NativeAdrenoMetal' in rel or 'ShengAudio' in rel:
                addon_check[rel] = {'sha256': h, 'cdhash': cd.hex(), 'trusted': ok}
    trust_report['addon_entries'] = cnt
    trust_report['addon_key_binaries'] = addon_check
    if not any(v['cdhash'].startswith('56e943f6') for k, v in addon_check.items() if 'NativeAdrenoMetal' in k):
        bad.append('NativeAdrenoMetal CDHash 56e943f6 not found in addon')
    if not any(v['cdhash'].startswith('e965cb16') for k, v in addon_check.items() if 'ShengAudio' in k):
        bad.append('ShengAudio CDHash e965cb16 not found in addon')
    report['trust'] = trust_report

    # 10. PDX_PERSIST mode verification
    # When PDX_PERSIST=0, _pdx_persist_report returns 0 (stub) and persist=2 F3Store is absent
    has_f3store = any('F3Store' in s or 'pdx_f3_hw' in s for s in syms)
    persist_rep_dis = sp.check_output([LLVM_OBJDUMP, '-d', '--disassemble-symbols=_pdx_persist_report', str(KERN)], text=True)
    is_stub_persist = ('mov\tw0, #0x0' in persist_rep_dis and len([l for l in persist_rep_dis.splitlines() if '\t' in l]) <= 4)
    report['persist_audit'] = {
        'expected_persist': exp_persist,
        'pdx_persist_report_is_stub': is_stub_persist,
        'has_f3store_syms': has_f3store,
    }
    if exp_persist == 0 and not is_stub_persist:
        bad.append('Candidate A expected PDX_PERSIST=0 stub, but _pdx_persist_report is not stub')
    if exp_persist == 2 and is_stub_persist:
        bad.append('Candidate B expected PDX_PERSIST=2 active, but _pdx_persist_report is stub')

    report['linked_kernel_sha256'] = sha256_file(KERN)
    report['prelinked_kernel_sha256'] = sha256_file(PRELINK_KERN)
    if img_path and img_path.exists():
        isz = img_path.stat().st_size
        report['boot_img'] = {
            'path': str(img_path),
            'bytes': isz,
            'kib': isz // 1024,
            'under_128MiB': isz < 128 * 1024 * 1024,
            'sha256': sha256_file(img_path),
        }
        if isz >= 128 * 1024 * 1024:
            bad.append(f'boot img >= 128 MiB: {isz}')

    report['bad'] = bad
    report['PASS'] = (len(bad) == 0)
    out_json = LOGS / f'gate-16k-{tag}.json'
    out_json.write_text(json.dumps(report, indent=2) + '\n')
    print(f'=== GATE-16K [{tag}] PASS={report["PASS"]} bad={len(bad)} ===')
    if bad:
        for b in bad:
            print('  BAD:', b)
    print(f'  __TEXT_EXEC={report["segments"]["__TEXT_EXEC"]} (room vs 0xb0c000: {report["segments"]["__TEXT_EXEC_room_vs_0xb0c000_KiB"]} KiB, below KC __DATA: {report.get("headroom_below_kc_data_KiB")} KiB)')
    print(f'  strict={report["strict_unresolved"]}/{report["strict_stubs"]} undef={report["undefined_symbols"]} max_stack={max_stack_val}({max_stack_fn}) su_max={su_max}')
    print(f'  16K: PGSHIFT={granule_audit["assym_PGSHIFT"]} TCR_BOOT={granule_audit["start_has_TCR_EL1_BOOT_0x226519a511"]} 16k_pt={granule_audit["bcm2837_16k_kernel_pt_attr_present"]} no_4k_cs={granule_audit["cs_native4k_prepare_absent"]} zero_4k_objs={granule_audit["zero_4k_objs_in_filelist"]}')
    print(f'  saved: {out_json}')
    sys.exit(0 if report['PASS'] else 1)

if __name__ == '__main__':
    main()
