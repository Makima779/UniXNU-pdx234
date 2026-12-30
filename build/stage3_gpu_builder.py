#!/usr/bin/env python3
"""D27 Stage 3 Adreno740 GPU/GMU/SMMU & IOAcceleratorES (AGXAccelerator) builder."""
import ast
import hashlib
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

D27_KC_SHA256 = 'c28f4fc9b83cde00087e81f890c82d566b9e98b5ac228dfecd83afdf34070445'

PDX234_FIRMWARE = {
    '_native_adreno_firmware_image': (
        'gmu_gen70200.bin',
        66844,
        '1a2a419c39046d3141fc5fed5aa7f971de2db40cc7a1d89693c3e26fad64dd98',
    ),
    '_native_adreno_sqe_firmware_image': (
        'a740_sqe.fw',
        76724,
        '96fee336424b139100fc60b5b45a907360e4b3936d7e1d00406b9bd80ca48473',
    ),
    '_native_adreno_zap_image': (
        'a740_zap.mbn',
        12088,
        '2e053c392b65de3ff2491f4f7e2820374c2df603679a423248074635ec8c6dec',
    ),
}


def _sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _decode_adrp_add(pc: int, a: int, b: int):
    if (a & 0x9f000000) != 0x90000000 or (b & 0xffc00000) != 0x91000000:
        return None
    rd = a & 0x1f
    if ((b >> 5) & 0x1f) != rd:
        return None
    imm21 = (((a >> 5) & 0x7ffff) << 2) | ((a >> 29) & 3)
    if imm21 & (1 << 20):
        imm21 -= (1 << 21)
    page = (pc & ~0xfff) + (imm21 << 12)
    imm12 = (b >> 10) & 0xfff
    if (b >> 22) & 1:
        imm12 <<= 12
    return rd, page + imm12


def prepare_pdx234_gpu_headers(
    *,
    mainline: Path,
    live_dtb: Path,
    out_gen_dir: Path,
) -> dict:
    """Derive ShengGmuSource.h, ShengGmuVotesSource.h, ShengGmuCommandDbSource.h, ShengGpuSmmuSource.h from live.dtb + .cache/adreno-source."""
    out_gen_dir.mkdir(parents=True, exist_ok=True)
    cache = mainline / '.cache/adreno-source'
    pins = json.loads((mainline / 'scripts/data/adreno-inputs.json').read_text())

    for s in ('derive-a740-pwrup.py', 'derive-a740-hwinit.py'):
        subprocess.run([sys.executable, '-B', str(mainline / 'scripts' / s), '--check'], check=True)

    for name, meta in pins['linux']['files'].items():
        fp = cache / name
        if not fp.is_file() or _sha(fp) != meta['sha256']:
            raise ValueError(f'Missing or mismatched pinned Linux source: {fp}')

    def prop(node: str, name: str, kind: str = 'x') -> list[str]:
        return subprocess.check_output(['fdtget', '-t', kind, str(live_dtb), node, name], text=True).strip().split()

    def cells(node: str, name: str) -> list[int]:
        return [int(v, 16) for v in prop(node, name)]

    def windows(node: str) -> dict:
        reg = cells(node, 'reg')
        names = prop(node, 'reg-names', 's')
        if len(reg) != 2 * len(names):
            raise ValueError(f'Unexpected reg layout at {node}')
        return dict(zip(names, [dict(base=reg[i], bytes=reg[i + 1]) for i in range(0, len(reg), 2)]))

    gpu = '/soc/qcom,kgsl-3d0@3d00000'
    gmu = '/soc/qcom,gmu@3d69000'
    smmu = '/soc/kgsl-smmu@3da0000'
    gw, mw, sw = windows(gpu), windows(gmu), windows(smmu)
    provider = cells(smmu, 'phandle')[0]
    if cells(smmu, '#iommu-cells') != [2]:
        raise ValueError('Unexpected SMMU #iommu-cells')

    def stream(node: str) -> int:
        binding = cells(node, 'iommus')
        if len(binding) != 3 or binding[0] != provider or binding[2] != 0:
            raise ValueError(f'Unexpected Sony GPU IOMMU binding: {node}')
        return binding[1]

    gpu_streams = [stream(f'/soc/qcom,kgsl-iommu@3da0000/{n}') for n in ('gfx3d_user', 'gfx3d_lpac')]
    gmu_stream = stream(gmu)
    if gpu_streams != [0, 1] or gmu_stream != 5 or sw['base'] != dict(base=0x3da0000, bytes=0x40000):
        raise ValueError('Sony GPU binding unsupported')
    assert cells('/reserved-memory/gpu_micro_code_region@9b09a000', 'reg') == [0, 0x9b09a000, 0, 0x2000]
    assert cells('/reserved-memory/aop_cmd_db_region@81c60000', 'reg') == [0, 0x81c60000, 0, 0x20000]
    assert gw['kgsl_3d0_reg_memory'] == dict(base=0x3d00000, bytes=0x40000)
    assert gw['rscc'] == dict(base=0x3d50000, bytes=0x10000)
    assert gw['cx_misc'] == dict(base=0x3d9e000, bytes=0x1000)
    assert mw['gmu'] == dict(base=0x3d68000, bytes=0x37000)
    assert mw['gmu_pdc'] == dict(base=0xb280000, bytes=0x10000)

    core = dict(base=mw['gmu']['base'] + 0x2000, bytes=mw['gmu']['bytes'] - 0x2000)
    ddr = cells(gpu, 'qcom,bus-table-ddr')
    bins = []
    for name in subprocess.check_output(['fdtget', '-l', str(live_dtb), gpu + '/qcom,gpu-pwrlevel-bins'], text=True).split():
        path = gpu + '/qcom,gpu-pwrlevel-bins/' + name
        entries = []
        for child in subprocess.check_output(['fdtget', '-l', str(live_dtb), path], text=True).split():
            q = path + '/' + child
            hz = cells(q, 'qcom,gpu-freq')[0]
            level = cells(q, 'qcom,level')[0]
            bw = cells(q, 'qcom,bus-freq')[0]
            entries.append((hz, level, ddr[bw]))
        bins.append(set(entries))
    common = sorted(set.intersection(*bins))
    # The PDX234 bin table has 680 MHz / 16.5 GB/s in the faster bin only.
    # Keep the 719 MHz bin-0-only row out, and publish 680 MHz as the final
    # common software vote with the bandwidth required for ACV perfmode.
    high_vote = sorted(
        (hz, level, bw)
        for bucket in bins
        for hz, level, bw in bucket
        if hz == 680000000 and bw >= 16500000
    )
    if high_vote:
        common = sorted(set(common) | {high_vote[-1]})
    if not common:
        raise ValueError('No common Sony GPU OPPs')

    gmufreq = cells(gmu, 'qcom,gmu-freq-table')
    gpu_opps = '\n'.join(f'opp-{hz} {{opp-hz=/bits/ 64 <{hz}>; opp-level=<{level}>; opp-peak-kBps=<{bw}>;}};' for hz, level, bw in common)
    gmu_opps = '\n'.join(f'opp-{gmufreq[i]} {{opp-hz=/bits/ 64 <{gmufreq[i]}>; opp-level=<{gmufreq[i+1]}>;}};' for i in range(0, len(gmufreq), 2))
    dts = f'''/dts-v1/;
/ {{ #address-cells=<2>; #size-cells=<2>;
 reserved-memory {{ #address-cells=<2>; #size-cells=<2>; ranges;
  aop-cmd-db-region@81c60000 {{ compatible="qcom,cmd-db"; reg=<0 0x81c60000 0 0x20000>; no-map; }};
 }};
 soc {{ #address-cells=<2>; #size-cells=<2>; ranges;
  gpu@3d00000 {{ reg=<0 0x3d00000 0 0x40000 0 0x3d9e000 0 0x1000>;
   reg-names="kgsl_3d0_reg_memory","cx_mem"; operating-points-v2=<&gopp>;
   gopp: opp-table {{ compatible="operating-points-v2"; {gpu_opps} }};
  }};
  gmu@3d6a000 {{ reg=<0 {core['base']} 0 {core['bytes']} 0 0x3d50000 0 0x10000 0 0xb280000 0 0x10000>;
   reg-names="gmu","rscc","gmu_pdc"; operating-points-v2=<&mopp>;
   mopp: opp-table {{ compatible="operating-points-v2"; {gmu_opps} }};
  }};
 }};
}};
'''
    sony_dts = out_gen_dir / 'sony.dts'
    sheng_dtb = out_gen_dir / 'sheng.dtb'
    sony_dts.write_text(dts)
    subprocess.run(['dtc', '-I', 'dts', '-O', 'dtb', '-o', str(sheng_dtb), str(sony_dts)], check=True, capture_output=True)

    ranges = {
        'gmu': core,
        'rscc': gw['rscc'],
        'gmu_pdc': mw['gmu_pdc'],
        'kgsl_3d0_reg_memory': gw['kgsl_3d0_reg_memory'],
        'cx_mem': gw['cx_misc'],
    }
    ordered = ['gmu', 'rscc', 'gmu_pdc', 'kgsl_3d0_reg_memory', 'cx_mem']
    windows_list = [ranges[n] for n in ordered]

    ns = {'r': 'http://nouveau.freedesktop.org/'}
    trees = [ET.parse(cache / ('drivers/gpu/drm/msm/registers/adreno/' + s)).getroot() for s in ('a6xx.xml', 'a6xx_gmu.xml')]
    regs = {}

    def register(symbol, domain, name, variant=None):
        matches = []
        for tree in trees:
            for d in tree.findall('r:domain', ns):
                if d.attrib['name'] == domain:
                    matches += [n for n in d.findall('r:reg32', ns) if n.attrib.get('name') == name and (variant is None or n.attrib.get('variants') == variant)]
        if len(matches) != 1:
            raise ValueError(f'Ambiguous/missing source register {symbol}')
        regs[symbol] = int(matches[0].attrib['offset'], 0)

    for name in ('GMU_CM3_ITCM_START', 'GMU_CM3_DTCM_START', 'GMU_CM3_SYSRESET', 'GMU_CM3_BOOT_CONFIG',
                 'GMU_CM3_FW_INIT_RESULT', 'GMU_CM3_CFG', 'GMU_HFI_QTBL_ADDR', 'GMU_HFI_QTBL_INFO', 'GMU_HFI_CTRL_INIT',
                 'GMU_HFI_CTRL_STATUS', 'GMU_HOST2GMU_INTR_SET', 'GMU_SYS_BUS_CONFIG', 'GMU_ICACHE_CONFIG', 'GMU_DCACHE_CONFIG',
                 'GMU_AHB_FENCE_RANGE_0', 'GMU_GMU2HOST_INTR_INFO', 'GMU_AO_HOST_INTERRUPT_STATUS'):
        register('REG_' + name, 'A6XX', name)
    for name in ('GPU_GMU_CX_GMU_CX_FALNEXT_INTF', 'GPU_GMU_CX_GMU_CX_FAL_INTF'):
        register('REG_' + name, 'A6XX', name, 'A6XX')
    for i in (8, 9, 10):
        register('REG_GMU_GENERAL_' + str(i), 'A6XX', 'GMU_GENERAL_' + str(i), 'A7XX')
    for name in ('GPU_RSCC_RSC_STATUS0_DRV0', 'RSCC_PDC_SLAVE_ID_DRV0', 'RSCC_HIDDEN_TCS_CMD0_ADDR', 'RSCC_HIDDEN_TCS_CMD0_DATA',
                 'RSCC_OVERRIDE_START_ADDR', 'RSCC_PDC_SEQ_START_ADDR', 'RSCC_PDC_MATCH_VALUE_LO', 'RSCC_PDC_MATCH_VALUE_HI', 'RSCC_SEQ_BUSY_DRV0'):
        register('REG_' + name, 'A6XX', name)
    register('REG_RSCC_SEQ_MEM_0_DRV0_A740', 'A6XX', 'RSCC_SEQ_MEM_0_DRV0_A740', 'A7XX')
    register('REG_CX_MISC_TCM_RET_CNTL', 'A6XX_CX_MISC', 'CX_MISC_TCM_RET_CNTL', 'A7XX-')
    register('REG_GBIF_QSB_SIDE0', 'A6XX', 'GBIF_QSB_SIDE0')
    for name in ('SEQ_START_ADDR', 'ENABLE_PDC'):
        register('REG_PDC_GPU_' + name, 'A6XX_PDC', 'GPU_' + name)

    def field(domain, name, bit):
        for tree in trees:
            for d in tree.findall('r:domain', ns):
                if d.attrib['name'] != domain:
                    continue
                for reg in d.findall('r:reg32', ns):
                    if reg.attrib.get('name') == name:
                        for f in reg.findall('r:bitfield', ns):
                            if f.attrib.get('name') == bit:
                                return 1 << int(f.attrib['pos'])
        raise ValueError(f'Missing bit {bit}')

    fatal = sum(field('A6XX', 'GMU_AO_HOST_INTERRUPT_STATUS', b) for b in ('WDOG_BITE', 'FENCE_ERR', 'HOST_AHB_BUS_ERROR'))
    cm3 = field('A6XX', 'GMU_GMU2HOST_INTR_INFO', 'CM3_FAULT')
    gmu_src = (cache / 'drivers/gpu/drm/msm/adreno/a6xx_gmu.c').read_text()
    init = gmu_src[gmu_src.index('static void a6xx_gmu_rpmh_init('):gmu_src.index('/*\n * The lowest 16 bits')]

    def eval_expr(expression):
        expression = expression.strip()
        if '?' in expression:
            if not expression.startswith('adreno_is_a740_family(adreno_gpu)'):
                raise ValueError('Unrecognized conditional: ' + expression)
            expression = expression.split('?', 1)[1].split(':', 1)[0].strip()
        expression = re.sub(r'BIT\((\d+)\)', lambda m: str(1 << int(m[1])), expression)
        expression = expression.replace('seqmem0_drv0_reg', str(regs['REG_RSCC_SEQ_MEM_0_DRV0_A740']))
        for name, value in regs.items():
            original = name.replace('REG_', 'REG_A6XX_', 1)
            expression = re.sub(r'\b' + original + r'\b', str(value), expression)
        parsed = ast.parse(expression, mode='eval')
        if any(not isinstance(n, (ast.Expression, ast.Constant, ast.BinOp, ast.Add)) for n in ast.walk(parsed)):
            raise ValueError('Unsupported expr: ' + expression)
        return eval(compile(parsed, '<adreno-expr>', 'eval'), {'__builtins__': {}})

    setup = []
    prefix = init[init.index('/* Disable SDE clock gating */'):init.index('/* The second spin')]
    for reg, value in re.findall(r'gmu_write_rscc\(gmu,\s*([^,]+),\s*([\s\S]*?)\);', prefix):
        setup.append((1, 4 * eval_expr(reg), eval_expr(value)))
    sequence = init[init.index('gmu_write_rscc(gmu, seqmem0_drv0_reg,'):init.index('} else {', init.index('gmu_write_rscc(gmu, seqmem0_drv0_reg,'))]
    for reg, value in re.findall(r'gmu_write_rscc\(gmu,\s*([^,]+),\s*([^;]+)\);', sequence):
        setup.append((1, 4 * eval_expr(reg), eval_expr(value)))
    tail = init[init.index('setup_pdc:'):]
    for reg, value in re.findall(r'pdc_write\(pdcptr,\s*([^,]+),\s*([^;]+)\);', tail):
        setup.append((2, 4 * eval_expr(reg), eval_expr(value)))
    if len(setup) != 19:
        raise ValueError(f'Unexpected RSC/PDC sequence length: {len(setup)}')

    catalog_text = (cache / 'drivers/gpu/drm/msm/adreno/a6xx_catalog.c').read_text()
    cat_rec = re.search(r'\.chip_ids = ADRENO_CHIP_IDS\(0x43050a01\)([\s\S]*?)\.preempt_record_size', catalog_text)[1]
    gmu_chip = int(re.search(r'\.gmu_chipid = (0x[0-9a-f]+)', cat_rec)[1], 0)
    gmu_fw_pin = pins['firmware']['files']['qcom/gmu_gen70200.bin']

    gmu_hdr = (
        '/* Generated from pinned inputs + PDX234 live.dtb. */\n#include <stdint.h>\n#include <stddef.h>\n'
        + '\n'.join(f'#define {k} UINT32_C({hex(v)})' for k, v in regs.items()) + '\n'
        + f'#define SHENG_GMU_CHIP_ID UINT32_C(0x43050a01)\n'
        + f'#define SHENG_GMU_FW_CHIP_ID UINT32_C({hex(gmu_chip)})\n'
        + f'#define SHENG_GMU_CORE_GPU_DELTA {hex(windows_list[0]["base"] - windows_list[3]["base"])}u\n'
        + f'#define SHENG_GMU_FIRMWARE_BYTES {gmu_fw_pin["bytes"]}u\n'
        + f'#define SHENG_GMU_AO_FATAL_MASK {hex(fatal)}u\n'
        + f'#define SHENG_GMU_CM3_FATAL_MASK {hex(cm3)}u\n'
        + 'static const uint8_t sheng_gmu_firmware_sha256[32]={' + ','.join('0x' + gmu_fw_pin['sha256'][i:i+2] for i in range(0, 64, 2)) + '};\n'
        + 'static const uint64_t sheng_gmu_window_physical[5]={' + ','.join(hex(w['base']) for w in windows_list) + '};\n'
        + 'static const size_t sheng_gmu_window_bytes[5]={' + ','.join(hex(w['bytes']) for w in windows_list) + '};\n'
        + 'typedef struct {unsigned window;size_t byte_offset;uint32_t value;} ShengGmuSetupWrite;\n'
        + '#define SHENG_GMU_RSC_SETUP_COUNT 19u\nstatic const ShengGmuSetupWrite sheng_gmu_rsc_setup[19]={\n'
        + '\n'.join(f'{{{w},{hex(o)},{hex(v)}}},' for w, o, v in setup) + '\n};\n'
    )
    (out_gen_dir / 'ShengGmuSource.h').write_text(gmu_hdr)

    # Votes + CommandDb headers
    def d_prop(node, name, kind='x'):
        return subprocess.check_output(['fdtget', '-t', kind, str(sheng_dtb), node, name], text=True).split()

    def d_cells(node, name):
        return [int(v, 16) for v in d_prop(node, name)]

    def d_one(node, name):
        v = d_cells(node, name)
        assert len(v) == 1
        return v[0]

    records = {}
    for kind, node in (('gpu', '/soc/gpu@3d00000'), ('gmu', '/soc/gmu@3d6a000')):
        table = node + '/opp-table'
        children = subprocess.check_output(['fdtget', '-l', str(sheng_dtb), table], text=True).split()
        entries = []
        for child in children:
            path = table + '/' + child
            hz_c = d_cells(path, 'opp-hz')
            hz = (hz_c[0] << 32) | hz_c[1]
            level = d_one(path, 'opp-level')
            kbps = d_one(path, 'opp-peak-kBps') if kind == 'gpu' else 0
            entries.append(dict(hz=hz, level=level, kbps=kbps, acd_present=False, acd=0))
        entries.sort(key=lambda e: e['hz'])
        records[kind] = [dict(hz=0, level=0, kbps=0, acd_present=False, acd=0)] + entries

    bcm_entries = re.findall(r'\{\s*\.name = "([A-Z0-9]+)",([^{}]+)\}', cat_rec)
    assert [e[0] for e in bcm_entries] == ['SH0', 'MC0', 'ACV']
    policies = []
    for name, body in bcm_entries:
        if name != 'ACV':
            m = re.fullmatch(r'\s*\.buswidth = (\d+)\s*', body)
            policies.append(dict(buswidth=int(m[1]), fixed=0, perfmode=0, perfmode_kbps=0))
        else:
            m = re.fullmatch(r'\s*\.fixed = true,\s*\.perfmode = BIT\((\d+)\),\s*\.perfmode_bw = (\d+),\s*', body)
            policies.append(dict(buswidth=0, fixed=1, perfmode=1 << int(m[1]), perfmode_kbps=int(m[2])))
    bandwidths = sorted({e['kbps'] for e in records['gpu']})

    votes_hdr = (
        '/* Generated from pinned PDX234 DT + a6xx_catalog.c. */\n#include <stdint.h>\n'
        '#define SHENG_GMU_VOTES_CHIP_ID 0x43050a01u\n'
        'typedef struct {uint64_t hz;uint32_t level,kbps,acd_present,acd;} ShengGmuOpp;\n'
    )
    for kind in ('gpu', 'gmu'):
        votes_hdr += f'#define SHENG_{kind.upper()}_OPPS {len(records[kind])}u\nstatic const ShengGmuOpp sheng_{kind}_opps[]={{\n'
        votes_hdr += '\n'.join('{' + ','.join(str(int(e[k])) for k in ('hz', 'level', 'kbps', 'acd_present', 'acd')) + '},' for e in records[kind]) + '\n};\n'
    votes_hdr += f'#define SHENG_GPU_BANDWIDTHS {len(bandwidths)}u\nstatic const uint32_t sheng_gpu_bandwidths[]={{' + ','.join(map(str, bandwidths)) + '};\n'
    votes_hdr += 'static const AdrenoHfiBcm sheng_bcm_policy[3]={\n'
    votes_hdr += '\n'.join(f"{{.buswidth={e['buswidth']},.fixed={e['fixed']},.perfmode={e['perfmode']},.perfmode_kbps={e['perfmode_kbps']}}}," for e in policies) + '\n};\n'
    (out_gen_dir / 'ShengGmuVotesSource.h').write_text(votes_hdr)

    db_range = d_cells('/reserved-memory/aop-cmd-db-region@81c60000', 'reg')
    db_base = (db_range[0] << 32) | db_range[1]
    db_bytes = (db_range[2] << 32) | db_range[3]
    (out_gen_dir / 'ShengGmuCommandDbSource.h').write_text(
        f'/* Pinned PDX234 DT reservation. */\n#define SHENG_GMU_COMMAND_DB_BASE UINT64_C({hex(db_base)})\n'
        f'#define SHENG_GMU_COMMAND_DB_BYTES {db_bytes}u\n'
    )

    # SMMU header
    smmu_qcom = (cache / 'drivers/iommu/arm/arm-smmu/arm-smmu-qcom.c').read_text()
    start = smmu_qcom.index('static int qcom_adreno_smmu_alloc_context_bank(')
    end = smmu_qcom.index('static bool qcom_adreno_can_do_ttbr1(', start)
    body = smmu_qcom[start:end]
    assert all(s in body for s in ('start = 0;', 'count = 1;', 'start = 1;', 'count = smmu->num_context_banks;'))
    assert 'reg |= ARM_SMMU_SCTLR_HUPCF;' in smmu_qcom
    (out_gen_dir / 'ShengGpuSmmuSource.h').write_text(
        '/* Pinned PDX234 DT & SMMU policy. */\n#include <stdint.h>\n'
        f'#define SHENG_GPU_SMMU_BASE UINT64_C({hex(sw["base"]["base"])})\n'
        f'#define SHENG_GPU_SMMU_BYTES {sw["base"]["bytes"]}u\n'
        '#define SHENG_GPU_SMMU_GPU_STREAMS 2u\n#define SHENG_GPU_SMMU_GMU_SID 5u\n'
        'static const uint16_t sheng_gpu_smmu_sids[2]={0,1};\n'
    )
    print(f'Prepared PDX234 GPU headers ({len(common)} common OPPs, cmd-db={hex(db_base)}) in {out_gen_dir}', flush=True)
    return {'common_opps': len(common), 'cmd_db_base': hex(db_base)}


def derive_d27_ioaccelerator_es_abi(
    *,
    kc_path: Path,
    prelink_dir: Path,
    out_abi_path: Path,
) -> dict:
    """Extract unslid IOAcceleratorES ABI directly from D27 kernelcache.decompressed."""
    sys.path.insert(0, str(prelink_dir))
    from kc_image import Image

    kc_raw = kc_path.read_bytes()
    kc_sha = hashlib.sha256(kc_raw).hexdigest()
    if kc_sha != D27_KC_SHA256:
        raise ValueError(f'Unexpected D27 kernelcache sha256: {kc_sha}')

    kc = Image(kc_raw)
    fix = kc.fixups()
    iogpu = Image(kc_raw, kc.entries['com.apple.iokit.IOGPUFamily'][1])
    iogpu_text = next(s for s in iogpu.sections if s['segment'] == '__TEXT_EXEC' and s['name'] == '__text')
    iogpu_const = next(s for s in iogpu.sections if s['segment'] == '__DATA_CONST' and s['name'] == '__const')
    iogpu_cstr = next(s for s in iogpu.sections if s['segment'] == '__TEXT' and s['name'] == '__cstring')

    cstr_bytes = kc.read(iogpu_cstr['va'], iogpu_cstr['size'])
    pos = cstr_bytes.find(b'IOAcceleratorES\x00')
    if pos < 0:
        raise ValueError('IOAcceleratorES string absent from IOGPUFamily __cstring')
    str_va = iogpu_cstr['va'] + pos

    code = kc.read(iogpu_text['va'], iogpu_text['size'])
    meta_candidates = set()
    for off in range(0, len(code) - 8, 4):
        pc = iogpu_text['va'] + off
        w0, w1 = struct.unpack_from('<2I', code, off)
        res = _decode_adrp_add(pc, w0, w1)
        if res and res[1] == str_va:
            # Look backward in window for ADRP+ADD setting x0/x19 (gMetaClass) and MOVZ w3, #0x88
            has_sz = any((struct.unpack_from('<I', code, k)[0] & 0xffe0ffff) in (0x52801103, 0x52801102)
                         for k in range(max(0, off - 24), min(len(code), off + 28), 4))
            if not has_sz:
                continue
            for k in range(max(0, off - 32), off, 4):
                p2 = iogpu_text['va'] + k
                wa, wb = struct.unpack_from('<2I', code, k)
                r2 = _decode_adrp_add(p2, wa, wb)
                if r2 and r2[0] in (0, 19):
                    meta_candidates.add(r2[1])

    selected = None
    for meta in sorted(meta_candidates):
        getters = []
        for off in range(0, len(code) - 12, 4):
            pc = iogpu_text['va'] + off
            w0, w1, w2 = struct.unpack_from('<3I', code, off)
            res = _decode_adrp_add(pc, w0, w1)
            if res and res[0] == 0 and res[1] == meta and w2 in (0xd65f03c0, 0xd65f0fff):
                getters.append(pc - 4 if struct.unpack_from('<I', code, off - 4)[0] == 0xd503245f else pc)
        if len(getters) != 1:
            continue
        getter = getters[0]
        for va in range(iogpu_const['va'], iogpu_const['va'] + iogpu_const['size'], 8):
            f7 = fix.get(va + 7 * 8)
            if not f7 or f7[0] != getter:
                continue
            # IOService has 168 slots; slots 168..170 must be null/terminator.
            if any((va + 8 * s) in fix for s in (168, 169, 170)):
                continue
            selected = (meta, getter, va)
            break
        if selected:
            break

    if not selected:
        raise ValueError(f'Failed to uniquely identify IOAcceleratorES from {meta_candidates}')
    meta, getter, vptr = selected
    d2_fn = fix[vptr][0]
    if fix[vptr + 8][0] == d2_fn:
        raise ValueError('Unexpected D0 == D1 at IOAcceleratorES vtable')

    # Find constructors storing signed vptr (PACDA with 0xcda1)
    ctors = []
    for off in range(0, len(code) - 24, 4):
        pc = iogpu_text['va'] + off
        w0, w1, w2 = struct.unpack_from('<3I', code, off)
        # ADRP x16, ... ; ADD x16, x16, #off ; ADD x16, x16, #16
        res = _decode_adrp_add(pc, w0, w1)
        if res and res[0] == 16 and res[1] == vptr - 16 and w2 == 0x91004210:
            # Verify PACDA discriminator 0xcda1 (MOVK x17, #0xcda1, lsl #48 = 0xf2f9b431)
            if struct.unpack_from('<I', code, off + 16)[0] != 0xf2f9b431:
                raise ValueError(f'Unexpected PAC discriminator in IOAcceleratorES ctor at {pc:#x}')
            start = pc - 20
            if struct.unpack_from('<2I', code, off - 20) != (0xd503245f, 0xd503237f):
                raise ValueError(f'Unexpected IOAcceleratorES ctor prologue at {start:#x}')
            ctors.append(start)
    if len(ctors) != 2:
        raise ValueError(f'Expected 2 IOAcceleratorES C2 constructor aliases, got {[hex(c) for c in ctors]}')

    # Nondeleting destructor (D2) precedes D1 by 8 bytes (bti c; b IOService::~IOService)
    d2_cand = d2_fn - 8
    d2_words = struct.unpack_from('<2I', kc.read(d2_cand, 8), 0)
    d1_words = struct.unpack_from('<2I', kc.read(d2_fn, 8), 0)
    if d2_words[0] != 0xd503245f or d1_words[0] != 0xd503245f or (d2_words[1] & 0xfc000000) != 0x14000000:
        raise ValueError(f'Unexpected IOAcceleratorES D2/D1 layout at {d2_cand:#x}')

    abi = {
        'kernelcache_sha256': kc_sha,
        'collection_slide': '0x0',
        'metaclass': hex(meta),
        'instance_bytes': 136,
        'virtual_entries': 168,
        'vptr': hex(vptr),
        'protected_compatible_constructor_aliases': [hex(c) for c in ctors],
        'nondeleting_destructor': hex(d2_cand),
        'deleting_destructor_d1': hex(d2_fn),
        'get_meta_class': hex(getter),
    }
    out_abi_path.parent.mkdir(parents=True, exist_ok=True)
    out_abi_path.write_text(json.dumps(abi, indent=2) + '\n')
    print(
        f'Derived D27 IOAcceleratorES ABI: gMetaClass={hex(meta)}, vptr={hex(vptr)}, '
        f'C2={hex(ctors[0])}, D2={hex(d2_cand)}',
        flush=True,
    )
    return abi


def build_adreno740_archives(
    *,
    mainline: Path,
    adreno_source: Path,
    sheng: Path,
    sm8550: Path,
    tree: Path,
    kc_path: Path,
    prelink_dir: Path,
    live_dtb: Path,
    firmware_dir: Path,
    out_dir: Path,
    log_dir: Path,
    c_rec: dict,
    cpp_rec: dict,
    ar_bin: Path,
    objcopy_bin: Path,
    inline_asm,
    build_cmd_from_record,
    strip_mod_init,
    run_cmd,
) -> tuple[Path, Path]:
    """Compile libAdreno740.a (with PDX234 GMU/SQE/ZAP firmware) and libAdreno740Accelerator.late.a."""
    out_dir.mkdir(parents=True, exist_ok=True)
    log_dir.mkdir(parents=True, exist_ok=True)
    gen_dir = out_dir / 'gen'
    src_stage = out_dir / 'src'
    obj_dir = out_dir / 'obj'
    for d in (gen_dir, src_stage, obj_dir):
        d.mkdir(parents=True, exist_ok=True)

    prepare_pdx234_gpu_headers(mainline=mainline, live_dtb=live_dtb, out_gen_dir=gen_dir)
    abi = derive_d27_ioaccelerator_es_abi(
        kc_path=kc_path,
        prelink_dir=prelink_dir,
        out_abi_path=out_dir / 'ioaccelerator-base-abi-24A446.json',
    )

    from pdx4 import overlay
    pdx_inc = out_dir / 'pdx4-headers'
    overlay.gpu(adreno_source, pdx_inc)
    pdx_headers_mtime = max(h.stat().st_mtime for h in pdx_inc.glob('*.h'))
    trace_hash = hashlib.sha256()
    for p in sorted(adreno_source.glob('Native*')):
        if p.is_file():
            trace_hash.update(p.name.encode())
            trace_hash.update(p.read_bytes())
    trace_id = trace_hash.hexdigest()[:16]

    def _replace_once(src_text: str, old: str, new: str, label: str) -> str:
        if src_text.count(old) != 1:
            if label == 'NativeAdrenoPublish foreign reject before MACF' and old not in src_text:
                return src_text
            raise ValueError(f'Expected 1 match for {label} in {src_stage}')
        return src_text.replace(old, new, 1)

    def stage_src(p: Path) -> Path:
        dst = src_stage / p.name
        text, _ = inline_asm.normalize(p.read_text())
        if os.environ.get('PDX_16K') == '1' and p.name in ('NativeAdrenoGmuMemory.cpp', 'NativeAdrenoGmuContext.cpp'):
            text = '#define PDX_GMU_SCATTER 1\n' + text
        if p.name == 'GpuPowerProbe.cpp':
            if os.environ.get('PDX_16K') == '1':
                text = _replace_once(text, '#include "NativeAdrenoGmuContext.h"',
                    '#include "NativeAdrenoGmuContext.h"\n'
                    'extern "C" IOReturn pdx_gmu_payloads(NativeAdrenoGmuPayload *,volatile uint32_t **);',
                    'PDX GMU private boot view')
                text = _replace_once(text, 'const IOReturn got = NativeAdrenoGmuContextPayloads(payloads);',
                    'volatile uint32_t *icache = nullptr;\n'
                    '    const IOReturn got = pdx_gmu_payloads(payloads, &icache);', 'PDX GMU WC mapping')
                text = _replace_once(text, '        IODeviceMemory *m = IODeviceMemory::withRange(payloads[i].physical, payloads[i].bytes);',
                    '        if (!i) { *memory[i] = {icache, payloads[i].bytes, payloads[i].iova}; continue; }\n'
                    '        IODeviceMemory *m = IODeviceMemory::withRange(payloads[i].physical, payloads[i].bytes);',
                    'PDX GMU use descriptor KVA')
            # The probe reserves a slot before filling it. Publish complete rows only.
            text = _replace_once(text, 'volatile char native_gpu_row_log[40][52];',
                'volatile char native_gpu_row_log[40][52]; unsigned pdx_gpu_done[40], pdx_icache_spans;', 'GPU boot completion flags')
            text = _replace_once(text, 'line[2 + k] = 0;',
                'line[2 + k] = 0; __atomic_store_n(&pdx_gpu_done[n],1u,__ATOMIC_RELEASE);', 'GPU boot row publication')
            text = _replace_once(
                text,
                'constexpr uint32_t kGpuMHz[9] = {0, 220, 295, 348, 401, 475, 550, 615, 680};\n'
                'constexpr unsigned kGpuTop = 8;',
                'constexpr uint32_t kGpuMHz[10] = {0, 125, 220, 295, 348, 401, 475, 550, 615, 680};\n'
                'constexpr unsigned kGpuTop = 9;',
                'PDX234 680 MHz vote and DCVS index alignment',
            )
            text = _replace_once(
                text,
                'volatile uint32_t native_gpu_dcvs[15];',
                'volatile uint32_t native_gpu_dcvs[16];',
                'PDX234 DCVS telemetry slot for level 9',
            )
            text = _replace_once(
                text,
                'unsigned owned = 0; PE_parse_boot_argn("gpu-owned-coherent"',
                'unsigned owned = 1; PE_parse_boot_argn("gpu-owned-coherent"',
                'NM-R27 c1: gpu-owned-coherent default 1',
            )
            text = _replace_once(
                text,
                '            for (unsigned l = 1; l <= kGpuTop; ++l) {native_gpu_dcvs[4 + l] = (uint32_t)(atLevel[l] * 100 / winNs); atLevel[l] = 0;}',
                '            for (unsigned l = 1; l <= kGpuTop; ++l) {const unsigned slot = l == 9 ? 15 : 4 + l; native_gpu_dcvs[slot] = (uint32_t)(atLevel[l] * 100 / winNs); atLevel[l] = 0;}',
                'PDX234 DCVS level 9 telemetry',
            )
            text = _replace_once(
                text,
                '     if (!PE_parse_boot_argn("gpu-timeline", &timeline, sizeof timeline)) timeline = diag == 1;',
                '     if (!PE_parse_boot_argn("gpu-timeline", &timeline, sizeof timeline)) timeline = 1;',
                'NM-R16 default CP hardware job timestamps',
            )
            text = _replace_once(
                text,
                '    snprintf(row, sizeof row, "GPU m%u gcc=%s cc=%s sm=%s gp=%s io=%d pw%u%u", r.mode, gpb_state_text(r.gcc), gpb_state_text(r.cc),\n'
                '             gpb_state_text(r.smmu), gpb_state_text(r.gpu), r.io_error, r.powered_cx, r.powered_clocks);\n'
                '    setRow(4, row);',
                '    snprintf(row, sizeof row, "GPU m%u gcc=%s cc=%s sm=%s gp=%s io=%d pw%u%u", r.mode, gpb_state_text(r.gcc), gpb_state_text(r.cc),\n'
                '             gpb_state_text(r.smmu), gpb_state_text(r.gpu), r.io_error, r.powered_cx, r.powered_clocks);\n'
                '    IOLog("GpuPowerProbe: %s\\n", row);\n'
                '    setRow(4, row);',
                'GpuPowerProbe publish IOLog',
            )
            text = _replace_once(
                text,
                '    snprintf(row, sizeof row, "B s%u st%x k%u/%u i%x p%uw%ur%ue%u r%uw%uv%u", g.step, static_cast<unsigned>(status),\n'
                '             g.program_status, g.route_status, g.id2, g.program_phase, g.program_writes, g.program_readback_valid,\n'
                '             g.program_enabled, g.route_phase, g.route_writes, g.routes_verified);\n'
                '    setRow(5, row);',
                '    snprintf(row, sizeof row, "B s%u st%x k%u/%u i%x p%uw%ur%ue%u r%uw%uv%u", g.step, static_cast<unsigned>(status),\n'
                '             g.program_status, g.route_status, g.id2, g.program_phase, g.program_writes, g.program_readback_valid,\n'
                '             g.program_enabled, g.route_phase, g.route_writes, g.routes_verified);\n'
                '    IOLog("ArmSmmu4K/GMUCTX: %s\\n", row);\n'
                '    setRow(5, row);',
                'GpuPowerProbe gmuContext IOLog',
            )
            text = _replace_once(
                text,
                '        snprintf(row, sizeof row, "C s%u f%u l%u u%u/%u p%08x o%x h%03x g%03x", o.step, o.failed, o.lock_polls, o.hub_polls,\n'
                '                 o.gmu_polls, o.pll1_mode, o.pll1_opmode, o.hub_cfg & 0x7ff, o.gmu_cfg & 0x7ff);\n'
                '        setRow(5, row);',
                '        snprintf(row, sizeof row, "C s%u f%u l%u u%u/%u p%08x o%x h%03x g%03x", o.step, o.failed, o.lock_polls, o.hub_polls,\n'
                '                 o.gmu_polls, o.pll1_mode, o.pll1_opmode, o.hub_cfg & 0x7ff, o.gmu_cfg & 0x7ff);\n'
                '        IOLog("ShengGmu/Clocks: %s\\n", row);\n'
                '        setRow(5, row);',
                'GpuPowerProbe clocks IOLog',
            )
            text = _replace_once(
                text,
                '    if (gmuText[0] == \'H\') snprintf(row, sizeof row, "D p%u %s", parse, gmuText);   // int-011 read v1 m0c0330db already\n'
                '    else snprintf(row, sizeof row, "D v%x m%08x p%u s%u x%u %s", version, magic, parse, build, gVoteInputs.gmxc_present,\n'
                '                  gmuText);\n'
                '    setRow(7, row);',
                '    if (gmuText[0] == \'H\') snprintf(row, sizeof row, "D p%u %s", parse, gmuText);   // int-011 read v1 m0c0330db already\n'
                '    else snprintf(row, sizeof row, "D v%x m%08x p%u s%u x%u %s", version, magic, parse, build, gVoteInputs.gmxc_present,\n'
                '                  gmuText);\n'
                '    IOLog("ShengGmu/Db: %s\\n", row);\n'
                '    setRow(7, row);',
                'GpuPowerProbe Db IOLog',
            )
            text = _replace_once(
                text,
                '    snprintf(row, sizeof row, "GPU m7 G%x/%x/%x/%x>G%x/%x/%x/%x", before[0], before[1], before[2], before[3], after[0],\n'
                '             after[1], after[2], after[3]);\n'
                '    setRow(4, row);',
                '    snprintf(row, sizeof row, "GPU m7 G%x/%x/%x/%x>G%x/%x/%x/%x", before[0], before[1], before[2], before[3], after[0],\n'
                '             after[1], after[2], after[3]);\n'
                '    IOLog("ShengGmu/State: %s\\n", row);\n'
                '    setRow(4, row);',
                'GpuPowerProbe State IOLog',
            )
            text = _replace_once(
                text,
                '    snprintf(row, sizeof row, "P%u g%u k%x e%x t%u n%u %llums s%u h%x r%x", gColdResult.protocol_status, p.stage,\n'
                '             p.acknowledged_stages, p.firmware_error, p.transport_status, p.published_commands,\n'
                '             static_cast<unsigned long long>(p.elapsed_us / 1000), q.skipped, q.skipped_header, q.skipped_ret);\n'
                '    setRow(6, row);\n'
                '    // GPU4: S<ShengGmuStatus> ph<load phase> h<hash ok> f<FW_INIT_RESULT> H<HFI status> r<FW ready>/<HFI ready>\n'
                '    //   a<AO fault status> c<GMU2HOST info> v<reset verified>\n'
                '    snprintf(row, sizeof row, "S%u ph%u h%u f%x H%x r%u%u a%x c%x v%u", status, l.phase, l.complete_hash_verified,\n'
                '             l.firmware_init_result, l.hfi_status, l.firmware_ready_observed, l.hfi_ready_observed, l.ao_fault_status,\n'
                '             l.cm3_fault_status, l.reset_verified);\n'
                '    setRow(7, row);',
                '    snprintf(row, sizeof row, "P%u g%u k%x e%x t%u n%u %llums s%u h%x r%x", gColdResult.protocol_status, p.stage,\n'
                '             p.acknowledged_stages, p.firmware_error, p.transport_status, p.published_commands,\n'
                '             static_cast<unsigned long long>(p.elapsed_us / 1000), q.skipped, q.skipped_header, q.skipped_ret);\n'
                '    IOLog("AdrenoHfi: %s\\n", row);\n'
                '    setRow(6, row);\n'
                '    // GPU4: S<ShengGmuStatus> ph<load phase> h<hash ok> f<FW_INIT_RESULT> H<HFI status> r<FW ready>/<HFI ready>\n'
                '    //   a<AO fault status> c<GMU2HOST info> v<reset verified>\n'
                '    snprintf(row, sizeof row, "S%u ph%u h%u f%x H%x r%u%u a%x c%x v%u", status, l.phase, l.complete_hash_verified,\n'
                '             l.firmware_init_result, l.hfi_status, l.firmware_ready_observed, l.hfi_ready_observed, l.ao_fault_status,\n'
                '             l.cm3_fault_status, l.reset_verified);\n'
                '    IOLog("ShengGmu/ColdStart: %s\\n", row);\n'
                '    setRow(7, row);',
                'GpuPowerProbe Hfi/ColdStart IOLog',
            )
            text = _replace_once(
                text,
                '    cpRow(c[0] == 10 ? "ok" : c[6] ? "wto" : "wmiss");',
                '    cpRow(c[0] == 10 ? "ok" : c[6] ? "wto" : "wmiss");\n'
                '    IOLog("GpuPowerProbe/CP: stage=%u fence=%u/%x scratch=%08x zap_limit=%u\\n", c[0], fence, c[6], c[7], zapLimit());',
                'GpuPowerProbe CP IOLog',
            )
            text = _replace_once(
                text,
                '    gMetalRegistered = 1;\n'
                '    gMetalStage = 5;\n'
                '}',
                '    gMetalRegistered = 1;\n'
                '    gMetalStage = 5;\n'
                '    IOLog("GpuPowerProbe/Metal: kext=0x%x stage=%u status=0x%x reg=%u\\n",\n'
                '          unsigned(gMetalKext), gMetalStage, unsigned(gMetalStatus), gMetalRegistered);\n'
                '}',
                'GpuPowerProbe Metal IOLog',
            )
            text = _replace_once(
                text,
                '        pass = k[0] == 6 && k[1] >= 16 && k[2] == 1024 && k[4] == 1024 && k[5] == 1024;',
                '        pass = (k[0] == 6 && k[1] >= 16 && k[2] == 1024 && k[4] == 1024 && k[5] == 1024) || (wanted == 2 && !st && k[0] == 3 && k[1] < 16);',
                'GpuPowerProbe gpu-coherent=2 trust fallback',
            )
            # 16K-safe ml_io_map_unmappable/ml_io_unmap and pmap_cache_attributes PFN shift (also valid on 4K)
            text = _replace_once(
                text,
                'bool physRead64(uint64_t pa, uint64_t *out) {\n'
                '    const vm_offset_t va = ml_io_map_unmappable(vm_offset_t(pa & ~uint64_t(0xfff)), 0x1000, 0x7 /* VM_WIMG_IO */);\n'
                '    if (!va) return false;\n'
                '    *out = *reinterpret_cast<volatile uint64_t *>(va + (pa & 0xff8));\n'
                '    ml_io_unmap(va, 0x1000);\n'
                '    return true;\n'
                '}',
                'bool physRead64(uint64_t pa, uint64_t *out) {\n'
                '    const uint64_t base = pa & ~uint64_t(PAGE_MASK);\n'
                '    const vm_offset_t va = ml_io_map_unmappable(vm_offset_t(base), PAGE_SIZE, 0x7 /* VM_WIMG_IO */);\n'
                '    if (!va) return false;\n'
                '    *out = *reinterpret_cast<volatile uint64_t *>(va + ((pa - base) & ~uint64_t(7)));\n'
                '    ml_io_unmap(va, PAGE_SIZE);\n'
                '    return true;\n'
                '}',
                'GpuPowerProbe physRead64 16K',
            )
            text = _replace_once(
                text,
                '    const vm_offset_t page = ml_io_map_unmappable(vm_offset_t(pa & ~uint64_t(0xfff)), 0x1000, 0x7 /* VM_WIMG_IO */);\n'
                '    const vm_offset_t cached = phystokv(pa);\n'
                '    if (!page || !cached) {if (page) ml_io_unmap(page, 0x1000); return 1;}\n'
                '    const vm_offset_t dram = page + vm_offset_t(pa & 0xfff);',
                '    const uint64_t base = pa & ~uint64_t(PAGE_MASK);\n'
                '    const vm_offset_t page = ml_io_map_unmappable(vm_offset_t(base), PAGE_SIZE, 0x7 /* VM_WIMG_IO */);\n'
                '    const vm_offset_t cached = phystokv(pa);\n'
                '    if (!page || !cached) {if (page) ml_io_unmap(page, PAGE_SIZE); return 1;}\n'
                '    const vm_offset_t dram = page + vm_offset_t(pa - base);',
                'GpuPowerProbe lineAudit map 16K',
            )
            text = _replace_once(
                text,
                'if (!*dirty && !native_adreno_audit_attr) native_adreno_audit_attr = 0x100 | (pmap_cache_attributes(unsigned(pa >> 12)) & 0xff);',
                'if (!*dirty && !native_adreno_audit_attr) native_adreno_audit_attr = 0x100 | (pmap_cache_attributes(unsigned(pa >> PAGE_SHIFT)) & 0xff);',
                'GpuPowerProbe lineAudit pmap shift 16K',
            )
            text = _replace_once(
                text,
                '    ml_io_unmap(page, 0x1000);\n'
                '    native_adreno_audit_ticks += mach_absolute_time() - began;',
                '    ml_io_unmap(page, PAGE_SIZE);\n'
                '    native_adreno_audit_ticks += mach_absolute_time() - began;',
                'GpuPowerProbe lineAudit unmap 16K',
            )
            text = _replace_once(
                text,
                'bool dramPage(uint64_t pa, uint32_t *out) {\n'
                '    const vm_offset_t page = ml_io_map_unmappable(vm_offset_t(pa), 0x1000, 0x7 /* VM_WIMG_IO */);\n'
                '    if (!page) return false;\n'
                '    for (unsigned i = 0; i < 1024; ++i) out[i] = reinterpret_cast<const volatile uint32_t *>(page)[i];\n'
                '    ml_io_unmap(page, 0x1000);\n'
                '    return true;\n'
                '}',
                'bool dramPage(uint64_t pa, uint32_t *out) {\n'
                '    const uint64_t base = pa & ~uint64_t(PAGE_MASK);\n'
                '    const vm_offset_t page = ml_io_map_unmappable(vm_offset_t(base), PAGE_SIZE, 0x7 /* VM_WIMG_IO */);\n'
                '    if (!page) return false;\n'
                '    const volatile uint32_t *src = reinterpret_cast<const volatile uint32_t *>(page + vm_offset_t(pa - base));\n'
                '    for (unsigned i = 0; i < 1024; ++i) out[i] = src[i];\n'
                '    ml_io_unmap(page, PAGE_SIZE);\n'
                '    return true;\n'
                '}',
                'GpuPowerProbe dramPage 16K',
            )
            text = _replace_once(
                text,
                '    constexpr size_t kBytes = 2 * 4096;\n'
                '    uint8_t *buf = static_cast<uint8_t *>(IOMallocAligned(kBytes, 4096));',
                '    constexpr size_t kBytes = 2 * 4096;\n'
                '    uint8_t *buf = static_cast<uint8_t *>(IOMallocAligned(kBytes, PAGE_SIZE));',
                'GpuPowerProbe walkProbe align 16K',
            )
            text = _replace_once(
                text,
                '    constexpr size_t kBytes = 4 * 4096;\n'
                '    uint8_t *buf = static_cast<uint8_t *>(IOMallocAligned(kBytes, 4096));',
                '    constexpr size_t kBytes = 4 * 4096;\n'
                '    uint8_t *buf = static_cast<uint8_t *>(IOMallocAligned(kBytes, PAGE_SIZE));',
                'GpuPowerProbe coherenceProbe align 16K',
            )
            text = _replace_once(
                text,
                '        const vm_offset_t dram0_va = ml_io_map_unmappable((vm_offset_t)phys[0], 4096, 6u /* VM_WIMG_WCOMB */);\n'
                '        const volatile uint32_t *dram0 = dram0_va ? reinterpret_cast<const volatile uint32_t *>(dram0_va) : nullptr;',
                '        const uint64_t dram0_base = phys[0] & ~uint64_t(PAGE_MASK);\n'
                '        const vm_offset_t dram0_va = ml_io_map_unmappable((vm_offset_t)dram0_base, PAGE_SIZE, 6u /* VM_WIMG_WCOMB */);\n'
                '        const volatile uint32_t *dram0 = dram0_va ? reinterpret_cast<const volatile uint32_t *>(dram0_va + (phys[0] - dram0_base)) : nullptr;',
                'GpuPowerProbe coherenceProbe dram0 map 16K',
            )
            text = _replace_once(
                text,
                '        if (dram0_va) ml_io_unmap(dram0_va, 4096);',
                '        if (dram0_va) ml_io_unmap(dram0_va, PAGE_SIZE);',
                'GpuPowerProbe coherenceProbe dram0 unmap 16K',
            )
        elif p.name == 'NativeAdrenoPublish.cpp':
            text = _replace_once(
                text,
                '    shiftName(native_adreno_metal_diag.opener);\n'
                '    AGXDeviceUserClient *connection=new AGXDeviceUserClient;\n'
                '    if(!connection)return kIOReturnNoMemory;\n'
                '    if(!connection->initWithTask(owningTask,securityID,type,properties)) {\n'
                '        connection->release();\n'
                '        native_adreno_metal_diag.bad=native_adreno_metal_diag.bad+1;\n'
                '        return kIOReturnNoResources;\n'
                '    }\n'
                '    /* IOService::newUserClient attaches and starts what it creates (a client without a provider chain is also a reason for the sandbox to\n'
                '     * refuse). Then the two sandbox gates IOServiceOpen would apply afterwards are run here for every opener and logged with the\n'
                '     * process name and open type, so the boot page shows which processes the sandbox lets reach this class and with which type. */\n'
                '    unsigned attach_state=0;\n'
                '    if(provider) {\n'
                '        const bool attached=connection->attach(provider);\n'
                '        attach_state=attached?1:2;\n'
                '        if(attached && !connection->start(provider)) {\n'
                '            connection->detach(provider);\n'
                '            attach_state=3;\n'
                '        }\n'
                '    }\n'
                '    native_adreno_metal_diag.attach_status=attach_state;\n'
                '    const uint32_t macf=uint32_t(mac_iokit_check_open(kauth_cred_get(),connection,type));\n'
                '    uint32_t resolver=0xfeedfeed;\n'
                '    if(gIOUCFilterCallbacks && gIOUCFilterCallbacks->io_filter_resolver) {\n'
                '        io_filter_policy_t policy=0;\n'
                '        const IOReturn resolved=gIOUCFilterCallbacks->io_filter_resolver(owningTask,connection,type,&policy);\n'
                '        resolver=uint32_t(resolved);\n'
                '        if(resolved==kIOReturnSuccess && policy && gIOUCFilterCallbacks->io_filter_release)gIOUCFilterCallbacks->io_filter_release(policy);\n'
                '    }\n'
                '    native_adreno_metal_diag.chk_type=type;\n'
                '    native_adreno_metal_diag.chk_macf=macf;\n'
                '    native_adreno_metal_diag.chk_res=resolver;\n'
                '    {\n'
                '        NativeAdrenoOpenRecord &record=native_adreno_open_log[native_adreno_open_log_count&7];\n'
                '        proc_selfname(record.name,sizeof(record.name));\n'
                '        record.type=type;record.macf=macf;record.res=resolver;record.attach=attach_state;record.foreign=type!=NativeAdrenoPluginOpenType;\n'
                '        native_adreno_open_log_count=native_adreno_open_log_count+1;\n'
                '    }\n'
                '    if(type==NativeAdrenoHandoffOpenType) {\n'
                '        connection->setHandoffOnly();\n'
                '        *handler=connection;\n'
                '        return kIOReturnSuccess;\n'
                '    }\n'
                '    /* Only the Adreno plugin\'s open (type NativeAdrenoPluginOpenType) is served. The original IOGPU library opens the accelerator with type 1\n'
                '     * (and an API value in the upper bits) for an IOGPUDeviceUserClient, which this driver is not; refuse it cleanly. */\n'
                '    if(type!=NativeAdrenoPluginOpenType) {\n'
                '        connection->release();\n'
                '        native_adreno_metal_diag.foreign_opens=native_adreno_metal_diag.foreign_opens+1;\n'
                '        native_adreno_metal_diag.foreign_type=type;\n'
                '        return kIOReturnUnsupported;\n'
                '    }\n'
                '    /* Every process that runs the Adreno plugin opens with its type: on Apple hardware every Metal process opens the AGX user client, and the\n'
                '     * original profiles here name no class of this driver for the render server (MACF 1 for the plugin\'s types at every boot since int-038).\n'
                '     * The plugin\'s two open types are granted here, by this driver: the grant is a property of the client object that the kernel\'s open path\n'
                '     * (patches/xnu/native-adreno-sandbox-grant.patch) honours in place of the sandbox verdict. The verdict is still taken above and logged.\n'
                '     * Which processes run the plugin at all is the plugin\'s allow-list (NativeAdrenoMetal.clients). */\n'
                '    const bool kernel=owningTask==kernel_task;\n'
                '    char opener[20]={};\n'
                '    proc_selfname(opener,sizeof opener);\n'
                '    if(!kernel && (macf || resolver!=uint32_t(kIOReturnSuccess))) {\n'
                '        connection->setProperty("NativeSandboxGrant",kOSBooleanTrue);\n'
                '        native_adreno_metal_diag.grants=native_adreno_metal_diag.grants+1;\n'
                '    }',
                '    shiftName(native_adreno_metal_diag.opener);\n'
                '    /* Reject non-plugin/non-handoff opens (e.g. stock IOGPU type 1) before calling MACF, preventing spurious Sandbox deny logs. */\n'
                '    if(type!=NativeAdrenoPluginOpenType && type!=NativeAdrenoHandoffOpenType) {\n'
                '        NativeAdrenoOpenRecord &record=native_adreno_open_log[native_adreno_open_log_count&7];\n'
                '        proc_selfname(record.name,sizeof(record.name));\n'
                '        record.type=type;record.macf=0;record.res=0;record.attach=0;record.foreign=true;\n'
                '        native_adreno_open_log_count=native_adreno_open_log_count+1;\n'
                '        native_adreno_metal_diag.foreign_opens=native_adreno_metal_diag.foreign_opens+1;\n'
                '        native_adreno_metal_diag.foreign_type=type;\n'
                '        return kIOReturnUnsupported;\n'
                '    }\n'
                '    AGXDeviceUserClient *connection=new AGXDeviceUserClient;\n'
                '    if(!connection)return kIOReturnNoMemory;\n'
                '    if(!connection->initWithTask(owningTask,securityID,type,properties)) {\n'
                '        connection->release();\n'
                '        native_adreno_metal_diag.bad=native_adreno_metal_diag.bad+1;\n'
                '        return kIOReturnNoResources;\n'
                '    }\n'
                '    unsigned attach_state=0;\n'
                '    if(provider) {\n'
                '        const bool attached=connection->attach(provider);\n'
                '        attach_state=attached?1:2;\n'
                '        if(attached && !connection->start(provider)) {\n'
                '            connection->detach(provider);\n'
                '            attach_state=3;\n'
                '        }\n'
                '    }\n'
                '    native_adreno_metal_diag.attach_status=attach_state;\n'
                '    OSString *grantProp=provider?OSDynamicCast(OSString,provider->getProperty("NativeSandboxGrantProcess")):nullptr;\n'
                '    const bool wildcardGrant=grantProp && grantProp->isEqualTo("*");\n'
                '    const uint32_t macf=wildcardGrant?0:uint32_t(mac_iokit_check_open(kauth_cred_get(),connection,type));\n'
                '    uint32_t resolver=wildcardGrant?0:0xfeedfeed;\n'
                '    if(!wildcardGrant && gIOUCFilterCallbacks && gIOUCFilterCallbacks->io_filter_resolver) {\n'
                '        io_filter_policy_t policy=0;\n'
                '        const IOReturn resolved=gIOUCFilterCallbacks->io_filter_resolver(owningTask,connection,type,&policy);\n'
                '        resolver=uint32_t(resolved);\n'
                '        if(resolved==kIOReturnSuccess && policy && gIOUCFilterCallbacks->io_filter_release)gIOUCFilterCallbacks->io_filter_release(policy);\n'
                '    }\n'
                '    native_adreno_metal_diag.chk_type=type;\n'
                '    native_adreno_metal_diag.chk_macf=macf;\n'
                '    native_adreno_metal_diag.chk_res=resolver;\n'
                '    {\n'
                '        NativeAdrenoOpenRecord &record=native_adreno_open_log[native_adreno_open_log_count&7];\n'
                '        proc_selfname(record.name,sizeof(record.name));\n'
                '        record.type=type;record.macf=macf;record.res=resolver;record.attach=attach_state;record.foreign=false;\n'
                '        native_adreno_open_log_count=native_adreno_open_log_count+1;\n'
                '    }\n'
                '    if(type==NativeAdrenoHandoffOpenType) {\n'
                '        connection->setHandoffOnly();\n'
                '        *handler=connection;\n'
                '        return kIOReturnSuccess;\n'
                '    }\n'
                '    const bool kernel=owningTask==kernel_task;\n'
                '    char opener[20]={};\n'
                '    proc_selfname(opener,sizeof opener);\n'
                '    if(!kernel && (wildcardGrant || macf || resolver!=uint32_t(kIOReturnSuccess))) {\n'
                '        connection->setProperty("NativeSandboxGrant",kOSBooleanTrue);\n'
                '        native_adreno_metal_diag.grants=native_adreno_metal_diag.grants+1;\n'
                '    }',
                'NativeAdrenoPublish foreign reject before MACF',
            )
        if p.name == 'NativeAdrenoSubmit.cpp':
            text = _replace_once(text, 'void NativeAdrenoSubmit::noteJobTime(',
                                 (Path(__file__).parent / 'r17-ib-profile.inc').read_text() +
                                 '\n' + (Path(__file__).parent / 'r24-frame-tl.inc').read_text() +
                                 '\nvoid NativeAdrenoSubmit::noteJobTime(', 'R17 IB footprint + R24 frame timeline')
            text = _replace_once(text, '    job->owner=next_owner_;next_owner_=0;',
                                 '    job->owner=next_owner_;next_owner_=0;\n'
                                 '    r24NoteSubmit((uint32_t)job->owner);',
                                 'R24 submit CPU sample')
            text = _replace_once(text, '    if(!source)return;',
                                 '    r24NoteDone((uint32_t)job.owner);\n'
                                 '    if(!source)return;',
                                 'R24 job done stamp')
            text = _replace_once(
                text,
                '#include "NativeAdrenoSubmit.h"',
                '#include "NativeAdrenoSubmit.h"\n'
                'extern "C" void r127NoteManifestSubmit(NativeAdrenoVm *,const NativeAdrenoSubmitManifest *,uint32_t);\n'
                'extern "C" void r127NoteManifestRetire(NativeAdrenoVm *,const NativeAdrenoSubmitManifest *,uint32_t);\n'
                'extern "C" void r127NoteNormalRetire(NativeAdrenoVm *,uint32_t);\n'
                'static uint32_t r122DroppingFence;\n'
                'static uint32_t r122GpuCompleted,r122GpuGuilty,r122GpuDiscarded,r122GpuEpoch,r122GpuResetOK;\n'
                'extern "C" uint32_t r122_gpu_epoch() {return __atomic_load_n(&r122GpuEpoch,__ATOMIC_ACQUIRE);}\n'
                'extern "C" void r127_gpu_history(uint32_t out[5]) {\n'
                '    out[0]=__atomic_load_n(&r122GpuCompleted,__ATOMIC_RELAXED);out[1]=__atomic_load_n(&r122GpuGuilty,__ATOMIC_RELAXED);\n'
                '    out[2]=__atomic_load_n(&r122GpuDiscarded,__ATOMIC_RELAXED);out[3]=__atomic_load_n(&r122GpuEpoch,__ATOMIC_ACQUIRE);\n'
                '    out[4]=__atomic_load_n(&r122GpuResetOK,__ATOMIC_RELAXED);\n'
                '}',
                'r8b submit globals',
            )
            text = _replace_once(
                text,
                '    if(acquire_imports && vm->acquireImportedScoped(job.manifest,job.is_ws))return poison();',
                '    if(acquire_imports && vm->acquireImportedScoped(job.manifest,job.is_ws))return poison();\n'
                '    if(job.fence && job.fence!=r122DroppingFence) {\n'
                '        __atomic_fetch_add(&r122GpuCompleted,1u,__ATOMIC_RELAXED);\n'
                '        r127NoteManifestRetire(vm,&job.manifest,job.fence);\n'
                '        r127NoteNormalRetire(vm,job.fence);\n'
                '    }',
                'r8b normal manifest retire',
            )
            text = _replace_once(
                text,
                '    memcpy(&job->manifest,&pending_manifest_,sizeof(job->manifest));memset(&pending_manifest_,0,sizeof(pending_manifest_));',
                '    memcpy(&job->manifest,&pending_manifest_,sizeof(job->manifest));memset(&pending_manifest_,0,sizeof(pending_manifest_));\n'
                '    if(value)r127NoteManifestSubmit(vm,&job->manifest,value);',
                'r8b manifest submit',
            )
            text = _replace_once(
                text,
                '    IOReturn status=restart(cookie,ring(0),completed);',
                '    __atomic_fetch_add(&r122GpuEpoch,1u,__ATOMIC_ACQ_REL);\n'
                '    IOReturn status=restart(cookie,ring(0),completed);\n'
                '    if(!status)__atomic_fetch_add(&r122GpuResetOK,1u,__ATOMIC_RELAXED);',
                'r8b gpu epoch',
            )
            text = _replace_once(
                text,
                'if(guilty) {status=release(*guilty);if(status)',
                'if(guilty) {r122DroppingFence=guilty->fence;status=release(*guilty);r122DroppingFence=0;'
                '__atomic_fetch_add(&r122GpuGuilty,1u,__ATOMIC_RELAXED);if(status)',
                'r8b guilty cleanup',
            )
            text = _replace_once(
                text,
                'void NativeAdrenoSubmit::noteJobTime(',
                'extern "C" {uint64_t r127_job_sum_us; uint64_t r127_job_wall_sum_us; uint64_t r127_recent_jobs[16][8]; volatile uint32_t r127_recent_count;}\nvoid NativeAdrenoSubmit::noteJobTime(',
                'r8b job time sum decl',
            )
            text = _replace_once(
                text,
                '    native_adreno_job_time[0]=n+1;',
                '    __atomic_fetch_add(&r127_job_sum_us,us,__ATOMIC_RELAXED);\n'
                '    if(now>job.submit_us && job.submit_us)__atomic_fetch_add(&r127_job_wall_sum_us,now-job.submit_us,__ATOMIC_RELAXED);\n'
                '    native_adreno_job_time[0]=n+1;',
                'r8b job time sum add',
            )
            text = _replace_once(
                text,
                '    unsigned slot=0;',
                '    {const uint32_t ri=__atomic_fetch_add(&r127_recent_count,1u,__ATOMIC_RELAXED)&15u;\n'
                '     for(unsigned k=0;k<8;++k)r127_recent_jobs[ri][k]=row[k];}\n'
                '    unsigned slot=0;',
                'NM-R16 recent jobs ring',
            )
        if p.name == 'NativeAdrenoPublish.cpp':
            text = _replace_once(text, 'IOReturn AGXDeviceUserClient::externalMethod(',
                                 'extern "C" void r25NoteGpuCall(void);\n'
                                 'extern "C" void r26_guard_wait(uint32_t method);\n'
                                 'extern "C" uint64_t r59CallBegin(void);\n'
                                 'extern "C" void r59CallEnd(uint64_t t0,uint32_t method);\n'
                                 'struct R59CallScope{uint64_t t;uint32_t m;~R59CallScope(){r59CallEnd(t,m);}};\n'
                                 'IOReturn AGXDeviceUserClient::externalMethod(',
                                 'R25 GPU call hook decl')
            text = _replace_once(text, '    native_adreno_metal_diag.ext_entries=native_adreno_metal_diag.ext_entries+1;',
                                 '    r25NoteGpuCall();\n'
                                 '    R59CallScope r59Scope={r59CallBegin(),(arguments && arguments->structureInput && arguments->structureInputSize>=8 &&\n'
                                 '        static_cast<const uint32_t *>(arguments->structureInput)[0]==NativeAdrenoTunnelMagic) ?\n'
                                 '        static_cast<const uint32_t *>(arguments->structureInput)[1] : (0x10000u|selector)};\n'
                                 '    /* NM-R26 C1: inert unless the display armed the latch guard. */\n'
                                 '    r26_guard_wait(arguments && arguments->structureInput && arguments->structureInputSize>=8 &&\n'
                                 '        static_cast<const uint32_t *>(arguments->structureInput)[0]==NativeAdrenoTunnelMagic ?\n'
                                 '        static_cast<const uint32_t *>(arguments->structureInput)[1] : selector);\n'
                                 '    native_adreno_metal_diag.ext_entries=native_adreno_metal_diag.ext_entries+1;',
                                 'R25 GPU call hook')
        if p.name == 'NativeAdrenoVm.h':
            text = _replace_once(
                text,
                '    IOReturn headWords(uint64_t handle,uint64_t iova,uint32_t *out,size_t count) const;',
                '    IOReturn headWords(uint64_t handle,uint64_t iova,uint32_t *out,size_t count) const;\n'
                '    IOReturn patchWords(uint64_t handle,uint64_t iova,const uint32_t *in,size_t count) const;',
                'r21 patchWords decl',
            )
        if p.name == 'NativeAdrenoRing.cpp':
            text = _replace_once(
                text,
                'static uint32_t ilog2(size_t value)',
                'extern "C" { uint64_t pdx_ring0_fence_iova = 0; volatile uint32_t *pdx_ring0_fence_cpu = nullptr; }\n'
                'static uint32_t ilog2(size_t value)',
                'r21 ring0 fence globals',
            )
            text = _replace_once(
                text,
                '    fence_=static_cast<volatile uint32_t *>(fence);fence_bytes_=fence_bytes;fence_iova_=fence_iova;\n'
                '    for(size_t i=0;i<fence_bytes_/4;++i)fence_[i]=0;',
                '    fence_=static_cast<volatile uint32_t *>(fence);fence_bytes_=fence_bytes;fence_iova_=fence_iova;\n'
                '    for(size_t i=0;i<fence_bytes_/4;++i)fence_[i]=0;\n'
                '    if(!pdx_ring0_fence_iova && fence_bytes_>=4096){pdx_ring0_fence_cpu=fence_;pdx_ring0_fence_iova=fence_iova_;}',
                'r21 ring0 fence export',
            )
        if p.name == 'NativeAdrenoVm.cpp':
            if os.environ.get('R26_C2') == '1':
                text = '#define R26_K5_SKIP 1  /* NM-R26 C2 */\n' + text
            text = _replace_once(
                text,
                '#include "NativeAdrenoVm.h"',
                '#include "NativeAdrenoVm.h"\n' + (Path(__file__).parent / 'r127-gpu-import.inc').read_text(),
                'r8b imported scanout registry',
            )
            anchor='    if(next_handle_==UINT64_MAX)return kIOReturnNoResources;'
            text=_replace_once(text,anchor,anchor+'\n    R127Reservation scanout; if(!scanout.reserve(memory,permissions,writeback))return kIOReturnNoMemory;', 'reserve scanout before device map')
            text = _replace_once(
                text,
                '    record->handle=next_handle_++;',
                '    record->handle=next_handle_++;\n    r127NoteMap(this,memory,record->handle,scanout);',
                'r8b GPU import map',
            )
            text = _replace_once(
                text,
                '    if(!erase(record))return fail(ArmSmmu4KStateMismatch);',
                '    if(!erase(record))return fail(ArmSmmu4KStateMismatch);\n'
                '    r127ForgetMap(this,record->memory,record->handle,record->permissions,record->writeback);',
                'r8b GPU import unmap',
            )
        if p.name == 'NativeAdrenoPublish.cpp':
            text = _replace_once(
                text,
                '    NativeAdrenoVm *vm=nullptr;\n    NativeAdrenoSubmit *submit=nullptr;',
                '    NativeAdrenoVm *r127Server=nullptr;\n    NativeAdrenoVm *vm=nullptr;\n    NativeAdrenoSubmit *submit=nullptr;',
                'r8b compositor VM',
            )
            text = _replace_once(
                text,
                'core_=core;core=nullptr;space_=space;space=nullptr;row_=row;kernel_=kernel;live_=true;ok=true;',
                'core_=core;core=nullptr;space_=space;space=nullptr;row_=row;kernel_=kernel;live_=true;ok=true;\n'
                '            if(server && row==0)g.r127Server=vm;',
                'r8b compositor open',
            )
            text = _replace_once(
                text,
                '        const uint64_t peak=core_->windowPeak();',
                '        if(space_ && g.r127Server==space_->vm())g.r127Server=nullptr;\n        const uint64_t peak=core_->windowPeak();',
                'r8b compositor close',
            )
            text += '\n' + (Path(__file__).parent / 'r127-gpu-ready.inc').read_text()
        from c41_stack import stack_gpu
        text = overlay.stage(p.name, stack_gpu(p.name, text))
        if not dst.is_file() or dst.read_text() != text:
            dst.write_text(text)
        return dst

    sources = [
        sm8550 / 'kits/Sm8550Platform/ShengGmu.c',
        sm8550 / 'kits/Sm8550Platform/ShengGmuCommandDb.c',
        sheng / 'package/ShengGmuVotes.c',
        mainline / 'kits/AdrenoFirmware/AdrenoHfi.c',
        mainline / 'kits/AdrenoFirmware/AdrenoHfiStartup.c',
        mainline / 'kits/AdrenoFirmware/AdrenoHfiVotes.c',
        mainline / 'kits/AdrenoFirmware/AdrenoFirmware.c',
        *sorted((mainline / 'kits/ArmSmmu4K').glob('ArmSmmu4K*.c')),
        mainline / 'kits/AdrenoPM4/AdrenoPM4.c',
        sheng / 'package/BootLatencyTrace.c',
        sheng / 'package/GpuMemoryPool.cpp',
        sheng / 'package/GpuPowerProbe.cpp',
        *sorted(
            p for p in adreno_source.glob('NativeAdreno*.cpp')
            if p.name not in ('NativeAdrenoClient.cpp', 'NativeAdrenoAccelerator.cpp')
        ),
    ]
    sources = [
        Path(__file__).resolve().parent / 'NativeAdrenoVm.cpp' if p.name == 'NativeAdrenoVm.cpp' else p
        for p in sources
    ]

    inc_flags = [
        '-I', str(gen_dir),
        '-I', str(sheng / 'package'),
        '-I', str(sm8550 / 'kits/Sm8550Platform'),
        '-I', str(mainline / 'kits/AdrenoFirmware'),
        '-I', str(mainline / 'kits/AdrenoPM4'),
        '-I', str(mainline / 'kits/ArmSmmu4K'),
        '-I', str(pdx_inc),
        '-I', str(adreno_source),
        '-I', str(tree / '.cache/xnu-work/osfmk'),
    ]
    extra_flags = [
        f'-DNATIVE_GPU_BUILD_ID=0x{trace_id}ULL',
        '-mgeneral-regs-only', '-fstack-usage',
        '-Wno-unused-parameter',
        '-Wno-unused-function',
        '-Wno-missing-designated-field-initializers',
        '-Wno-unused-but-set-global',
        '-Wno-c99-designator',
        '-Wno-reorder-init-list',
        '-Wno-deprecated-enum-enum-conversion',
        '-Wno-unnecessary-virtual-specifier',
        '-Wno-shadow-header',
        '-Wno-sign-conversion',
        '-Wno-format',
    ]

    objs = []
    for orig in sources:
        staged = stage_src(orig)
        obj = obj_dir / (orig.stem + ('.kit.o' if orig.suffix == '.c' else '.o'))
        if obj.is_file() and obj.stat().st_mtime >= pdx_headers_mtime and obj.stat().st_mtime >= orig.stat().st_mtime and obj.stat().st_mtime >= staged.stat().st_mtime:
            objs.append(obj)
            continue
        rec = c_rec if orig.suffix == '.c' else cpp_rec
        cmd = build_cmd_from_record(rec, staged, obj, inc_flags, {}, extra_flags)
        run_cmd(cmd, Path(rec['directory']), log_dir / f'compile-gpu-{orig.stem}.log')
        objs.append(obj)

    # Embed PDX234 GMU/SQE/ZAP firmware in __DATA,__firmware
    asm_lines = ['.section __DATA,__firmware']
    for label, (fname, exp_bytes, exp_sha) in PDX234_FIRMWARE.items():
        fw_path = firmware_dir / fname
        blob = fw_path.read_bytes()
        if len(blob) != exp_bytes or hashlib.sha256(blob).hexdigest() != exp_sha:
            raise ValueError(f'PDX234 firmware mismatch for {fw_path}: size={len(blob)} sha256={hashlib.sha256(blob).hexdigest()}')
        asm_lines += [
            '.p2align 12',
            f'.globl {label}',
            f'{label}:',
            f'.incbin {json.dumps(str(fw_path))}',
            f'{label}_end:',
            '.p2align 3',
            f'.globl {label}_size',
            f'{label}_size:',
            f'.quad {label}_end-{label}',
        ]
    fw_s = out_dir / 'firmware.S'
    fw_s.write_text('\n'.join(asm_lines) + '\n')
    fw_o = obj_dir / 'firmware.o'
    clang_bin = Path(cpp_rec['arguments'][0])
    sysroot = tree / '.cache/fakeroot'
    run_cmd([str(clang_bin), '--target=arm64e-apple-ios27.0', '-isysroot', str(sysroot), '-c', str(fw_s), '-o', str(fw_o)],
            Path(cpp_rec['directory']), log_dir / 'asm-gpu-firmware.log')
    objs.append(fw_o)

    lib_gpu = out_dir / 'libAdreno740.a'
    lib_gpu.unlink(missing_ok=True)
    subprocess.run([str(ar_bin), 'rcs', str(lib_gpu), *(str(o) for o in objs)], check=True)
    print(f'Built {lib_gpu} ({lib_gpu.stat().st_size} bytes, {len(objs)} objects)', flush=True)

    # Build late-init AGXAccelerator against D27 IOAcceleratorES
    acc_orig = adreno_source / 'NativeAdrenoAccelerator.cpp'
    acc_src = stage_src(acc_orig)
    acc_raw_o = obj_dir / 'NativeAdrenoAccelerator.o'
    acc_late_o = obj_dir / 'NativeAdrenoAccelerator.late.o'
    acc_cmd = build_cmd_from_record(
        cpp_rec,
        acc_src,
        acc_raw_o,
        ['-I', str(mainline / 'drivers/AdrenoMetal'), '-I', str(tree / '.cache/xnu-work/osfmk')],
        {'NATIVE_ACCELERATOR_BASE': 'IOAcceleratorES'},
        ['-Wno-unused-parameter', '-Wno-unnecessary-virtual-specifier', '-Wno-c99-designator',
         '-Wno-reorder-init-list', '-Wno-deprecated-enum-enum-conversion', '-Wno-overloaded-virtual', '-Wno-shadow-header'],
    )
    run_cmd(acc_cmd, Path(cpp_rec['directory']), log_dir / 'compile-gpu-NativeAdrenoAccelerator.log')
    strip_mod_init(objcopy_bin, acc_raw_o, acc_late_o, acc_orig.name)

    bindings = {
        '__ZN15IOAcceleratorESC2EPK11OSMetaClass': int(abi['protected_compatible_constructor_aliases'][0], 16),
        '__ZN15IOAcceleratorESD2Ev': int(abi['nondeleting_destructor'], 16),
        '__ZN15IOAcceleratorES10gMetaClassE': int(abi['metaclass'], 16),
    }
    text_s, addr_s = '.text\n.p2align 2\n', ''
    for sym, va in sorted(bindings.items()):
        if sym.endswith('gMetaClassE'):
            addr_s += f'.globl {sym}\n.set {sym}, {va:#x}\n'
        else:
            addr_s += f'.globl {sym}.original\n.set {sym}.original, {va:#x}\n'
            text_s += f'.globl {sym}\n{sym}:\n bti c\n b {sym}.original\n'
    b_s, a_s = out_dir / 'accel-bindings.S', out_dir / 'accel-addresses.S'
    b_o, a_o = obj_dir / 'accel-bindings.o', obj_dir / 'accel-addresses.o'
    b_s.write_text(text_s)
    a_s.write_text(addr_s)
    for src_s, dst_o, lbl in ((b_s, b_o, 'accel-bindings'), (a_s, a_o, 'accel-addresses')):
        run_cmd([str(clang_bin), '--target=arm64e-apple-ios27.0', '-isysroot', str(sysroot), '-c', str(src_s), '-o', str(dst_o)],
                Path(cpp_rec['directory']), log_dir / f'asm-{lbl}.log')

    lib_acc = out_dir / 'libAdreno740Accelerator.late.a'
    lib_acc.unlink(missing_ok=True)
    subprocess.run([str(ar_bin), 'rcs', str(lib_acc), str(acc_late_o), str(b_o), str(a_o)], check=True)
    print(f'Built {lib_acc} ({lib_acc.stat().st_size} bytes)', flush=True)
    return lib_gpu, lib_acc
