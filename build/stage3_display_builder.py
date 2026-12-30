#!/usr/bin/env python3
"""D27 Stage 3 display (IOMobileFramebufferLegacy/NativeLegacyDisplay) and KeyStore builder."""
import ast
import collections
import concurrent.futures
import hashlib
import importlib.util
import json
import os
import shutil
import struct
import subprocess
import sys
from pathlib import Path

_PDX_CLEAN_ROOT = Path(os.environ.get('PDX_CLEAN_ROOT', '${PDX_CLEAN_ROOT}'))
_PDX_ATH12K_INC = (
    Path(os.environ['PDX_ATH12K_DIR']) / 'include' if os.environ.get('PDX_ATH12K_DIR')
    else ((Path(__file__).resolve().parent.parent / 'drivers/ath12k-wifi/include')
          if (Path(__file__).resolve().parent.parent / 'drivers/ath12k-wifi/include').is_dir()
          else Path('${PDX_WORK_ROOT}/ath12k-mega-G/include'))
)

D27_KC_SHA256 = 'c28f4fc9b83cde00087e81f890c82d566b9e98b5ac228dfecd83afdf34070445'


def _parse_depfile(dep_path: Path) -> list[Path] | None:
    if not dep_path.is_file():
        return None
    raw = dep_path.read_text(errors='ignore').replace('\\\n', ' ')
    colon = raw.find(':')
    if colon < 0:
        return None
    rest = raw[colon + 1:].strip()
    if not rest:
        return None
    # Handle escaped spaces in make depfiles
    tokens = []
    cur = []
    i = 0
    n = len(rest)
    while i < n:
        ch = rest[i]
        if ch == '\\' and i + 1 < n and rest[i + 1] in (' ', '\t', '#'):
            cur.append(rest[i + 1])
            i += 2
        elif ch in (' ', '\t', '\n', '\r'):
            if cur:
                tokens.append(''.join(cur))
                cur = []
            i += 1
        else:
            cur.append(ch)
            i += 1
    if cur:
        tokens.append(''.join(cur))
    return [Path(t) for t in tokens]


def _file_sha_cached(path: Path, cache: dict[str, str]) -> str | None:
    key = str(path)
    hit = cache.get(key)
    if hit is not None:
        return hit
    if not path.is_file():
        return None
    h = hashlib.sha256(path.read_bytes()).hexdigest()
    cache[key] = h
    return h


def _compute_unit_digest(cmd: list[str], cwd: Path, deps: list[Path], sha_cache: dict[str, str]) -> str | None:
    h = hashlib.sha256()
    h.update(('\0'.join(cmd) + '\0' + str(cwd)).encode())
    for dep in sorted({str(d if d.is_absolute() else (cwd / d).resolve()) for d in deps}):
        fsha = _file_sha_cached(Path(dep), sha_cache)
        if fsha is None:
            return None
        h.update(dep.encode() + b'\0' + fsha.encode() + b'\n')
    return h.hexdigest()


def _write_if_changed_display(path: Path, content: str) -> None:
    if not path.is_file() or path.read_text() != content:
        path.write_text(content)

def harden_sony_direct_scanout(source: str) -> str:
    """Apply the Sony overrides to the hash-checked, generated GOP source."""
    def replace(old: str, new: str) -> None:
        nonlocal source
        if source.count(old) != 1:
            raise ValueError(f'Sony direct scanout source differs at {old[:80]!r}')
        source = source.replace(old, new, 1)

    replace(
        'extern "C" volatile uint32_t native_ufs_dpu_state __attribute__((weak_import));',
        'extern "C" bool native_ufs_dpu_ready(void) __attribute__((weak_import));',
    )
    replace(
        '''    bool directOn=false,directBoot=true;
    static constexpr uint32_t kVig[2]={0x4000,0x6000},kCtlFlush=0x15018,kBootIova=0xb8000000U,kBootStride=0x2fa0;''',
        '''    bool directOn=false,directBoot=true,directFault=false,bootRestorePending=false;
    struct PipeScanout { uint32_t address, stride; };
    PipeScanout bootScanout[2]={};
    uint32_t pendingStride=0;
    static constexpr uint32_t kVig[2]={0x4000,0x6000},kCtlFlush=0x15018,kVigFlush=3;
    bool captureBootScanout(const volatile uint32_t *registers) {
        PE_Video video={};
        if(!registers || !bootMapping || PE_current_console(&video) || video.v_rotate || video.v_depth!=32 ||
           video.v_baseAddr!=bootMapping->getPhysicalAddress() || video.v_baseAddr>UINT32_MAX ||
           !video.v_rowBytes || video.v_rowBytes>0xffff)return false;
        if(registers[0]!=0x90000000 || registers[0x150f4/4]!=6 ||
           !(registers[0x15014/4]&(1u<<17)) || registers[kCtlFlush/4])return false;
        for(unsigned pipe=0;pipe<2;++pipe) {
            const uint32_t v=kVig[pipe];
            const uint32_t address=registers[(v+0x14)/4], stride=registers[(v+0x24)/4];
            if(address!=video.v_baseAddr || stride!=video.v_rowBytes || registers[(v+0x18)/4]!=0 ||
               registers[(v+0x30)/4]!=0x000237ff || registers[(v+0x34)/4]!=0x03020001 ||
               registers[(v+0x38)/4]!=0x80000000)return false;
            bootScanout[pipe]={address,stride};
        }
        return true;
    }''',
    )
    replace(
        '''        if(mode<2 || !&native_ufs_dpu_map || !&native_ufs_dpu_state || !(native_ufs_dpu_state>>31) || !primary)return;
        IODeviceMemory *memory=IODeviceMemory::withRange(0xae01000,0x8f000);''',
        '''        if(mode<2 || !primary || !&native_ufs_dpu_map || !&native_ufs_dpu_ready || !native_ufs_dpu_ready())return;
        Sony069DisplayProducer reservation;
        if(!reservation.acquired || native_sony_display069_observed_hz()!=120)return;
        IODeviceMemory *memory=IODeviceMemory::withRange(0xae01000,0x83000);''',
    )
    replace(
        '        directPages=static_cast<uint64_t *>(IOMallocData(8192*sizeof(uint64_t)));',
        '''        if(!mdpMap || !captureBootScanout(reinterpret_cast<volatile uint32_t *>(mdpMap->getVirtualAddress()))) {
            OSSafeReleaseNULL(mdpMap);
            return;
        }
        directPages=static_cast<uint64_t *>(IOMallocData(8192*sizeof(uint64_t)));''',
    )
    replace(
        '        if(!mdpMap || !directPages || !latchTimer || !fenceTimer || loop->addEventSource(fenceTimer)!=kIOReturnSuccess || loop->addEventSource(latchTimer)!=kIOReturnSuccess) {',
        '''        const bool fenceAdded=fenceTimer && loop->addEventSource(fenceTimer)==kIOReturnSuccess;
        if(!directPages || !latchTimer || !fenceAdded || loop->addEventSource(latchTimer)!=kIOReturnSuccess) {
            if(fenceAdded)loop->removeEventSource(fenceTimer);''',
    )
    replace(
        '''    void flip(uint32_t iova,uint32_t stride) {
        shownStride=stride;
        for(uint32_t vig:kVig){mdp[(vig+0x14)/4]=iova;mdp[(vig+0x24)/4]=stride&0xffff;}
        __asm__ volatile("dsb sy" ::: "memory");
        mdp[kCtlFlush/4]=0x3;
        __asm__ volatile("dsb sy" ::: "memory");
    }''',
        '''    void programScanout(const PipeScanout (&pipes)[2]) {
        for(unsigned pipe=0;pipe<2;++pipe) {
            const uint32_t v=kVig[pipe];
            mdp[(v+0x14)/4]=pipes[pipe].address;
            mdp[(v+0x24)/4]=pipes[pipe].stride;
        }
        __asm__ volatile("dsb sy" ::: "memory");
        mdp[kCtlFlush/4]=kVigFlush;
        __asm__ volatile("dsb sy" ::: "memory");
    }
    void flip(uint32_t iova,uint32_t stride) {
        const PipeScanout pipes[2]={{iova,stride},{iova,stride}};
        programScanout(pipes);
    }''',
    )
    replace(
        '''        if(!latchRequest)return;
        uint64_t ns=0;absolutetime_to_nanoseconds(mach_absolute_time()-latchStart,&ns);
        gpuTraceEvent(GpuTraceDisplayLatch,0,traceId(latchRequest),mdp[kCtlFlush/4],ns,shownSlot,pendingSlot);
        if((mdp[kCtlFlush/4]&0x3) && ns<50000000ull){latchTimer->setTimeoutUS(500);return;}
        if(ns>=50000000ull)native_legacy_direct[3]=native_legacy_direct[3]+1;''',
        '''        if(directFault || (!latchRequest && !bootRestorePending))return;
        uint64_t ns=0;
        absolutetime_to_nanoseconds(mach_absolute_time()-latchStart,&ns);
        const uint32_t flush=mdp[kCtlFlush/4];
        gpuTraceEvent(GpuTraceDisplayLatch,0,latchRequest?traceId(latchRequest):0,flush,ns,shownSlot,pendingSlot);
        if(ns>=50000000ull) {
            native_legacy_direct[3]=native_legacy_direct[3]+1;
            // An unconfirmed latch leaves hardware ownership uncertain. Pin both slots.
            directFault=true;
            return;
        }
        if(flush&kVigFlush){latchTimer->setTimeoutUS(500);return;}
        if(bootRestorePending) {
            bootRestorePending=false;
            directBoot=true;
            shownSlot=-1;
            native_legacy_direct[8]=native_legacy_direct[8]+1;
            transferred=false;
            kickSwapQueue();
            return;
        }
        shownStride=pendingStride;
        directBoot=false;''',
    )
    replace(
        '''    void directToBoot() {
        if(!directOn || directBoot)return;
        flip(kBootIova,kBootStride);directBoot=true;shownSlot=-1;
        native_legacy_direct[8]=native_legacy_direct[8]+1;
    }''',
        '''    bool directToBoot() {
        if(directFault || latchRequest || bootRestorePending)return false;
        if(!directOn || directBoot)return true;
        bootRestorePending=true;
        transferred=true;
        latchStart=mach_absolute_time();
        programScanout(bootScanout);
        latchTimer->setTimeoutUS(500);
        return false;
    }''',
    )
    replace(
        '        directToBoot();latchRequest=nullptr;pendingSlot=-1;',
        '''        latchRequest=nullptr;
        if(bootRestorePending || shownSlot>=0 || pendingSlot>=0)directFault=true;''',
    )
    replace(
        '        if(transferred){stat(2);return;}',
        '        if(transferred || directFault){stat(2);return;}',
    )
    replace(
        '''            directToBoot();
            if(!native_legacy_fill_pixels''',
        '''            if(!directToBoot())return;
            if(!native_legacy_fill_pixels''',
    )
    replace(
        '''        if(directOn && !half && !gpuBypass && latchRequest)stat(5);
        if(directOn && !half && !gpuBypass && !latchRequest) {''',
        '''        const bool directBgra=native_legacy_surface_format(surface)==0x42475241 &&
            native_legacy_surface_planes(surface)==0 && sourceStride<=0xffff;
        if(directOn && directBgra && !gpuBypass && latchRequest)stat(5);
        if(directOn && directBgra && !gpuBypass && !latchRequest) {''',
    )
    replace(
        '                flip(directSlots[slot].iova,uint32_t(sourceStride));directBoot=false;',
        '''                pendingStride=uint32_t(sourceStride);
                flip(directSlots[slot].iova,pendingStride);''',
    )
    replace(
        '''        directToBoot();
        stat(7);''',
        '''        if(!directToBoot())return;
        stat(7);''',
    )
    replace(
        '''        native_legacy_swap_timeouts=native_legacy_swap_timeouts+1;
        if(fenceTimer)''',
        '''        native_legacy_swap_timeouts=native_legacy_swap_timeouts+1;
        if(latchRequest || bootRestorePending) {
            directFault=true;
            latchRequest=nullptr;
            if(latchTimer)latchTimer->cancelTimeout();
        }
        if(fenceTimer)''',
    )
    replace(
        '        startVsync();startDirect();',
        '        startVsync();',
    )
    replace(
        '''            native_legacy_set_refresh_properties(display);
            return kIOReturnSuccess;''',
        '''            native_legacy_set_refresh_properties(display);
            display->startDirect();
            return kIOReturnSuccess;''',
    )
    return source


PROTOTYPES = {
    'isMainDisplay': 'bool isMainDisplay()',
    'getDotPitch': 'IOReturn getDotPitch(uint32_t *)',
    'supportedFrameInfo': 'IOReturn supportedFrameInfo(uint32_t,uint32_t *,char *,uint32_t *)=0',
    'getDisplayDimensions': 'void getDisplayDimensions(uint32_t *,uint32_t *)',
    'startHardware': 'bool startHardware()',
    'kickSwapQueue': 'void kickSwapQueue()',
    'completeCurrentSwap': 'void completeCurrentSwap()',
    'validateSwap': 'bool validateSwap(const OriginalLegacySwapRequest *)',
    'getRefreshAttributes': 'bool getRefreshAttributes(uint64_t *,bool)',
    'collectCompletionReports': 'IOReturn collectCompletionReports(uint32_t,void *,uint32_t *,uint32_t)=0',
    'applyStateRequest': 'int applyStateRequest(OriginalLegacyStateRequest *,bool)',
    'cancelSwapsAfterTimeout': 'bool cancelSwapsAfterTimeout()',
    'create_default_fb_surface': 'void create_default_fb_surface()',
}


def discriminator(name: str) -> int:
    """clang ptrauth_string_discriminator: SipHash-2-4 modulo 0xffff plus one."""
    mask = (1 << 64) - 1
    key = bytes([0xb5, 0xd4, 0xc9, 0xeb, 0x79, 0x10, 0x4a, 0x79, 0x6f, 0xec, 0x8b, 0x1b, 0x42, 0x87, 0x81, 0xd4])
    k0, k1 = struct.unpack('<2Q', key)
    v = [0x736f6d6570736575 ^ k0,
         0x646f72616e646f6d ^ k1,
         0x6c7967656e657261 ^ k0,
         0x7465646279746573 ^ k1]
    rotl = lambda x, b: ((x << b) | (x >> (64 - b))) & mask

    def rounds(n: int):
        for _ in range(n):
            v[0] = (v[0] + v[1]) & mask
            v[1] = rotl(v[1], 13) ^ v[0]
            v[0] = rotl(v[0], 32)
            v[2] = (v[2] + v[3]) & mask
            v[3] = rotl(v[3], 16) ^ v[2]
            v[0] = (v[0] + v[3]) & mask
            v[3] = rotl(v[3], 21) ^ v[0]
            v[2] = (v[2] + v[1]) & mask
            v[1] = rotl(v[1], 17) ^ v[2]
            v[2] = rotl(v[2], 32)

    data = name.encode()
    full = len(data) & ~7
    for i in range(0, full, 8):
        m = struct.unpack_from('<Q', data, i)[0]
        v[3] ^= m
        rounds(2)
        v[0] ^= m
    b = (len(data) << 56) & mask
    for i, c in enumerate(data[full:]):
        b |= c << (8 * i)
    v[3] ^= b
    rounds(2)
    v[0] ^= b
    v[2] ^= 0xff
    rounds(4)
    return (v[0] ^ v[1] ^ v[2] ^ v[3]) % 0xffff + 1


def _decode_adrp_add(pc: int, code: bytes) -> int:
    """Decode ADRP Xn, page + ADD Xn, Xn, #imm12 at instruction offsets 4 and 8 after BTI."""
    w0, w1, w2 = struct.unpack_from('<3I', code, 0)
    if w0 == 0xd503245f:  # bti c
        adrp, add, adrp_pc = w1, w2, pc + 4
    else:
        adrp, add, adrp_pc = w0, w1, pc
    if (adrp & 0x9f000000) != 0x90000000:
        raise ValueError(f'Expected ADRP at {adrp_pc:#x}, got {adrp:#x}')
    immhi = (adrp >> 5) & 0x7ffff
    immlo = (adrp >> 29) & 0x3
    imm21 = (immhi << 2) | immlo
    if imm21 & (1 << 20):
        imm21 -= (1 << 21)
    page = (adrp_pc & ~0xfff) + (imm21 << 12)
    rd = adrp & 0x1f
    if (add & 0xffc00000) != 0x91000000 or ((add >> 5) & 0x1f) != rd:
        raise ValueError(f'Expected ADD matching x{rd} after ADRP, got {add:#x}')
    imm12 = (add >> 10) & 0xfff
    if (add >> 22) & 1:
        imm12 <<= 12
    return page + imm12


def build_d27_legacy_display_abi(
    kc_path: Path,
    template_abi_path: Path,
    prelink_dir: Path,
    out_abi_path: Path,
) -> dict:
    """Translate IOMobileFramebufferLegacy ABI table from sheng template to unslid D27 kernelcache."""
    sys.path.insert(0, str(prelink_dir))
    from kc_image import Image

    kc_raw = kc_path.read_bytes()
    kc_sha = hashlib.sha256(kc_raw).hexdigest()
    if kc_sha != D27_KC_SHA256:
        raise ValueError(f'Unexpected D27 kernelcache sha256: {kc_sha}')

    templ = json.loads(template_abi_path.read_text())
    kc = Image(kc_raw)
    fix = kc.fixups()

    iomfb = Image(kc_raw, kc.entries['com.apple.iokit.IOMobileGraphicsFamily'][1])
    iosurf = Image(kc_raw, kc.entries['com.apple.iokit.IOSurface'][1])
    iomfb_text = next(s for s in iomfb.sections if s['segment'] == '__TEXT_EXEC' and s['name'] == '__text')
    iomfb_const = next(s for s in iomfb.sections if s['segment'] == '__DATA_CONST' and s['name'] == '__const')
    iosurf_text = next(s for s in iosurf.sections if s['segment'] == '__TEXT_EXEC' and s['name'] == '__text')

    expected_divs = [int(d, 16) for _, d in templ['slots']]
    caller_pure = {int(k) for k in templ.get('caller_diversity', {})}

    hits = []
    for va in range(iomfb_const['va'], iomfb_const['va'] + iomfb_const['size'] - len(expected_divs) * 8, 8):
        f186 = fix.get(va + 8 * 186)
        if not f186 or f186[1:3] != (1, 0) or f186[3] != expected_divs[186]:
            continue
        ok = True
        for i, ed in enumerate(expected_divs):
            f = fix.get(va + 8 * i)
            if not f or f[1:3] != (1, 0) or (i not in caller_pure and f[3] != ed):
                ok = False
                break
        if ok:
            hits.append(va)
    if len(hits) != 1:
        raise ValueError(f'Expected unique D27 IOMobileFramebufferLegacy vtable, got {[hex(h) for h in hits]}')

    d27_vtable = hits[0]
    d27_tv = d27_vtable - 16
    caller_divs = templ.get('caller_diversity', {})
    slots = [
        [
            hex(fix[d27_vtable + 8 * i][0]),
            caller_divs[str(i)]['diversity'] if str(i) in caller_divs else hex(fix[d27_vtable + 8 * i][3]),
        ]
        for i in range(len(expected_divs))
    ]

    slot_186_new = fix[d27_vtable + 8 * 186][0]
    slot_186_old = int(templ['slots'][186][0], 16)
    iomfb_delta = slot_186_new - slot_186_old

    iosurf_checks = [
        (int(a, 16), h)
        for a, h in templ['checks']
        if not (iomfb_text['va'] <= int(a, 16) + iomfb_delta < iomfb_text['va'] + iomfb_text['size']
                and kc.read(int(a, 16) + iomfb_delta, len(bytes.fromhex(h))).hex() == h)
    ]
    iosurf_bytes = kc.read(iosurf_text['va'], iosurf_text['size'])
    first_old, first_hex = iosurf_checks[0]
    first_pat = bytes.fromhex(first_hex)
    iosurf_deltas = []
    pos = 0
    while True:
        hit = iosurf_bytes.find(first_pat, pos)
        if hit < 0:
            break
        cand_delta = (iosurf_text['va'] + hit) - first_old
        if all(
            iosurf_text['va'] <= oa + cand_delta < iosurf_text['va'] + iosurf_text['size']
            and kc.read(oa + cand_delta, len(bytes.fromhex(hx))).hex() == hx
            for oa, hx in iosurf_checks
        ):
            iosurf_deltas.append(cand_delta)
        pos = hit + 4
    if len(iosurf_deltas) != 1:
        raise ValueError(f'Expected unique iosurf_delta from checks, got {[hex(d) for d in iosurf_deltas]}')
    iosurf_delta = iosurf_deltas[0]

    # Slot 7 is OSObject::getMetaClass() -> ADRP+ADD yields gMetaClass.
    g_meta = _decode_adrp_add(fix[d27_vtable + 8 * 7][0], kc.read(fix[d27_vtable + 8 * 7][0], 16))
    pure_target = fix[d27_vtable + 8 * min(caller_pure)][0]
    for p_idx in caller_pure:
        if fix[d27_vtable + 8 * p_idx][0] != pure_target:
            raise ValueError(f'Pure slot {p_idx} does not match pure target')

    bindings = {}
    for name, old_s in templ['bindings'].items():
        old_v = int(old_s, 16)
        if name == '__ZTV25IOMobileFramebufferLegacy':
            bindings[name] = hex(d27_tv)
        elif name == '__ZN25IOMobileFramebufferLegacy10gMetaClassE':
            bindings[name] = hex(g_meta)
        elif 'surface' in name:
            nv = old_v + iosurf_delta
            if not (iosurf_text['va'] <= nv < iosurf_text['va'] + iosurf_text['size']):
                raise ValueError(f'Translated {name}={nv:#x} outside IOSurface text')
            bindings[name] = hex(nv)
        else:
            nv = old_v + iomfb_delta
            if not (iomfb_text['va'] <= nv < iomfb_text['va'] + iomfb_text['size']):
                raise ValueError(f'Translated {name}={nv:#x} outside IOMobileGraphicsFamily text')
            bindings[name] = hex(nv)

    # DPU4 c4: plane accessors and copyValue(const char *, uint32_t *) are not in the
    # template. The distances from getPlaneCount were read out of this kernelcache;
    # check the instruction that loads the field (or the call shape) before using one.
    pc = int(bindings['_native_legacy_surface_planes'], 16)
    for name, off, at, want in (
        ('_native_legacy_surface_plane_offset', 0x12c, 0x9c, 0xf9400d00),   # ldr x0, [x8, #0x18]
        ('_native_legacy_surface_plane_size', 0x1f8, 0x9c, 0xf9401500),     # ldr x0, [x8, #0x28]
        ('_native_legacy_surface_plane_width', 0x2c4, 0x9c, 0xf9400100),    # ldr x0, [x8]
        ('_native_legacy_surface_plane_height', 0x390, 0x9c, 0xf9400500),   # ldr x0, [x8, #0x8]
        ('_native_legacy_surface_plane_stride', 0x5f4, 0x9c, 0xf9401100),   # ldr x0, [x8, #0x20]
        ('_native_legacy_surface_plane_element', 0x6c0, 0x9c, 0x79406100),  # ldrh w0, [x8, #0x30]
        ('_native_legacy_surface_copy_value', 0x6068, 0x18, 0xaa0203f4),    # mov x20, x2
    ):
        va = pc + off
        entry = struct.unpack('<2I', kc.read(va, 8))
        got = struct.unpack('<I', kc.read(va + at, 4))[0]
        if entry != (0xd503245f, 0xd503237f) or got != want:
            raise ValueError(f'IOSurface accessor {name} at {va:#x}: {entry[0]:#x} {entry[1]:#x} {got:#x}')
        bindings[name] = hex(va)

    checks = []
    for old_s, exp in templ['checks']:
        ov = int(old_s, 16)
        cand_iomfb = ov + iomfb_delta
        cand_iosurf = ov + iosurf_delta
        if iomfb_text['va'] <= cand_iomfb < iomfb_text['va'] + iomfb_text['size']:
            nv = cand_iomfb
        elif iosurf_text['va'] <= cand_iosurf < iosurf_text['va'] + iosurf_text['size']:
            nv = cand_iosurf
        else:
            raise ValueError(f'Check {old_s} did not map into iomfb or iosurf text')
        actual = kc.read(nv, len(bytes.fromhex(exp))).hex()
        if actual != exp:
            raise ValueError(f'Check mismatch at {nv:#x}: {actual} != {exp}')
        checks.append([hex(nv), exp])

    templ_pure = int(templ['slots'][214][0], 16)
    for i in range(168, len(expected_divs)):
        t_old = int(templ['slots'][i][0], 16)
        t_new = int(slots[i][0], 16)
        if t_old == templ_pure or t_new == pure_target:
            if not (t_old == templ_pure and t_new == pure_target):
                raise ValueError(f'Pure slot {i} mismatch: old={t_old:#x} new={t_new:#x}')
        elif t_old + iomfb_delta != t_new:
            raise ValueError(f'Slot {i} target delta mismatch')

    abi = {
        'kernelcache_sha256': kc_sha,
        'collection_slide': '0x0',
        'vtable': hex(d27_vtable),
        'instance_size': templ['instance_size'],
        'pure_target': hex(pure_target),
        'slots': slots,
        'methods': templ['methods'],
        'leaves': templ['leaves'],
        'bindings': bindings,
        'checks': checks,
        'display': templ['display'],
        'request': templ['request'],
        'names': templ['names'],
        'caller_diversity': templ['caller_diversity'],
    }
    out_abi_path.parent.mkdir(parents=True, exist_ok=True)
    out_abi_path.write_text(json.dumps(abi, indent=2) + '\n')
    print(
        f'Generated D27 ABI {out_abi_path}: vtable={hex(d27_vtable)}, '
        f'gMetaClass={hex(g_meta)}, checks={len(checks)}/{len(checks)}',
        flush=True,
    )
    return abi


def generate_legacy_framebuffer_header(abi: dict, out_dir: Path) -> Path:
    """Emit OriginalLegacyFramebufferABI.h matching D27 slot layout and PAC discriminators."""
    slots = [(int(t, 16), int(d, 16)) for t, d in abi['slots']]
    by_slot = {slot: name for name, slot in abi['methods'].items()}
    pure_target = int(abi['pure_target'], 16)
    pure = {i for i, (t, _) in enumerate(slots) if t == pure_target}
    D, R = abi['display'], abi['request']

    renames = []
    for base, (name, suffix) in abi['names'].items():
        mangled = f'_ZN25IOMobileFramebufferLegacy{len(name)}{name}{suffix}'
        slot = abi['methods'].get(base) or int(base[len('opaque'):])
        if discriminator(mangled) != slots[slot][1]:
            raise ValueError(f'Discriminator mismatch for {mangled} at slot {slot}')
        renames.append(f'#define {base} {name}\n')

    leaves = ' '.join(f'LEAF({i})' for i in abi['leaves'])
    inst_sz = abi['instance_size']
    header = f'''// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once
#include <IOKit/IOService.h>
#include <libkern/libkern.h>
extern "C" OSObject *native_legacy_default_surface_create(OSObject *,uint32_t,uint32_t);
struct OriginalLegacySwapRequest;
struct OriginalLegacyStateRequest {{uint32_t skipRequested,requested,skipPowered,powered;uint8_t changed;uint8_t pad[11];}};
static constexpr unsigned kLegacyVsyncClients={D['vsync_clients']};
static constexpr unsigned kRequestRect0={R['rect0']},kRequestRect1={R['rect1']},kRequestMasks={R['masks']},kRequestOptions={R['options']},kRequestDims={R['dims']},kRequestSurfaces={R['surfaces']};
#define NATIVE_LEGACY_LEAVES(LEAF) {leaves}
#define NATIVE_LEGACY_DEFAULT_SURFACE 1
#define NATIVE_LEGACY_CANCEL_SWAPS 1
static constexpr unsigned kLegacyDefaultSurface={D['default_surface']};
{''.join(renames)}class IOMobileFramebufferLegacy : public IOService {{
 OSDeclareAbstractStructors(IOMobileFramebufferLegacy)
 unsigned char originalPrivate[{inst_sz}-sizeof(IOService)];
public:
 bool installDefaultSurface(uint32_t width,uint32_t height) {{
  auto self=reinterpret_cast<unsigned char *>(this);
  OSObject *root=nullptr,*surface=nullptr;
  memcpy(&surface,self+kLegacyDefaultSurface,sizeof(surface));
  if(surface)return true;
  memcpy(&root,self+{D['surface_root']},sizeof(root));
  if(!root)return false;
  surface=native_legacy_default_surface_create(root,width,height);
  if(!surface)return false;
  memcpy(self+kLegacyDefaultSurface,&surface,sizeof(surface));
  return true;
 }}
 void installBootDimensions(uint32_t width,uint32_t height) {{
  memcpy(reinterpret_cast<unsigned char *>(this)+{D['width']},&width,4);memcpy(reinterpret_cast<unsigned char *>(this)+{D['height']},&height,4);
 }}
 const OriginalLegacySwapRequest *pendingSwapRequest() const {{
  const OriginalLegacySwapRequest *request=nullptr;
  memcpy(&request,reinterpret_cast<const unsigned char *>(this)+{D['head']},sizeof(request));return request;
 }}
 bool activateOnlyPendingSwap(const OriginalLegacySwapRequest *request) {{
  auto self=reinterpret_cast<unsigned char *>(this);
  auto bytes=reinterpret_cast<const unsigned char *>(request);
  const void *current=nullptr,*head=nullptr,*tail=nullptr,*next=nullptr,*previous=nullptr;
  memcpy(&current,self+{D['current']},8);memcpy(&head,self+{D['head']},8);memcpy(&tail,self+{D['tail']},8);
  if(!request || current || head!=request)return false;
  memcpy(&next,bytes+{R['next']},8);memcpy(&previous,bytes+{R['prev']},8);
  if(previous!=self+{D['head']})return false;
  if(next) {{
   const void *link=self+{D['head']};
   memcpy(const_cast<unsigned char *>(reinterpret_cast<const unsigned char *>(next))+{R['prev']},&link,8);
  }} else if(tail!=bytes+{R['next']})return false;
  memcpy(self+{D['current']},&request,8);
  if(next) {{memcpy(self+{D['head']},&next,8);}}
  else {{const void *empty=nullptr,*emptyTail=self+{D['head']};memcpy(self+{D['head']},&empty,8);memcpy(self+{D['tail']},&emptyTail,8);}}
  return true;
 }}
 void free() override;
 bool init(OSDictionary *properties=nullptr) override;
 IOReturn setProperties(OSObject *) override;
 void systemWillShutdown(IOOptionBits) override;
 IOService *probe(IOService *,SInt32 *) override;
 bool start(IOService *) override;
 void stop(IOService *) override;
 IOWorkLoop *getWorkLoop() const override;
 IOReturn newUserClient(task_t,void *,UInt32,IOUserClient **) override;
 IOReturn setPowerState(unsigned long,IOService *) override;
'''
    for i in range(168, len(slots)):
        if i in by_slot:
            header += f' virtual {PROTOTYPES[by_slot[i]]};\n'
        elif i in pure:
            header += f' virtual __attribute__((noreturn)) void opaque{i}()=0;\n'
        else:
            header += f' virtual __attribute__((deprecated("Unclassified ABI: never call from source"))) void opaque{i}();\n'
    header += f'}};\nstatic_assert(sizeof(IOMobileFramebufferLegacy)=={inst_sz},"Actual original instance extent");\n'

    hdr_path = out_dir / 'OriginalLegacyFramebufferABI.h'
    hdr_path.write_text(header)
    return hdr_path


def generate_legacy_display_support(abi: dict, out_path: Path) -> Path:
    """Emit LegacyDisplaySupport27.cpp without duplicating BootLogDefaults.c's boot_progress_ext."""
    R = abi['request']
    layout_vals = ','.join(str(R[k]) for k in ('rect0', 'rect1', 'masks', 'options', 'dims', 'surfaces'))
    out_path.write_text(f'''// SPDX-License-Identifier: BSD-2-Clause-Patent
#include <IOKit/IOMemoryDescriptor.h>
#include <libkern/c++/OSDictionary.h>
#include <libkern/c++/OSNumber.h>
extern "C" const unsigned native_legacy_request_layout[6] = {{{layout_vals}}};
extern "C" IOMemoryDescriptor *native_legacy_surface_descriptor(OSObject *);
extern "C" OSObject *native_legacy_surface_create(OSObject *,void *,OSDictionary *);
extern "C" IOReturn native_legacy_surface_allocate(OSObject *);
extern "C" uint64_t native_legacy_surface_width(OSObject *),native_legacy_surface_height(OSObject *);
extern "C" uint64_t native_legacy_surface_stride(OSObject *);
extern "C" uint32_t native_legacy_surface_format(OSObject *),native_legacy_surface_planes(OSObject *);
extern "C" OSObject *native_legacy_default_surface_create(OSObject *root,uint32_t width,uint32_t height) {{
    if(!root || !width || !height || width>16384 || height>16384)return nullptr;
    const uint64_t stride=(uint64_t(width)*4+127)&~uint64_t(127);
    const uint64_t bytes=(stride*height+4095)&~uint64_t(4095);
    OSDictionary *properties=OSDictionary::withCapacity(6);
    if(!properties)return nullptr;
    const char *keys[]={{"IOSurfaceWidth","IOSurfaceHeight","IOSurfaceBytesPerRow",
                        "IOSurfaceBytesPerElement","IOSurfacePixelFormat","IOSurfaceAllocSize"}};
    const uint64_t values[]={{width,height,stride,4,0x42475241,bytes}};
    bool valid=true;
    for(unsigned i=0;i<6 && valid;++i) {{
        OSNumber *number=OSNumber::withNumber(values[i],64);
        valid=number && properties->setObject(keys[i],number);
        if(number)number->release();
    }}
    OSObject *surface=valid?native_legacy_surface_create(root,nullptr,properties):nullptr;
    properties->release();
    if(!surface){{printf("sheng-fb: default surface factory failed\\n");return nullptr;}}
    IOReturn status=native_legacy_surface_allocate(surface);
    IOMemoryDescriptor *memory=native_legacy_surface_descriptor(surface);
    valid=status==kIOReturnSuccess && memory && memory->getLength()>=bytes &&
          native_legacy_surface_width(surface)==width && native_legacy_surface_height(surface)==height &&
          native_legacy_surface_stride(surface)==stride && native_legacy_surface_format(surface)==0x42475241 &&
          native_legacy_surface_planes(surface)==0;
    printf("sheng-fb: default surface %p status 0x%x valid %u %ux%u stride %llu bytes %llu\\n",
           surface,status,valid,width,height,stride,bytes);
    if(!valid){{surface->release();return nullptr;}}
    return surface;
}}
extern "C" uint64_t native_legacy_surface_allocation(OSObject *surface) {{
    IOMemoryDescriptor *memory=native_legacy_surface_descriptor(surface);return memory?memory->getLength():0;
}}
extern "C" int boot_progress_prepare_scanout(void) {{return 1;}}
extern "C" void boot_progress_cancel_scanout(void) {{}}
extern "C" void boot_progress_stage(const char *) {{}}
extern "C" int boot_progress_pulse_anchor(uintptr_t,uint64_t,unsigned,unsigned,unsigned) {{return 0;}}
''')
    return out_path


def prepare_stage3_legacy_probe(probe_src: Path, out_probe: Path) -> Path:
    """Adapt selected071 LegacyDisplayProbe.cpp: keep SoftwareAES, GPU power probe and SonyTouch startup."""
    text = probe_src.read_text()
    decl_anchor = 'extern "C" void native_sony_buttons_start(void);\n'
    if decl_anchor not in text:
        raise ValueError('Missing native_sony_buttons_start declaration in LegacyDisplayProbe.cpp')
    text = text.replace(
        decl_anchor,
        decl_anchor
        + 'extern "C" void sheng_software_aes_probe(void);\n'
        + 'extern "C" void sheng_gpu_pool_probe(void);\n'
        + 'extern "C" void native_sony_touch_start(void);\n'
        + 'extern "C" void sheng_buttons_probe(void);\n'
        + 'extern "C" void native_sony_oled_backlight_probe(void);\n'
        + 'extern "C" void native_sony_wifi_probe(void);\n',
        1,
    )
    start_marker = '    sheng_cpufreq_probe();\n'
    end_marker = '    native_sony_buttons_start();\n'
    s_idx = text.index(start_marker)
    e_idx = text.index(end_marker, s_idx) + len(end_marker)
    patched = (
        text[:s_idx]
        + '    sheng_cpufreq_probe();\n'
        + '    sheng_software_aes_probe();\n'
        + '    sheng_gpu_pool_probe();\n'
        + '    sheng_gpu_power_probe();\n'
        + '    native_sony_touch_start();\n'
        + '    sheng_buttons_probe();\n'
        + '    native_sony_oled_backlight_probe();\n'
        + '    native_sony_wifi_probe();\n'
        + text[e_idx:]
    )
    out_probe.write_text(patched)
    return out_probe


def build_d27_ioaes_abi(
    kc_path: Path,
    prelink_dir: Path,
    out_abi_path: Path,
) -> dict:
    """Derive IOAESAccelerator 181-slot vtable, gMetaClass, C2, D2, and slot bindings from D27 kernelcache."""
    sys.path.insert(0, str(prelink_dir))
    from kc_image import Image

    kc_raw = kc_path.read_bytes()
    kc_sha = hashlib.sha256(kc_raw).hexdigest()
    if kc_sha != D27_KC_SHA256:
        raise ValueError(f'Unexpected D27 kernelcache sha256: {kc_sha}')

    kc = Image(kc_raw)
    fix = kc.fixups()
    aes_img = Image(kc_raw, kc.entries['com.apple.iokit.IOCryptoAcceleratorFamily'][1])
    aes_const = next(s for s in aes_img.sections if s['segment'] == '__DATA_CONST' and s['name'] == '__const')
    aes_text = next(s for s in aes_img.sections if s['segment'] == '__TEXT_EXEC' and s['name'] == '__text')

    d_alg = discriminator('_ZN19IOCryptoAccelerator16getAlgorithmNameEv')
    d_key = discriminator('_ZN16IOAESAccelerator14isKeySupportedEj')
    d_opt = discriminator('_ZN16IOAESAccelerator19getSupportedOptionsEv')

    hits = []
    for va in range(aes_const['va'], aes_const['va'] + aes_const['size'], 8):
        f0 = fix.get(va)
        if not f0 or f0[1:3] != (1, 0) or f0[3] != d_alg:
            continue
        f1 = fix.get(va + 24)
        f2 = fix.get(va + 32)
        if f1 and f2 and f1[1:3] == (1, 0) and f2[1:3] == (1, 0) and f1[3] == d_key and f2[3] == d_opt:
            hits.append(va)
    if len(hits) != 1:
        raise ValueError(f'Expected unique D27 IOAESAccelerator vtable, got {[hex(h) for h in hits]}')

    alg_va = hits[0]
    vt = alg_va
    while (vt - 8) in fix and fix[vt - 8][1:3] == (1, 0):
        vt -= 8
    tv = vt - 16
    slots = []
    idx = 0
    while (vt + 8 * idx) in fix and fix[vt + 8 * idx][1:3] == (1, 0):
        slots.append(fix[vt + 8 * idx])
        idx += 1
    if len(slots) != 181 or (alg_va - vt) // 8 != 168:
        raise ValueError(f'Unexpected D27 IOAESAccelerator layout: slots={len(slots)}, alg_slot={(alg_va - vt) // 8}')

    g_meta = _decode_adrp_add(slots[7][0], kc.read(slots[7][0], 16))

    tbytes = kc.read(aes_text['va'], aes_text['size'])
    c2_candidates = []
    for off in range(0, len(tbytes) - 4, 4):
        w0, w1 = struct.unpack_from('<II', tbytes, off)
        if (w0 & 0x9f000000) == 0x90000000 and (w1 & 0xffc00000) == 0x91000000 and (w0 & 0x1f) == ((w1 >> 5) & 0x1f):
            pc = aes_text['va'] + off
            imm21 = (((w0 >> 5) & 0x7ffff) << 2) | ((w0 >> 29) & 3)
            if imm21 & (1 << 20):
                imm21 -= (1 << 21)
            page = (pc & ~0xfff) + (imm21 << 12)
            imm12 = ((w1 >> 10) & 0xfff) << (12 if (w1 >> 22) & 1 else 0)
            if page + imm12 == tv:
                c2_candidates.append(pc)

    fstarts = aes_img.function_starts()
    c2_va = None
    d2_va = None
    for pc in c2_candidates:
        f_idx = max(j for j, s in enumerate(fstarts) if s <= pc)
        fn = fstarts[f_idx]
        sz = fstarts[f_idx + 1] - fn
        if sz <= 80 and f_idx + 2 < len(fstarts) and (fstarts[f_idx + 2] - fstarts[f_idx + 1]) == 8:
            c2_va = fn
            d2_va = fstarts[f_idx + 1]
    if c2_va is None or d2_va is None:
        raise ValueError(f'Could not locate IOAESAccelerator::C2/D2 from {[hex(x) for x in c2_candidates]}')

    bindings = {
        '__ZTV16IOAESAccelerator': hex(tv),
        '__ZN16IOAESAccelerator10gMetaClassE': hex(g_meta),
        '__ZN16IOAESAcceleratorC2EPK11OSMetaClass': hex(c2_va),
        '__ZN16IOAESAcceleratorD2Ev': hex(d2_va),
    }
    abi = {
        'kernelcache_sha256': kc_sha,
        'vtable': hex(vt),
        'table_value': hex(tv),
        'g_metaclass': hex(g_meta),
        'instance_size': 0x120,
        'slots': [[hex(t), hex(d)] for t, _, _, d, _ in slots],
        'bindings': bindings,
    }
    out_abi_path.parent.mkdir(parents=True, exist_ok=True)
    out_abi_path.write_text(json.dumps(abi, indent=2) + '\n')
    print(
        f'Derived D27 IOAESAccelerator ABI: vtable={hex(vt)}, gMetaClass={hex(g_meta)}, '
        f'C2={hex(c2_va)}, D2={hex(d2_va)}',
        flush=True,
    )
    return abi


def verify_aes_vtable_and_build_binding_objs(
    aes_obj: Path,
    abi: dict,
    out_dir: Path,
    clang_bin: Path,
    sysroot: Path,
    run_cmd,
    cwd: Path,
    log_dir: Path,
) -> tuple[Path, Path]:
    """Verify NativeAES vtable PAC discriminators (181 slots) and assemble IOAESAccelerator bindings."""
    slots = [(int(t, 16), int(d, 16)) for t, d in abi['slots']]
    bindings = {n: int(v, 16) for n, v in abi['bindings'].items()}
    raw = aes_obj.read_bytes()
    found = _macho_object_symbols(raw)
    vtable = _macho_object_vtable(raw, found, '__ZTV9NativeAES', len(slots))
    if not all(vtable):
        missing = [i for i, e in enumerate(vtable) if e is None]
        raise ValueError(f'Missing vtable slots in NativeAES.o: {missing[:10]}')

    aes_family = ('19IOCryptoAccelerator', '16IOAESAccelerator')
    for i, (name, word) in enumerate(vtable):
        is_auth = bool((word >> 63) and ((word >> 48) & 1) and (((word >> 49) & 3) == 0))
        div = (word >> 32) & 0xffff
        if not is_auth or div != slots[i][1]:
            raise ValueError(
                f'__ZTV9NativeAES slot {i} ({name}) PAC mismatch: '
                f'auth={is_auth} div={div:#x} expected={slots[i][1]:#x}'
            )
        if any(c in name for c in aes_family):
            if name in bindings and bindings[name] != slots[i][0]:
                raise ValueError(f'Conflicting AES binding for {name}: {bindings[name]:#x} != {slots[i][0]:#x}')
            bindings[name] = slots[i][0]

    undefined = {n for n, _, k in found if k == 1 and any(c in n for c in aes_family)}
    if not (undefined <= set(bindings)):
        raise ValueError(f'Unbound IOAESAccelerator imports: {sorted(undefined - set(bindings))}')

    DATA = {'__ZN16IOAESAccelerator10gMetaClassE', '__ZTV16IOAESAccelerator'}
    text_s, addr_s = '.text\n.p2align 2\n', ''
    for name, va in sorted(bindings.items()):
        if name in DATA:
            addr_s += f'.globl {name}\n.set {name}, {va:#x}\n'
        else:
            addr_s += f'.globl {name}.original\n.set {name}.original, {va:#x}\n'
            text_s += f'.globl {name}\n{name}:\n bti c\n b {name}.original\n'

    bind_s = out_dir / 'aes-bindings.S'
    addr_path_s = out_dir / 'aes-addresses.S'
    bind_s.write_text(text_s)
    addr_path_s.write_text(addr_s)
    bind_o = out_dir / 'aes-bindings.o'
    addr_o = out_dir / 'aes-addresses.o'
    for src_s, dst_o, label in ((bind_s, bind_o, 'aes-bindings'), (addr_path_s, addr_o, 'aes-addresses')):
        cmd = [str(clang_bin), '--target=arm64e-apple-ios27.0', '-isysroot', str(sysroot), '-c', str(src_s), '-o', str(dst_o)]
        run_cmd(cmd, cwd, log_dir / f'asm-{label}.log')

    print(f'Verified NativeAES PAC vtable ({len(slots)} slots, {len(bindings)} bindings)', flush=True)
    return bind_o, addr_o


def _macho_object_symbols(data: bytes) -> list[tuple[str, int, int]]:
    magic, _, _, filetype, ncmds, _ = struct.unpack_from('<6I', data, 0)
    if magic != 0xfeedfacf or filetype != 1:
        raise ValueError(f'Not an arm64e MH_OBJECT ({magic:#x}, type={filetype})')
    at = 32
    for _ in range(ncmds):
        cmd, sz = struct.unpack_from('<2I', data, at)
        if cmd == 2:  # LC_SYMTAB
            symoff, nsyms, stroff, _ = struct.unpack_from('<4I', data, at + 8)
            found = []
            for i in range(nsyms):
                ix, kind, _, _, va = struct.unpack_from('<IBBHQ', data, symoff + i * 16)
                found.append((data[stroff + ix:data.index(b'\0', stroff + ix)].decode(), va, kind))
            return found
        at += sz
    raise ValueError('No LC_SYMTAB in object')


def _macho_object_vtable(data: bytes, found: list[tuple[str, int, int]], name: str, count: int):
    va = next(v for n, v, _ in found if n == name)
    _, _, _, _, ncmds, _ = struct.unpack_from('<6I', data, 0)
    at = 32
    entries = {}
    for _ in range(ncmds):
        cmd, sz = struct.unpack_from('<2I', data, at)
        if cmd == 0x19:  # LC_SEGMENT_64
            nsects = struct.unpack_from('<I', data, at + 64)[0]
            for s in range(nsects):
                sc = at + 72 + s * 80
                sec_va, sec_sz, sec_off, _, reloff, nreloc = struct.unpack_from('<QQIIII', data, sc + 32)
                if sec_va <= va < sec_va + sec_sz:
                    for i in range(nreloc):
                        off, bits = struct.unpack_from('<2I', data, reloff + i * 8)
                        if (bits >> 27) & 1 and ((bits >> 25) & 3) == 3 and (bits >> 28) == 11:
                            entries[sec_va + off] = (
                                found[bits & 0xffffff][0],
                                struct.unpack_from('<Q', data, sec_off + off)[0],
                            )
        at += sz
    return [entries.get(va + 16 + i * 8) for i in range(count)]


def _dspp_once(s,a,b):
    if s.count(a)!=1:raise ValueError(a)
    return s.replace(a,b)

def _dspp_frontend(s):
    a='extern "C" void native_sony_display069_power(unsigned);'
    s=_dspp_once(s,a,a+'\nextern "C" void pdx_dspp_tick(unsigned);')
    a='        if(!vsyncWanted()){native_legacy_vsync_observed(2,vsyncHz);return;}'
    s=_dspp_once(s,a,a+'\n        pdx_dspp_tick(0);')
    for v in ('0','(unsigned)ordinal'):
        a='        native_sony_display069_power('+v+');'
        s=_dspp_once(s,a,a+'\n        '+('if (!ordinal) ' if v!='0' else '')+'pdx_dspp_tick(1);')
    # Preserve C49's declared opaque ABI and the compiler's vtable authentication.
    # Method 55 tail-dispatches with x0=this, w1=location, x2=structureInput.
    a='#define LEAF(n) __attribute__('
    return _dspp_once(s,a,'''    __attribute__((naked,noinline)) void opaque205() override {
        __asm__ volatile("hint #34\\n\\tb _pdx_dspp_matrix");
    }
'''+a)

def verify_vtable_and_build_binding_objs(
    nld_obj: Path,
    abi: dict,
    out_dir: Path,
    clang_bin: Path,
    sysroot: Path,
    run_cmd,
    cwd: Path,
    log_dir: Path,
) -> tuple[Path, Path]:
    """Verify 379 NativeLegacyDisplay vtable PAC discriminators and assemble original bindings."""
    slots = [(int(t, 16), int(d, 16)) for t, d in abi['slots']]
    pure_target = int(abi['pure_target'], 16)
    pure = {i for i, (t, _) in enumerate(slots) if t == pure_target}
    bindings = {n: int(v, 16) for n, v in abi['bindings'].items()}

    raw = nld_obj.read_bytes()
    found = _macho_object_symbols(raw)
    vtable = _macho_object_vtable(raw, found, '__ZTV19NativeLegacyDisplay', len(slots))
    if not all(vtable):
        missing_slots = [i for i, e in enumerate(vtable) if e is None]
        raise ValueError(f'Missing vtable slots in NativeLegacyDisplay.o: {missing_slots[:10]}')

    owned, native = [], []
    for i, (name, word) in enumerate(vtable):
        is_auth = bool((word >> 63) and ((word >> 48) & 1) and (((word >> 49) & 3) == 0))
        div = (word >> 32) & 0xffff
        if not is_auth or div != slots[i][1]:
            raise ValueError(
                f'__ZTV19NativeLegacyDisplay slot {i} ({name}) PAC mismatch: '
                f'auth={is_auth} div={div:#x} expected={slots[i][1]:#x}'
            )
        if '19NativeLegacyDisplay' in name:
            owned.append(i)
        elif '25IOMobileFramebufferLegacy' in name:
            if i in pure:
                raise ValueError(f'Pure slot {i} resolved to original method {name}')
            if name in bindings and bindings[name] != slots[i][0]:
                raise ValueError(f'Conflicting binding for {name}: {bindings[name]:#x} != {slots[i][0]:#x}')
            bindings[name] = slots[i][0]
        else:
            if i >= 168:
                raise ValueError(f'Unexpected inherited non-legacy slot {i} ({name}) >= 168')
            native.append(i)

    if not (pure <= set(owned)):
        raise ValueError(f'Pure slots not implemented by NativeLegacyDisplay: {sorted(pure - set(owned))}')
    undefined = {n for n, _, k in found if k == 1 and 'IOMobileFramebufferLegacy' in n}
    if not (undefined <= set(bindings)):
        raise ValueError(f'Unbound IOMobileFramebufferLegacy imports: {sorted(undefined - set(bindings))}')

    DATA = {'__ZN25IOMobileFramebufferLegacy10gMetaClassE', '__ZTV25IOMobileFramebufferLegacy'}
    text_s, addr_s = '.text\n.p2align 2\n', ''
    for name, va in sorted(bindings.items()):
        if name in DATA:
            addr_s += f'.globl {name}\n.set {name}, {va:#x}\n'
        else:
            addr_s += f'.globl {name}.original\n.set {name}.original, {va:#x}\n'
            text_s += f'.globl {name}\n{name}:\n bti c\n b {name}.original\n'

    bind_s = out_dir / 'original-bindings.S'
    addr_path_s = out_dir / 'original-addresses.S'
    bind_s.write_text(text_s)
    addr_path_s.write_text(addr_s)
    bind_o = out_dir / 'original-bindings.o'
    addr_o = out_dir / 'original-addresses.o'
    for src_s, dst_o, label in ((bind_s, bind_o, 'bindings'), (addr_path_s, addr_o, 'addresses')):
        cmd = [str(clang_bin), '--target=arm64e-apple-ios27.0', '-isysroot', str(sysroot), '-c', str(src_s), '-o', str(dst_o)]
        run_cmd(cmd, cwd, log_dir / f'asm-{label}.log')

    print(
        f'Verified NativeLegacyDisplay PAC vtable ({len(slots)} slots: {len(owned)} owned, '
        f'{len(native)} inherited, {len(bindings)} bindings)',
        flush=True,
    )
    return bind_o, addr_o


def _adapt_nld_no_adreno(text: str, mainline: Path, out_dir: Path) -> str:
    """Adapt staged NativeLegacyDisplay.cpp for Stage 3 without an Adreno GPU/trace runtime."""
    # Provide Stage-3-local NativeGpuTrace.h with no-op static helpers so static kernel
    # linking has zero unresolved weak_import references while preserving ABI/vtable layout.
    hdr_src = (mainline / 'drivers/GopFramebuffer/NativeGpuTrace.h').read_text()
    hdr_old = '''#ifdef NATIVE_GPU_TRACE_OPTIONAL
#define NATIVE_GPU_TRACE_LINK __attribute__((weak_import))
#else
#define NATIVE_GPU_TRACE_LINK
#endif
int native_gpu_trace_enabled(void) NATIVE_GPU_TRACE_LINK;
void native_gpu_trace_record(uint32_t event,uint32_t pid,const uint64_t *values,uint32_t count) NATIVE_GPU_TRACE_LINK;
uint32_t native_gpu_trace_snapshot(void *out,uint32_t bytes);
#ifdef __cplusplus
}
template<typename... T> static inline void gpuTraceEvent(uint32_t event,uint32_t pid,T... args) {
#ifdef NATIVE_GPU_TRACE_OPTIONAL
    if(!&native_gpu_trace_record)return;
#endif
    const uint64_t words[]={uint64_t(args)...};
    native_gpu_trace_record(event,pid,words,sizeof...(args));
}
#endif'''
    hdr_new = '''static inline int native_gpu_trace_enabled(void) { return 0; }
static inline void native_gpu_trace_record(uint32_t,uint32_t,const uint64_t *,uint32_t) {}
uint32_t native_gpu_trace_snapshot(void *out,uint32_t bytes);
#ifdef __cplusplus
}
template<typename... T> static inline void gpuTraceEvent(uint32_t,uint32_t,T...) {}
#endif'''
    if hdr_src.count(hdr_old) != 1:
        raise ValueError('Unexpected NativeGpuTrace.h weak_import block')
    (out_dir / 'NativeGpuTrace.h').write_text(hdr_src.replace(hdr_old, hdr_new, 1))

    replacements = [
        (
            'extern "C" bool native_adreno_fences(uint32_t *submitted,uint32_t *retired) __attribute__((weak_import));\n'
            'extern "C" bool native_adreno_fences_detail(uint32_t *,uint32_t *,uint32_t *) __attribute__((weak_import));\n',
            '',
        ),
        (
            'if(&native_gpu_trace_enabled && native_gpu_trace_enabled()) {',
            'if(false) {',
        ),
        (
            'if(&native_adreno_fences && native_adreno_fences(&submitted,&retired)){const int32_t d=int32_t(submitted-retired);outstanding=d>0?(d>255?255:uint32_t(d)):0;}',
            'if(false){}',
        ),
        (
            '        if(!&native_adreno_fences_detail && !&native_adreno_fences) {\n'
            '            gpuTraceEvent(GpuTraceDisplayFence,0,traceId(request),0,0,0,0,0,0,0,4);return true;\n'
            '        }\n'
            '        const bool known=&native_adreno_fences_detail?native_adreno_fences_detail(&submitted,&retired,detail):\n'
            '            (&native_adreno_fences && native_adreno_fences(&submitted,&retired));',
            '        gpuTraceEvent(GpuTraceDisplayFence,0,traceId(request),0,0,0,0,0,0,0,4);return true;\n'
            '        const bool known=false;',
        ),
    ]
    for old, new in replacements:
        if text.count(old) != 1:
            raise ValueError(f'Unexpected NativeLegacyDisplay.cpp weak_import snippet: {old[:60]!r}')
        text = text.replace(old, new, 1)
    return text

def build_display_and_keystore_archive(
    *,
    mainline: Path,
    sheng: Path,
    sel: Path,
    pdx_public: Path,
    tree: Path,
    kc_path: Path,
    prelink_dir: Path,
    out_dir: Path,
    log_dir: Path,
    c_rec: dict,
    cpp_rec: dict,
    live_dtb: Path,
    ar_bin: Path,
    objcopy_bin: Path,
    build_cmd_from_record,
    strip_mod_init,
    run_cmd,
) -> Path:
    """Compile display & KeyStore objects, verify vtable PAC, and package libNativeLegacyDisplay.late.a."""
    out_dir.mkdir(parents=True, exist_ok=True)
    log_dir.mkdir(parents=True, exist_ok=True)

    sys.path.insert(0, str(pdx_public / 'ci'))
    import sony_display_overlay

    abi = build_d27_legacy_display_abi(
        kc_path=kc_path,
        template_abi_path=sheng / 'scripts/legacy-display-24A446.json',
        prelink_dir=prelink_dir,
        out_abi_path=out_dir / 'legacy-display-24A446.json',
    )
    generate_legacy_framebuffer_header(abi, out_dir)
    support_cpp = generate_legacy_display_support(abi, out_dir / 'LegacyDisplaySupport27.cpp')
    probe_cpp = prepare_stage3_legacy_probe(sel / 'owners/LegacyDisplayProbe.cpp', out_dir / 'LegacyDisplayProbe.cpp')

    radio_dir = sel / 'radio'
    oled069_dir = pdx_public / 'drivers/SonyOledBacklight/platform069'
    sony069_dir = out_dir / 'sony069'
    generated069 = sony069_dir / 'generated'
    generated069.mkdir(parents=True, exist_ok=True)
    subprocess.run([sys.executable, str(oled069_dir / 'generate069.py'), '--out', str(generated069),
                    '--dtb', str(live_dtb)], check=True, cwd=pdx_public)
    shutil.copy2(radio_dir / 'SonyResources.generated.h', generated069 / 'SonyResources.generated.h')
    resource_header = (radio_dir / 'SonyResources.generated.h').read_text()
    if hashlib.sha256(live_dtb.read_bytes()).hexdigest() != '77db71e162f5f7da7a13b0b7b1755e81b4121976ece1416135cea6e5d7e6ffce':
        raise ValueError('Sony shared-resource catalog does not match the current captured live DT')
    resource_names = {line.split('"')[1] for line in resource_header.splitlines() if line.startswith('{"')}
    if not {'ldob12', 'ldob13', 'ldod3', 'ldoe3', 'ldoe1'} <= resource_names:
        raise ValueError('Sony shared-resource catalog lacks required display rails/corners')
    lifecycle_spec = importlib.util.spec_from_file_location('pdx234_lifecycle069', oled069_dir / 'lifecycle069.py')
    if lifecycle_spec is None or lifecycle_spec.loader is None:
        raise ValueError('Could not load Sony069 lifecycle overlay')
    lifecycle = importlib.util.module_from_spec(lifecycle_spec)
    lifecycle_spec.loader.exec_module(lifecycle)

    gop_orig = mainline / 'drivers/GopFramebuffer/NativeLegacyDisplay.cpp'
    if hashlib.sha256(gop_orig.read_bytes()).hexdigest() != sony_display_overlay.GOP_SHA256:
        raise ValueError('NativeLegacyDisplay.cpp hash does not match sony_display_overlay.GOP_SHA256')
    (out_dir / 'NativeGpuTrace.h').unlink(missing_ok=True)
    nld_text = sony_display_overlay.apply_gop(gop_orig.read_text())
    nld_text = lifecycle.gop(nld_text)
    surf_old = 'extern "C" {volatile uint32_t native_legacy_surfaces[14];}'
    surf_new = (
        'extern "C" {volatile uint32_t native_legacy_surfaces[14];}\n'
        'extern "C" {volatile uint32_t native_legacy_sleep_requests = 0;}\n'
        'extern "C" {volatile uint32_t native_legacy_display_sleeping = 0;}\n'
        'extern "C" void native_sony_oled_on_display_wake(void) __attribute__((weak_import));\n'
'extern "C" void native_sony_oled_on_display_sleep(void) __attribute__((weak_import));\n'
        'extern "C" {volatile uint32_t native_legacy_seen_copy = 0;}\n'
        # nm-r9d frame_pace: read-only per-row {count, sum_us, max_us} ledger of the r127 direct-flip
        # path. Rows: 0 period_us, 1 gap_us, 2 retire_hold_us, 3 flips (+ gate_us per frame),
        # 4 kick entries, 5 time inside r127_display_flip per call, 6 250 us gate retries,
        # 7 flip attempts that missed (fallback taken).
        'extern "C" {volatile uint64_t native_legacy_pace[8][3];}\n'
        # nm-r10: the asynchronous DPU latch. The confirm entry point lives in the display controller;
        # the wake pointer is defined by the GPU side and fired by r127NoteManifestRetire through a
        # thread call, so the display workloop is never re-entered from under the GPU lock.
        'extern "C" int r127_display_latch_confirm(void);\n'
        'extern "C" void (*r127_display_wake)(void);\n'
        'class NativeLegacyDisplay;\n'
        'static NativeLegacyDisplay *r127WakeTarget=nullptr;'
    )
    if nld_text.count(surf_old) != 1:
        raise ValueError('Unexpected NativeLegacyDisplay.cpp native_legacy_surfaces decl')
    # NM-R34: GOP provider has no "dot-pitch", so IOMobileFramebufferGetDotPitch failed, MobileGestalt
    # main-screen-pitch was missing and UIKit's millimetre->point layout (keyboard dock globe/mic) collapsed to 0.
    # 6.5" 1644x3840 panel scanned out at 1096x2560 -> 428 dots per inch.
    pitch_old = '        if(!property)return kIOReturnNotFound;\n        OSData *data=OSDynamicCast(OSData,property);'
    pitch_new = '        if(!property){*pitch=428;return kIOReturnSuccess;}\n        OSData *data=OSDynamicCast(OSData,property);'
    if nld_text.count(pitch_old) != 1:
        raise ValueError('Unexpected NativeLegacyDisplay.cpp getDotPitch block')
    nld_text = nld_text.replace(pitch_old, pitch_new, 1)
    nld_text = nld_text.replace(surf_old, surf_new, 1)
    pm_old = '''    IOReturn setPowerState(unsigned long ordinal,IOService *device) override {
        native_sony_display069_power((unsigned)ordinal);
        if(!logicalPM)return IOMobileFramebufferLegacy::setPowerState(ordinal,device);
        if(ordinal>1 || !bootMapping){native_legacy_pm_observed(3,kIOReturnUnsupported,ordinal);return kIOReturnUnsupported;}
        native_legacy_pm_observed(3,kIOReturnSuccess,ordinal);
        IOReturn status=IOMobileFramebufferLegacy::setPowerState(ordinal,device);
        native_legacy_pm_observed(4,status,ordinal);return status;
    }'''
    pm_new = '''    IOReturn setPowerState(unsigned long ordinal,IOService *device) override {
        native_sony_display069_power((unsigned)ordinal);
        if(!logicalPM)return IOMobileFramebufferLegacy::setPowerState(ordinal,device);
        if(ordinal>1 || !bootMapping){native_legacy_pm_observed(3,kIOReturnUnsupported,ordinal);return kIOReturnUnsupported;}
        unsigned noblank=0;PE_parse_boot_argn("no-display-blank",&noblank,sizeof(noblank));
        if(noblank==1 && ordinal==0) {
            if(native_legacy_seen_copy) {
                if(!native_legacy_display_sleeping) {
                    native_legacy_sleep_requests = native_legacy_sleep_requests + 1;
                    __asm__ volatile("dmb ish" ::: "memory");
                    native_legacy_display_sleeping = 1;
                    __asm__ volatile("dmb ish" ::: "memory");
                    if (&native_sony_oled_on_display_sleep) native_sony_oled_on_display_sleep();
                }
            }
            native_legacy_pm_observed(3,kIOReturnSuccess,ordinal);
            native_legacy_pm_observed(4,kIOReturnSuccess,ordinal);
            return kIOReturnSuccess;
        }
        if(ordinal==0) {
            if(!native_legacy_display_sleeping) {
                native_legacy_sleep_requests = native_legacy_sleep_requests + 1;
                __asm__ volatile("dmb ish" ::: "memory");
                native_legacy_display_sleeping = 1;
                __asm__ volatile("dmb ish" ::: "memory");
                if (&native_sony_oled_on_display_sleep) native_sony_oled_on_display_sleep();
            }
        }
        if(ordinal==1) { native_legacy_display_sleeping = 0; __asm__ volatile("dmb ish" ::: "memory"); if (&native_sony_oled_on_display_wake) native_sony_oled_on_display_wake(); }
        native_legacy_pm_observed(3,kIOReturnSuccess,ordinal);
        IOReturn status=IOMobileFramebufferLegacy::setPowerState(ordinal,device);
        native_legacy_pm_observed(4,status,ordinal);return status;
    }'''
    if nld_text.count(pm_old) != 1:
        raise ValueError('Unexpected NativeLegacyDisplay.cpp setPowerState block')
    nld_text = nld_text.replace(pm_old, pm_new, 1)
    blank_old = '''        if(!surface) {
            // Validated blank swap (all layers disabled over black): solid-fill the actual GOP.'''
    blank_new = '''        if(!surface) {
            unsigned noblank=0;PE_parse_boot_argn("no-display-blank",&noblank,sizeof(noblank));
            if(noblank==1) {
                if(native_legacy_seen_copy) {
                    if(!native_legacy_display_sleeping) {
                        native_legacy_sleep_requests = native_legacy_sleep_requests + 1;
                        __asm__ volatile("dmb ish" ::: "memory");
                        native_legacy_display_sleeping = 1;
                        __asm__ volatile("dmb ish" ::: "memory");
                        if (&native_sony_oled_on_display_sleep) native_sony_oled_on_display_sleep();
                    }
                }
                transferred=true;
                stat(8);note(8,-1,request);
                native_legacy_transfer_observed(kIOReturnSuccess,request,0);
                finishTransfer(request);
                return;
            }
            if(native_legacy_seen_copy) {
                if(!native_legacy_display_sleeping) {
                    native_legacy_sleep_requests = native_legacy_sleep_requests + 1;
                    __asm__ volatile("dmb ish" ::: "memory");
                    native_legacy_display_sleeping = 1;
                    __asm__ volatile("dmb ish" ::: "memory");
                    if (&native_sony_oled_on_display_sleep) native_sony_oled_on_display_sleep();
                }
            }
            // Validated blank swap (all layers disabled over black): solid-fill the actual GOP.'''
    if nld_text.count(blank_old) != 1:
        raise ValueError('Unexpected NativeLegacyDisplay.cpp blank swap block')
    nld_text = nld_text.replace(blank_old, blank_new, 1)
    copy_old = '''        noteSurface(surface,memory);
        const bool half='''
    copy_new = '''        noteSurface(surface,memory);
        native_legacy_seen_copy = 1;
        if(native_legacy_display_sleeping) {
            native_legacy_display_sleeping = 0;
            __asm__ volatile("dmb ish" ::: "memory");
            if (&native_sony_oled_on_display_wake) native_sony_oled_on_display_wake();
        } else {
            native_legacy_display_sleeping = 0;
            __asm__ volatile("dmb ish" ::: "memory");
        }
        const bool half='''
    if nld_text.count(copy_old) != 1:
        raise ValueError('Unexpected NativeLegacyDisplay.cpp noteSurface block')
    nld_text = nld_text.replace(copy_old, copy_new, 1)
    nld_text = harden_sony_direct_scanout(nld_text)
    def probe_replace(old: str, new: str) -> None:
        nonlocal nld_text
        if nld_text.count(old) != 1:
            raise ValueError('Unexpected Run 116 display probe anchor: ' + old)
        nld_text = nld_text.replace(old,new,1)
    surface_marker = 'static void noteSurface(OSObject *surface,IOMemoryDescriptor *memory)'
    probe_replace(surface_marker, r'''// Snapshot only qualified compositor copy inputs; do not retain surface pointers.
struct PdxSurfaceSample {
    uint32_t format, planes;
    uint64_t width, height, stride, bytes, allocation, sequence;
};
static PdxSurfaceSample pdxSurfaceSample;
static unsigned pdxSurfaceBusy;
static void pdxNoteCompositorSurface(OSObject *surface,IOMemoryDescriptor *memory) {
    unsigned expected=0;
    if(!__atomic_compare_exchange_n(&pdxSurfaceBusy,&expected,1u,false,__ATOMIC_ACQUIRE,__ATOMIC_RELAXED))return;
    pdxSurfaceSample={native_legacy_surface_format(surface),native_legacy_surface_planes(surface),
        native_legacy_surface_width(surface),native_legacy_surface_height(surface),
        native_legacy_surface_stride(surface),memory->getLength(),native_legacy_surface_allocation(surface),
        pdxSurfaceSample.sequence+1};
    __atomic_store_n(&pdxSurfaceBusy,0u,__ATOMIC_RELEASE);
}
extern "C" unsigned pdx_compositor_surface_report(char *out,unsigned capacity) {
    if(!out || !capacity)return 0;
    unsigned expected=0;
    if(!__atomic_compare_exchange_n(&pdxSurfaceBusy,&expected,1u,false,__ATOMIC_ACQUIRE,__ATOMIC_RELAXED))return 0;
    const PdxSurfaceSample s=pdxSurfaceSample;
    __atomic_store_n(&pdxSurfaceBusy,0u,__ATOMIC_RELEASE);
    if(!s.sequence)return 0;
    const unsigned bpp=s.format==0x42475241?4:s.format==0x52476841?8:0;
    const bool rows=bpp && !s.planes && s.width && s.height && s.width<=s.stride/bpp &&
        s.height<=s.bytes/s.stride && s.height<=s.allocation/s.stride;
    const char *layout=rows?"linear-copy-contract":s.format==0x26424741?"compressed-fourcc":"unverified";
    const int n=snprintf(out,capacity,"DPU_SURFACE format=%08x planes=%u width=%llu height=%llu stride=%llu descriptor_bytes=%llu alloc_bytes=%llu layout=%s seq=%llu\n",
        s.format,s.planes,(unsigned long long)s.width,(unsigned long long)s.height,
        (unsigned long long)s.stride,(unsigned long long)s.bytes,(unsigned long long)s.allocation,layout,(unsigned long long)s.sequence);
    return n>0?((unsigned)n<capacity?(unsigned)n:capacity-1):0;
}
struct PdxGpuCopyStats {uint64_t n, sum_us, max_us;};
static PdxGpuCopyStats pdxGpuCopy;
static unsigned pdxGpuCopyBusy;
static void pdxObserveGpuCopy(uint64_t us) {
    unsigned expected=0;
    if(!__atomic_compare_exchange_n(&pdxGpuCopyBusy,&expected,1u,false,__ATOMIC_ACQUIRE,__ATOMIC_RELAXED))return;
    ++pdxGpuCopy.n;pdxGpuCopy.sum_us+=us;
    if(us>pdxGpuCopy.max_us)pdxGpuCopy.max_us=us;
    __atomic_store_n(&pdxGpuCopyBusy,0u,__ATOMIC_RELEASE);
}
extern "C" unsigned pdx_compositor_copy_report(char *out,unsigned capacity) {
    extern volatile uint64_t native_legacy_copy_n,native_legacy_copy_sum,native_legacy_copy_max;
    uint64_t hz;__asm__ volatile("mrs %0, cntfrq_el0":"=r"(hz));
    unsigned expected=0;
    if(!out || !capacity || !__atomic_compare_exchange_n(&pdxGpuCopyBusy,&expected,1u,false,__ATOMIC_ACQUIRE,__ATOMIC_RELAXED))return 0;
    const PdxGpuCopyStats s=pdxGpuCopy;
    __atomic_store_n(&pdxGpuCopyBusy,0u,__ATOMIC_RELEASE);
    const int n=snprintf(out,capacity,"DPU_COPY cpu_n=%llu cpu_sum_ticks=%llu cpu_max_ticks=%llu counter_hz=%llu gpu_n=%llu gpu_sum_us=%llu gpu_max_us=%llu\n",
        (unsigned long long)native_legacy_copy_n,(unsigned long long)native_legacy_copy_sum,(unsigned long long)native_legacy_copy_max,
        (unsigned long long)hz,(unsigned long long)s.n,(unsigned long long)s.sum_us,(unsigned long long)s.max_us);
    return n>0?((unsigned)n<capacity?(unsigned)n:capacity-1):0;
}
''' + surface_marker)
    probe_replace('        noteSurface(surface,memory);',
                  '        pdxNoteCompositorSurface(surface,memory);\n        noteSurface(surface,memory);')
    probe_replace('    uint64_t gpuLength=0;', '    uint64_t gpuLength=0;\n    uint64_t pdxGpuCopyStart=0;')
    probe_replace('        if(!gpuBypass && native_legacy_gpu_offer',
                  '        const uint64_t pdxOfferUs=nowUs();\n        if(!gpuBypass && native_legacy_gpu_offer')
    probe_replace('gpuLength=length;transferred=true;',
                  'gpuLength=length;pdxGpuCopyStart=pdxOfferUs;transferred=true;')
    probe_replace('        if(!request)return;\n        gpuRequest=nullptr;',
                  '        if(!request)return;\n        if(!status && pdxGpuCopyStart)pdxObserveGpuCopy(nowUs()-pdxGpuCopyStart);\n        pdxGpuCopyStart=0;\n        gpuRequest=nullptr;')

    def patch126(old,new):
        nonlocal nld_text
        if nld_text.count(old) != 1:
            raise ValueError('Run126 display anchor: ' + old[:100])
        nld_text=nld_text.replace(old,new)
    # Run 127 keeps the family's current swap until the next scanout is confirmed.
    idx=0
    nld_text=nld_text[:idx]+'''class IOMemoryDescriptor;
extern "C" int r127_display_flip(IOMemoryDescriptor *,unsigned,unsigned *,unsigned *);
extern "C" bool r127_display_fallback();
extern "C" {extern volatile unsigned native_sony_power_recover[5];}
'''+nld_text[idx:]
    # Readback can race an explicit GOP retirement. Take a separate scoped wire for CPU reads.
    note_start=nld_text.index('static void noteSurface(')
    note_end=nld_text.index('extern "C" void native_legacy_gpu_fallback_observed',note_start)
    note=nld_text[note_start:note_end]
    assert note.count('if(memory->prepare()!=kIOReturnSuccess)return;')==1 and note.count('memory->complete();')==1
    note=note.replace('if(memory->prepare()!=kIOReturnSuccess)return;', 'R127ReadWire wire(memory);if(!wire.ready)return;').replace('memory->complete();','')
    wire='''struct R127ReadWire {
        IOMemoryDescriptor *memory;
        bool ready;
        explicit R127ReadWire(IOMemoryDescriptor *m):memory(m),ready(false){
            if(memory){memory->retain();ready=memory->prepare(kIODirectionOut)==kIOReturnSuccess;}
        }
        ~R127ReadWire(){if(memory){if(ready)memory->complete(kIODirectionOut);memory->release();}}
        R127ReadWire(const R127ReadWire &)=delete;
        R127ReadWire &operator=(const R127ReadWire &)=delete;
    };
'''
    nld_text=nld_text[:note_start]+wire+note+nld_text[note_end:]
    patch126('if(descriptor && offset+8<=descriptor->getLength()', 'R127ReadWire pixelWire(descriptor); if(pixelWire.ready && offset+8<=descriptor->getLength()')
    patch126('    void startDirect() {','    void startDirect() { return; // Run 127 has its own CB5 owner.')
    patch126('    void kickOnce() {','''    const OriginalLegacySwapRequest *r127Current=nullptr;
    IOMemoryDescriptor *r127Memory=nullptr; // protected by the family's current request
    /* nm-r9d: our own retained reference to the head we last flipped. In run 127 the family's current
     * request kept it alive; Candidate 2 completes that head in its own frame, so the reference is ours
     * to hold and to release: exactly one retain is taken in r127HoldMemory() and exactly one release in
     * r127DropHeld(), which every exit path calls. */
    IOMemoryDescriptor *r127HeldMemory=nullptr;
    uint32_t r127Stride=0,r127HeldStride=0;
    uint64_t r127Deadline=0,r127GateSince=0;
    const OriginalLegacySwapRequest *r127Waiting=nullptr;
    unsigned r127Watermark=0,r127Epoch=0;
    // nm-r9d frame_pace. Observe only: no branch below depends on a pace variable.
    const OriginalLegacySwapRequest *r127PaceSeen=nullptr;
    uint64_t r127PacePrevKick=0,r127PacePrevDone=0,r127PaceFlipped=0,r127PaceGateTotal=0;
    void r127Pace(volatile uint64_t *row,uint64_t us) {
        row[0]=row[0]+1;row[1]=row[1]+us;
        if(us>row[2])row[2]=us;
    }
    void r127PaceFrame(const OriginalLegacySwapRequest *request) {
        if(request==r127PaceSeen)return;
        r127PaceSeen=request;
        const uint64_t now=nowUs();
        if(r127PacePrevKick && now>=r127PacePrevKick)r127Pace(native_legacy_pace[0],now-r127PacePrevKick);
        if(r127PacePrevDone && now>=r127PacePrevDone)r127Pace(native_legacy_pace[1],now-r127PacePrevDone);
        r127PacePrevKick=now;r127PaceGateTotal=0;
        native_legacy_pace[4][0]=native_legacy_pace[4][0]+1;
    }
    void r127DropHeld() {OSSafeReleaseNULL(r127HeldMemory);r127HeldStride=0;}
    void r127HoldMemory(IOMemoryDescriptor *memory,unsigned stride) {
        if(!memory)return;
        if(memory==r127HeldMemory){r127HeldStride=stride;return;}
        memory->retain();                 // take the new reference before dropping the old one
        OSSafeReleaseNULL(r127HeldMemory);
        r127HeldMemory=memory;r127HeldStride=stride;
    }
    /* nm-r10 asynchronous latch state. r127PendingMemory is the head whose latch the DPU has not consumed
     * yet: the family still owns it, so it may not be completed, and no second latch may be written until
     * it is confirmed. Only the owner retry timer confirms it, 250 us apart; the flip itself never spins. */
    IOMemoryDescriptor *r127PendingMemory=nullptr;
    uint32_t r127PendingStride=0;
    uint64_t r127PendingSince=0;
    unsigned r127LatchConfirms=0,r127LatchTimeouts=0;
    void r127FinishPending() {
        if(!r127PendingMemory)return;
        r127HoldMemory(r127PendingMemory,r127PendingStride);
        r127PendingMemory=nullptr;r127PendingStride=0;
        r127CompleteCurrent();
        ++r127LatchConfirms;
    }
    void r127AbortPending() {
        if(!r127PendingMemory)return;
        r127PendingMemory=nullptr;r127PendingStride=0;
        ++r127LatchTimeouts;
    }
    /* Runs on a kernel thread: r127NoteManifestRetire only queues this, it never touches the display
     * workloop from under g.lock. The wake arms the owner retry timer so the pending latch is looked at
     * immediately instead of on its next tick. */
    static void r127WakeBridge() {
        NativeLegacyDisplay *self=r127WakeTarget;
        if(!self || !self->ownerRetryTimer)return;
        IOWorkLoop *loop=self->getWorkLoop();
        if(!loop)return;
        loop->runAction([](OSObject *o,void *,void *,void *,void *)->IOReturn {
            static_cast<NativeLegacyDisplay *>(o)->ownerRetryTimer->setTimeoutUS(1);
            return kIOReturnSuccess;
        },self);
    }
    void r127CompleteCurrent() {
        if(!r127Current)return;
        const OriginalLegacySwapRequest *old=r127Current;
        r127Current=nullptr;r127Memory=nullptr;r127Stride=0;
        if(r127PaceFlipped) {
            const uint64_t held=nowUs();
            if(held>=r127PaceFlipped)r127Pace(native_legacy_pace[2],held-r127PaceFlipped);
            r127PaceFlipped=0;
        }
        r127PacePrevDone=nowUs();
        removeValidated(old);stat(11);
        IOMobileFramebufferLegacy::completeCurrentSwap();
        native_legacy_retirement_observed(this);
    }
    // NM-DAILY-G N1: a non-zero return from setPowerState is a settle time for IOKit, not an error, so the old
    // kIOReturnNotReady wedged the power state. Try three times; if the DPU still shows our frame keep the
    // frame's memory and page tables, and let the caller finish (the panel goes to DBV 0).
    unsigned r127OwedTries=0,r127FaultClears=0;bool r127Owed=false;
    // Any other failed fallback: keep every reference, do nothing else with frames and look again soon. Dropping out here instead
    // (directFault) froze the picture for the rest of the boot, and a blank frame that failed left the panel lit.
    void r127FallbackLater() {
        r127Owed=true;native_sony_power_recover[0]=native_sony_power_recover[0]+1;
        if(ownerRetryTimer)ownerRetryTimer->setTimeoutMS(r127OwedTries<60?16:250);
        if(r127OwedTries<60)++r127OwedTries;
    }
    bool r127PayFallback() {
        if(!r127Owed)return true;
        if(!r127_display_fallback()) {r127FallbackLater();return false;}
        r127Owed=false;r127OwedTries=0;native_sony_power_recover[4]=native_sony_power_recover[4]+1;
        r127AbortPending();r127DropHeld();r127CompleteCurrent();   // the GOP is on screen
        return true;
    }
    void r127DarkNow() {
        if(!native_legacy_seen_copy || native_legacy_display_sleeping)return;
        native_legacy_sleep_requests = native_legacy_sleep_requests + 1;
        __asm__ volatile("dmb ish" ::: "memory");
        native_legacy_display_sleeping = 1;
        __asm__ volatile("dmb ish" ::: "memory");
        if (&native_sony_oled_on_display_sleep) native_sony_oled_on_display_sleep();
    }
    void r127PowerFallback() {
        for(unsigned n=0;n<3;++n) {
            if(r127_display_fallback()) {
                r127AbortPending();r127DropHeld();r127CompleteCurrent();
                if(directFault && !bootRestorePending && !latchRequest && shownSlot<0 && pendingSlot<0 && r127FaultClears<4) {
                    directFault=false;++r127FaultClears;
                }
                return;
            }
            native_sony_power_recover[0]=native_sony_power_recover[0]+1;
            IOSleep(20);
        }
    }
    bool r127Restore(bool preserve) {
        if(!r127HeldMemory)return true;
        if(preserve && bootMapping) {
            PE_Video video={};
            if(PE_current_console(&video) || video.v_baseAddr!=bootMapping->getPhysicalAddress() ||
               video.v_width!=1096 || video.v_height!=2560 || video.v_rowBytes!=4384 ||
               bootMapping->getLength()<uint64_t(video.v_rowBytes)*video.v_height)return false;
            // The head we flipped is normally retired but still ours to read: write only its visible pixels.
            auto *dest=reinterpret_cast<unsigned char *>(bootMapping->getVirtualAddress());
            if(!dest)return false;
            R127ReadWire savedFrame(r127HeldMemory);if(!savedFrame.ready)return false;
            for(unsigned y=0;y<video.v_height;++y) {
                if(r127HeldMemory->readBytes(uint64_t(y)*r127HeldStride,dest+uint64_t(y)*video.v_rowBytes,
                                         video.v_rowBytes)!=video.v_rowBytes)return false;
            }
            __asm__ volatile("dsb sy" ::: "memory");
        }
        if(!r127_display_fallback())return false;
        r127DropHeld();          // the GOP is back: nothing of ours is on screen any more
        r127CompleteCurrent();return true;
    }
    void kickOnce() {''')
    # nm-r10: the asynchronous DPU latch is confirmed here, on the display workloop, and only a
    # confirmation hands the head to the family's completion. 250 us between looks keeps the same
    # 50 ms bound the synchronous dualLatch() had, without ever sleeping inside the flip.
    patch126('        if(transferred || directFault){stat(2);return;}','''        if(!r127PayFallback()){stat(3);return;}
        if(r127PendingMemory) {
            const int confirmed=r127_display_latch_confirm();
            if(confirmed==1) {
                r127FinishPending();
                if(ownerRetryTimer)ownerRetryTimer->setTimeoutUS(1);
                return;
            }
            else if(confirmed==0 && nowUs()-r127PendingSince<50000) {
                if(ownerRetryTimer)ownerRetryTimer->setTimeoutUS(100);
                return;
            } else {
                r127AbortPending();
                if(!r127_display_fallback()){r127FallbackLater();return;}
                r127DropHeld();r127CompleteCurrent();
            }
        }
        if(transferred || directFault){stat(2);return;}''')
    patch126('        if(!request || !isValidated(request)){stat(4);return;}','''        if(!request || !isValidated(request)){
            if(r127HeldMemory && ownerRetryTimer){
                if(nowUs()<r127Deadline)ownerRetryTimer->setTimeoutMS(4);
                else if(!r127Restore(true))ownerRetryTimer->setTimeoutMS(16);
            }
            stat(4);return;
        }
        r127PaceFrame(request);''')
    patch126('        if(!surface) {\n            unsigned noblank=', '''        if(!surface) {
            if(!r127Restore(false)){r127DarkNow();r127FallbackLater();return;}
            unsigned noblank=''')
    start=nld_text.index('        const bool directBgra='); end=nld_text.index('        stat(7);note(7,-1,request);',start)
    nld_text=nld_text[:start]+'''        const bool eligible=ownerRetryTimer && memory!=r127HeldMemory && !gpuBypass && !half && width==1096 && height==2560 &&
            (sourceStride==4416 || sourceStride==4480 || sourceStride==4608) && native_legacy_surface_format(surface)==0x42475241 &&
            native_legacy_surface_planes(surface)==0 && allocation>=sourceStride*height && memory->getLength()>=sourceStride*height;
        if(r127Waiting!=request){r127Waiting=request;r127GateSince=nowUs();r127Watermark=0;r127Epoch=0;r127PaceGateTotal=0;}
        const uint64_t flipStart=nowUs();
        const int result=eligible?r127_display_flip(memory,unsigned(sourceStride),&r127Watermark,&r127Epoch):0;
        const uint64_t flipEnd=nowUs();
        if(flipEnd>=flipStart){r127PaceGateTotal=r127PaceGateTotal+(flipEnd-flipStart);r127Pace(native_legacy_pace[5],flipEnd-flipStart);}
        if(result<0 && nowUs()-r127GateSince<25000){
            native_legacy_pace[6][0]=native_legacy_pace[6][0]+1;
            /* Retire notifications normally wake this retry path. Keep a 3 ms fallback for missed events. */
            ownerRetryTimer->setTimeoutUS(3000);return;
        }
        r127Waiting=nullptr;
        if(result==1) {
            // The next head belongs to the family throughout validation and latch. Complete its predecessor first.
            // nm-r9d: r127CompleteCurrent() releases the *previous* head and closes its hold window from the flip
            // stamp recorded at the end of that head's own success path. Set that stamp only after the release,
            // otherwise the hold of the head being completed would be destroyed here.
            r127CompleteCurrent();
            r127PaceFlipped=nowUs();
            native_legacy_pace[3][0]=native_legacy_pace[3][0]+1;
            native_legacy_pace[3][1]=native_legacy_pace[3][1]+r127PaceGateTotal;
            if(r127PaceGateTotal>native_legacy_pace[3][2])native_legacy_pace[3][2]=r127PaceGateTotal;
            if(!activateOnlyPendingSwap(request)) {
                if(!r127_display_fallback())r127FallbackLater();
                else if(ownerRetryTimer)ownerRetryTimer->setTimeoutMS(1);
                return;
            }
            r127Current=request;r127Memory=memory;r127Stride=unsigned(sourceStride);
            r127Deadline=nowUs()+50000;ownerRetryTimer->setTimeoutMS(50);
            native_legacy_direct[0]=native_legacy_direct[0]+1;countFormat(5);
            stat(9);stat(10);noteFlipDelay(request);native_legacy_swap_stage(1);
            native_legacy_transfer_observed(kIOReturnSuccess,request,length);
            shadowValid=false;rekick=true;
            /* nm-r9d Candidate 2. Hand the head we just activated straight to the family's completion —
             * the same activate -> complete order retireSwap() uses for a copied frame. Run 127 held this
             * head until the *next* frame's success, which is what made max_depth=2 behave like a single
             * slot (hold measured 29.7 ms against a 32.1 ms period). Our own retained reference keeps it
             * readable for the GOP restore, and r127DropHeld() releases it on every exit path. */
            /* nm-r10. The latch was written asynchronously, so hand the head over only once the DPU has
             * provably taken it. If the confirm is already 1 the ordering is the nm-r9d one (activate,
             * hold, complete); otherwise the owner retry timer confirms at 250 us and calls
             * r127FinishPending(), which holds this same memory and completes this same head. */
            if(r127_display_latch_confirm()==1) {
                r127HoldMemory(memory,unsigned(sourceStride));
                r127CompleteCurrent();
                return;
            }
            r127PendingMemory=memory;r127PendingStride=unsigned(sourceStride);r127PendingSince=nowUs();
            if(ownerRetryTimer)ownerRetryTimer->setTimeoutUS(100);
            return;
        }
        native_legacy_pace[7][0]=native_legacy_pace[7][0]+1;
        if(!r127_display_fallback()) {r127FallbackLater();return;}
        r127AbortPending();
        r127DropHeld();
        r127CompleteCurrent();
'''+nld_text[end:]
    patch126('        native_legacy_swap_timeouts=native_legacy_swap_timeouts+1;', '''        r127Waiting=nullptr;
        r127AbortPending();
        if(r127Owed || (r127HeldMemory && !r127Restore(false))){   // the family forgets our requests now; the memory stays held
            r127FallbackLater();r127Current=nullptr;r127Memory=nullptr;r127Stride=0;
        }
        native_legacy_swap_timeouts=native_legacy_swap_timeouts+1;''')
    patch126('        native_sony_display069_power((unsigned)ordinal);','''        if(!ordinal)r127PowerFallback();
        native_sony_display069_power((unsigned)ordinal);''')
    patch126('        native_sony_display069_power(0);','''        if(!r127Restore(false)){directFault=true;return;}
        native_sony_display069_power(0);''')
    # nm-r10: register the asynchronous retire wake with the GPU side, and unregister it with the timer.
    patch126('        native_sony_display069_set_refresh_sink(&NativeLegacyDisplay::ownerRefresh,this);',
             '''        r127WakeTarget=this;
        r127_display_wake=&NativeLegacyDisplay::r127WakeBridge;
        native_sony_display069_set_refresh_sink(&NativeLegacyDisplay::ownerRefresh,this);''')
    patch126('        if(ownerRetryTimer){ownerRetryTimer->cancelTimeout();if(IOWorkLoop *loop=getWorkLoop())loop->removeEventSource(ownerRetryTimer);OSSafeReleaseNULL(ownerRetryTimer);}',
             '''        if(r127WakeTarget==this){r127WakeTarget=nullptr;r127_display_wake=nullptr;}
        if(ownerRetryTimer){ownerRetryTimer->cancelTimeout();if(IOWorkLoop *loop=getWorkLoop())loop->removeEventSource(ownerRetryTimer);OSSafeReleaseNULL(ownerRetryTimer);}''')
    # nm-r9d: the held reference has to go when the service is torn down, not only on a GOP restore.
    patch126('    void free() override {stopVsync();if(logicalPM){PMstop();logicalPM=false;}primary=false;OSSafeReleaseNULL(bootMapping);IOMobileFramebufferLegacy::free();}',
             '    void free() override {r127PendingMemory=nullptr;r127DropHeld();stopVsync();if(logicalPM){PMstop();logicalPM=false;}primary=false;OSSafeReleaseNULL(bootMapping);IOMobileFramebufferLegacy::free();}')
    patch126('        primary=false;IOMobileFramebufferLegacy::stop(provider);OSSafeReleaseNULL(bootMapping);',
             '        r127PendingMemory=nullptr;r127DropHeld();primary=false;IOMobileFramebufferLegacy::stop(provider);OSSafeReleaseNULL(bootMapping);')
    # NM-R24 frame timeline, observe-only: per-frame segments from swap validation to completion and the
    # frame-period histogram. No branch depends on these values.
    patch126('extern "C" {volatile uint64_t native_legacy_pace[8][3];}',
             'extern "C" {volatile uint64_t native_legacy_pace[8][3];}\n'
             '/* native_r24_tl rows (count, sum us, max us): [0] period validated->validated, [1] GPU submit->validated,\n'
             ' * [2] validated->first flip attempt, [3] first attempt->latch written, [4] GPU done->latch written,\n'
             ' * [5] latch written->completed, [6] previous completion->validated (client turnaround),\n'
             ' * [7] validated before the previous frame completed (count only).\n'
             ' * native_r24_hist: period <=9 ms, <=17.5 ms, <=26 ms, <=34 ms, <=60 ms, longer. */\n'
             'extern "C" {volatile uint64_t native_r24_tl[8][3];volatile uint64_t native_r24_hist[6];}\n'
             '/* NM-R33 c1: long frame periods (>25 ms, <1 s): counts >25/>50/>100 ms + ring idx, ring of (end us, period us). */\n'
             'extern "C" {volatile uint64_t native_r33_lc[4];volatile uint64_t native_r33_long[64][2];}\n'
             '/* NM-R57: every frame (us): [0] validated, [1] previous completion, [2] first compositor GPU call,\n'
             ' * [3] first submit, [4] last submit, [5] submits | cluster mask<<8 | task CPU us<<16 (24 b) | perf-core CPU us<<40,\n'
             ' * [6] first flip attempt, [7] compositor GPU done seen at latch, [8] latch written, [9] completed. */\n'
             'extern "C" {volatile uint64_t native_r57_frm[512][10];volatile uint64_t native_r57_idx;}\n'
             'extern "C" volatile uint64_t r57_acc[8] __attribute__((weak_import));\n'
             'extern "C" volatile uint64_t r57_last_done_us __attribute__((weak_import));\n'
             '/* NM-R59 c1: per frame [0..15] kernel R-thread state (pdx_r59_take), [16..21] compositor user-client calls (r59_drv). */\n'
             'extern "C" {volatile uint64_t native_r59_frm[512][56];}\n'
             'extern "C" volatile uint64_t r59_drv[6] __attribute__((weak_import));\n'
             'extern "C" void pdx_r59_take(volatile uint64_t *dst) __attribute__((weak_import));\n'
             '/* NM-R59 c2: [24..39] SpringBoard S-thread state + [40..47] SB->bbd sends (pdx_r59_take2), [48..51] injection points /\n'
             ' * max point gap / HID reports / max report gap (native_r59_inj). */\n'
             'extern "C" void pdx_r59_take2(volatile uint64_t *dst) __attribute__((weak_import));\n'
             'extern "C" volatile uint64_t native_r59_inj[6] __attribute__((weak_import));\n'
             'static uint64_t r57Cur=~0ULL,r57Latched=~0ULL;\n'
             'extern "C" volatile uint64_t r24_last_submit_us __attribute__((weak_import));\n'
             'extern "C" volatile uint64_t r24_last_done_us __attribute__((weak_import));\n'
             'static uint64_t r24FirstKick,r24LatchUs,r24LastCompleteUs,r24PrevValidatedUs;\n'
             '/* nm-r25: completion time for the GPU user client (complete -> first compositor GPU call), and a\n'
             ' * per-validation flag so val2kick/kick2latch sample every frame instead of new request pointers only. */\n'
             'extern "C" {volatile uint64_t r25_display_complete_us;}\n'
             'static bool r24AwaitKick;\n'
             'static uint64_t r24Now() {uint64_t ns=0;absolutetime_to_nanoseconds(mach_absolute_time(),&ns);return ns/1000;}\n'
             'static void r24Pace(volatile uint64_t *row,uint64_t us) {row[0]=row[0]+1;row[1]=row[1]+us;if(us>row[2])row[2]=us;}\n'
             'static void r24NoteValidated() {\n'
             '    const uint64_t now=r24Now();\n'
             '    if(r24PrevValidatedUs && now>=r24PrevValidatedUs) {\n'
             '        const uint64_t period=now-r24PrevValidatedUs;\n'
             '        if(period<1000000) {\n'
             '            r24Pace(native_r24_tl[0],period);\n'
             '            const unsigned b=period<=9000?0:period<=17500?1:period<=26000?2:period<=34000?3:period<=60000?4:5;\n'
             '            native_r24_hist[b]=native_r24_hist[b]+1;\n'
             '            if(period>25000) {native_r33_lc[0]=native_r33_lc[0]+1;if(period>50000)native_r33_lc[1]=native_r33_lc[1]+1;\n'
             '                if(period>100000)native_r33_lc[2]=native_r33_lc[2]+1;const uint64_t i=native_r33_lc[3]&63;\n'
             '                native_r33_long[i][0]=now;native_r33_long[i][1]=period;native_r33_lc[3]=native_r33_lc[3]+1;}\n'
             '        }\n'
             '    }\n'
             '    if(&r24_last_submit_us) {const uint64_t s=r24_last_submit_us;if(s && now>=s && now-s<50000)r24Pace(native_r24_tl[1],now-s);}\n'
             '    if(r24LastCompleteUs && r24LastCompleteUs>=r24PrevValidatedUs && now>=r24LastCompleteUs && now-r24LastCompleteUs<1000000)\n'
             '        r24Pace(native_r24_tl[6],now-r24LastCompleteUs);\n'
             '    else if(r24PrevValidatedUs)native_r24_tl[7][0]=native_r24_tl[7][0]+1;\n'
             '    {const uint64_t i=native_r57_idx;volatile uint64_t *e=native_r57_frm[i&511];\n'
             '     e[0]=now;e[1]=r24LastCompleteUs;e[2]=e[3]=e[4]=e[5]=e[6]=e[7]=e[8]=e[9]=0;\n'
             '     if(&r57_acc) {\n'
             '         const uint64_t cpu=r57_acc[4]>0xffffff?0xffffff:r57_acc[4],perf=r57_acc[6]>0xffffff?0xffffff:r57_acc[6];\n'
             '         e[2]=r57_acc[5];e[3]=r57_acc[0];e[4]=r57_acc[1];\n'
             '         e[5]=(r57_acc[2]>255?255:r57_acc[2])|((r57_acc[3]&7)<<8)|(cpu<<16)|(perf<<40);\n'
             '         r57_acc[2]=0;r57_acc[0]=r57_acc[1]=r57_acc[3]=r57_acc[4]=r57_acc[5]=r57_acc[6]=0;\n'
             '     }\n'
             '     {volatile uint64_t *x=native_r59_frm[i&511];for(int j=0;j<56;++j)x[j]=0;\n'
             '      if(&pdx_r59_take)pdx_r59_take(x);\n'
             '      if(&r59_drv)for(int j=0;j<6;++j){x[16+j]=r59_drv[j];r59_drv[j]=0;}\n'
             '      if(&pdx_r59_take2)pdx_r59_take2(x+24);\n'
             '      if(&native_r59_inj){x[48]=native_r59_inj[0];x[49]=native_r59_inj[1];x[50]=native_r59_inj[3];x[51]=native_r59_inj[4];\n'
             '       native_r59_inj[0]=native_r59_inj[1]=native_r59_inj[3]=native_r59_inj[4]=0;}}\n'
             '     native_r57_idx=i+1;r57Cur=i;}\n'
             '    r24PrevValidatedUs=now;r24AwaitKick=true;\n'
             '}')
    patch126('        if(isValidated(request))return;',
             '        if(isValidated(request))return;\n        r24NoteValidated();')
    patch126('        r127PaceFrame(request);',
             '        if(r24AwaitKick) {\n'
             '            r24AwaitKick=false;const uint64_t now=r24Now();r24FirstKick=now;\n'
             '            if(r57Cur!=~0ULL && native_r57_idx-r57Cur<512)native_r57_frm[r57Cur&511][6]=now;\n'
             '            if(r24PrevValidatedUs && now>=r24PrevValidatedUs)r24Pace(native_r24_tl[2],now-r24PrevValidatedUs);\n'
             '        }\n'
             '        r127PaceFrame(request);')
    patch126('            r127PaceFlipped=nowUs();',
             '            r127PaceFlipped=nowUs();\n'
             '            {const uint64_t now=r24Now();\n'
             '             if(r24FirstKick && now>=r24FirstKick)r24Pace(native_r24_tl[3],now-r24FirstKick);\n'
             '             if(&r24_last_done_us){const uint64_t d=r24_last_done_us;if(d && now>=d && now-d<50000)r24Pace(native_r24_tl[4],now-d);}\n'
             '             r24FirstKick=0;r24LatchUs=now;\n'
             '             if(r57Cur!=~0ULL && native_r57_idx-r57Cur<512) {volatile uint64_t *e=native_r57_frm[r57Cur&511];\n'
             '                 e[8]=now;if(&r57_last_done_us)e[7]=r57_last_done_us;r57Latched=r57Cur;r57Cur=~0ULL;}}')
    patch126('        r127PacePrevDone=nowUs();',
             '        r127PacePrevDone=nowUs();\n'
             '        {const uint64_t now=r24Now();if(r24LatchUs && now>=r24LatchUs)r24Pace(native_r24_tl[5],now-r24LatchUs);r24LatchUs=0;r24LastCompleteUs=now;r25_display_complete_us=now;\n'
             '         if(r57Latched!=~0ULL && native_r57_idx-r57Latched<512){native_r57_frm[r57Latched&511][9]=now;r57Latched=~0ULL;}}')
    # NM-R26 C1 (env R26_C1=1 only): complete the frame when the latch is written instead of when the DPU
    # confirms it, and arm the GPU latch guard so the compositor's next GPU submission waits for the confirm.
    # The previous held head stays retained until the confirm; the new head is retained by us meanwhile.
    # The counter is defined in every build: the kernel is one static link, so the probe's reference must resolve.
    patch126('static bool r24AwaitKick;\n',
             'static bool r24AwaitKick;\n'
             '/* nm-r26 c1: [0] early completions, [1] settled by DPU confirm, [2] settled by abort/teardown,\n'
             ' * [3] flips left on the old path (guard not linked). All zero unless built with R26_C1. */\n'
             'extern "C" {volatile uint64_t native_r26_c1[4];}\n')
    if os.environ.get('R26_C1') == '1':
        patch126('extern "C" {volatile uint64_t native_r26_c1[4];}\n',
                 'extern "C" {volatile uint64_t native_r26_c1[4];}\n'
                 'extern "C" void r26_guard_arm(int pid) __attribute__((weak_import));\n'
                 'extern "C" void r26_guard_release(void) __attribute__((weak_import));\n'
                 'extern "C" volatile int native_legacy_client_pid __attribute__((weak_import));\n'
                 'static IOMemoryDescriptor *r26PendingRef;\n'
                 'static void r26Settle(unsigned why) {\n'
                 '    if(&r26_guard_release)r26_guard_release();\n'
                 '    if(r26PendingRef){OSSafeReleaseNULL(r26PendingRef);native_r26_c1[why]=native_r26_c1[why]+1;}\n'
                 '}\n')
        patch126('            r127PendingMemory=memory;r127PendingStride=unsigned(sourceStride);r127PendingSince=nowUs();\n'
                 '            if(ownerRetryTimer)ownerRetryTimer->setTimeoutUS(100);\n'
                 '            return;',
                 '            r127PendingMemory=memory;r127PendingStride=unsigned(sourceStride);r127PendingSince=nowUs();\n'
                 '            if(&r26_guard_arm && &r26_guard_release && !r26PendingRef) {\n'
                 '                memory->retain();r26PendingRef=memory;\n'
                 '                r26_guard_arm(&native_legacy_client_pid?native_legacy_client_pid:0);\n'
                 '                native_r26_c1[0]=native_r26_c1[0]+1;\n'
                 '                r127CompleteCurrent();\n'
                 '            } else native_r26_c1[3]=native_r26_c1[3]+1;\n'
                 '            if(ownerRetryTimer)ownerRetryTimer->setTimeoutUS(100);\n'
                 '            return;')
        patch126('        ++r127LatchConfirms;', '        ++r127LatchConfirms;\n        r26Settle(1);')
        patch126('        ++r127LatchTimeouts;', '        ++r127LatchTimeouts;\n        r26Settle(2);')
        patch126('    void free() override {r127PendingMemory=nullptr;r127DropHeld();',
                 '    void free() override {r127PendingMemory=nullptr;r26Settle(2);r127DropHeld();')
        patch126('        r127PendingMemory=nullptr;r127DropHeld();primary=false;',
                 '        r127PendingMemory=nullptr;r26Settle(2);r127DropHeld();primary=false;')
    # NM-R29: the refresh tick never ran on this port (VSYNC: sent=0 arms=0 on every run): its gate reads the vsync client queue head
    # at kLegacyVsyncClients, which stayed empty. With the keyboard up the compositor then paced itself at exactly 10 Hz (c2call ~96 ms,
    # GPU 0.12 ms/frame), so server-side animations (keyboard, key popups, candidates, unlock) ran at 10 fps. The tick now also runs while
    # the display is awake (c2, below) and calls the unchanged original sender, which walks its own client queue (no client: no-op).
    # No DPU register is touched. native_r29_vsync: [0] gate checks that saw a queue head, [1] sends with no head at that offset.
    def patch129(old, new):
        nonlocal nld_text
        if nld_text.count(old) != 1:
            raise ValueError('NM-R29 vsync anchor: ' + old[:100])
        nld_text = nld_text.replace(old, new)
    patch129('extern "C" void native_legacy_vsync_notify(void *display,uint64_t timestamp,uint64_t continuousTime,uint64_t interval);\n',
             'extern "C" void native_legacy_vsync_notify(void *display,uint64_t timestamp,uint64_t continuousTime,uint64_t interval);\n'
             'extern "C" {volatile uint64_t native_r29_vsync[4];volatile uint64_t native_r29_notify[8];}\n')
    patch129('    bool vsyncWanted() const {\n'
             '        const void *head=nullptr;memcpy(&head,reinterpret_cast<const unsigned char *>(this)+kLegacyVsyncClients,sizeof(head));return head;\n'
             '    }\n',
             '    bool vsyncHead() const {\n'
             '        const void *head=nullptr;memcpy(&head,reinterpret_cast<const unsigned char *>(this)+kLegacyVsyncClients,sizeof(head));return head;\n'
             '    }\n'
             '    bool vsyncWanted() const {\n'
             '        if(native_legacy_display_sleeping)return false;\n'
             '        if(vsyncHead())native_r29_vsync[0]=native_r29_vsync[0]+1;\n'
             '        return true;\n'
             '    }\n')
    # c3: no client ever reached the vsync queue (head stayed null for the whole of c1/c2): the family asks this subclass to set the tag
    # mask of every notification a client enables, and this override refused all but swap info (type 3), so the render server's vsync
    # registration failed and it paced server-side work (typing, caret, key popups) on its 100 ms fallback: flips locked at 10/s while
    # typing (logs/ime-c2). Every type now keeps its mask like type 3; per-type calls are counted (native_r29_notify, 7 = 7 and above).
    patch129('        if(type!=3)return kIOReturnBadArgument;\n'
             '        memcpy(static_cast<unsigned char *>(request)+kNotifyMask,&mask,4);return kIOReturnSuccess;\n',
             '        const unsigned slot=type<7?type:7;native_r29_notify[slot]=native_r29_notify[slot]+1;\n'
             '        memcpy(static_cast<unsigned char *>(request)+kNotifyMask,&mask,4);return kIOReturnSuccess;\n')
    # c2: an activity window deadlocked: once the compositor has seen vsync it waits for one to start a frame, so a tick stopped after
    # 3 s idle never restarted (bench2: 0-19 flips/20 s, arms=12 idle=12). Like a panel's vblank, the tick now runs whenever the display
    # is awake; it stops at display sleep and is re-armed on wake.
    patch129('        if(ordinal==1) { native_legacy_display_sleeping = 0; __asm__ volatile("dmb ish" ::: "memory"); if (&native_sony_oled_on_display_wake) native_sony_oled_on_display_wake(); }\n',
             '        if(ordinal==1) { native_legacy_display_sleeping = 0; __asm__ volatile("dmb ish" ::: "memory"); if (&native_sony_oled_on_display_wake) native_sony_oled_on_display_wake();\n'
             '            if(IOWorkLoop *loop=getWorkLoop())loop->runAction([](OSObject *o,void *,void *,void *,void *)->IOReturn {\n'
             '                static_cast<NativeLegacyDisplay *>(o)->armVsync();return kIOReturnSuccess;},this); }\n')
    patch129('        native_legacy_vsync_notify(this,now,mach_continuous_time(),vsyncInterval);\n',
             '        if(!vsyncHead())native_r29_vsync[1]=native_r29_vsync[1]+1;\n'
             '        native_legacy_vsync_notify(this,now,mach_continuous_time(),vsyncInterval);\n')
    # NM-R64: the R29 tick is a free-running 1/120 s work-loop timer whose phase against the panel TE is arbitrary (R63: CA deadline
    # phase spread ~1 ms across gestures, later phase = more 1-beat misses). Each tick now samples the INTF (link 0) TE timestamp
    # (Native069, read-only) into USB counters/ring. native_r64_vsph (us, USB VSPH): -1 (default) = R29 tick unchanged, sampling runs
    # after the timer is re-armed; >=0 = the tick and the reported timestamp sit on the TE grid (latest TE + n*period + vsph); any
    # invalid TE read (capture off, stamp stale/out of window, period off) falls back to the R29 step for that tick and is counted.
    def patch164(old, new):
        nonlocal nld_text
        if nld_text.count(old) != 1:
            raise ValueError('NM-R64 vsync anchor: ' + old[:100])
        nld_text = nld_text.replace(old, new)
    patch164('extern "C" {volatile uint64_t native_r29_vsync[4];volatile uint64_t native_r29_notify[8];}\n',
             'extern "C" {volatile uint64_t native_r29_vsync[4];volatile uint64_t native_r29_notify[8];}\n' + r'''extern "C" bool native_sony_display069_te_stamps(uint64_t out[3]) __attribute__((weak_import));
// native_r64_te: 0 samples 1 reads 2 refused 3 cfg-off 4 stale 5 out-of-window 6 period-reset 7 locked 8 lock-fallback 9 late-skip
// 10 cfg 11 stamp 12 cnt-stamp 13 cnt-mach 14 period Q16 15 anchor n 16 min k1 17 max k1 18 interval 19 cntfrq 20 non-monotonic
// 21 k1 samples 22 last report 23 seasoned. Ring: now, cnt, stamp(src), stamp(other), cfg|flags<<32, report.
extern "C" {volatile int64_t native_r64_vsph=-1;volatile uint32_t native_r64_vsrc=0;volatile uint64_t native_r64_te[24];
volatile uint64_t native_r64_ring[64][6];volatile uint64_t native_r64_ring_n;volatile uint64_t native_r64_per[32];}
static uint64_t r64LastT,r64AnchorT,r64Pq,r64LastReport;static bool r64Seasoned;
static bool r64Tick(uint64_t now,uint64_t interval,int64_t ph,uint64_t *report,uint64_t *period,uint64_t *next){
    uint64_t c=0,f=0;__asm__ volatile("isb\n mrs %0, cntvct_el0":"=r"(c)::"memory");__asm__ volatile("mrs %0, cntfrq_el0":"=r"(f));
    native_r64_te[0]=native_r64_te[0]+1;native_r64_te[13]=c-now;native_r64_te[18]=interval;native_r64_te[19]=f;
    uint64_t s[3]={0,0,0};bool ok=true;unsigned flags=0;uint64_t rep=0;
    const unsigned src=native_r64_vsrc?1u:0u;
    if(!&native_sony_display069_te_stamps||!native_sony_display069_te_stamps(s)){native_r64_te[2]=native_r64_te[2]+1;ok=false;}
    else {
        native_r64_te[1]=native_r64_te[1]+1;
        const uint64_t T=s[1+src];native_r64_te[10]=s[0];native_r64_te[11]=T;
        const int64_t d=int64_t(c-T);native_r64_te[12]=uint64_t(d);
        if(!(s[0]&1)){native_r64_te[3]=native_r64_te[3]+1;ok=false;}
        if(d<0||d>=int64_t(4*interval)){native_r64_te[5]=native_r64_te[5]+1;ok=false;}
        if(ok&&T==r64LastT){native_r64_te[4]=native_r64_te[4]+1;}
        else if(ok){
            if(r64LastT&&T>r64LastT){const uint64_t delta=T-r64LastT;
                if((delta+interval/2)/interval==1){
                    if(!native_r64_te[16]||delta<native_r64_te[16])native_r64_te[16]=delta;
                    if(delta>native_r64_te[17])native_r64_te[17]=delta;
                    native_r64_per[native_r64_te[21]%32]=delta;native_r64_te[21]=native_r64_te[21]+1;}}
            const uint64_t p0=interval<<16;
            if(!r64AnchorT||T<=r64AnchorT||!r64Pq){r64AnchorT=T;r64Pq=p0;native_r64_te[15]=0;}
            else {
                const uint64_t span=(T-r64AnchorT)<<16,n=(span+r64Pq/2)/r64Pq;
                const int64_t resid=int64_t(span)-int64_t(n*r64Pq);
                if(n&&(resid>int64_t(p0/8)||resid<-int64_t(p0/8))){native_r64_te[6]=native_r64_te[6]+1;r64AnchorT=T;r64Pq=p0;r64Seasoned=false;native_r64_te[15]=0;}
                else if(n){const uint64_t pq=span/n;
                    if(pq<p0-p0/50||pq>p0+p0/50){native_r64_te[6]=native_r64_te[6]+1;r64AnchorT=T;r64Pq=p0;r64Seasoned=false;native_r64_te[15]=0;}
                    else {r64Pq=pq;native_r64_te[15]=n;if(n>=8)r64Seasoned=true;}}
            }
            r64LastT=T;
        }
        native_r64_te[14]=r64Pq;native_r64_te[23]=r64Seasoned;
        if(ok)flags|=2;
        if(ph>=0){
            const bool good=ok&&r64Seasoned&&f==19200000&&interval>150000&&interval<170000&&ph<=16667;
            if(!good)native_r64_te[8]=native_r64_te[8]+1;
            else {
                uint64_t phT=0;nanoseconds_to_absolutetime(uint64_t(ph)*1000,&phT);
                const uint64_t base=(T-(c-now))+phT;const uint64_t P=r64Pq>>16;
                const int64_t diff=int64_t(now-base);
                int64_t m=(diff*65536)/int64_t(r64Pq);if(m*int64_t(r64Pq)>diff*65536)--m;
                uint64_t g=uint64_t(int64_t(base)+(m*int64_t(r64Pq))/65536);
                while(g>now)g-=P;
                if(r64LastReport&&g<=r64LastReport){native_r64_te[20]=native_r64_te[20]+1;}
                else {
                    uint64_t nx=g+P;while(nx<=now+interval/16){nx+=P;native_r64_te[9]=native_r64_te[9]+1;}
                    rep=g;*report=g;*period=P;*next=nx;flags|=1;native_r64_te[7]=native_r64_te[7]+1;
                }
            }
        }
    }
    const uint64_t r=__atomic_fetch_add(&native_r64_ring_n,1ull,__ATOMIC_RELAXED)%64;
    native_r64_ring[r][0]=now;native_r64_ring[r][1]=c;native_r64_ring[r][2]=s[1+src];native_r64_ring[r][3]=s[2-src];
    native_r64_ring[r][4]=(s[0]&0xffffffffull)|(uint64_t(flags)<<32);native_r64_ring[r][5]=rep;
    r64LastReport=(flags&1)?rep:now;native_r64_te[22]=r64LastReport;
    return flags&1;
}
''')
    patch164('        const uint64_t now=mach_absolute_time();\n'
             '        if(!vsyncHead())native_r29_vsync[1]=native_r29_vsync[1]+1;\n'
             '        native_legacy_vsync_notify(this,now,mach_continuous_time(),vsyncInterval);\n'
             '        native_legacy_vsync_observed(1,vsyncHz);\n'
             '        vsyncNext+=vsyncInterval;\n'
             '        if(vsyncNext<=now){vsyncNext=now+vsyncInterval;native_legacy_vsync_observed(3,vsyncHz);}\n'
             '        vsyncArmed=true;vsyncTimer->wakeAtTime(vsyncNext);\n',
             '        const uint64_t now=mach_absolute_time();\n'
             '        const int64_t r64ph=native_r64_vsph;\n'
             '        if(r64ph<0){\n'
             '        if(!vsyncHead())native_r29_vsync[1]=native_r29_vsync[1]+1;\n'
             '        native_legacy_vsync_notify(this,now,mach_continuous_time(),vsyncInterval);\n'
             '        native_legacy_vsync_observed(1,vsyncHz);\n'
             '        vsyncNext+=vsyncInterval;\n'
             '        if(vsyncNext<=now){vsyncNext=now+vsyncInterval;native_legacy_vsync_observed(3,vsyncHz);}\n'
             '        vsyncArmed=true;vsyncTimer->wakeAtTime(vsyncNext);\n'
             '        return;\n'
             '        }\n'
             '        uint64_t r64r=now,r64p=vsyncInterval,r64n=0;\n'
             '        const bool r64lock=r64Tick(now,vsyncInterval,r64ph,&r64r,&r64p,&r64n);\n'
             '        if(!vsyncHead())native_r29_vsync[1]=native_r29_vsync[1]+1;\n'
             '        const uint64_t r64ct=mach_continuous_time();\n'
             '        native_legacy_vsync_notify(this,r64r,r64ct-(now-r64r),r64p);\n'
             '        native_legacy_vsync_observed(1,vsyncHz);\n'
             '        if(r64lock)vsyncNext=r64n;\n'
             '        else {vsyncNext+=vsyncInterval;\n'
             '        if(vsyncNext<=now){vsyncNext=now+vsyncInterval;native_legacy_vsync_observed(3,vsyncHz);}}\n'
             '        vsyncArmed=true;vsyncTimer->wakeAtTime(vsyncNext);\n')
    nld_cpp = out_dir / 'NativeLegacyDisplay.cpp'
    start=nld_text.index('    void startDirect() { return;')
    end=nld_text.index('    // The diagnostic screenshot',start)
    nld_text=nld_text[:start]+'    void startDirect() {}\n'+nld_text[end:]
    from pdx4.overlay import frontend
    nld_cpp.write_text(frontend(_dspp_frontend(nld_text)))
    probe_cpp.write_text(lifecycle.startup(probe_cpp.read_text()))

    gop_presenter_cpp = out_dir / 'NativeGOPPresenter.cpp'
    gop_presenter_cpp.write_text((mainline / 'drivers/GopFramebuffer/NativeGOPPresenter.cpp').read_text())

    keyevents_cpp = out_dir / 'NativeKeyStoreEvents.cpp'
    keyevents_cpp.write_text((mainline / 'drivers/AppleKeyStoreState/NativeKeyStoreEvents.cpp').read_text())

    keystore_probe_cpp = out_dir / 'KeyStoreProbe.cpp'
    keystore_probe_cpp.write_text((sheng / 'package/KeyStoreProbe.cpp').read_text())

    aes_abi = build_d27_ioaes_abi(
        kc_path=kc_path,
        prelink_dir=prelink_dir,
        out_abi_path=out_dir / 'software-aes-24A446.json',
    )
    native_aes_cpp = out_dir / 'NativeAES.cpp'
    native_aes_cpp.write_text((mainline / 'drivers/SoftwareAES/NativeAES.cpp').read_text())
    aes_probe_cpp = out_dir / 'SoftwareAesProbe.cpp'
    aes_probe_cpp.write_text((sheng / 'package/SoftwareAesProbe.cpp').read_text())

    extra_inc = [
        f'-I{_PDX_ATH12K_INC}',
        '-iquote', f'{_PDX_CLEAN_ROOT}/src/UniXNU-sheng/package',
        '-iquote', f'{_PDX_CLEAN_ROOT}/src/UniXNU-pdx234-public/drivers/SonyWcn',
        '-I', str(out_dir),
        '-I', str(mainline / 'drivers/GopFramebuffer'),
        '-I', str(mainline / 'drivers/SoftwareAES'),
        '-I', f'{_PDX_CLEAN_ROOT}/src/UniXNU-pdx234-public/drivers/SonyOledBacklight',
        '-I', f'{_PDX_CLEAN_ROOT}/src/UniXNU-pdx234-public/drivers/SonyWcn/platform069',
        '-I', str(radio_dir),
        '-I', str(oled069_dir),
        '-I', str(generated069),
        '-I', str(sheng / 'package'),
        '-I', str(tree / '.cache/xnu-work/osfmk'),
    ]
    extra_warn = [
        '-Wno-unused-function',
        '-Wno-unused-parameter',
        '-Wno-shadow-header',
        '-Wno-missing-designated-field-initializers',
        '-Wno-unused-but-set-global',
        '-Wno-deprecated-declarations',
        '-Wno-unnecessary-virtual-specifier',
        '-Wno-reorder-init-list',
        '-Wno-c99-designator',
        '-Wno-deprecated-enum-enum-conversion',
    ]

    oled_dir = Path(f'{_PDX_CLEAN_ROOT}/src/UniXNU-pdx234-public/drivers/SonyOledBacklight')
    units = [
        (nld_cpp, out_dir / 'NativeLegacyDisplay.o', True, 'NativeLegacyDisplay.cpp'),
        (probe_cpp, out_dir / 'LegacyDisplayProbe.o', False, None),
        (support_cpp, out_dir / 'LegacyDisplaySupport27.o', False, None),
        (gop_presenter_cpp, out_dir / 'NativeGOPPresenter.o', True, 'NativeGOPPresenter.cpp'),
        (keyevents_cpp, out_dir / 'NativeKeyStoreEvents.o', True, 'NativeKeyStoreEvents.cpp'),
        (keystore_probe_cpp, out_dir / 'KeyStoreProbe.o', False, None),
        (native_aes_cpp, out_dir / 'NativeAES.o', True, 'NativeAES.cpp'),
        (aes_probe_cpp, out_dir / 'SoftwareAesProbe.o', False, None),
        (Path(__file__).resolve().parent / 'CpuFreqProbe.cpp', out_dir / 'CpuFreqProbe.o', False, None),
        (oled_dir / 'SonyOledBacklight.cpp', out_dir / 'SonyOledBacklight.o', True, 'SonyOledBacklight.cpp'),
        (oled_dir / 'BacklightProbe.cpp', out_dir / 'SonyOledBacklightProbe.o', False, None),
        (oled_dir / 'SonyDsiMapped.cpp', out_dir / 'SonyDsiMapped.o', False, None),
        (oled_dir / 'SonyDsi.c', out_dir / 'SonyDsi.o', False, None),
        (oled_dir / 'SonyOledPolicy.c', out_dir / 'SonyOledPolicy.o', False, None),
        (Path(f'{_PDX_CLEAN_ROOT}/src/UniXNU-pdx234-public/drivers/SonyWcn/SonyWifiProbe.cpp'), out_dir / 'SonyWifiProbe.o', False, None),
        (Path(f'{_PDX_CLEAN_ROOT}/src/UniXNU-pdx234-public/drivers/SonyWcn/platform069/SonyCommandDb.c'), out_dir / 'SonyCommandDb.o', False, None),
        (Path(f'{_PDX_CLEAN_ROOT}/src/UniXNU-pdx234-public/drivers/SonyWcn/platform069/SonyRpmh.c'), out_dir / 'SonyRpmh.o', False, None),
        (radio_dir / 'SonyVotes.c', out_dir / 'SonyVotes.o', False, None),
        (radio_dir / 'QcomQmp.c', out_dir / 'QcomQmp.o', False, None),
        (oled069_dir / 'Resources069.c', out_dir / 'Resources069.o', False, None),
        (oled069_dir / 'Display069.c', out_dir / 'Display069.o', False, None),
        (radio_dir / 'SonySharedResources.cpp', sony069_dir / 'SonySharedResources.cpp', False, None),
        (oled069_dir / 'Native069.cpp', out_dir / 'Native069.o', False, None),
        (Path(f'{_PDX_CLEAN_ROOT}/src/UniXNU-sheng/package/MhiBoot.c'), out_dir / 'MhiBoot.o', False, None),
        (Path(f'{_PDX_CLEAN_ROOT}/src/UniXNU-sheng/package/WifiNet.cpp'), out_dir / 'WifiNet.o', True, 'WifiNet.cpp'),
    ]
    # NM-R36/R38: ADSP bring-up and battery (pdxpower/); QcomQmp and SonyRpmh are the already linked radio objects.
    power = Path(__file__).resolve().parent / 'pdxpower'
    for stem in ('QcomGlink', 'QcomMdt', 'QcomSmem', 'QcomSmp2p', 'FatVolume', 'ShengBattmgr', 'AdspFirmware'):
        units.append((power / f'{stem}.c', out_dir / f'pdx-{stem}.o', False, None))
    units.append((Path(__file__).resolve().parent / 'src/gnss/bridge/PdxGnssBridgeDev.cpp',
                  out_dir / 'PdxGnssBridgeDev.o', False, None))
    units += [(power / 'AdspProbe.cpp', out_dir / 'pdx-AdspProbe.o', False, None),
              (power / 'PdxBattery.cpp', out_dir / 'PdxBattery.o', True, 'PdxBattery.cpp'),
              (power / 'PdxPowerControl.cpp', out_dir / 'PdxPowerControl.o', False, None)]
    units.append((power / 'PdxFpF1Probe.cpp', out_dir / 'pdx-PdxFpF1Probe.o', False, None))
    # NM-FP-F3a: PdxFpService + PdxFpUserClient (late unit: static initializer run via pdx_fp_bridge_publish_service()).
    units.append((power / 'PdxFpUserClient.cpp', out_dir / 'pdx-PdxFpUserClient.o', True, 'PdxFpUserClient.cpp'))
    units.append((power / 'sns/Endpoint.cpp', out_dir / 'pdx-Endpoint.o', False, None))
    # NM-R50: speaker path (pdxaudio/, ported from sheng's AudioProbe with the PDX234 CS35L45 pair); no static constructors.
    audio = Path(__file__).resolve().parent / 'pdxaudio'
    for stem in ('GeniI2c', 'ShengGpr', 'ShengAudioReach', 'PdxCs35l45'):
        units.append((audio / f'{stem}.c', out_dir / f'pdxa-{stem}.o', False, None))
    units.append((audio / 'PdxAudioProbe.cpp', out_dir / 'pdxa-PdxAudioProbe.o', False, None))
    # NM-CAM c10: sensor chip-ID probe behind the 27027 command CAMHW (pdxcam/); no static constructors, nothing runs at boot.
    units.append((Path(__file__).resolve().parent / 'pdxcam' / 'PdxCamSensorProbe.cpp', out_dir / 'pdxc-PdxCamSensorProbe.o', False, None))
    # NM-CAM c17: the service cameracaptured opens for live frames (late unit: static initializer run by pdx_cam_live_publish()).
    units.append((Path(__file__).resolve().parent / 'pdxcam' / 'PdxCamLiveService.cpp', out_dir / 'pdxc-PdxCamLiveService.o', True, 'PdxCamLiveService.cpp'))
    # NM-R50 c14: the IOKit service the audio server plug-in opens (late unit: static initializer run by publishService()).
    units.append((audio / 'ShengAudioService.cpp', out_dir / 'pdxa-ShengAudioService.o', True, 'ShengAudioService.cpp'))

    # NM-VPU-V1: Iris3 (pdxvpu/). Late unit: PdxIris.cpp, run by pdx_vpu_publish().
    vpu = Path(__file__).resolve().parent / 'pdxvpu'
    extra_inc = [*extra_inc, '-I' + str(vpu)]
    for stem in ('gate', 'board', 'backend', 'iris3', 'dma', 'physical', 'target', 'votes', 'nx789j_iris', 'nx789j_iris_hfi'):
        units.append((vpu / f'{stem}.c', out_dir / f'pdxv-{stem}.o', False, None))
    units += [(vpu / 'TzMemory.cpp', out_dir / 'pdxv-TzMemory.o', False, None), (vpu / 'PdxVpuBoard.cpp', out_dir / 'pdxv-PdxVpuBoard.o', False, None),
              (vpu / 'PdxVpuPower.cpp', out_dir / 'pdxv-PdxVpuPower.o', False, None),
              (vpu / 'PdxIris.cpp', out_dir / 'pdxv-PdxIris.o', True, 'PdxIris.cpp')]

    units.append((Path(__file__).resolve().parent / 'src/PdxDsppKernel.cpp',
                  out_dir / 'PdxDsppKernel.o', False, None))
    compiled_objs = [None] * len(units)
    nld_raw_obj = out_dir / 'NativeLegacyDisplay.o'
    aes_raw_obj = out_dir / 'NativeAES.o'
    cwd = Path(cpp_rec['directory'])
    sha_cache: dict[str, str] = {}
    to_compile = []
    cached_count = 0
    for idx, (src, raw_obj, late, base_name) in enumerate(units):
        # DSPP: no FP/vector state on driver and workloop paths.
        dspp_unit = src.name in ('Native069.cpp','NativeLegacyDisplay.cpp','PdxDsppKernel.cpp')
        compile_source = src
        if src.name == 'SonyOledBacklight.cpp':
            compile_source = Path(__file__).resolve().parent / 'SonyOledBacklight.cpp'
        if src.name == 'SonyDsi.c':
            compile_source = Path(__file__).resolve().parent / 'SonyDsi.c'
        if src.name == 'Native069.cpp':
            compile_source = Path(__file__).resolve().parent / 'Native069.cpp'
        if src.name in ('WifiNet.cpp', 'SonyWifiProbe.cpp'):   # NM-R47: diagnostic overrides (unixnu-clean stays read-only)
            compile_source = Path(__file__).resolve().parent / 'wifi' / src.name
        if src.name == 'SonyVotes.c':   # NM-VPU-V1: ninth client
            compile_source = vpu / 'owners' / 'SonyVotes.c'
        if src.name == 'SonyRpmh.c':   # NM-CAM c32: one owner per TCS, completion read until final (unixnu-clean stays read-only)
            compile_source = Path(__file__).resolve().parent / 'pdxcam' / 'SonyRpmh.c'
        if src.name == 'SonySharedResources.cpp':
            shared_text = src.read_text()
            owner_start = shared_text.find('extern "C" int native_sony_radio_platform069_init(){')
            if owner_start < 0 or shared_text[owner_start:].count('native_sony_radio_platform069_init') != 1:
                raise ValueError('Sony shared-resource provider owner boundary changed')
            raw_obj.parent.mkdir(parents=True, exist_ok=True)
            trimmed_dir = raw_obj.parent / 'src'
            trimmed_dir.mkdir(parents=True, exist_ok=True)
            trimmed_src = trimmed_dir / 'SonySharedResources.cpp'
            # NM-CAM c10: plus one read-only RPMh vote query (the unixnu-clean original stays untouched).
            peek = (Path(__file__).resolve().parent / 'pdxcam' / 'SonySharedPeek.inc').read_text()
            _write_if_changed_display(trimmed_src, vpu_owner_text(shared_text[:owner_start] + peek, vpu))
            for h in ('SonyVotes.h', 'SonySharedResources.h'):
                _write_if_changed_display(trimmed_dir / h, (vpu / 'owners' / h).read_text())
            compile_source = trimmed_src
        if src == nld_cpp:
            defs = {'NATIVE_GPU_TRACE_OPTIONAL': '1'}
        elif src == native_aes_cpp:
            defs = {'NATIVE_AES_DARWIN26': '1'}
        elif src.name == 'CpuFreqProbe.cpp':
            l3_dyn = os.environ.get('PDX_L3_DYNAMIC', '1')
            if l3_dyn not in ('0', '1'):
                raise ValueError('PDX_L3_DYNAMIC must be 0 or 1')
            defs = {'PDX_L3_DYNAMIC': l3_dyn}
        elif src.name == 'Native069.cpp':
            dpu_ubwc = os.environ.get('PDX_DPU4_DEFAULT_UBWC', '1')
            if dpu_ubwc not in ('0', '1'):
                raise ValueError('PDX_DPU4_DEFAULT_UBWC must be 0 or 1')
            defs = {'PDX_DPU4_DEFAULT_UBWC': dpu_ubwc}
        else:
            defs = {}
        record = c_rec if src.suffix == '.c' else cpp_rec
        if dspp_unit:
            record = dict(record, arguments=[*record['arguments'], '-mgeneral-regs-only', '-fstack-usage'])
        if src.name == 'CpuFreqProbe.cpp':   # governor thread: integer code only, no vector state
            record = dict(record, arguments=[*record['arguments'], '-mgeneral-regs-only'])
        if src.parent == vpu:
            vpu_fw = os.environ.get('PDX_VPU_FASTWAKE', '1')
            if vpu_fw not in ('0', '1'):
                raise ValueError('PDX_VPU_FASTWAKE must be 0 or 1')
            defs = {**defs, 'PDX_VPU_FASTWAKE': vpu_fw}
        if src.parent == vpu and src.suffix == '.c':   # BSD headers
            record = json.loads((Path(c_rec['directory']).parents[1] / 'bsd/DEVELOPMENT/bsd_init.o.json').read_text().strip().rstrip(','))
        compile_cwd = Path(record['directory'])
        run_cwd = compile_cwd if src.suffix == '.c' else cwd
        flags = [*extra_warn, '-I', str(Path(__file__).parent / 'pdx4')] if src == nld_cpp else extra_warn
        cmd = build_cmd_from_record(record, compile_source, raw_obj, extra_inc, defs, flags)
        if src.name=='PdxFpF1Probe.cpp':
            cmd += ['-mgeneral-regs-only','-fstack-usage']
        final_obj = (out_dir / f'{src.stem}.late.o') if late else raw_obj
        if src.name in ('AdspProbe.cpp','PdxGnssBridgeDev.cpp','backend.c'):
            cmd += ['-mgeneral-regs-only', '-fstack-usage']
        dep_file = raw_obj.with_suffix(raw_obj.suffix + '.d')
        meta_file = raw_obj.with_suffix(raw_obj.suffix + '.cmeta.json')
        hit = False
        if src.name in ('PdxBattery.cpp', 'ShengBattmgr.c', 'WifiNet.cpp', 'SonyWifiProbe.cpp', 'Endpoint.cpp', 'QcomGlink.c'):
            cmd += ['-mgeneral-regs-only', '-fstack-usage']
        if src.name == 'WifiNet.cpp':   # NM-WIFI7: nw_batch.h
            cmd += [f'-I{_PDX_ATH12K_INC}']
        if src.name == 'PdxFpF1Probe.cpp':
            fp_auto = os.environ.get('PDX_FP_AUTO_LOAD', '0')
            if fp_auto not in ('0', '1'):
                raise ValueError('PDX_FP_AUTO_LOAD requires 0 or 1')
            cmd += ['-DPDX_FP_AUTO_LOAD=' + fp_auto]
            # Off by default: GK_NEW_VERIFY writes RPMB (see pdx_fp_bridge_enroll_start).
            fp_hat = os.environ.get('PDX_FP_ENROLL_ONDEMAND_HAT', '0')
            if fp_hat not in ('0', '1'):
                raise ValueError('PDX_FP_ENROLL_ONDEMAND_HAT requires 0 or 1')
            cmd += ['-DPDX_FP_ENROLL_ONDEMAND_HAT=' + fp_hat]
            if '-mgeneral-regs-only' not in cmd:
                cmd += ['-mgeneral-regs-only', '-fstack-usage']
        if raw_obj.is_file() and final_obj.is_file() and meta_file.is_file() and dep_file.is_file():
            try:
                meta = json.loads(meta_file.read_text())
                deps = _parse_depfile(dep_file)
                if deps and meta.get('late') == bool(late) and meta.get('base_name') == base_name:
                    cur_digest = _compute_unit_digest(cmd, run_cwd, deps, sha_cache)
                    if cur_digest and cur_digest == meta.get('digest'):
                        hit = True
            except Exception:
                hit = False
        if hit:
            compiled_objs[idx] = final_obj
            cached_count += 1
        else:
            to_compile.append((idx, src, raw_obj, final_obj, late, base_name, cmd, run_cwd, dep_file, meta_file))

    def _compile_one(item):
        idx, src, raw_obj, final_obj, late, base_name, cmd, run_cwd, dep_file, meta_file = item
        dep_cmd = [*cmd, '-MMD', '-MF', str(dep_file)]
        run_cmd(dep_cmd, run_cwd, log_dir / f'compile-{src.stem}.log')
        if late:
            strip_mod_init(objcopy_bin, raw_obj, final_obj, base_name)
        deps = _parse_depfile(dep_file)
        if deps:
            local_sha: dict[str, str] = {}
            digest = _compute_unit_digest(cmd, run_cwd, deps, local_sha)
            if digest:
                meta_file.write_text(json.dumps({'digest': digest, 'late': bool(late), 'base_name': base_name}))
        return idx, final_obj

    if to_compile:
        workers = min(4, len(to_compile))
        with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
            for idx, final_obj in pool.map(_compile_one, to_compile):
                compiled_objs[idx] = final_obj
    print(f'Display/Driver units ({len(units)} total): rebuilt {len(to_compile)}, cached {cached_count}', flush=True)

    clang_bin = Path(cpp_rec['arguments'][0])
    bind_o, addr_o = verify_vtable_and_build_binding_objs(
        nld_raw_obj,
        abi,
        out_dir,
        clang_bin=clang_bin,
        sysroot=tree / '.cache/fakeroot',
        run_cmd=run_cmd,
        cwd=cwd,
        log_dir=log_dir,
    )
    aes_bind_o, aes_addr_o = verify_aes_vtable_and_build_binding_objs(
        aes_raw_obj,
        aes_abi,
        out_dir,
        clang_bin=clang_bin,
        sysroot=tree / '.cache/fakeroot',
        run_cmd=run_cmd,
        cwd=cwd,
        log_dir=log_dir,
    )

    archive = out_dir / 'libNativeLegacyDisplay.late.a'
    archive.unlink(missing_ok=True)
    all_objs = [*compiled_objs, bind_o, addr_o, aes_bind_o, aes_addr_o]
    subprocess.run([str(ar_bin), 'rcs', str(archive), *(str(o) for o in all_objs)], check=True)
    print(f'Built {archive} ({archive.stat().st_size} bytes, {len(all_objs)} objects)', flush=True)
    return archive


def emit_d27_gfx_symbols_fixture(
    *,
    kc_path: Path,
    native_macho: Path,
    map_path: Path,
    missing_json_path: Path,
    prelink_dir: Path,
    pdx_public: Path,
    out_fixture_path: Path,
) -> Path:
    """Resolve all graphics KPI targets and emit fileset-24A446-d27-gfx-symbols.json."""
    sys.path.insert(0, str(prelink_dir))
    sys.path.insert(0, str(pdx_public / 'ci'))
    from kc_image import Image
    from graphics_shape import shape

    kc_raw = kc_path.read_bytes()
    kc_sha = hashlib.sha256(kc_raw).hexdigest()
    if kc_sha != D27_KC_SHA256:
        raise ValueError(f'Unexpected D27 kernelcache sha256: {kc_sha}')

    kc = Image(kc_raw)
    old = Image(kc_raw, kc.entries['com.apple.kernel'][1])
    nat = Image(native_macho.read_bytes())
    mapping = json.loads(map_path.read_text())
    report = json.loads(missing_json_path.read_text())
    targets = {
        int(a, 16)
        for section in ('missing', 'stubbed')
        for group in report.get(section, {}).values()
        for a in group
    }

    old_starts = old.function_starts()
    old_start_set = set(old_starts)
    nat_starts = nat.function_starts()
    nat_syms = nat.symbols()
    sym_to_addrs = collections.defaultdict(list)
    for addr, names in nat_syms.items():
        for name in names:
            sym_to_addrs[name].append(addr)

    index = collections.defaultdict(list)
    for i, start in enumerate(nat_starts[:-1]):
        if start not in nat_syms:
            continue
        try:
            normalized = shape(nat.read(start, nat_starts[i + 1] - start), start)
        except ValueError:
            continue
        if normalized:
            index[normalized].append(start)

    rows = {}

    def bind_fn(start: int, name: str, evidence: str):
        if start not in old_start_set:
            raise ValueError(f'Target {start:#x} is absent from com.apple.kernel function_starts')
        if name not in sym_to_addrs:
            raise ValueError(f'Missing native symbol {name} in {native_macho}')
        ix = old_starts.index(start)
        size = old_starts[ix + 1] - start
        if start in rows and rows[start]['native_symbol'] != name:
            raise ValueError(f'Conflicting fixture identity for {start:#x}: {rows[start]["native_symbol"]} vs {name}')
        rows[start] = {
            'original': hex(start),
            'original_size': size,
            'original_sha256': hashlib.sha256(old.read(start, size)).hexdigest(),
            'native_symbol': name,
            'evidence': evidence,
        }

    # 1) Exact normalized body match for targets
    for start in sorted(targets):
        if start not in old_start_set:
            continue
        ix = old_starts.index(start)
        code = old.read(start, old_starts[ix + 1] - start)
        normalized = shape(code, start)
        hits = index.get(normalized, [])
        if normalized and len(normalized) > 8 and len(hits) == 1 and len(nat_syms[hits[0]]) == 1:
            bind_fn(
                start,
                nat_syms[hits[0]][0],
                'Full function matches unique native normalized instruction sequence, including PAC discriminators and control-flow edges.',
            )

    # 2) Direct mapped class vtable slots
    of, nf = kc.fixups(), nat.fixups()
    for key, entry in mapping['data'].items():
        name = entry.get('name') or ''
        if not name.startswith('__ZTV'):
            continue
        old_base, new_base = int(key, 16), int(entry['native'], 16)
        for offset in range(16, 8192, 8):
            left, right = of.get(old_base + offset), nf.get(new_base + offset)
            if not left or not right or left[1:3] != (1, 0) or right[1:3] != (1, 0):
                break
            if left[0] not in targets or left[1:] != right[1:]:
                continue
            names = nat_syms.get(right[0], [])
            if len(names) == 1:
                bind_fn(
                    left[0],
                    names[0],
                    f'Mapped class {name}, slot {(offset - 16) // 8}, identical chained IA PAC key/diversity.',
                )

    # 3) Curated reviewed & data identities from prepare-d27-graphics-symbols.py
    prep_src = (pdx_public / 'scripts/ci/prepare-d27-graphics-symbols.py').read_text()
    tree = ast.parse(prep_src)
    reviewed, data_entries = {}, []
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name) and node.targets[0].id == 'reviewed':
            reviewed = ast.literal_eval(node.value)
        elif isinstance(node, ast.For) and isinstance(node.iter, ast.List):
            cand = ast.literal_eval(node.iter)
            if cand and isinstance(cand[0], tuple) and len(cand[0]) == 3:
                data_entries = cand

    for start, (name, evidence) in reviewed.items():
        if start in targets:
            bind_fn(start, name, evidence)

    # 4) Verified IOHIDFamily / kernel KPI targets + fixes for heuristic / reference-order shifts
    always_pin = {
        0xfffffff00a9741c0: (
            '__ZL28_getLatestInQueueMemInternalP19IOCircularDataQueuePPvPmb',
            'Internal latest-entry circular queue helper called by IOCircularDataQueueCopyLatest; overrides reference-order misbinding to Enqueue.',
        ),
        0xfffffff00a23438c: (
            '_task_deallocate',
            'Task refcount decrement wrapper calling task_deallocate_internal immediately after task_reference.',
        ),
        0xfffffff00a2b492c: (
            '_vm_map_page_size',
            'Returns 1 << map_page_shift (fallback 16K shift 14 when vm_map is null) right after vm_map_exec.',
        ),
        0xfffffff00a93b9cc: (
            '__ZN18IOMemoryDescriptor9setVMTagsEjj',
            'Exact 16-byte stores of w1/w2 to +0x30/+0x32 matching IOMemoryDescriptor::setVMTags(uint32_t, uint32_t).',
        ),
    }
    iohid_verified = {
        0xfffffff00a89b048: (
            '__ZN9os_detail19GetOSValueObjectKTVEv',
            'Returns global os_detail::GetOSValueObjectKTV singleton pointer.',
        ),
        0xfffffff00a8af060: (
            '__ZN8OSActionC2EPK11OSMetaClass',
            'OSAction base constructor setting vtable/meta and clearing fields.',
        ),
        0xfffffff00a974014: (
            '_IOCircularDataQueueEnqueue',
            'IOHIDFamily GOT target matching IOCircularDataQueueEnqueue body before internal helpers.',
        ),
        0xfffffff00a9743d8: (
            '_IOCircularDataQueueCopyLatest',
            'Calls _getLatestInQueueMemInternal(q, data, size, true) between GetLatest and GetNext.',
        ),
        0xfffffff00a93aefc: (
            '__ZN18IOMemoryDescriptor17withAddressRangesEP14IOVirtualRangejjP4task',
            'Between withPhysicalAddress and withVNode; allocates IOGeneralMemoryDescriptor, sets kIOMemoryTypePhysical/Virtual by task!=0, calls initWithOptions.',
        ),
        0xfffffff00a88f3fc: (
            '__ZN12OSSerializer9forTargetEPvPFbS0_S0_P11OSSerializeES0_',
            'Allocates OSSerializer via OSSerializer::gMetaClass::alloc, calls init with blraa #0x4a6a, stores target/refcon/callback at +0x10/+0x18/+0x20.',
        ),
        0xfffffff00a85a558: (
            '__ZN7OSArray9withArrayEPKS_j',
            'OSArray::withArray(const OSArray *, unsigned int): allocates via OSArray::gMetaClass::alloc (PAC 0xcda1), calls initWithArray; verified 24A446 identity under -Os/-Oz register allocation.',
        ),
        0xfffffff00a85e3dc: (
            '__ZN6OSData12withCapacityEj',
            'OSData::withCapacity(unsigned int): allocates via OSData::gMetaClass::alloc (PAC 0xcda1), calls initWithCapacity; verified 24A446 identity under -Os/-Oz register allocation.',
        ),
        0xfffffff00a85e5d0: (
            '__ZN6OSData8withDataEPKS_',
            'OSData::withData(const OSData *): allocates via OSData::gMetaClass::alloc (PAC 0xcda1), calls initWithData; verified 24A446 identity under -Os/-Oz register allocation.',
        ),
        0xfffffff00a861388: (
            '__ZN12OSDictionary11withObjectsEPPK8OSObjectPPK8OSSymboljj',
            'OSDictionary::withObjects(const OSObject **, const OSSymbol **, unsigned int, unsigned int): allocates via OSDictionary::gMetaClass::alloc (PAC 0xcda1), calls initWithObjects; verified 24A446 identity under -Os/-Oz register allocation.',
        ),
        0xfffffff00a890fa8: (
            '__ZN5OSSet9withArrayEPK7OSArrayj',
            'OSSet::withArray(const OSArray *, unsigned int): allocates via OSSet::gMetaClass::alloc (PAC 0xcda1), calls initWithArray; verified 24A446 identity under -Os/-Oz register allocation.',
        ),
        0xfffffff00a891054: (
            '__ZN5OSSet7withSetEPKS_j',
            'OSSet::withSet(const OSSet *, unsigned int): allocates via OSSet::gMetaClass::alloc (PAC 0xcda1), calls initWithSet; verified 24A446 identity under -Os/-Oz register allocation.',
        ),
    }
    for start, (name, evidence) in iohid_verified.items():
        if start in targets:
            bind_fn(start, name, evidence)
    for start, (name, evidence) in always_pin.items():
        bind_fn(start, name, evidence)

    data = []
    bound_data = set()
    for addr, name, evidence in data_entries:
        if addr in targets:
            if name not in sym_to_addrs:
                raise ValueError(f'Missing native data symbol {name}')
            data.append({'original': hex(addr), 'native_symbol': name, 'addend': 0, 'evidence': evidence})
            bound_data.add(addr)

    unresolved = sorted(targets - set(rows) - bound_data)
    if unresolved:
        raise ValueError(f'Unresolved graphics KPI targets ({len(unresolved)}): {[hex(x) for x in unresolved]}')

    # Exclude originals already pinned in sibling fixture files (unless overriding IOCircularDataQueue helper).
    existing_origs = set()
    existing_data = set()
    if out_fixture_path.parent.is_dir():
        for sib in sorted(out_fixture_path.parent.glob('fileset-*-symbols.json')):
            if sib.name == out_fixture_path.name:
                continue
            sib_rec = json.loads(sib.read_text())
            if sib_rec.get('inputs', {}).get('kernelcache_sha256') == kc_sha:
                existing_origs.update(e['original'].lower() for e in sib_rec.get('functions', []))
                existing_data.update(e['original'].lower() for e in sib_rec.get('data', []))

    payload = {
        'inputs': {'kernelcache_sha256': kc_sha, 'entry': 'com.apple.kernel'},
        'functions': [
            v for k, v in rows.items()
            if hex(k).lower() not in existing_origs or hex(k).lower() == '0xfffffff00a9741c0'
        ],
        'data': [d for d in data if d['original'].lower() not in existing_data],
    }
    out_fixture_path.parent.mkdir(parents=True, exist_ok=True)
    out_fixture_path.write_text(json.dumps(payload, indent=2) + '\n')
    print(
        f'Emitted {out_fixture_path}: {len(rows)} functions, {len(data)} data entries, 0 unresolved targets',
        flush=True,
    )
    return out_fixture_path


def vpu_owner_text(text, vpu):
    """NM-VPU-V1: audit/owners.patch for the trimmed SonySharedResources.cpp, plus one cmd-db question."""
    old = 'extern "C" int sony_shared_bcm_vote(unsigned client,const char *name,uint64_t avg,uint64_t peak)'
    new = old.replace('sony_shared_bcm_vote', 'sony_pdx_bcm_vote')[:-1] + ',const uint32_t *expected)'
    call = 'sony_bcm_update(&resource->vote,&vote_io,client,avg,peak)'
    if text.count(old) != 1 or text.count(call) != 1:
        raise ValueError('shared vote owner changed')
    text = text.replace(old, 'extern "C" int sony_bcm_checked(struct sony_bcm_resource *r,const struct sony_vote_io *io,unsigned client,uint64_t avg,uint64_t peak,const uint32_t *expected);\n'
                        + new + ';\n' + old + '{return sony_pdx_bcm_vote(client,name,avg,peak,nullptr);}\n' + new)
    text = text.replace(call, 'sony_bcm_checked(&resource->vote,&vote_io,client,avg,peak,expected)')
    return text + (vpu / 'SonyPdxVpu.inc').read_text()
