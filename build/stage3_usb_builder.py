#!/usr/bin/env python3
"""D27 Stage 3 USB Device (QcomDwc3 / AppleUSBXDCI) builder."""
import hashlib
import json
import struct
import subprocess
import sys
from pathlib import Path

D27_KC_SHA256 = 'c28f4fc9b83cde00087e81f890c82d566b9e98b5ac228dfecd83afdf34070445'
XDCI_BASE_SLOTS = 168
XDCI_MACROS = {
    179: 'XDCI_KEEP_CONFIGURATIONS',
    227: 'XDCI_DESIRED_POWER',
    267: 'XDCI_TRANSPORT_ACTIVE',
    268: 'XDCI_POWER_ON',
    269: 'XDCI_POWER_OFF',
    270: 'XDCI_PARAMETERS',
    275: 'XDCI_CONTROLLER_RESET',
    277: 'XDCI_PERIODIC_USAGE',
    278: 'XDCI_PERIODIC_SET',
}


def build_d27_usb_xdci_abi(
    kc_path: Path,
    template_abi_path: Path,
    prelink_dir: Path,
    display_tools_mod,
    out_abi_path: Path,
) -> dict:
    """Translate AppleUSBXDCI ABI from sheng template to unslid D27 kernelcache."""
    sys.path.insert(0, str(prelink_dir))
    from kc_image import Image

    kc_raw = kc_path.read_bytes()
    kc_sha = hashlib.sha256(kc_raw).hexdigest()
    if kc_sha != D27_KC_SHA256:
        raise ValueError(f'Unexpected D27 kernelcache sha256: {kc_sha}')

    templ = json.loads(template_abi_path.read_text())
    expected_divs = [int(d, 16) for _, d in templ['slots']]
    count = len(expected_divs)

    kc = Image(kc_raw)
    fix = kc.fixups()
    xdci_img = Image(kc_raw, kc.entries['com.apple.driver.AppleUSBXDCI'][1])
    xdci_const = next(s for s in xdci_img.sections if s['segment'] == '__DATA_CONST' and s['name'] == '__const')
    xdci_text = next(s for s in xdci_img.sections if s['segment'] == '__TEXT_EXEC' and s['name'] == '__text')

    hits = []
    for va in range(xdci_const['va'], xdci_const['va'] + xdci_const['size'] - count * 8, 8):
        f168 = fix.get(va + 8 * XDCI_BASE_SLOTS)
        if not f168 or f168[1:4] != (1, 0, expected_divs[XDCI_BASE_SLOTS]):
            continue
        if all((fix.get(va + 8 * i) or (0, 0, 0, 0))[1:4] == (1, 0, ed) for i, ed in enumerate(expected_divs)):
            hits.append(va)
    if len(hits) != 1:
        raise ValueError(f'Expected unique D27 AppleUSBXDCI vtable, got {[hex(h) for h in hits]}')

    vt = hits[0]
    tv = vt - 16
    slots = [[hex(fix[vt + 8 * i][0]), hex(fix[vt + 8 * i][3])] for i in range(count)]

    # Decode gMetaClass from slot 7 (getMetaClass)
    s7 = fix[vt + 8 * 7][0]
    g_meta = display_tools_mod._decode_adrp_add(s7, kc.read(s7, 16))

    # Locate pure virtual target (slot 267 is abstract in AppleUSBXDCI)
    pure_target = fix[vt + 8 * 267][0]
    pure_slots = [i for i in range(XDCI_BASE_SLOTS, count) if fix[vt + 8 * i][0] == pure_target]
    if pure_slots != [179, 267, 268, 269, 270, 277, 278]:
        raise ValueError(f'Unexpected D27 AppleUSBXDCI pure slots: {pure_slots}')

    # Locate AppleUSBXDCI::C2 (stores tv after IOUSBDeviceController::C2) and adjacent D2 (8-byte tail branch)
    tbytes = kc.read(xdci_text['va'], xdci_text['size'])
    fstarts = xdci_img.function_starts()
    c2_va = None
    d2_va = None
    for off in range(0, len(tbytes) - 4, 4):
        w0, w1 = struct.unpack_from('<II', tbytes, off)
        if (w0 & 0x9f000000) == 0x90000000 and (w1 & 0xffc00000) == 0x91000000 and (w0 & 0x1f) == ((w1 >> 5) & 0x1f):
            pc = xdci_text['va'] + off
            imm21 = (((w0 >> 5) & 0x7ffff) << 2) | ((w0 >> 29) & 3)
            if imm21 & (1 << 20):
                imm21 -= (1 << 21)
            page = (pc & ~0xfff) + (imm21 << 12)
            imm12 = (w1 >> 10) & 0xfff
            if (w1 >> 22) & 1:
                imm12 <<= 12
            if page + imm12 == tv:
                idx = max(j for j, s in enumerate(fstarts) if s <= pc)
                fn = fstarts[idx]
                sz = fstarts[idx + 1] - fn if idx + 1 < len(fstarts) else 0
                if sz <= 96 and idx + 2 < len(fstarts) and (fstarts[idx + 2] - fstarts[idx + 1]) == 8:
                    c2_va = fn
                    d2_va = fstarts[idx + 1]
                    break
    if c2_va is None or d2_va is None:
        raise ValueError('Could not locate D27 AppleUSBXDCI::C2/D2')

    abi = {
        'kernelcache_sha256': kc_sha,
        'vtable': hex(vt),
        'table_value': hex(tv),
        'instance_size': templ['instance_size'],
        'base_slots': XDCI_BASE_SLOTS,
        'pure_target': hex(pure_target),
        'pure_slots': pure_slots,
        'slots': slots,
        'methods': templ['methods'],
        'bindings': {
            '__ZN12AppleUSBXDCIC2EPK11OSMetaClass': hex(c2_va),
            '__ZN12AppleUSBXDCID2Ev': hex(d2_va),
            '__ZN12AppleUSBXDCI10gMetaClassE': hex(g_meta),
            '__ZTV12AppleUSBXDCI': hex(tv),
        },
    }
    out_abi_path.write_text(json.dumps(abi, indent=2) + '\n')
    print(
        f'Resolved D27 AppleUSBXDCI ABI: vtable={hex(vt)} gMetaClass={hex(g_meta)} '
        f'C2={hex(c2_va)} D2={hex(d2_va)} ({count} slots)',
        flush=True,
    )
    return abi


def generate_xdci_header(abi: dict, out_path: Path) -> Path:
    """Emit OriginalUsbXdciABI.h matching D27 AppleUSBXDCI vtable diversities."""
    slots = abi['slots']
    methods = {int(k): v for k, v in abi['methods'].items()}
    pure = set(abi['pure_slots'])
    base = abi['base_slots']

    lines = [
        '// Generated from D27 AppleUSBXDCI ABI; opaque private storage only.',
        '#pragma once',
        '#include <IOKit/IOService.h>',
    ]
    for slot, macro in XDCI_MACROS.items():
        lines.append(f'#define {macro} {methods[slot]["name"]}')
    lines.extend([
        'class AppleUSBXDCI : public IOService {',
        ' OSDeclareAbstractStructors(AppleUSBXDCI)',
        f' unsigned char originalPrivate[{abi["instance_size"]}-sizeof(IOService)];',
        'public:',
        ' void free() override;',
        ' bool init(OSDictionary *properties=nullptr) override;',
        ' IOReturn setProperties(OSObject *) override;',
        ' bool start(IOService *) override;',
        ' void stop(IOService *) override;',
        ' bool terminate(IOOptionBits options=0) override;',
        ' IOWorkLoop *getWorkLoop() const override;',
        ' IOReturn callPlatformFunction(const OSSymbol *,bool,void *,void *,void *,void *) override;',
        ' IOReturn setPowerState(unsigned long,IOService *) override;',
        ' unsigned long maxCapabilityForDomainState(IOPMPowerFlags) override;',
        ' unsigned long initialPowerStateForDomainState(IOPMPowerFlags) override;',
        ' IOReturn powerStateWillChangeTo(IOPMPowerFlags,unsigned long,IOService *) override;',
        ' IOReturn powerStateDidChangeTo(IOPMPowerFlags,unsigned long,IOService *) override;',
    ])
    for i in range(base, len(slots)):
        m = methods[i]
        suffix = '=0' if i in pure else ''
        lines.append(f' virtual {m["returns"]} {m["name"]}({m["parameters"]}){suffix};')
    lines.append('};')
    lines.append(f'static_assert(sizeof(AppleUSBXDCI)=={abi["instance_size"]},"Original controller instance size");')
    out_path.write_text('\n'.join(lines) + '\n')
    return out_path


def _replace_once(src: str, old: str, new: str, label: str) -> str:
    cnt = src.count(old)
    if cnt != 1:
        raise ValueError(f'Expected 1 occurrence of {label}, got {cnt}')
    return src.replace(old, new, 1)


def stage_pdx234_dwc3_sources(dwc3_dir: Path, out_dir: Path) -> Path:
    """Adapt QcomDwc3.cpp + QcomEusb2Phy.h for PDX234 Device-only (XDCI, no Host xHCI, no PS5169 retimer)."""
    # 1. Stage QcomEusb2Phy.h with PDX234 live.dtb eusb2-repeater@fd00 tuning parameters:
    #    qcom,param-override-seq = <0x0f 0x51 0x03 0x54 0x07 0x57 0x06 0x53>
    eusb_src = (dwc3_dir / 'QcomEusb2Phy.h').read_text()
    eusb_src = _replace_once(
        eusb_src,
        'static const struct {uint8_t offset, value;} kQcomRepeaterTune[] = {{0x51, 0x08}, {0x54, 0x03}, {0x57, 0x05}};',
        'static const struct {uint8_t offset, value;} kQcomRepeaterTune[] = {{0x51, 0x0f}, {0x54, 0x03}, {0x57, 0x07}, {0x53, 0x06}};',
        'QcomEusb2Phy repeater tune',
    )
    (out_dir / 'QcomEusb2Phy.h').write_text(eusb_src)

    # 2. Stage Device-only QcomDwc3.cpp
    src = (dwc3_dir / 'QcomDwc3.cpp').read_text()
    src = _replace_once(src, '#include "OriginalUsbXhciABI.h"\n', '', 'drop OriginalUsbXhciABI.h')
    src = _replace_once(src, '#include "GeniI2c.h"\n', '', 'drop GeniI2c.h')

    # Drop sheng-specific PS5169 retimer I2C helper (PDX234 has no PS5169; redriver@1c is disabled in live.dtb)
    retimer_start = '// PS5169 retimer on i2c@a80000'
    retimer_end = '// QMP USB3/DP combo PHY at 0x88e8000'
    i0 = src.index(retimer_start)
    i1 = src.index(retimer_end)
    src = src[:i0] + 'bool retimerInit(bool) {native_usb_stats[32] = 7u << 16; return true;}\n' + src[i1:]

    # Drop Host-mode QcomDwc3Xhci class (Device-only keeps boot.img under 96 MiB)
    xhci_start = '// Host mode: Apple\'s xHCI driver'
    xhci_end = 'namespace {\nbool bringUp()'
    h0 = src.index(xhci_start)
    h1 = src.index(xhci_end)
    src = src[:h0] + src[h1:]

    # Remove gHost / enterHost / hostStats references to QcomDwc3Xhci
    src = _replace_once(src, 'QcomDwc3Xhci *gHost;\n', '', 'drop gHost')
    src = _replace_once(
        src,
        '    wantRole(gForceHost ? kRoleHost : role);',
        '    (void)gForceHost;\n    wantRole(role == kRoleHost ? kRoleNone : role);',
        'device-only wantRole',
    )
    src = _replace_once(
        src,
        '        gHostNub->release();\n        gHostNub = nullptr; gHost = nullptr;',
        '        gHostNub->release();\n        gHostNub = nullptr;',
        'drop gHost null',
    )
    enter_host_start = 'void enterHost() {'
    enter_host_end = 'void enterRole(int role) {'
    e0 = src.index(enter_host_start)
    e1 = src.index(enter_host_end)
    src = src[:e0] + 'void enterHost() {native_usb_stats[46] = (native_usb_stats[46] & 0xffff0000u) | 2u;}\n' + src[e1:]

    host_stats_start = 'void hostStats() {'
    host_stats_end = 'void roleThread(void *, wait_result_t) {'
    hs0 = src.index(host_stats_start)
    hs1 = src.index(host_stats_end)
    src = src[:hs0] + 'void hostStats() {}\n' + src[hs1:]

    # Handle pre-existing ABL/fastboot SMR entry for USB SID 0x40 instead of aborting with st=-5,
    # and record diagnostic subcodes in native_usb_stats[7] on any failure.
    src = _replace_once(
        src,
        '    uint64_t used[2] = {};\n'
        '    unsigned slot = 0xffffffffu;\n'
        '    for (unsigned i = 0; i < groups; ++i) {\n'
        '        const uint32_t smr = gSmmu.va[(0x800 + 4 * i) / 4];\n'
        '        if (!(smr & 0x80000000u)) {if (slot == 0xffffffffu) slot = i; continue;}\n'
        '        const uint32_t s2cr = gSmmu.va[(0xc00 + 4 * i) / 4];\n'
        '        if (((smr ^ kSid) & 0xffff & ~((smr >> 16) & 0x7fff)) == 0) {IOLog("qcom-dwc3: stream already mapped %x %x\\n", smr, s2cr); return false;}\n'
        '        if (((s2cr >> 16) & 3) == 0) used[(s2cr & 127) / 64] |= 1ull << ((s2cr & 127) % 64);\n'
        '    }\n'
        '    if (slot == 0xffffffffu) return false;',
        '    uint64_t used[2] = {};\n'
        '    unsigned slot = 0xffffffffu, existing = 0xffffffffu;\n'
        '    for (unsigned i = 0; i < groups; ++i) {\n'
        '        const uint32_t smr = gSmmu.va[(0x800 + 4 * i) / 4];\n'
        '        if (!(smr & 0x80000000u)) {if (slot == 0xffffffffu) slot = i; continue;}\n'
        '        const uint32_t s2cr = gSmmu.va[(0xc00 + 4 * i) / 4];\n'
        '        const uint32_t mask = (smr >> 16) & 0x7fffu;\n'
        '        if (((smr ^ kSid) & 0x7fffu & ~mask) == 0) {\n'
        '            IOLog("qcom-dwc3: stream already mapped slot=%u smr=%x s2cr=%x\\n", i, smr, s2cr);\n'
        '            if (mask == 0 && (smr & 0x7fffu) == kSid) {\n'
        '                existing = i;\n'
        '            } else {\n'
        '                native_usb_stats[7] = 0xdead0003u | (i << 8);\n'
        '                return false;\n'
        '            }\n'
        '        }\n'
        '        if (((s2cr >> 16) & 3) == 0) used[(s2cr & 127) / 64] |= 1ull << ((s2cr & 127) % 64);\n'
        '    }\n'
        '    if (existing != 0xffffffffu) slot = existing;\n'
        '    if (slot == 0xffffffffu) {native_usb_stats[7] = 0xdead0004u; return false;}',
        'smmuIdentity reuse ABL USB SMR slot',
    )
    src = _replace_once(
        src,
        '    if (bank == 0xffffffffu) return false;',
        '    if (bank == 0xffffffffu) {native_usb_stats[7] = 0xdead0005u; return false;}',
        'smmuIdentity bank diag',
    )
    src = _replace_once(
        src,
        '    if (!gSmmuTable || gSmmuTable->prepare() != kIOReturnSuccess) return false;',
        '    if (!gSmmuTable || gSmmuTable->prepare() != kIOReturnSuccess) {native_usb_stats[7] = 0xdead0006u; return false;}',
        'smmuIdentity table diag',
    )

    # Restore Run 48 proven standardBringup configuration (matches built-in IOUSBDeviceConfigurator
    # Interfaces=[AppleUSBMux] so 05AC:12A8 + AppleUSBDeviceMux enumerates 100% reliably).
    src = _replace_once(
        src,
        '        nub->setProperty("configuration-string", (void *)"standardMuxOnly", 16);',
        '        nub->setProperty("configuration-string", (void *)"standardBringup", 16);',
        'standardBringup configuration-string',
    )
    src = _replace_once(
        src,
        '        if (!started) {stage(-16); break;}\n'
        '        stage(11);',
        '        if (!started) {stage(-16); break;}\n'
        '        controller->registerService();\n'
        '        stage(11);',
        'registerService on QcomDwc3Xdci after start',
    )

    # Retry cable(true) if IOUSBDeviceController::joinPowerPlane() has not called PMinit() yet (kIOPMNotYetInitialized = 8)
    # and use IOService::publishResource("AppleUSBCableType", "USBHost") so IOMatchLaunchStream notifies lockdownd.
    src = _replace_once(
        src,
        '        IOService::getResourceService()->setProperty("AppleUSBCableType", "USBHost");\n'
        '        native_usb_stats[20] = (uint32_t)gController->cable(true);',
        '        if (OSString *cableType = OSString::withCString("USBHost")) {\n'
        '            IOService::publishResource("AppleUSBCableType", cableType);\n'
        '            cableType->release();\n'
        '        }\n'
        '        IOReturn pwr = gController->cable(true);\n'
        '        native_usb_stats[20] = (uint32_t)pwr;\n'
        '        for (unsigned tries = 0; pwr == 8 && tries < 120; ++tries) {\n'
        '            IOSleep(500);\n'
        '            pwr = gController->cable(true);\n'
        '            native_usb_stats[20] = (uint32_t)pwr;\n'
        '        }\n'
        '        if (pwr == kIOReturnSuccess) {\n'
        '            if (OSString *cableType = OSString::withCString("USBHost")) {\n'
        '                IOService::publishResource("AppleUSBCableType", cableType);\n'
        '                cableType->release();\n'
        '            }\n'
        '        }',
        'enterRole retry cable(true) and publishResource AppleUSBCableType',
    )

    # Add concise IOLog milestones for msgbuf.txt visibility
    src = _replace_once(
        src,
        '    stage(9);\n    return true;\n}',
        '    stage(9);\n'
        '    IOLog("[pdx-usb] bringUp ok id=%08x gdsc=%x/%x smmu=%x rpt=%x rails=%x qmp=%x ss=%u\\n",\n'
        '          native_usb_stats[1], native_usb_stats[5], native_usb_stats[6], native_usb_stats[7],\n'
        '          native_usb_stats[8], native_usb_stats[9], native_usb_stats[33], (unsigned)gSuperSpeed);\n'
        '    return true;\n}',
        'bringUp IOLog',
    )
    src = _replace_once(
        src,
        '        stage(12);\n    } while (false);',
        '        stage(12);\n'
        '        IOLog("[pdx-usb] publish ok start=%u power=%x rst=%x dsts=%x dcfg=%x gctl=%x phy=%x\\n",\n'
        '              native_usb_stats[19], native_usb_stats[20], native_usb_stats[14], native_usb_stats[15],\n'
        '              native_usb_stats[16], native_usb_stats[17], native_usb_stats[18]);\n'
        '    } while (false);',
        'publish IOLog',
    )

    out_cpp = out_dir / 'QcomDwc3.cpp'
    out_cpp.write_text(src)
    return out_cpp


def generate_pdx_usb_probe_cpp(out_path: Path) -> Path:
    """Emit PdxUsbProbe.cpp providing pdx_usb_start_worker() and sm8550_gcc_update32()."""
    code = '''// SPDX-License-Identifier: BSD-2-Clause-Patent
// PDX234 Stage 3 USB Device (QcomDwc3 / AppleUSBXDCI) worker entry and GCC lock helper.
#include <IOKit/IOLib.h>
#include <IOKit/IOLocks.h>
#include <IOKit/IOService.h>
#include <libkern/c++/OSMetaClass.h>
#include <libkern/OSKextLib.h>
#include <pexpert/pexpert.h>
#include <kern/thread.h>
#include <string.h>

extern kmod_info_t g_kernel_kmod_info;
extern "C" bool qcom_dwc3_bring_up(void);
extern "C" void qcom_dwc3_publish(void);
extern "C" void qcom_dwc3_diag(bool);
extern "C" void qcom_dwc3_static_init(void) __asm__("__GLOBAL__sub_I_QcomDwc3.cpp");
extern "C" volatile uint32_t native_usb_stats[54];
extern "C" volatile uint32_t armcpu_smp_requested __attribute__((weak_import));
extern "C" volatile uint32_t armcpu_smp_running __attribute__((weak_import));
extern "C" volatile uint32_t armcpu_smp_conduit __attribute__((weak_import));
extern "C" volatile uint32_t armcpu_boot_mpidr __attribute__((weak_import));
extern "C" volatile uint32_t armcpu_smp_step[8] __attribute__((weak_import));
extern "C" volatile uint32_t armcpu_smp_mpidr[8] __attribute__((weak_import));
extern "C" volatile uint32_t armcpu_smp_seen_mpidr[8] __attribute__((weak_import));
extern "C" volatile uint32_t armcpu_smp_fail[8] __attribute__((weak_import));
extern "C" volatile int32_t  armcpu_smp_psci_rc[8] __attribute__((weak_import));
extern "C" void pdx_power_autostart(void) __attribute__((weak_import));  /* NM-R42 */

struct proc;
typedef struct proc *pdx_proc_t;
extern "C" const char *proc_best_name(struct proc *);
extern "C" int proc_pid(pdx_proc_t);
extern "C" void proc_iterate(unsigned, int (*)(pdx_proc_t, void *), void *, int (*)(pdx_proc_t, void *), void *);
extern "C" void pdx_usb_dump_daemon_threads(unsigned pass);
extern "C" void pdx_usb_start_ctl_server(void);

struct PdxDaemonSample {
    int lockdown_pid;
    int configd_pid;
    int activation_pid;
};

static int pdx_daemon_filter(pdx_proc_t p, void *) {
    const char *name = proc_best_name(p);
    if (!name) return 0;
    return (!strcmp(name, "lockdownd") || !strcmp(name, "configd") || !strcmp(name, "mobileactivationd")) ? 1 : 0;
}

static int pdx_daemon_capture(pdx_proc_t p, void *arg) {
    PdxDaemonSample *out = reinterpret_cast<PdxDaemonSample *>(arg);
    const char *name = proc_best_name(p);
    if (!name || !out) return 0;
    const int pid = proc_pid(p);
    if (!strcmp(name, "lockdownd")) out->lockdown_pid = pid;
    else if (!strcmp(name, "configd")) out->configd_pid = pid;
    else if (!strcmp(name, "mobileactivationd")) out->activation_pid = pid;
    return 0;
}

static void pdx_usb_daemon_watch(void *, wait_result_t) {
    uint32_t passes = 0;
    bool republished_for_lockdown = false;
    for (;;) {
        IOSleep(10000);
        PdxDaemonSample sample = {0, 0, 0};
        proc_iterate((1u << 0) | (1u << 2), pdx_daemon_capture, &sample, pdx_daemon_filter, nullptr);
        ++passes;
        native_usb_stats[40] = (uint32_t)(sample.lockdown_pid & 0xffff);
        native_usb_stats[41] = (uint32_t)(sample.configd_pid & 0xffff);
        native_usb_stats[43] = (((uint32_t)(sample.activation_pid & 0xffff)) << 16) | (passes & 0xffffu);
        if (!republished_for_lockdown && sample.lockdown_pid > 0) {
            republished_for_lockdown = true;
            if (IOService *res = IOService::getResourceService()) {
                res->removeProperty("AppleUSBCableType");
            }
            if (OSString *cableType = OSString::withCString("USBHost")) {
                IOService::publishResource("AppleUSBCableType", cableType);
                cableType->release();
            }
            IOLog("[pdx-usb] republished AppleUSBCableType=USBHost for lockdownd=%d\\n", sample.lockdown_pid);
        }
        if ((passes % 3u) == 1u) {
            IOLog("[pdx-usb] daemons pass=%u lockdownd=%d configd=%d activation=%d\\n",
                  passes, sample.lockdown_pid, sample.configd_pid, sample.activation_pid);
            pdx_usb_dump_daemon_threads(passes);
        }
    }
}

static IOLock *g_gcc_lock = nullptr;
static IOLock *g_apps_smmu_lock = nullptr;

extern "C" bool sm8550_apps_smmu_lock(void) {
    IOLock *lock = __atomic_load_n(&g_apps_smmu_lock, __ATOMIC_ACQUIRE);
    if (!lock) {
        IOLock *cand = IOLockAlloc();
        if (!cand) return false;
        if (!__atomic_compare_exchange_n(&g_apps_smmu_lock, &lock, cand, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
            IOLockFree(cand);
        } else {
            lock = cand;
        }
    }
    IOLockLock(lock);
    return true;
}

extern "C" void sm8550_apps_smmu_unlock(void) {
    IOLock *lock = __atomic_load_n(&g_apps_smmu_lock, __ATOMIC_ACQUIRE);
    if (lock) IOLockUnlock(lock);
}

extern "C" bool sm8550_gcc_update32(volatile uint32_t *reg, uint32_t clear_mask, uint32_t set_mask) {
    if (!reg) return false;
    IOLock *lock = __atomic_load_n(&g_gcc_lock, __ATOMIC_ACQUIRE);
    if (!lock) {
        IOLock *cand = IOLockAlloc();
        if (!cand) return false;
        if (!__atomic_compare_exchange_n(&g_gcc_lock, &lock, cand, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
            IOLockFree(cand);
        } else {
            lock = cand;
        }
    }
    IOLockLock(lock);
    *reg = (*reg & ~clear_mask) | set_mask;
    __asm__ volatile("dsb sy" ::: "memory");
    IOLockUnlock(lock);
    return true;
}

static void pdx_usb_worker(void *, wait_result_t) {
    unsigned mode = 0;
    PE_parse_boot_argn("usb", &mode, sizeof mode);
    IOLog("[pdx-usb] worker start mode=%u\\n", mode);
    IOSleep(3000);
    if (OSDictionary *pmMatch = IOService::serviceMatching("IOPMrootDomain")) {
        if (IOService *pmRoot = IOService::waitForMatchingService(pmMatch, 30000000000ULL)) {
            IOLog("[pdx-usb] IOPMrootDomain ready\\n");
            pmRoot->release();
        }
        pmMatch->release();
    }
    IOSleep(2000);
    uint32_t smp_waited_ms = 0;
    if (&armcpu_smp_requested && &armcpu_smp_running && armcpu_smp_requested) {
        while (armcpu_smp_running < 7u && smp_waited_ms < 15000u) {
            IOSleep(100);
            smp_waited_ms += 100u;
        }
        const uint32_t smp_run = armcpu_smp_running;
        native_usb_stats[42] = (smp_run << 16) | (smp_waited_ms & 0xffffu);
        IOLog("[pdx-usb] smp ready running=%u waited_ms=%u\\n", smp_run, smp_waited_ms);
    }
    if (qcom_dwc3_bring_up()) {
        const OSReturn loaded = OSKextLoadKextWithIdentifier("com.apple.driver.AppleUSBXDCI");
        native_usb_stats[21] = (uint32_t)loaded;
        IOLog("[pdx-usb] AppleUSBXDCI load=%x\\n", (unsigned)loaded);
        if (loaded != kOSReturnSuccess && loaded != kOSKextReturnStartStopError) {
            native_usb_stats[0] = (uint32_t)-9;
            thread_terminate(current_thread());
            return;
        }
        const OSReturn muxLoaded = OSKextLoadKextWithIdentifier("com.apple.driver.AppleUSBDeviceMux");
        IOLog("[pdx-usb] AppleUSBDeviceMux load=%x\\n", (unsigned)muxLoaded);
        void *handle = OSMetaClass::preModLoad(g_kernel_kmod_info.name);
        if (!handle) {
            native_usb_stats[0] = (uint32_t)-10;
        } else {
            qcom_dwc3_static_init();
            if (OSMetaClass::postModLoad(handle)) {
                native_usb_stats[0] = (uint32_t)-11;
            } else {
                qcom_dwc3_publish();
                pdx_usb_start_ctl_server();
                thread_t watch_thread = nullptr;
                if (kernel_thread_start(pdx_usb_daemon_watch, nullptr, &watch_thread) == KERN_SUCCESS) {
                    thread_deallocate(watch_thread);
                }
                if (mode == 2 || mode == 3) qcom_dwc3_diag(mode == 3);
            }
        }
    } else {
        IOLog("[pdx-usb] bringUp failed st=%d id=%08x gdsc=%x/%x smmu=%x rpt=%x rails=%x\\n",
              (int)native_usb_stats[0], native_usb_stats[1], native_usb_stats[5], native_usb_stats[6],
              native_usb_stats[7], native_usb_stats[8], native_usb_stats[9]);
    }
    thread_terminate(current_thread());
}

extern "C" void pdx_usb_start_worker(void) {
    if (pdx_power_autostart) pdx_power_autostart(); // independent of usb arg, controller and enumeration
    unsigned enabled = 0;
    if (!PE_parse_boot_argn("usb", &enabled, sizeof enabled) || !enabled) return;
    thread_t thread = nullptr;
    if (kernel_thread_start(pdx_usb_worker, nullptr, &thread) == KERN_SUCCESS) {
        thread_deallocate(thread);
    }
}
'''
    out_path.write_text(code)
    return out_path


def generate_pdx_usb_daemon_probe_c(out_path: Path) -> Path:
    """Emit multi-thread sampler (with lockdownd PC/LR/FP/base/BT) + 127.0.0.1:27027 USBMux ctl server."""
    code = r'''// SPDX-License-Identifier: BSD-2-Clause-Patent
// Read-only multi-thread sampler for lockdownd & configd (PC/LR/FP/base/BT)
// plus minimal 127.0.0.1:27027 TCP control/debug server over AppleUSBDeviceMux.
#include <stdarg.h>
#include <kern/task.h>
#include <kern/thread.h>
#include <kern/simple_lock.h>
#include <machine/machine_routines.h>
#include <arm/thread.h>
#include <string.h>
#include <kern/misc_protos.h>
#include <kern/processor.h>
#include <kern/clock.h>
#include <mach/processor_info.h>

struct proc;
typedef struct proc *proc_t;
typedef struct __socket *pdx_socket_t;
typedef int pdx_errno_t;

struct pdx_iovec {
    void *iov_base;
    size_t iov_len;
};

struct pdx_msghdr {
    void *msg_name;
    uint32_t msg_namelen;
    uint32_t _pad0;
    struct pdx_iovec *msg_iov;
    int msg_iovlen;
    int _pad1;
    void *msg_control;
    uint32_t msg_controllen;
    int msg_flags;
};

struct pdx_sockaddr_in {
    uint8_t sin_len;
    uint8_t sin_family;
    uint16_t sin_port;
    uint32_t sin_addr;
    uint8_t sin_zero[8];
};

struct pdx_timeval {
    int64_t tv_sec;
    int32_t tv_usec;
    int32_t _pad;
};

struct pdx_msgbuf {
    int msg_magic;
    int msg_size;
    int msg_bufx;
    int msg_bufr;
    char *msg_bufc;
};

extern const char *proc_best_name(struct proc *);
extern int proc_pid(proc_t);
extern task_t proc_task(proc_t);
extern void proc_iterate(unsigned, int (*)(proc_t, void *), void *, int (*)(proc_t, void *), void *);
extern vm_map_t get_task_map(task_t);
extern kern_return_t vm_map_read_user(vm_map_t map, vm_map_offset_t src_addr, void *dst_p, vm_size_t size);
extern int vsnprintf(char *, size_t, const char *, va_list);
extern pdx_errno_t sock_socket(int domain, int type, int protocol, void *callback, void *cookie, pdx_socket_t *new_so);
extern pdx_errno_t sock_bind(pdx_socket_t so, const void *to);
extern pdx_errno_t sock_listen(pdx_socket_t so, int backlog);
extern pdx_errno_t sock_accept(pdx_socket_t so, void *from, int fromlen, int flags, void *callback, void *cookie, pdx_socket_t *new_so);
extern pdx_errno_t sock_receive(pdx_socket_t so, struct pdx_msghdr *msg, int flags, size_t *recvdlen);
extern pdx_errno_t sock_send(pdx_socket_t so, const struct pdx_msghdr *msg, int flags, size_t *sentlen);
extern pdx_errno_t sock_setsockopt(pdx_socket_t so, int level, int optname, const void *optval, int optlen);
extern void sock_close(pdx_socket_t so);
extern struct pdx_msgbuf *msgbufp;
extern int (*PE_halt_restart)(unsigned int type);
extern int boot_reset_bootloader(char *, unsigned) __attribute__((weak_import));
extern int sync(void *, void *, int32_t *);
extern void *kernproc;
extern int native_ufs_store_sync(void) __attribute__((weak_import));
extern unsigned native_ufs_store_mode(void) __attribute__((weak_import));
extern volatile uint32_t native_data_persist_state __attribute__((weak_import));
extern volatile uint32_t native_data_persist_header __attribute__((weak_import));
extern volatile uint64_t native_data_persist_writes __attribute__((weak_import));
extern volatile uint64_t native_data_persist_syncs __attribute__((weak_import));
extern volatile uint64_t native_data_persist_errors __attribute__((weak_import));
extern volatile uint64_t native_data_persist_present __attribute__((weak_import));
extern volatile uint32_t native_legacy_sleep_requests __attribute__((weak_import));
extern volatile uint32_t native_legacy_display_sleeping __attribute__((weak_import));
extern volatile uint32_t native_hid_wake_requests __attribute__((weak_import));
extern volatile uint32_t native_metal_sandbox_grants __attribute__((weak_import));
extern volatile uint32_t native_poster_jetsam_raised __attribute__((weak_import));
extern volatile uint32_t native_dp_get_unsup __attribute__((weak_import));
extern volatile uint32_t native_dp_get_zero __attribute__((weak_import));
extern volatile uint32_t native_dp_get_real __attribute__((weak_import));
extern volatile uint32_t native_dp_set __attribute__((weak_import));
extern volatile uint32_t native_dp_set_err __attribute__((weak_import));
extern volatile uint32_t native_dp_set_unsup __attribute__((weak_import));
extern volatile uint32_t native_dp_fget_fake __attribute__((weak_import));
extern volatile uint32_t native_dp_fset_err __attribute__((weak_import));
extern volatile int32_t native_dp_set_last_err __attribute__((weak_import));
extern volatile uint32_t native_usb_stats[54];
extern volatile uint32_t armcpu_smp_requested __attribute__((weak_import));
extern volatile uint32_t armcpu_smp_running __attribute__((weak_import));
extern volatile uint32_t armcpu_smp_conduit __attribute__((weak_import));
extern volatile uint32_t armcpu_boot_mpidr __attribute__((weak_import));
extern volatile uint32_t armcpu_smp_step[8] __attribute__((weak_import));
extern volatile uint32_t armcpu_smp_mpidr[8] __attribute__((weak_import));
extern volatile uint32_t armcpu_smp_seen_mpidr[8] __attribute__((weak_import));
extern volatile uint32_t armcpu_smp_fail[8] __attribute__((weak_import));
extern volatile int32_t  armcpu_smp_psci_rc[8] __attribute__((weak_import));
extern volatile uint64_t native_adreno_submit_us[8] __attribute__((weak_import));
/* NM-R37: read-only physical memory ownership probe (MEM). */
extern uint64_t r37_gPhysBase __asm__("_gPhysBase") __attribute__((weak_import));
extern uint64_t r37_gPhysSize __asm__("_gPhysSize") __attribute__((weak_import));
extern uint64_t r37_gVirtBase __asm__("_gVirtBase") __attribute__((weak_import));
extern uint64_t r37_vm_first_phys __asm__("_vm_first_phys") __attribute__((weak_import));
extern uint64_t r37_vm_last_phys __asm__("_vm_last_phys") __attribute__((weak_import));
extern uint64_t r37_avail_start __asm__("_avail_start") __attribute__((weak_import));
extern uint64_t r37_avail_end __asm__("_avail_end") __attribute__((weak_import));
extern uint64_t r37_real_avail_end __asm__("_real_avail_end") __attribute__((weak_import));
extern uint64_t r37_mem_size __asm__("_mem_size") __attribute__((weak_import));
extern uint64_t r37_max_mem __asm__("_max_mem") __attribute__((weak_import));
extern void *r37_BootArgs __asm__("_BootArgs") __attribute__((weak_import));
extern _Bool r37_pmap_valid_address(uint64_t pa) __asm__("_pmap_valid_address") __attribute__((weak_import));
extern uint64_t r127_job_sum_us;
extern uint64_t r127_job_wall_sum_us;
extern uint64_t r127_recent_jobs[16][8];
extern volatile uint32_t r127_recent_count;
extern uint32_t pdx_ib_profile_state, pdx_ib_profile_pid, pdx_ib_profile_bytes;
extern uint32_t pdx_ib_hist[129][2], pdx_ib_markers[16], pdx_ib_indirect_exec_words;
extern uint32_t pdx_ib_pass_count, pdx_ib_passes[32][10];
extern uint32_t pdx_ts_slots, pdx_ts_patched, pdx_ts_meta[128];
extern volatile uint32_t *pdx_ring0_fence_cpu;
extern volatile uint64_t native_adreno_slow_jobs[16][8] __attribute__((weak_import));
extern volatile uint32_t native_adreno_job_time[8] __attribute__((weak_import));
extern volatile uint64_t native_adreno_fence_wake[8];
extern volatile uint64_t (*native_adreno_tl)[8] __attribute__((weak_import));
extern volatile uint32_t native_adreno_tl_cap __attribute__((weak_import));
extern volatile uint32_t native_adreno_tl_count __attribute__((weak_import));
extern volatile uint32_t native_adreno_pool_state[12] __attribute__((weak_import));
extern volatile uint32_t native_adreno_pool_fallbacks[8] __attribute__((weak_import));
extern volatile uint32_t native_adreno_pool_views[5] __attribute__((weak_import));
extern volatile uint32_t native_gpu_pool_board[4] __attribute__((weak_import));
extern volatile uint32_t native_gpu_pool_reserved_kib __attribute__((weak_import));
extern volatile uint64_t native_adreno_pool_scrubbing[16][2] __attribute__((weak_import));
extern uint32_t ml_outside_memory_pages __attribute__((weak_import));
extern volatile uint32_t native_adreno_recovery[8] __attribute__((weak_import));
extern volatile uint32_t native_adreno_recovery_fault[5] __attribute__((weak_import));
extern uint32_t native_gpu_restart[4] __attribute__((weak_import));
extern volatile uint32_t native_legacy_swapstat[16] __attribute__((weak_import));
extern volatile uint32_t native_adreno_io_coherent __attribute__((weak_import));
extern char native_gpu_coherence_row[120] __attribute__((weak_import));
extern volatile uint32_t native_adreno_coherent_skips[4] __attribute__((weak_import));
extern volatile uint64_t native_adreno_maint_kind[8][3] __attribute__((weak_import));
extern volatile uint64_t native_adreno_maint_walk[8] __attribute__((weak_import));
extern volatile uint32_t native_adreno_maint_all __attribute__((weak_import));
extern volatile uint32_t native_adreno_sync_skips[2] __attribute__((weak_import));
extern volatile uint32_t native_adreno_sync_audit[6] __attribute__((weak_import));
extern volatile uint32_t native_adreno_wc_audit[6] __attribute__((weak_import));
extern volatile uint32_t native_gpu_dcvs[16] __attribute__((weak_import));
/* nm-r9d: the three read-only ledgers Candidate 1 adds. */
extern volatile uint64_t native_legacy_pace[8][3] __attribute__((weak_import));
extern volatile uint64_t native069_pace[8][3] __attribute__((weak_import));
/* nm-r24: frame timeline and per-frame compositor CPU, read-only. */
extern volatile uint64_t native_r24_tl[8][3] __attribute__((weak_import));
extern volatile uint64_t native_r24_hist[6] __attribute__((weak_import));
extern volatile uint64_t native_r33_lc[4] __attribute__((weak_import));
extern volatile uint64_t native_r33_long[64][2] __attribute__((weak_import));
extern volatile uint64_t native_r57_frm[512][10] __attribute__((weak_import));
extern volatile uint64_t native_r57_idx __attribute__((weak_import));
extern volatile uint32_t r57_pid __attribute__((weak_import));
extern volatile uint64_t native_r59_frm[512][56] __attribute__((weak_import));
extern volatile uint64_t native_r33_rt[3][8][2] __attribute__((weak_import));
extern volatile uint64_t native_r33_busy[8] __attribute__((weak_import));
extern volatile uint64_t native_r34_mig[6] __attribute__((weak_import));
extern volatile uint64_t native_r35_pt[128][10] __attribute__((weak_import));
extern volatile uint64_t native_r35_drop __attribute__((weak_import));
extern volatile uint64_t r24_frame_cpu[8] __attribute__((weak_import));
/* nm-r25: submit-CPU cluster, perf-core task time, completion -> first GPU call -> submit, k5 attribution. */
extern volatile uint64_t r25_frame[12] __attribute__((weak_import));
extern volatile uint64_t native_r25_k5[6] __attribute__((weak_import));
extern volatile uint64_t native_r26_guard[8] __attribute__((weak_import));
extern volatile uint64_t native_r26_c1[4] __attribute__((weak_import));
extern volatile uint64_t native_r26_k5skip[2] __attribute__((weak_import));
extern volatile uint64_t native_adreno_maint_seed[6] __attribute__((weak_import));
extern volatile uint64_t native_adreno_tag0_split[6] __attribute__((weak_import));
extern volatile uint32_t native_gpu_dcvs_reasons[9] __attribute__((weak_import));
extern volatile int32_t native_buttons_stats[10] __attribute__((weak_import));
extern volatile uint32_t native_buttons_keys[6] __attribute__((weak_import));
extern volatile int32_t native_sony_oled_stats[24] __attribute__((weak_import));
extern volatile uint64_t native_r29_vsync[4] __attribute__((weak_import));
extern volatile uint64_t native_r29_notify[8] __attribute__((weak_import));
extern volatile uint32_t native_r29_iomfb_sel[64][4] __attribute__((weak_import));
extern volatile uint32_t native_r29_iomfb_port[8][3] __attribute__((weak_import));
extern char native_r30_target[17] __attribute__((weak_import));
extern volatile uint32_t native_r30_enable __attribute__((weak_import));
extern volatile uint32_t native_r30_bsd[576][3] __attribute__((weak_import));
extern volatile uint32_t native_r30_bsd_lasterr[576] __attribute__((weak_import));
extern volatile uint64_t native_r30_bsd_ticks[576] __attribute__((weak_import));
extern volatile uint32_t native_r30_mach[128][3] __attribute__((weak_import));
extern volatile uint32_t native_r30_mach_lastret[128] __attribute__((weak_import));
extern volatile uint64_t native_r30_mach_ticks[128] __attribute__((weak_import));
extern volatile uint64_t native_r30_tid[16][4] __attribute__((weak_import));
extern volatile uint64_t native_r30_ring[64][7] __attribute__((weak_import));
extern volatile uint32_t native_r30_ring_idx __attribute__((weak_import));
extern volatile uint64_t native_r30_ring_tid __attribute__((weak_import));
extern volatile uint64_t native_r30_total[4] __attribute__((weak_import));
extern unsigned native_health_dump(const char *, unsigned, char *, unsigned) __attribute__((weak_import));
extern unsigned native_r69_dump(const char *, unsigned, char *, unsigned) __attribute__((weak_import));
extern unsigned native_fs_ls(const char *, unsigned, char *, unsigned) __attribute__((weak_import));
extern int native_fs_read(const char *, uint64_t, char *, unsigned, unsigned *, uint64_t *) __attribute__((weak_import));
extern char native_r30_path[8][112] __attribute__((weak_import));
extern volatile uint32_t native_r30_path_n[8][3] __attribute__((weak_import));
extern volatile uint32_t native_r30_path_drop __attribute__((weak_import));
extern volatile uint64_t native_r32_bt[8][40] __attribute__((weak_import));
extern volatile uint32_t native_r32_bt_hits __attribute__((weak_import));
extern volatile uint64_t native_r32_ev[2][8][40] __attribute__((weak_import));
extern volatile uint32_t native_r32_ev_hits[2] __attribute__((weak_import));
extern char native_r53_us_target[17] __attribute__((weak_import));
extern volatile uint32_t native_r53_us_enable __attribute__((weak_import));
extern volatile uint32_t native_r53_us_period_us __attribute__((weak_import));
extern volatile uint64_t native_r53_us_tid __attribute__((weak_import));
extern volatile uint32_t native_r53_us_n __attribute__((weak_import));
extern volatile uint64_t native_r53_us_cnt[6] __attribute__((weak_import));
extern volatile uint64_t native_r53_us[4096][28] __attribute__((weak_import));
extern volatile uint32_t native_r60_bl_en __attribute__((weak_import));
extern volatile uint32_t native_r60_bl_n __attribute__((weak_import));
extern volatile uint64_t native_r60_bl_cnt[4] __attribute__((weak_import));
extern volatile uint64_t native_r60_bl[2048][40] __attribute__((weak_import));
extern volatile uint64_t native_r59_sk[16] __attribute__((weak_import));
extern volatile uint32_t native_r61_en __attribute__((weak_import));
extern volatile uint32_t native_r61_budget __attribute__((weak_import));
extern volatile uint32_t native_r61_pw __attribute__((weak_import));
extern volatile uint32_t native_r61_n __attribute__((weak_import));
extern volatile uint64_t native_r61_cnt[4] __attribute__((weak_import));
extern volatile uint64_t native_r61_mk[8192][28] __attribute__((weak_import));
extern volatile uint32_t native_r53_sc_stride[2] __attribute__((weak_import));
extern volatile uint32_t native_r53_sc_hits[2] __attribute__((weak_import));
extern volatile uint64_t native_r53_sc[2][64][40] __attribute__((weak_import));
extern volatile uint64_t native_r53_madv[16][2] __attribute__((weak_import));
extern volatile uint64_t native_r53_tctl[16] __attribute__((weak_import));
extern volatile uint64_t native_r53_k5[8][12] __attribute__((weak_import));
extern volatile uint64_t native_r53_k5bo[24][8] __attribute__((weak_import));
extern volatile uint64_t native_r53_k5bo_drop __attribute__((weak_import));
extern volatile uint64_t native_r54_k5[4] __attribute__((weak_import));
extern volatile uint32_t native_r54_k5skip_en __attribute__((weak_import));
extern volatile int64_t native_r64_vsph __attribute__((weak_import));
extern volatile uint32_t native_r64_vsrc __attribute__((weak_import));
extern volatile uint64_t native_r64_te[24] __attribute__((weak_import));
extern volatile uint64_t native_r64_ring[64][6] __attribute__((weak_import));
extern volatile uint64_t native_r64_ring_n __attribute__((weak_import));
extern volatile uint64_t native_r64_per[32] __attribute__((weak_import));
extern volatile uint32_t native_r55_ui_en __attribute__((weak_import));
extern volatile uint64_t native_r55_ui[6] __attribute__((weak_import));
extern volatile uint32_t native_r58_bbd_en __attribute__((weak_import));
extern volatile uint64_t native_r58[10] __attribute__((weak_import));
extern volatile uint32_t native_r60_sb_en __attribute__((weak_import));
extern volatile uint64_t native_r60[10] __attribute__((weak_import));
extern volatile int32_t native_sony_display069_stats[16] __attribute__((weak_import));
extern volatile uint32_t native_sony_oled_regs[10] __attribute__((weak_import));
extern volatile int native_bl_lib_stage __attribute__((weak_import));
extern volatile int native_bl_lib_status __attribute__((weak_import));
extern volatile int native_bb_union_stage __attribute__((weak_import));
extern volatile int native_bb_union_status __attribute__((weak_import));
extern int native_sony_oled_set_level(uint32_t level) __attribute__((weak_import));
extern volatile uint32_t native_sony_oled_src[5] __attribute__((weak_import));
extern volatile uint32_t native_sony_oled_policy __attribute__((weak_import));
extern volatile uint32_t native_pdx_autolock_en __attribute__((weak_import));
extern volatile int32_t native_sony_oled_request[6] __attribute__((weak_import));
extern int native_fs_write_autolock(uint32_t enabled) __attribute__((weak_import));
extern volatile int native_cam_uhd __attribute__((weak_import));
extern volatile int native_h8_stage __attribute__((weak_import)), native_h8_status __attribute__((weak_import));
extern unsigned pdx_battery_ctl(unsigned, char *, unsigned) __attribute__((weak_import));
extern unsigned pdx_audio_ctl(const char *, char *, unsigned) __attribute__((weak_import));  /* NM-R50 */
extern unsigned pdx_cam_hw_ctl(const char *, char *, unsigned) __attribute__((weak_import));  /* NM-CAM c10 */
extern unsigned pdx_vpu_ctl(const char *, char *, unsigned) __attribute__((weak_import));  /* NM-VPU-V1 */
extern void pdx_cam_step_sink(void (*)(void *, const char *, unsigned), void *) __attribute__((weak_import));  /* NM-CAM c22 */
extern unsigned pdx_modem_ctl(const char *, char *, unsigned) __attribute__((weak_import));  /* NM-R72 */
extern unsigned pdx_fp_ctl(const char *, char *, unsigned) __attribute__((weak_import));     /* FP-F1 */
extern int pdx_fp_ta_prepare(unsigned) __attribute__((weak_import));                         /* FP-F1b3 */
extern int pdx_fp_ta_write(unsigned, const void *, unsigned) __attribute__((weak_import));   /* FP-F1b3 */
extern unsigned pdx_fp_ta_finish(unsigned, char *, unsigned) __attribute__((weak_import));   /* FP-F1b3 */
extern int pdx_fp_gk_handle_put(const uint8_t *, unsigned) __attribute__((weak_import));     /* FP-F2 */
extern int pdx_fp_gk_handle_get(uint8_t *, unsigned) __attribute__((weak_import));           /* FP-F2 */
extern int pdx_modem_part(const char *, uint64_t, void *, uint32_t, uint32_t *, uint64_t *) __attribute__((weak_import));  /* NM-R72 */
extern volatile uint32_t native_sony_oled_trace[1024][4] __attribute__((weak_import));
extern volatile uint32_t native_sony_oled_trace_n __attribute__((weak_import));
extern bool sheng_buttons_press(uint32_t mask, uint32_t ms) __attribute__((weak_import));
extern int native_hid_input_test_gesture(unsigned, unsigned, unsigned, unsigned, unsigned) __attribute__((weak_import));
extern uint32_t native_hid_input_test_gesture_active(void) __attribute__((weak_import));
extern unsigned native_legacy_prepare_report(char *, unsigned) __attribute__((weak_import));
extern volatile uint32_t native_touch_seq __attribute__((weak_import));
extern volatile uint32_t native_touch_count __attribute__((weak_import));
extern volatile uint32_t native_touch_hid_reports __attribute__((weak_import));
extern volatile uint32_t native_hid_input_events[8] __attribute__((weak_import));
extern volatile int native_hid_input_results[8] __attribute__((weak_import));
extern char native_cpufreq_row[120] __attribute__((weak_import));
extern volatile uint32_t native_cpufreq_stage __attribute__((weak_import));
extern volatile uint32_t native_cpufreq_boosts __attribute__((weak_import));
extern volatile uint32_t native_cpufreq_gov[9] __attribute__((weak_import));
extern volatile uint32_t native_cpufreq_frame[2] __attribute__((weak_import));
extern volatile uint32_t native_sony_wifi_stats[20] __attribute__((weak_import));
extern volatile uint32_t native_sony_wifi_ep[16] __attribute__((weak_import));
extern volatile uint32_t native_sony_wifi_mhi[16] __attribute__((weak_import));
extern volatile uint32_t native_sony_wifi_diag[24] __attribute__((weak_import));
extern volatile uint32_t native_sony_wifi_nw[12] __attribute__((weak_import));
extern volatile uint32_t native_sony_wifi_net[4] __attribute__((weak_import));
extern char native_sony_wifi_ssids[512] __attribute__((weak_import));
extern char native_sony_wifi_log[16][160] __attribute__((weak_import));
extern volatile uint32_t native_sony_wifi_log_n __attribute__((weak_import));
extern char native_sony_wifi_ev[64][160] __attribute__((weak_import));
extern volatile uint32_t native_sony_wifi_ev_n __attribute__((weak_import));
extern volatile uint32_t native_sony_wifi_link[6] __attribute__((weak_import));
extern char native_sony_wifi_link_ssid[33] __attribute__((weak_import));
extern char native_sony_wifi_link_text[160] __attribute__((weak_import));
extern volatile uint32_t native_wifi_phy[4] __attribute__((weak_import));   /* NM-R48: override, reported, supported, queries */
extern volatile uint32_t native_wifi_req[64][10] __attribute__((weak_import));   /* NM-R49: Apple80211 request kinds */
extern volatile uint32_t native_wifi_req_n __attribute__((weak_import));
extern unsigned native_wifi_bss_text(char *out, unsigned size) __attribute__((weak_import));   /* NM-R49 */
extern void sheng_cpufreq_poll(void) __attribute__((weak_import));
extern unsigned boot_kcpu_rows(char [][120], unsigned) __attribute__((weak_import));
extern void IOSleep(unsigned milliseconds);
extern proc_t current_proc(void);
extern int cpu_number(void);
extern kern_return_t processor_info(processor_t processor, processor_flavor_t flavor, host_t *host, processor_info_t info, mach_msg_type_number_t *count);
extern void *IOMallocData(size_t size);
extern void IOFreeData(void *address, size_t size);

void pdx_usb_dump_daemon_threads(unsigned pass);
void pdx_usb_start_ctl_server(void);

#define PDX_PROC_RETURNED 0
#define PDX_PROC_ALLPROCLIST (1U << 0)
#define PDX_PROC_NOWAITTRANS (1U << 2)
#define PDX_MAX_SAMPLED_THREADS 8
#define PDX_MAX_BT_FRAMES 16
#define PDX_CTL_PORT 27027
#define PDX_PF_INET 2
#define PDX_SOCK_STREAM 1
#define PDX_IPPROTO_TCP 6
#define PDX_SOL_SOCKET 0xffff
#define PDX_SO_REUSEADDR 0x0004
#define PDX_SO_SNDTIMEO 0x1005
#define PDX_SO_RCVTIMEO 0x1006
#define PDX_PE_RESTART_CPU 0u

struct pdx_thr_snap {
    uint64_t tid;
    unsigned state;
    int pri;
    int last_cpu, chosen_cpu, bound_cpu;
    uint64_t wait_event;
    uint64_t continuation;
    uint64_t user_pc;
    uint64_t user_lr;
    uint64_t user_fp;
    uint64_t user_sp;
};

struct pdx_proc_snap {
    char name[24];
    int pid;
    unsigned total_threads;
    unsigned sampled_threads;
    unsigned busy_threads;
    uint32_t slide;
    int unavailable;
    uint64_t all_image_info_addr;
    uint64_t exec_base;
    uint64_t bt[PDX_MAX_BT_FRAMES];
    unsigned bt_count;
    task_t held_task;
    struct pdx_thr_snap thr[PDX_MAX_SAMPLED_THREADS];
};

struct pdx_dump_ctx {
    struct pdx_proc_snap snaps[3];
    unsigned count;
    char filter_name[32];
    unsigned first87;
};

static int pdx_dump_filter(proc_t p, void *arg) {
    struct pdx_dump_ctx *ctx = (struct pdx_dump_ctx *)arg;
    const char *name = proc_best_name(p);
    if (!name) return 0;
    if (ctx && ctx->filter_name[0] != '\0') {
        size_t flen = strlen(ctx->filter_name);
        return (!strcmp(name, ctx->filter_name) || !strncmp(name, ctx->filter_name, flen)) ? 1 : 0;
    }
    return (!strcmp(name, "lockdownd") || !strcmp(name, "configd")) ? 1 : 0;
}

static int pdx_dump_capture(proc_t p, void *arg) {
    struct pdx_dump_ctx *ctx = (struct pdx_dump_ctx *)arg;
    if (!ctx || ctx->count >= 3) return PDX_PROC_RETURNED;
    const char *name = proc_best_name(p);
    if (!name) return PDX_PROC_RETURNED;
    struct pdx_proc_snap *snap = &ctx->snaps[ctx->count++];
    memset(snap, 0, sizeof(*snap));
    strlcpy(snap->name, name, sizeof(snap->name));
    snap->pid = proc_pid(p);

    task_t task = proc_task(p);
    if (!task || !task_lock_try(task)) {
        snap->unavailable = 1;
        return PDX_PROC_RETURNED;
    }

    snap->total_threads = (unsigned)task->thread_count;
    snap->slide = task->task_shared_region_slide;
    snap->all_image_info_addr = (uint64_t)task->all_image_info_addr;
    if ((ctx->filter_name[0] != '\0') || !strcmp(name, "lockdownd")) {
        task_reference(task);
        snap->held_task = task;
    }

    unsigned seen = 0;
    thread_t thread;
    queue_iterate(&task->threads, thread, thread_t, task_threads) {
        if (seen++ < ctx->first87) continue;
        if (seen > (ctx->first87 ? ctx->first87+8 : 64)) break;
        bool irq = ml_set_interrupts_enabled(false);
        if (!simple_lock_try(&thread->sched_lock, &thread_lck_grp)) {
            snap->busy_threads++;
            ml_set_interrupts_enabled(irq);
            continue;
        }
        if (snap->sampled_threads < PDX_MAX_SAMPLED_THREADS) {
            struct pdx_thr_snap *ts = &snap->thr[snap->sampled_threads++];
            ts->tid = (uint64_t)(uintptr_t)thread;
            ts->state = (unsigned)thread->state;
            ts->pri = thread->sched_pri;
            ts->last_cpu = thread->last_processor ? thread->last_processor->cpu_id : -1;
            ts->chosen_cpu = thread->chosen_processor ? thread->chosen_processor->cpu_id : -1;
            ts->bound_cpu = thread->bound_processor ? thread->bound_processor->cpu_id : -1;
            ts->wait_event = thread->wait_event;
            ts->continuation = (uint64_t)thread->continuation;
            if (thread->machine.upcb) {
                ts->user_pc = (uint64_t)get_saved_state_pc(thread->machine.upcb);
                ts->user_lr = (uint64_t)get_saved_state_lr(thread->machine.upcb);
                ts->user_fp = (uint64_t)get_saved_state_fp(thread->machine.upcb);
                ts->user_sp = (uint64_t)get_saved_state_sp(thread->machine.upcb);
            }
        }
        thread_unlock(thread);
        ml_set_interrupts_enabled(irq);
    }
    task_unlock(task);
    return PDX_PROC_RETURNED;
}

#if PDX_DEV_DIAG
static void pdx_enrich_lockdownd_user(struct pdx_proc_snap *s) {
    if (!s || !s->held_task) return;
    vm_map_t map = get_task_map(s->held_task);
    if (map) {
        if (s->all_image_info_addr) {
            uint64_t hdr[2] = {0, 0};
            if (vm_map_read_user(map, (vm_map_offset_t)s->all_image_info_addr, hdr, sizeof(hdr)) == KERN_SUCCESS) {
                uint64_t info_array = hdr[1];
                if (info_array) {
                    uint64_t img0 = 0;
                    if (vm_map_read_user(map, (vm_map_offset_t)info_array, &img0, sizeof(img0)) == KERN_SUCCESS) {
                        s->exec_base = img0;
                    }
                }
            }
        }
        if (s->sampled_threads > 0) {
            uint64_t fp = s->thr[0].user_fp;
            for (unsigned f = 0; f < PDX_MAX_BT_FRAMES; ++f) {
                if (!fp || (fp & 7ULL) != 0) break;
                uint64_t pair[2] = {0, 0};
                if (vm_map_read_user(map, (vm_map_offset_t)fp, pair, sizeof(pair)) != KERN_SUCCESS) break;
                uint64_t next_fp = pair[0];
                uint64_t saved_lr = pair[1];
                if (!saved_lr) break;
                s->bt[s->bt_count++] = saved_lr;
                if (next_fp <= fp || (next_fp - fp) > 0x100000ULL) break;
                fp = next_fp;
            }
        }
    }
    task_deallocate(s->held_task);
    s->held_task = NULL;
}
#endif

static size_t pdx_append(char *buf, size_t cap, size_t off, const char *fmt, ...) {
    if (!buf || off >= cap) return off;
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(buf + off, cap - off, fmt, ap);
    va_end(ap);
    if (n <= 0) return off;
    size_t add = (size_t)n;
    return (off + add < cap) ? (off + add) : (cap - 1);
}


extern ppnum_t pmap_find_phys(pmap_t, addr64_t);
extern vm_offset_t phystokv(uint64_t);
extern void pmap_sync_page_data_phys(ppnum_t);
/* DPU4 v3 c3: "DPU_CA_LAYERS 1|0". IOMFBDisplay::detach_layer refuses every layer of a device that answers as virtualized
 * (tbz w8,#0 at 0x18454e80c). 1 makes that one branch unconditional, 0 puts the original back; nothing else that reads the flag
 * changes. The word is written through the kernel's own mapping of the page, only when it is one of the two known values. */
__attribute__((noinline)) static size_t pdx_ca_layers(char *out, size_t cap, int on) {
    static const uint32_t before[] = {0xb100051f, 0x54007981, 0x39776748};
    enum { ORIGINAL = 0x36000248, OPEN = 0x14000012 };
    const uint64_t va0 = 0x18454e800ULL;
    struct pdx_dump_ctx ctx = {0};
    size_t off = 0;
    strlcpy(ctx.filter_name, "backboardd", sizeof(ctx.filter_name));
    proc_iterate(PDX_PROC_ALLPROCLIST | PDX_PROC_NOWAITTRANS, pdx_dump_capture, &ctx, pdx_dump_filter, &ctx);
    struct pdx_proc_snap *s = &ctx.snaps[0];
    if (ctx.count == 1 && s->held_task) {
        vm_map_t map = get_task_map(s->held_task);
        const uint64_t va = va0 + s->slide;
        uint32_t code[4] = {0}, now = 0;
        const char *why = "identity";
        if (map && !(s->slide & 0x3fffu) && s->slide <= 0x40000000ULL &&
            vm_map_read_user(map, va, code, sizeof(code)) == KERN_SUCCESS && !memcmp(code, before, 12) &&
            (code[3] == ORIGINAL || code[3] == OPEN)) {
            const ppnum_t page = pmap_find_phys(get_task_pmap(s->held_task), va);
            why = "page";
            if (on < 0) { now = code[3]; why = NULL; }
            else if (page) {
                volatile uint32_t *word = (volatile uint32_t *)(phystokv(ptoa_64(page)) + ((va + 12) & PAGE_MASK));
                why = "changed";
                if (*word == code[3]) {
                    *word = on ? OPEN : ORIGINAL;
                    pmap_sync_page_data_phys(page);
                    why = "readback";
                    if (vm_map_read_user(map, va + 12, &now, 4) == KERN_SUCCESS && now == (uint32_t)(on ? OPEN : ORIGINAL)) why = NULL;
                }
            }
        }
        off = pdx_append(out, cap, off, "%s DPU_CA_LAYERS %d was=%08x now=%08x %s\n", why ? "ERR" : "OK", why ? on : now == OPEN, code[3], now, why ? why : "");
    } else off = pdx_append(out, cap, off, "ERR DPU_CA_LAYERS backboardd census=%u\n", ctx.count);
    for (unsigned i = 0; i < ctx.count; ++i)
        if (ctx.snaps[i].held_task) task_deallocate(ctx.snaps[i].held_task);
    return off;
}

#if PDX_DEV_DIAG
static int pdx_ca_filter(proc_t p, void *unused) {
    (void)unused;
    const char *name = proc_best_name(p);
    return name && !strcmp(name, "backboardd");
}

__attribute__((noinline)) static size_t pdx_ca_report(char *out, size_t cap) {
    struct pdx_dump_ctx ctx = {0};
    strlcpy(ctx.filter_name, "backboardd", sizeof(ctx.filter_name));
    proc_iterate(PDX_PROC_ALLPROCLIST | PDX_PROC_NOWAITTRANS, pdx_dump_capture, &ctx, pdx_ca_filter, &ctx);
    size_t off = 0;
    if (ctx.count != 1 || !ctx.snaps[0].held_task) {
        off = pdx_append(out, cap, off, "ERR DPU_CA_PROBE backboardd census=%u\n", ctx.count);
        for (unsigned i = 0; i < ctx.count; ++i)
            if (ctx.snaps[i].held_task) task_deallocate(ctx.snaps[i].held_task);
        return off;
    }
    struct pdx_proc_snap *s = &ctx.snaps[0];
    vm_map_t map = get_task_map(s->held_task);
    static const uint32_t expected_code[] = {0xd503237f, 0x6dbc23e9, 0xa90157f6, 0xa9024ff4};
    uint32_t code[4] = {0};
    if (!map || !s->all_image_info_addr || (s->slide & 0x3fffu) || s->slide > 0x40000000ULL ||
        vm_map_read_user(map, 0x184461838ULL + s->slide, code, sizeof(code)) != KERN_SUCCESS ||
        memcmp(code, expected_code, sizeof(code))) {
        task_deallocate(s->held_task);
        return pdx_append(out, cap, off, "ERR DPU_CA_PROBE QuartzCore D27 identity unavailable\n");
    }
    static const struct { const char *name; uint64_t va; unsigned width; } fields[] = {
        {"fp16_min_headroom",0x1e7025000ULL+260,4}, {"fp16_adjacent",0x1e7025000ULL+264,4},
        {"display_edr_override",0x1e7025000ULL+20,4}, {"force_fp16",0x1e7025000ULL+492,1},
        {"force_cif10",0x1e7025000ULL+493,1}, {"allow_edr_mirroring",0x1e7025000ULL+520,1},
        {"virtual_branch_opcode",0x184461928ULL,4},
        {"is_virtual",0x1e701f000ULL+3545,1}, {"compression_disable",0x1e3fd8000ULL+4089,1},
        {"compression_1480",0x1e3fd8000ULL+1480,1}, {"compression_1368",0x1e7020000ULL+1368,1},
        {"compression_1528",0x1e7020000ULL+1528,1}, {"debug_once",0x1e3fdc000ULL+760,8},
        {"virtual_once",0x1e7024000ULL+1920,8}, {"compression_a_once",0x1e7020000ULL+2704,8},
        {"compression_b_once",0x1e3fd8000ULL+1472,8}, {"compression_c_once",0x1e7020000ULL+1584,8},
    };
    off = pdx_append(out, cap, off, "DPU_CA_PROBE pid=%d slide=%llx D27=1 snapshot_only=1\n", s->pid, (unsigned long long)s->slide);
    for (unsigned i = 0; i < sizeof(fields)/sizeof(fields[0]); ++i) {
        uint64_t value = 0;
        const int rc = vm_map_read_user(map, fields[i].va + s->slide, &value, fields[i].width);
        if (rc == KERN_SUCCESS)
            off = pdx_append(out, cap, off, "%s=0x%llx\n", fields[i].name, (unsigned long long)value);
        else
            off = pdx_append(out, cap, off, "%s=unavailable kr=%d\n", fields[i].name, rc);
    }
    task_deallocate(s->held_task);
    return off;
}
#endif

/* NM-R50 c33: "KILL <proc>" sends SIGKILL to a whitelisted audio daemon (launchd respawns it), to capture its init log live. */
extern void psignal(proc_t, int);
struct pdx_kill_ctx { char name[32]; unsigned hits; int pids[4]; };
#if PDX_DEV_DIAG
static int pdx_kill_filter(proc_t p, void *arg) {
    struct pdx_kill_ctx *k = (struct pdx_kill_ctx *)arg;
    const char *name = proc_best_name(p);
    return (name && !strcmp(name, k->name)) ? 1 : 0;
}
static int pdx_kill_do(proc_t p, void *arg) {
    struct pdx_kill_ctx *k = (struct pdx_kill_ctx *)arg;
    if (k->hits < 4) k->pids[k->hits] = proc_pid(p);
    k->hits++;
    psignal(p, 9);
    return PDX_PROC_RETURNED;
}
static size_t pdx_kill(char *buf, size_t cap, const char *target) {
    static const char *const allow[] = { "audiomxd", "mediaserverd", "airplayd", "videocodecd", "mediaplaybackd", "cameracaptured" };
    struct pdx_kill_ctx k;
    memset(&k, 0, sizeof(k));
    strlcpy(k.name, target, sizeof(k.name));
    unsigned ok = 0;
    for (unsigned i = 0; i < sizeof(allow) / sizeof(allow[0]); i++)
        if (!strcmp(k.name, allow[i])) ok = 1;
    if (!ok) return (size_t)snprintf(buf, cap, "ERR KILL not allowed: %s\n", k.name);
    proc_iterate(PDX_PROC_ALLPROCLIST | PDX_PROC_NOWAITTRANS, pdx_kill_do, &k, pdx_kill_filter, &k);
    return (size_t)snprintf(buf, cap, "KILL %s hits=%u pids=%d,%d\n", k.name, k.hits, k.pids[0], k.pids[1]);
}
#endif

/* NM-R50 c18: "IMAGES <proc>" lists the dyld image paths of a process (dlopen'd plug-ins included): read-only, via vm_map_read_user. */
__attribute__((noinline)) static size_t pdx_format_images(char *buf, size_t cap, const char *target) {
    struct pdx_dump_ctx ctx;
    memset(&ctx, 0, sizeof(ctx));
    strlcpy(ctx.filter_name, target, sizeof(ctx.filter_name));
    proc_iterate(PDX_PROC_ALLPROCLIST | PDX_PROC_NOWAITTRANS, pdx_dump_capture, &ctx, pdx_dump_filter, &ctx);
    size_t off = pdx_append(buf, cap, 0, "IMAGES target=%s matches=%u\n", target, ctx.count);
    for (unsigned i = 0; i < ctx.count; ++i) {
        struct pdx_proc_snap *s = &ctx.snaps[i];
        if (!s->held_task) continue;
        vm_map_t map = get_task_map(s->held_task);
        uint64_t hdr[2] = {0, 0};
        unsigned count = 0;
        uint64_t array = 0;
        if (map && s->all_image_info_addr &&
            vm_map_read_user(map, (vm_map_offset_t)s->all_image_info_addr, hdr, sizeof(hdr)) == KERN_SUCCESS) {
            count = (unsigned)(hdr[0] >> 32);
            array = hdr[1];
        }
        off = pdx_append(buf, cap, off, "PROC %s pid=%d images=%u\n", s->name, s->pid, count);
        for (unsigned k = 0; array && k < count && k < 1024 && off + 160 < cap; ++k) {
            uint64_t info[3] = {0, 0, 0};
            if (vm_map_read_user(map, (vm_map_offset_t)(array + 24ULL * k), info, sizeof(info)) != KERN_SUCCESS) break;
            char path[112];
            memset(path, 0, sizeof(path));
            for (unsigned c = 0; c < sizeof(path) - 16 && info[1]; c += 16) {
                if (vm_map_read_user(map, (vm_map_offset_t)(info[1] + c), path + c, 16) != KERN_SUCCESS) break;
                int nul = 0;
                for (unsigned q = 0; q < 16; ++q) if (!path[c + q]) nul = 1;
                if (nul) break;
            }
            /* system images are skipped (the shared cache + OS libraries); the last 6 are always shown */
            const int sys = (!strncmp(path, "/usr/lib/", 9) && strncmp(path, "/usr/lib/UniXNU", 15)) || !strncmp(path, "/System/Library/Frameworks/", 27) ||
                !strncmp(path, "/System/Library/PrivateFrameworks/", 34);
            if (sys && k + 6 < count) continue;
            off = pdx_append(buf, cap, off, " %llx %s\n", (unsigned long long)info[0], path[0] ? path : "?");
        }
        task_deallocate(s->held_task);
        s->held_task = NULL;
    }
    return off;
}

/* c87: manual SpringBoard-only query; never sample on the launch path.
 * Report only unslid shared-cache return PCs from the ISDefaults initializer. */
#if PDX_DEV_DIAG
__attribute__((noinline)) static size_t pdx_once87(char *buf, size_t cap) {
    static struct pdx_dump_ctx ctx;   /* control thread only */
    unsigned total = 0, sampled = 0, found = 0;
    size_t off = 0;
    for (unsigned first = 0; first < 256; first += 8) {
        memset(&ctx, 0, sizeof(ctx));
        strlcpy(ctx.filter_name, "SpringBoard", sizeof(ctx.filter_name));
        ctx.first87 = first;
        proc_iterate(PDX_PROC_ALLPROCLIST | PDX_PROC_NOWAITTRANS, pdx_dump_capture, &ctx, pdx_dump_filter, &ctx);
        for (unsigned i = 0; i < ctx.count; ++i) {
            struct pdx_proc_snap *s = &ctx.snaps[i];
            if (!s->held_task) continue;
            vm_map_t map = get_task_map(s->held_task);
            if (map && !strcmp(s->name,"SpringBoard")) {
                total = s->total_threads;
                for (unsigned j = 0; j < s->sampled_threads; ++j) {
                    struct pdx_thr_snap *th = &s->thr[j];
                    uint64_t fp = th->user_fp, pcs[64];
                    unsigned count = 0, hit = 0;
                    ++sampled;
                    for (unsigned f = 0; f < 64; ++f) {
                        uint64_t pc;
                        if (!f) pc = th->user_pc;
                        else if (f == 1) pc = th->user_lr;
                        else {
                            uint64_t pair[2] = {0,0};
                            if (!fp || (fp & 7ULL) || vm_map_read_user(map,(vm_map_offset_t)fp,pair,sizeof(pair)) != KERN_SUCCESS) break;
                            pc = pair[1];
                            fp = pair[0] > fp && pair[0]-fp <= 0x100000ULL ? pair[0] : 0;
                        }
                        pc = (pc & 0xfffffffffULL) - s->slide;
                        if (pc < 0x180000000ULL || pc >= 0x400000000ULL || (pc & 3)) continue;
                        pcs[count++] = pc;
                        if (pc >= 0x1c182dc14ULL && pc < 0x1c182dd7cULL) hit = 1;
                    }
                    if (hit) {
                        ++found;
                        off = pdx_append(buf,cap,off,"ISDefaults group=%u stack",first/8);
                        for (unsigned f = 0; f < count; ++f)
                            off = pdx_append(buf,cap,off," %llx",(unsigned long long)pcs[f]);
                        off = pdx_append(buf,cap,off,"\n");
                    }
                }
            }
            task_deallocate(s->held_task);
        }
        if (first+8 >= total) break;
    }
    return pdx_append(buf,cap,off,"once87 total=%u sampled=%u matches=%u\n",total,sampled,found);
}

__attribute__((noinline)) static size_t pdx_format_bt(char *buf, size_t cap, const char *target) {
    struct pdx_dump_ctx ctx;
    memset(&ctx, 0, sizeof(ctx));
    strlcpy(ctx.filter_name, target, sizeof(ctx.filter_name));
    proc_iterate(PDX_PROC_ALLPROCLIST | PDX_PROC_NOWAITTRANS, pdx_dump_capture, &ctx, pdx_dump_filter, &ctx);
    for (unsigned i = 0; i < ctx.count; ++i) {
        pdx_enrich_lockdownd_user(&ctx.snaps[i]);
    }
    size_t off = 0;
    off = pdx_append(buf, cap, off, "PDX234 BT target=%s matches=%u\n", target, ctx.count);
    for (unsigned i = 0; i < ctx.count; ++i) {
        struct pdx_proc_snap *s = &ctx.snaps[i];
        off = pdx_append(buf, cap, off, "%s pid=%d n=%u sampled=%u busy=%u slide=0x%x aii=0x%llx base=0x%llx\n",
                         s->name, s->pid, s->total_threads, s->sampled_threads, s->busy_threads,
                         s->slide, (unsigned long long)s->all_image_info_addr, (unsigned long long)s->exec_base);
        for (unsigned t = 0; t < s->sampled_threads; ++t) {
            struct pdx_thr_snap *ts = &s->thr[t];
            off = pdx_append(buf, cap, off, "  %s[%u] st=0x%x pri=%d W=0x%llx C=0x%llx PC=0x%llx LR=0x%llx FP=0x%llx SP=0x%llx\n",
                             s->name, t, ts->state, ts->pri,
                             (unsigned long long)ts->wait_event, (unsigned long long)ts->continuation,
                             (unsigned long long)ts->user_pc, (unsigned long long)ts->user_lr,
                             (unsigned long long)ts->user_fp, (unsigned long long)ts->user_sp);
        }
        if (s->bt_count > 0) {
            off = pdx_append(buf, cap, off, "  %s[0] BT:", s->name);
            for (unsigned f = 0; f < s->bt_count; ++f) {
                off = pdx_append(buf, cap, off, " [%u]=0x%llx", f, (unsigned long long)s->bt[f]);
            }
            off = pdx_append(buf, cap, off, "\n");
        }
    }
    return off;
}

static int pdx_ui_filter(proc_t p, void *unused) {
    (void)unused;
    const char *name = proc_best_name(p);
    return name && (!strcmp(name, "backboardd") || !strcmp(name, "SpringBoard"));
}

__attribute__((noinline)) static size_t pdx_format_ui(char *buf, size_t cap) {
    struct pdx_dump_ctx ctx;
    memset(&ctx, 0, sizeof(ctx));
    strlcpy(ctx.filter_name, "ui", sizeof(ctx.filter_name));
    proc_iterate(PDX_PROC_ALLPROCLIST | PDX_PROC_NOWAITTRANS,
                 pdx_dump_capture, &ctx, pdx_ui_filter, NULL);
    for (unsigned i = 0; i < ctx.count; ++i) {
        pdx_enrich_lockdownd_user(&ctx.snaps[i]);
    }
    size_t off = 0;
    off = pdx_append(buf, cap, off, "PDX234 SAMPLE_UI matches=%u\n", ctx.count);
    extern uint8_t sched_num_psets;
    for (unsigned id = 0; id < sched_num_psets; ++id) {
        processor_set_t ps = pset_for_id(id);
        bool irq = ml_set_interrupts_enabled(false);
        pset_lock(ps);
        uint64_t cpus = ps->cpu_bitmask, rec = ps->recommended_bitmask;
        uint64_t pref = ps->perfcontrol_cpu_preferred_bitmask;
        pset_unlock(ps);
        ml_set_interrupts_enabled(irq);
        off = pdx_append(buf, cap, off, "pset=%u cpus=%llx recommended=%llx preferred=%llx\n",
                         id, (unsigned long long)cpus, (unsigned long long)rec, (unsigned long long)pref);
    }
    for (unsigned i = 0; i < ctx.count; ++i) {
        struct pdx_proc_snap *s = &ctx.snaps[i];
        off = pdx_append(buf, cap, off,
            "PROC name=%s pid=%d threads=%u sampled=%u busy=%u slide=0x%x base=0x%llx\n",
            s->name, s->pid, s->total_threads, s->sampled_threads, s->busy_threads,
            s->slide, (unsigned long long)s->exec_base);
        for (unsigned t = 0; t < s->sampled_threads; ++t) {
            struct pdx_thr_snap *ts = &s->thr[t];
            off = pdx_append(buf, cap, off,
                "THREAD proc=%s pid=%d tid=0x%llx index=%u state=0x%x pri=%d last_cpu=%d chosen_cpu=%d bound_cpu=%d wait_event=0x%llx continuation=0x%llx PC=0x%llx LR=0x%llx FP=0x%llx\n",
                s->name, s->pid, (unsigned long long)ts->tid, t, ts->state, ts->pri, ts->last_cpu, ts->chosen_cpu, ts->bound_cpu,
                (unsigned long long)ts->wait_event, (unsigned long long)ts->continuation,
                (unsigned long long)ts->user_pc,
                (unsigned long long)ts->user_lr, (unsigned long long)ts->user_fp);
        }
        if (s->bt_count) {
            off = pdx_append(buf, cap, off, "BT proc=%s pid=%d", s->name, s->pid);
            for (unsigned f = 0; f < s->bt_count; ++f) {
                off = pdx_append(buf, cap, off, " 0x%llx", (unsigned long long)s->bt[f]);
            }
            off = pdx_append(buf, cap, off, "\n");
        }
    }
    if (&native_adreno_tl && native_adreno_tl && &native_adreno_tl_cap && native_adreno_tl_cap &&
        &native_adreno_tl_count) {
        const uint32_t count = native_adreno_tl_count;
        const uint32_t timeline_cap = native_adreno_tl_cap;
        const uint32_t first = count > 8 ? count - 8 : 0;
        off = pdx_append(buf, cap, off, "GPU_TIMELINE count=%u cap=%u\n", count, timeline_cap);
        for (uint32_t n = first; n < count; ++n) {
            const volatile uint64_t *row = native_adreno_tl[n & (timeline_cap - 1)];
            const uint64_t id = row[0];
            off = pdx_append(buf, cap, off,
                "GPU_JOB fence=%u pid=%d submit_us=%llu gpu_start=%llu gpu_end=%llu retire_us=%llu meta=0x%llx\n",
                (unsigned)id, (int)(row[4] >> 32), (unsigned long long)row[1],
                (unsigned long long)row[2], (unsigned long long)row[3],
                (unsigned long long)row[5], (unsigned long long)row[6]);
        }
    }
    return off;
}
#endif

__attribute__((noinline)) static size_t pdx_format_status(char *buf, size_t cap, unsigned pass) {
    struct pdx_dump_ctx ctx;
    memset(&ctx, 0, sizeof(ctx));
    proc_iterate(PDX_PROC_ALLPROCLIST | PDX_PROC_NOWAITTRANS, pdx_dump_capture, &ctx, pdx_dump_filter, NULL);
#if PDX_DEV_DIAG
    for (unsigned i = 0; i < ctx.count; ++i) {
        pdx_enrich_lockdownd_user(&ctx.snaps[i]);
    }
#else
    for (unsigned i = 0; i < ctx.count; ++i) {
        if (ctx.snaps[i].held_task) task_deallocate(ctx.snaps[i].held_task);
    }
#endif
    size_t off = 0;
    uint32_t smp = (&armcpu_smp_running) ? armcpu_smp_running : 0;
    off = pdx_append(buf, cap, off,
                     "PDX234 STATUS pass=%u smp=%u usb_st=%d pwr=0x%x dsts=0x%x lockdown=%u configd=%u\n",
                     pass, smp, (int)native_usb_stats[0], native_usb_stats[20],
                     native_usb_stats[15], native_usb_stats[40], native_usb_stats[41]);
    if (&native_buttons_stats) {
        off = pdx_append(buf, cap, off,
                         "buttons: stage=%d irqs=%d reports=%d mask=0x%x pon=%d gpio=%d other=%d pdc=0x%x err=%d spurious=%d pwr=%u vol+=%u vol-=%u bounce=%u pon_rt=0x%x pon_irq=0x%x\n",
                         native_buttons_stats[0], native_buttons_stats[1], native_buttons_stats[2],
                         (unsigned)native_buttons_stats[3], native_buttons_stats[4], native_buttons_stats[5],
                         native_buttons_stats[6], (unsigned)native_buttons_stats[7],
                         native_buttons_stats[8], native_buttons_stats[9],
                         &native_buttons_keys ? native_buttons_keys[0] : 0u,
                         &native_buttons_keys ? native_buttons_keys[1] : 0u,
                         &native_buttons_keys ? native_buttons_keys[2] : 0u,
                         &native_buttons_keys ? native_buttons_keys[3] : 0u,
                         &native_buttons_keys ? native_buttons_keys[4] : 0u,
                         &native_buttons_keys ? native_buttons_keys[5] : 0u);
    }
    if (&native_sony_oled_stats) {
        off = pdx_append(buf, cap, off,
                         "backlight: stage=%d reqs=%d level=%d dbv=%d/%d fail=%d err=%d to=%d done=%d pois=%d v0=%x v1=%x r0=%x/%x/%x/%x/%x r1=%x/%x/%x/%x/%x u=%d/%d,%d/%d\n",
                         native_sony_oled_stats[0], native_sony_oled_stats[1], native_sony_oled_stats[2],
                         native_sony_oled_stats[3], native_sony_oled_stats[4], native_sony_oled_stats[5],
                         native_sony_oled_stats[8], native_sony_oled_stats[9], native_sony_oled_stats[10],
                         native_sony_oled_stats[11], (unsigned)native_sony_oled_stats[16],
                         (unsigned)native_sony_oled_stats[17],
                         &native_sony_oled_regs ? native_sony_oled_regs[0] : 0u,
                         &native_sony_oled_regs ? native_sony_oled_regs[1] : 0u,
                         &native_sony_oled_regs ? native_sony_oled_regs[2] : 0u,
                         &native_sony_oled_regs ? native_sony_oled_regs[3] : 0u,
                         &native_sony_oled_regs ? native_sony_oled_regs[4] : 0u,
                         &native_sony_oled_regs ? native_sony_oled_regs[5] : 0u,
                         &native_sony_oled_regs ? native_sony_oled_regs[6] : 0u,
                         &native_sony_oled_regs ? native_sony_oled_regs[7] : 0u,
                         &native_sony_oled_regs ? native_sony_oled_regs[8] : 0u,
                         &native_sony_oled_regs ? native_sony_oled_regs[9] : 0u,
                         &native_bl_lib_stage ? native_bl_lib_stage : -1,
                         &native_bl_lib_status ? native_bl_lib_status : -1,
                         &native_bb_union_stage ? native_bb_union_stage : -1,
                         &native_bb_union_status ? native_bb_union_status : -1);
    }
    off = pdx_append(buf, cap, off,
                     "disp_pm: sleep=%u sleeping=%u wake=%u\n"
                     "data_persist: mode=%u state=%u hdr=%u wr=%llu sync=%llu err=%llu pres=%llu\n"
                     "ux_fixes: metal_sb=%u poster_jetsam=%u dp=g%u/z%u/r%u s%u/e%u(%d)/u%u f%u/%u\n",
                     &native_legacy_sleep_requests ? native_legacy_sleep_requests : 0u,
                     &native_legacy_display_sleeping ? native_legacy_display_sleeping : 0u,
                     &native_hid_wake_requests ? native_hid_wake_requests : 0u,
                     &native_ufs_store_mode ? native_ufs_store_mode() : 0u,
                     &native_data_persist_state ? native_data_persist_state : 0u,
                     &native_data_persist_header ? native_data_persist_header : 9u,
                     &native_data_persist_writes ? (unsigned long long)native_data_persist_writes : 0ULL,
                     &native_data_persist_syncs ? (unsigned long long)native_data_persist_syncs : 0ULL,
                     &native_data_persist_errors ? (unsigned long long)native_data_persist_errors : 0ULL,
                     &native_data_persist_present ? (unsigned long long)native_data_persist_present : 0ULL,
                     &native_metal_sandbox_grants ? native_metal_sandbox_grants : 0u,
                     &native_poster_jetsam_raised ? native_poster_jetsam_raised : 0u,
                     &native_dp_get_unsup ? native_dp_get_unsup : 0u, &native_dp_get_zero ? native_dp_get_zero : 0u,
                     &native_dp_get_real ? native_dp_get_real : 0u, &native_dp_set ? native_dp_set : 0u,
                     &native_dp_set_err ? native_dp_set_err : 0u, &native_dp_set_last_err ? native_dp_set_last_err : 0,
                     &native_dp_set_unsup ? native_dp_set_unsup : 0u, &native_dp_fget_fake ? native_dp_fget_fake : 0u,
                     &native_dp_fset_err ? native_dp_fset_err : 0u);
    if (&native_cpufreq_stage) {
        if (&sheng_cpufreq_poll) sheng_cpufreq_poll();
        off = pdx_append(buf, cap, off,
                         "cpufreq: stage=%u boosts=%u frame=%u/%u gov=d0:%uMHz/%u%%,d1:%uMHz/%u%%,d2:%uMHz/%u%% row=%s\n",
                         native_cpufreq_stage,
                         &native_cpufreq_boosts ? native_cpufreq_boosts : 0u,
                         &native_cpufreq_frame ? native_cpufreq_frame[0] : 0u,
                         &native_cpufreq_frame ? native_cpufreq_frame[1] : 0u,
                         &native_cpufreq_gov ? native_cpufreq_gov[1] : 0u,
                         &native_cpufreq_gov ? native_cpufreq_gov[2] : 0u,
                         &native_cpufreq_gov ? native_cpufreq_gov[4] : 0u,
                         &native_cpufreq_gov ? native_cpufreq_gov[5] : 0u,
                         &native_cpufreq_gov ? native_cpufreq_gov[7] : 0u,
                         &native_cpufreq_gov ? native_cpufreq_gov[8] : 0u,
                         (&native_cpufreq_row && native_cpufreq_row[0]) ? native_cpufreq_row : "none");
    }
    if (&native_sony_wifi_stats) {
        const volatile uint32_t *w = native_sony_wifi_stats;
        off = pdx_append(buf, cap, off,
                         "wifi: st=%d v8=0x%x v0=0x%x gdsc=0x%x/0x%x halt=0x%x gpio=0x%08x ltssm=0x%x dbi=0x%x lnk=0x%x cmddb=0x%x ep=0x%x ms=%u err=%u rails=%x/%x/%x/%x/%x/%x\n",
                         (int)w[0], w[1], w[2], w[3], w[4], w[5], w[6], w[7], w[8], w[9], w[17],
                         w[18], w[19] & 0xffffu, w[19] >> 16,
                         w[11], w[12], w[13], w[14], w[15], w[16]);
    }
    if (&native_sony_wifi_ep && native_sony_wifi_ep[0]) {
        const volatile uint32_t *e = native_sony_wifi_ep;
        off = pdx_append(buf, cap, off,
                         "wifi_ep: st=%u mask=0x%x bar0=0x%x cmd=0x%x win=0x%x mhi=%x/%x/%x bhi=%x/%x ctrl=%x/%x ver=0x%x ee=0x%x bst=0x%x berr=0x%x\n",
                         e[0], e[1], e[2], e[3], e[4], e[5], e[6], e[7], e[8], e[9], e[10], e[11], e[12], e[13], e[14], e[15]);
    }
    if (&native_sony_wifi_mhi && native_sony_wifi_mhi[0]) {
        const volatile uint32_t *m = native_sony_wifi_mhi;
        off = pdx_append(buf, cap, off,
                         "wifi_mhi: st=%d smmu=0x%x iova=0x%x sz=%u seg=%u ph=0x%x ee=0x%x mst=0x%x bst=0x%x berr=0x%x mhis=0x%x bhies=0x%x ms=%u\n",
                         (int)m[0], m[1], m[2], m[3], m[4], m[5], m[6], m[7], m[8], m[9], m[13], m[15], m[14]);
    }
    if (&native_sony_wifi_diag && (native_sony_wifi_diag[0] || native_sony_wifi_diag[1])) {
        const volatile uint32_t *g = native_sony_wifi_diag;
        off = pdx_append(buf, cap, off,
                         "wifi_diag: bhi=0x%x bhie=0x%x tx=%x/%x/%x/%x/%x/%x er0=%x/%x er1=%x/%x erdb=0x%x ack=%u smmu_f=%x/%x/%x/%x/%x/%x\n",
                         g[0], g[1], g[2], g[3], g[4], g[5], g[6], g[7], g[8], g[9], g[10], g[11], g[12], g[13], g[14], g[15], g[16], g[17], g[18], g[19]);
    }
    if (&native_sony_wifi_nw && native_sony_wifi_nw[0]) {
        const volatile uint32_t *n = native_sony_wifi_nw;
        off = pdx_append(buf, cap, off,
                         "wifi_nw: st=0x%x stage=%u scans=%u bss=%u/%u beacons=%u frames=%u err=%d ch=%u state=%u mac=%02x:%02x:%02x:%02x:%02x:%02x dma_pk=%uKiB/%u\n",
                         n[0], n[1], n[2], n[3], n[4], n[5], n[6], (int)n[7], n[8], n[10] >> 16,
                         n[9] & 0xffu, (n[9] >> 8) & 0xffu, (n[9] >> 16) & 0xffu, (n[9] >> 24) & 0xffu,
                         n[10] & 0xffu, (n[10] >> 8) & 0xffu, n[11] & 0xffffffu, n[11] >> 24);
        if (&native_sony_wifi_ssids && native_sony_wifi_ssids[0]) {
            off = pdx_append(buf, cap, off, "wifi_scan: %s\n", native_sony_wifi_ssids);
        }
        if (&native_sony_wifi_net && (native_sony_wifi_net[0] || native_sony_wifi_net[1])) {
            const volatile uint32_t *en = native_sony_wifi_net;
            off = pdx_append(buf, cap, off, "wifi_en0: ctl=0x%x net=%d conn=%u last=%u/%u\n", en[0], (int)en[1], en[2], en[3] & 0xffffu, en[3] >> 16);
        }
        if (&native_sony_wifi_link && &native_sony_wifi_link_ssid && &native_sony_wifi_link_text) {
            const volatile uint32_t *lk = native_sony_wifi_link;
            off = pdx_append(buf, cap, off, "wifi_link: state=%u result=%d ssid=%s freq=%u sig=%d rate=%u.%u ev=%u lst#%u %s\n",
                             lk[0], (int)lk[1], native_sony_wifi_link_ssid, lk[2], (int)lk[3], lk[4] / 10u, lk[4] % 10u,
                             (&native_sony_wifi_ev_n) ? native_sony_wifi_ev_n : 0u, lk[5], native_sony_wifi_link_text);
        }
    }
    for (unsigned i = 0; i < ctx.count; ++i) {
        const struct pdx_proc_snap *s = &ctx.snaps[i];
        if (s->unavailable) {
            off = pdx_append(buf, cap, off, "%s pid=%d unavailable/busy\n", s->name, s->pid);
            continue;
        }
        off = pdx_append(buf, cap, off,
                         "%s pid=%d n=%u sampled=%u busy=%u slide=0x%x aii=0x%llx base=0x%llx\n",
                         s->name, s->pid, s->total_threads, s->sampled_threads, s->busy_threads,
                         s->slide, (unsigned long long)s->all_image_info_addr,
                         (unsigned long long)s->exec_base);
#if PDX_DEV_DIAG
        for (unsigned j = 0; j < s->sampled_threads; ++j) {
            const struct pdx_thr_snap *ts = &s->thr[j];
            off = pdx_append(buf, cap, off,
                             "  %s[%u] st=0x%x pri=%d W=0x%llx C=0x%llx PC=0x%llx LR=0x%llx FP=0x%llx SP=0x%llx\n",
                             s->name, j, ts->state, ts->pri,
                             (unsigned long long)ts->wait_event,
                             (unsigned long long)ts->continuation,
                             (unsigned long long)ts->user_pc,
                             (unsigned long long)ts->user_lr,
                             (unsigned long long)ts->user_fp,
                             (unsigned long long)ts->user_sp);
        }
        if (s->bt_count > 0) {
            off = pdx_append(buf, cap, off, "  %s[0] BT:", s->name);
            for (unsigned f = 0; f < s->bt_count; ++f) {
                off = pdx_append(buf, cap, off, " [%u]=0x%llx", f, (unsigned long long)s->bt[f]);
            }
            off = pdx_append(buf, cap, off, "\n");
        }
#endif
    }
    return off;
}

void pdx_usb_dump_daemon_threads(unsigned pass) {
    static char dump_buf[2048];
    size_t len = pdx_format_status(dump_buf, sizeof(dump_buf), pass);
    if (len > 0) {
        char *p = dump_buf;
        while (*p) {
            char *nl = strchr(p, '\n');
            if (nl) *nl = '\0';
            printf("[pdx-usb] %s\n", p);
            if (!nl) break;
            p = nl + 1;
        }
    }
}

static void pdx_sock_send_all(pdx_socket_t so, const char *data, size_t len) {
    size_t sent_total = 0;
    while (sent_total < len) {
        struct pdx_iovec iov;
        iov.iov_base = (void *)(uintptr_t)(data + sent_total);
        iov.iov_len = len - sent_total;
        struct pdx_msghdr msg;
        memset(&msg, 0, sizeof(msg));
        msg.msg_iov = &iov;
        msg.msg_iovlen = 1;
        size_t sent = 0;
        pdx_errno_t err = sock_send(so, &msg, 0, &sent);
        if (err != 0 || sent == 0) break;
        sent_total += sent;
    }
}

static bool pdx_parse_gesture_values(const char *cursor, unsigned values[6]) {
    for (unsigned i = 0; i < 6; ++i) {
        while (*cursor == ' ') ++cursor;
        if (i == 5 && *cursor == '\0') return true;
        if (*cursor < '0' || *cursor > '9') return false;
        unsigned value = 0;
        do {
            const unsigned digit = (unsigned)(*cursor - '0');
            if (value > (UINT32_MAX - digit) / 10u) return false;
            value = value * 10u + digit; ++cursor;
        } while (*cursor >= '0' && *cursor <= '9');
        values[i] = value;
        if (i < 4 && *cursor != ' ') return false;
        if (i == 4 && *cursor != ' ' && *cursor != '\0') return false;
    }
    while (*cursor == ' ') ++cursor;
    return *cursor == '\0';
}

static void pdx_cam_step_send(void *peer, const char *line, unsigned n) {   /* NM-CAM c22 */
    pdx_sock_send_all((pdx_socket_t)peer, line, n);
}

static void pdx_handle_ctl_client(pdx_socket_t cli) {
    struct pdx_timeval tv;
    memset(&tv, 0, sizeof(tv));
    tv.tv_sec = 3;
    tv.tv_usec = 0;
    (void)sock_setsockopt(cli, PDX_SOL_SOCKET, PDX_SO_RCVTIMEO, &tv, (int)sizeof(tv));
    (void)sock_setsockopt(cli, PDX_SOL_SOCKET, PDX_SO_SNDTIMEO, &tv, (int)sizeof(tv));

    char cmd[256];   /* NM-R56: 128 -> 256 for FGET <long cache path> <off> */
    memset(cmd, 0, sizeof(cmd));
    struct pdx_iovec iov;
    iov.iov_base = cmd;
    iov.iov_len = sizeof(cmd) - 1;
    struct pdx_msghdr msg;
    memset(&msg, 0, sizeof(msg));
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    size_t recvd = 0;
    (void)sock_receive(cli, &msg, 0, &recvd);
    while (recvd > 0 && (cmd[recvd - 1] == '\n' || cmd[recvd - 1] == '\r' || cmd[recvd - 1] == ' ')) {
        cmd[--recvd] = '\0';
    }
#if !PDX_DEV_DIAG
    // Reject embedded NUL. FP payloads are read separately.
    if (strlen(cmd) != recvd) {
        pdx_sock_send_all(cli, "ERR command\n", 12);
        sock_close(cli); return;
    }
#endif

    /* Immutable GpuPowerProbe boot rows, published after their terminating NUL. */
    if (!strcmp(cmd,"GPU_BOOT")) {
        extern volatile uint32_t native_gpu_power_stage, native_adreno_kernel_alloc_fail[6], native_adreno_table_pages[4];
        extern volatile char native_gpu_row_log[40][52];
        extern unsigned pdx_gpu_done[40], pdx_icache_spans;
        static char boot[3072];
        volatile uint32_t *f = native_adreno_kernel_alloc_fail;
        unsigned n = snprintf(boot,sizeof(boot),"GpuPowerProbe stage=%x alloc=%u/%x/%u/%u/%u failures=%u table_fail=%u icache_spans=%u\n",
            native_gpu_power_stage,f[0],f[1],f[2],f[3],f[4],f[5],native_adreno_table_pages[3],__atomic_load_n(&pdx_icache_spans,__ATOMIC_ACQUIRE));
        for (unsigned i=0;i<40 && n+64<sizeof(boot);i++) {
            if (!__atomic_load_n(&pdx_gpu_done[i],__ATOMIC_ACQUIRE)) continue;
            n += snprintf(boot+n,sizeof(boot)-n,"%02u %.51s\n",i,(const char *)native_gpu_row_log[i]);
        }
        pdx_sock_send_all(cli,boot,n);
        sock_close(cli);
        return;
    }
    /* NM-PERSIST-DPU4-G: "PERSIST [slice]", read only, no content echoed. */
    if (!strncmp(cmd,"PERSIST",7) && (!cmd[7] || (cmd[7]==' ' && cmd[8]>='0' && cmd[8]<='9'))) {
        extern unsigned pdx_persist_report(int,char*,unsigned) __attribute__((weak_import));
        extern unsigned pdx_f3_report(char*,unsigned) __attribute__((weak_import));
        extern unsigned pdx_vm_report(char*,unsigned) __attribute__((weak_import));
        extern unsigned pdx_gpuw_report(char*,unsigned) __attribute__((weak_import));
        static char pr[1536];
        int slice=-1;
        if (cmd[7]) { slice=0; for (const char *p=cmd+8;*p>='0' && *p<='9' && slice<100000;++p) slice=slice*10+(*p-'0'); }
        unsigned k=&pdx_persist_report?pdx_persist_report(slice,pr,sizeof(pr)):0;
        if (slice<0 && &pdx_f3_report) k+=pdx_f3_report(pr+k,sizeof(pr)-k);
        if (slice<0 && &pdx_vm_report) k+=pdx_vm_report(pr+k,sizeof(pr)-k);
        if (slice<0 && &pdx_gpuw_report) k+=pdx_gpuw_report(pr+k,sizeof(pr)-k);
        const char *no="ERR PERSIST off\n";
        pdx_sock_send_all(cli,k?pr:no,k?k:strlen(no));
        sock_close(cli);return;
    }
    if (!strcmp(cmd,"DPU4") || !strncmp(cmd,"DPU4 ",5)) {
        extern unsigned pdx4_control(unsigned,char*,unsigned);
        static char reply[1536];
        unsigned op=!strcmp(cmd,"DPU4")?99:!strcmp(cmd,"DPU4 OFF")||!strcmp(cmd,"DPU4 0")?0:
            !strcmp(cmd,"DPU4 1 0")?1:!strcmp(cmd,"DPU4 4 0")?2:
            !strcmp(cmd,"DPU4 4 1")?3:!strcmp(cmd,"DPU4 4 2")?4:100;
        unsigned size=pdx4_control(op,reply,sizeof(reply));
        const char *err="ERR DPU4 unavailable\n";
        pdx_sock_send_all(cli,size?reply:err,size?size:strlen(err));
        sock_close(cli);return;
    }

    if (!strcmp(cmd,"DPU_CA_LAYERS 1") || !strcmp(cmd,"DPU_CA_LAYERS 0") || !strcmp(cmd,"DPU_CA_LAYERS")) {
        char response[128];
        const size_t n=pdx_ca_layers(response,sizeof(response),cmd[13]?cmd[14]-'0':-1);
        pdx_sock_send_all(cli,response,n);
        sock_close(cli);return;
    }
#if PDX_DEV_DIAG
    if (!strncmp(cmd,"DSPP",4) && (!cmd[4] || cmd[4]==' ')) {
        extern unsigned pdx_dspp_command(const char *,char *,unsigned);
        static char dspp_reply[768];
        const unsigned n=strlen(cmd)==recvd ? pdx_dspp_command(cmd,dspp_reply,sizeof(dspp_reply)) : 0;
        pdx_sock_send_all(cli,n?dspp_reply:"DSPP unavailable\n",n?n:17);
        sock_close(cli); return;
    }
    if (!strcmp(cmd, "D69_TE")) {
        extern unsigned native_sony_display069_te_report(char *, unsigned);
        static char response[8192];
        const unsigned length = native_sony_display069_te_report(response, sizeof(response));
        const char *pending = "D69_TE pending\n";
        pdx_sock_send_all(cli, length ? response : pending, length ? length : strlen(pending));
        sock_close(cli); return;
    }

    if (!strcmp(cmd, "DPU_PP_EDGE")) {
        extern unsigned native_sony_display069_pp_probe(char *, unsigned);
        static char response[512];
        const unsigned length = native_sony_display069_pp_probe(response, sizeof(response));
        pdx_sock_send_all(cli, response, length);
        sock_close(cli); return;
    }

    if (!strcmp(cmd, "DPU_DIRECT") || !strcmp(cmd, "DPU_DIRECT GOP") || !strcmp(cmd, "DPU_DIRECT RESUME")) {
        extern unsigned r127_direct_report(char *, unsigned, unsigned);
        static char response[768];
        unsigned action = 0;
        if (!strcmp(cmd, "DPU_DIRECT GOP")) action = 1;
        if (!strcmp(cmd, "DPU_DIRECT RESUME")) action = 2;
        const unsigned length = r127_direct_report(response, sizeof(response), action);
        pdx_sock_send_all(cli, response, length);
        sock_close(cli);
        return;
    }

    if (!strcmp(cmd, "DPU_MAP")) {
        extern unsigned pdx119_cb5_report(char *,unsigned);
        static char response[768];
        const unsigned length = pdx119_cb5_report(response,sizeof(response));
        pdx_sock_send_all(cli, response, length);
        sock_close(cli); return;
    }

    if (!strcmp(cmd, "DPU_CB5")) {
        extern unsigned pdx_cb5_report(char *,unsigned) __attribute__((weak_import));
        static char response[8192];
        const unsigned length = &pdx_cb5_report ? pdx_cb5_report(response, sizeof(response)) : 0;
        const char *unavailable = "ERR DPU_CB5 unavailable\n";
        pdx_sock_send_all(cli, length ? response : unavailable, length ? length : strlen(unavailable));
        sock_close(cli); return;
    }

    if (!strcmp(cmd, "DPU_TOPOLOGY")) {
        extern unsigned native_sony_display069_scanout_report(char *, unsigned) __attribute__((weak_import));
        static char response[8192];
        if (&native_sony_display069_scanout_report) {
            unsigned length = native_sony_display069_scanout_report(response, sizeof(response));
            pdx_sock_send_all(cli, response, length);
        } else {
            const char *unavailable = "ERR DPU_TOPOLOGY unavailable\n";
            pdx_sock_send_all(cli, unavailable, strlen(unavailable));
        }
        sock_close(cli); return;
    }

    if (!strcmp(cmd, "DPU_CA_PROBE") || !strcmp(cmd, "DPU_SURFACE") || !strcmp(cmd, "DPU_COPY")) {
        extern unsigned pdx_compositor_surface_report(char *,unsigned) __attribute__((weak_import));
        extern unsigned pdx_compositor_copy_report(char *,unsigned) __attribute__((weak_import));
        static char response[1024];
        size_t length = 0;
        if (!strcmp(cmd, "DPU_CA_PROBE")) length = pdx_ca_report(response, sizeof(response));
        else if (!strcmp(cmd, "DPU_SURFACE") && &pdx_compositor_surface_report)
            length = pdx_compositor_surface_report(response, sizeof(response));
        else if (!strcmp(cmd, "DPU_COPY") && &pdx_compositor_copy_report)
            length = pdx_compositor_copy_report(response, sizeof(response));
        const char *unavailable = "ERR DPU diagnostic unavailable\n";
        pdx_sock_send_all(cli, length ? response : unavailable, length ? length : strlen(unavailable));
        sock_close(cli); return;
    }

    if (!strcmp(cmd, "VSYNC")) {
        static char response[256];
        if (!&native_legacy_prepare_report) {
            const char *unavailable = "ERR VSYNC unavailable\n";
            pdx_sock_send_all(cli, unavailable, strlen(unavailable));
        } else {
            const unsigned length = native_legacy_prepare_report(response, sizeof(response) - 2u);
            if (length < sizeof(response) - 1u) response[length] = '\n';
            pdx_sock_send_all(cli, response, length < sizeof(response) - 1u ? length + 1u : sizeof(response) - 1u);
        }
        sock_close(cli); return;
    }

    if (!strcmp(cmd, "SAMPLE_UI")) {
        static char ui_resp[8192];
        const size_t len = pdx_format_ui(ui_resp, sizeof(ui_resp));
        pdx_sock_send_all(cli, ui_resp, len);
        sock_close(cli); return;
    }

#endif

    /* NM-IDLE-G: "IDLE [0|1]": worker passes (screen lit/dark), CPU us, wake requests; GLINK stall counters. */
    if (!strncmp(cmd, "IDLE", 4) && (!cmd[4] || (cmd[4] == ' ' && (cmd[5] == '0' || cmd[5] == '1') && !cmd[6]))) {
        extern volatile uint32_t native_idle_enable, native_modem_stall[4], native_modem_stall_inject, native_cell_storm[2];
        extern volatile uint64_t native_idle_stat[4][4];
        extern void pdx_idle_wake(void);
        static const char *const row[4] = {"wifi", "touch", "gov", "cell"};
        static char r[420];
        uint64_t us = 0;
        if (cmd[4]) { native_idle_enable = cmd[5] == '1'; pdx_idle_wake(); }
        absolutetime_to_nanoseconds(mach_absolute_time(), &us);
        int n = snprintf(r, sizeof(r), "IDLE en=%u now_us=%llu", native_idle_enable, (unsigned long long)(us / 1000));
        for (int i = 0; i < 4 && n < (int)sizeof(r); i++) {
            absolutetime_to_nanoseconds(native_idle_stat[i][2], &us);
            n += snprintf(r + n, sizeof(r) - n, " %s=%llu/%llu/%llu/%llu", row[i], (unsigned long long)native_idle_stat[i][0],
                (unsigned long long)native_idle_stat[i][1], (unsigned long long)(us / 1000), (unsigned long long)native_idle_stat[i][3]);
        }
        if (n < (int)sizeof(r)) snprintf(r + n, sizeof(r) - n, " storm=%u/%u stall=%u/%u/%u/%u inject=%u\n", native_cell_storm[0], native_cell_storm[1], native_modem_stall[0], native_modem_stall[1],
            native_modem_stall[2], native_modem_stall[3], native_modem_stall_inject);
        pdx_sock_send_all(cli, r, strlen(r));
        sock_close(cli); return;
    }

    /* NM-DAILY-G c2: recovery counters. "HEAL touch|dsi|pm|gpu|tx <1-9>" injects that many faults first. */
    if (!strncmp(cmd, "HEAL", 4) && (!cmd[4] || cmd[4] == ' ')) {
        extern volatile uint32_t native_sony_touch_recover[4] __attribute__((weak_import)), native_sony_touch_inject __attribute__((weak_import));
        extern volatile int native_sony_touch_last_error __attribute__((weak_import)), native_sony_touch_error __attribute__((weak_import));
        extern volatile uint32_t native_sony_dsi_recover[4] __attribute__((weak_import)), native_sony_dsi_inject_error __attribute__((weak_import));
        extern volatile uint32_t native_sony_oled_defer[2] __attribute__((weak_import));
        extern volatile uint32_t native_sony_power_recover[5] __attribute__((weak_import)), native_sony_power_inject __attribute__((weak_import));
        extern volatile uint32_t native_r127_rearm[4] __attribute__((weak_import)), native_r127_rearm_inject __attribute__((weak_import));
        extern volatile uint32_t native_modem_heal[8] __attribute__((weak_import)), native_modem_tx_inject __attribute__((weak_import)), native_modem_stall_inject __attribute__((weak_import));
        static char r[420];
        const char *a = cmd[4] ? cmd + 5 : "";
        const char *sp = strchr(a, ' ');
        const uint32_t n = sp && sp[1] >= '1' && sp[1] <= '9' && !sp[2] ? (uint32_t)(sp[1] - '0') : 0u;
        if (n && !strncmp(a, "stall ", 6) && &native_modem_stall_inject) native_modem_stall_inject = n == 9 ? 35 : n;
        if (*a && !n) {
            snprintf(r, sizeof(r), "ERR HEAL [touch|dsi|pm|gpu|tx|stall <1-9>]\n");
            pdx_sock_send_all(cli, r, strlen(r));
            sock_close(cli); return;
        }
        if (n && !strncmp(a, "touch ", 6) && &native_sony_touch_inject) native_sony_touch_inject = n;
        if (n && !strncmp(a, "dsi ", 4) && &native_sony_dsi_inject_error) native_sony_dsi_inject_error = n;
        if (n && !strncmp(a, "pm ", 3) && &native_sony_power_inject) native_sony_power_inject = n;
        if (n && !strncmp(a, "gpu ", 4) && &native_r127_rearm_inject) native_r127_rearm_inject = native_r127_rearm_inject + n;
        if (n && !strncmp(a, "tx ", 3) && &native_modem_tx_inject) native_modem_tx_inject = n;
#define H(p, i) (&p ? p[i] : 0u)
        snprintf(r, sizeof(r), "HEAL touch=%u/%u/%u/%u err=%d last=%d dsi=%u/%u/%u/%u defer=%u/%u pm=%u/%u/%u/%u/%u gpu=%u/%u/%u/%u tx=%u/%u/%u/%u arm=%u/%u/%u/%u\n",
            H(native_sony_touch_recover, 0), H(native_sony_touch_recover, 1), H(native_sony_touch_recover, 2), H(native_sony_touch_recover, 3),
            &native_sony_touch_error ? native_sony_touch_error : 0, &native_sony_touch_last_error ? native_sony_touch_last_error : 0,
            H(native_sony_dsi_recover, 0), H(native_sony_dsi_recover, 1), H(native_sony_dsi_recover, 2), H(native_sony_dsi_recover, 3),
            H(native_sony_oled_defer, 0), H(native_sony_oled_defer, 1),
            H(native_sony_power_recover, 0), H(native_sony_power_recover, 1), H(native_sony_power_recover, 2), H(native_sony_power_recover, 3),
            H(native_sony_power_recover, 4), H(native_r127_rearm, 0), H(native_r127_rearm, 1), H(native_r127_rearm, 2), H(native_r127_rearm, 3),
            H(native_modem_heal, 0), H(native_modem_heal, 1), H(native_modem_heal, 2), H(native_modem_heal, 3),
            H(native_modem_heal, 4), H(native_modem_heal, 5), H(native_modem_heal, 6), H(native_modem_heal, 7));
#undef H
        pdx_sock_send_all(cli, r, strlen(r));
        sock_close(cli); return;
    }

    if (!strcmp(cmd, "GESTURE_STATUS")) {
        extern volatile uint32_t native_touch_lift_stats[4] __attribute__((weak_import));
        static char response[160];
        const unsigned active = &native_hid_input_test_gesture_active ? native_hid_input_test_gesture_active() : 0u;
        const unsigned sequence = &native_touch_seq ? native_touch_seq : 0u;
        const unsigned contacts = &native_touch_count ? native_touch_count : 0u;
        const unsigned reports = &native_touch_hid_reports ? native_touch_hid_reports : 0u;
        const unsigned hid_events = &native_hid_input_events ? native_hid_input_events[6] : 0u;
        const int hid_result = &native_hid_input_results ? native_hid_input_results[6] : -1;
        const int length = snprintf(response, sizeof(response),
            "GESTURE active=%u seq=%u contacts=%u reports=%u hid6=%u/%d lift held=%u rescued=%u remap=%u expired=%u\n",
            active, sequence, contacts, reports, hid_events, hid_result,
            &native_touch_lift_stats ? native_touch_lift_stats[0] : 0u, &native_touch_lift_stats ? native_touch_lift_stats[1] : 0u,
            &native_touch_lift_stats ? native_touch_lift_stats[2] : 0u, &native_touch_lift_stats ? native_touch_lift_stats[3] : 0u);
        if (length > 0) pdx_sock_send_all(cli, response, (size_t)length);
        sock_close(cli); return;
    }
    if (!strncmp(cmd, "GESTURE ", 8)) {
        unsigned values[6] = {0}; int result = -1;
        extern volatile uint32_t native_hid_input_test_hold_ms __attribute__((weak_import));
        if (&native_hid_input_test_gesture && pdx_parse_gesture_values(cmd + 8, values)) {
            if (&native_hid_input_test_hold_ms) native_hid_input_test_hold_ms = values[5];
            result = native_hid_input_test_gesture(values[0], values[1], values[2], values[3], values[4]);
        }
        static char response[96];
        const int length = result == 0 ? snprintf(response, sizeof(response), "OK GESTURE queued\n") :
            snprintf(response, sizeof(response), "ERR GESTURE rc=%d\n", result);
        if (length > 0) pdx_sock_send_all(cli, response, (size_t)length);
        sock_close(cli); return;
    }

    if (recvd == 0 || !strcmp(cmd, "STATUS") || !strcmp(cmd, "PING")) {
        static char resp[4096];
        size_t len = pdx_format_status(resp, sizeof(resp), 0);
        pdx_sock_send_all(cli, resp, len);
        sock_close(cli);
        return;
    }

    if (!strcmp(cmd, "ARMCPU")) {
        static char resp[1024];
        size_t off = 0;
        uint32_t req = (&armcpu_smp_requested) ? armcpu_smp_requested : 0u;
        uint32_t run = (&armcpu_smp_running) ? armcpu_smp_running : 0u;
        uint32_t con = (&armcpu_smp_conduit) ? armcpu_smp_conduit : 0u;
        uint32_t bm  = (&armcpu_boot_mpidr) ? armcpu_boot_mpidr : 0u;
        off = pdx_append(resp, sizeof(resp), off,
                         "ARMCPU req=%u run=%u conduit=%u boot_mpidr=0x%x\n",
                         req, run, con, bm);
        for (unsigned i = 0; i < 8; ++i) {
            uint32_t st = (&armcpu_smp_step[0]) ? armcpu_smp_step[i] : 0u;
            uint32_t fl = (&armcpu_smp_fail[0]) ? armcpu_smp_fail[i] : 0u;
            int32_t  rc = (&armcpu_smp_psci_rc[0]) ? armcpu_smp_psci_rc[i] : -999;
            uint32_t mp = (&armcpu_smp_mpidr[0]) ? armcpu_smp_mpidr[i] : 0u;
            uint32_t sm = (&armcpu_smp_seen_mpidr[0]) ? armcpu_smp_seen_mpidr[i] : 0u;
            off = pdx_append(resp, sizeof(resp), off,
                             "cpu%u step=%u fail=%u psci_rc=%d mpidr=0x%x seen=0x%x\n",
                             i, st, fl, rc, mp, sm);
        }
        pdx_sock_send_all(cli, resp, off);
        sock_close(cli);
        return;
    }

#if PDX_DEV_DIAG
    if (!strcmp(cmd, "GPU_JOBS")) {
        static char gj_resp[16384];
        size_t len = 0;
        int n = 0;
        #define GJ_APPEND(...) do { \
            if (len < sizeof(gj_resp) - 1) { \
                n = snprintf(gj_resp + len, sizeof(gj_resp) - len, __VA_ARGS__); \
                if (n > 0) len += ((size_t)n < sizeof(gj_resp) - len) ? (size_t)n : (sizeof(gj_resp) - 1 - len); \
            } \
        } while (0)
        const uint32_t rc = r127_recent_count;
        GJ_APPEND("GPU_JOBS recent=%u hw_sum_us=%llu wall_sum_us=%llu\n",
                  rc, (unsigned long long)r127_job_sum_us, (unsigned long long)r127_job_wall_sum_us);
        const uint32_t cnt = rc < 16u ? rc : 16u;
        for (uint32_t i = 0; i < cnt; ++i) {
            const uint32_t idx = (rc - cnt + i) & 15u;
            const uint64_t *r = r127_recent_jobs[idx];
            const uint32_t fence = (uint32_t)(r[0] & 0xffffffffull);
            const uint32_t ibs = (uint32_t)((r[0] >> 32) & 0xffull);
            const uint32_t src = (uint32_t)((r[0] >> 52) & 0xfull);
            const uint32_t pid = (uint32_t)(r[3] & 0xffffffffull);
            const uint32_t lvl = (uint32_t)((r[3] >> 40) & 0xffffull);
            GJ_APPEND("R[%u] f=%u src=%u hw=%lluus wall=%lluus ibs=%u bytes=%llu pid=%u L=%u t=%llu\n",
                      i, fence, src, (unsigned long long)r[1], (unsigned long long)r[6],
                      ibs, (unsigned long long)r[2], pid, lvl, (unsigned long long)r[5]);
        }
        const unsigned profile = __atomic_load_n(&pdx_ib_profile_state, __ATOMIC_ACQUIRE);
        if (profile >= 2) {
            GJ_APPEND("IB_PROFILE complete=%u pid=%u bytes=%u indirect_exec_dw=%u\n",
                      profile == 2, pdx_ib_profile_pid, pdx_ib_profile_bytes, pdx_ib_indirect_exec_words);
            for (unsigned op = 0; op < 129; ++op)
                if (pdx_ib_hist[op][0])
                    GJ_APPEND("op=%u packets=%u dw=%u\n", op, pdx_ib_hist[op][0], pdx_ib_hist[op][1]);
            for (unsigned mode = 0; mode < 16; ++mode)
                if (pdx_ib_markers[mode]) GJ_APPEND("marker=%u count=%u\n", mode, pdx_ib_markers[mode]);
            for (unsigned p = 0; p < pdx_ib_pass_count && p < 32u; ++p) {
                const uint32_t *pr = pdx_ib_passes[p];
                GJ_APPEND("P[%u] k=%u tiles=%u %ux%u mrt=0x%x dr=%u ib2=%u/%udw wfi=%u ls6=%u\n",
                          p, pr[0], pr[1], pr[2], pr[3], pr[4], pr[5], pr[6], pr[7], pr[8], pr[9]);
            }
            if (pdx_ts_patched >= 2u && pdx_ring0_fence_cpu) {
                __sync_synchronize();
                static uint64_t ts[128];
                for (unsigned s = 0; s < 128u; ++s) {
                    const uint64_t lo = pdx_ring0_fence_cpu[512u + s * 2u];
                    const uint64_t hi = pdx_ring0_fence_cpu[512u + s * 2u + 1u];
                    ts[s] = lo | (hi << 32);
                }
                const uint64_t frame_tk = (ts[1] > ts[0]) ? (ts[1] - ts[0]) : 0ull;
                const unsigned n_ts_pass = (pdx_ts_slots > 2u) ? ((pdx_ts_slots - 2u) / 2u) : 0u;
                uint64_t sum_tk = 0, gmem_tk = 0, sys_tk = 0, cs_tk = 0;
                for (unsigned p = 0; p < n_ts_pass && p < 60u; ++p) {
                    const uint64_t a = ts[2u + 2u * p], b = ts[3u + 2u * p];
                    const uint64_t dt = (b > a) ? (b - a) : 0ull;
                    const uint32_t meta = pdx_ts_meta[2u + 2u * p];
                    const uint32_t kind = meta >> 24;
                    sum_tk += dt;
                    if (kind == 4u) gmem_tk += dt;
                    else if (kind == 1u) sys_tk += dt;
                    else if (kind == 12u) cs_tk += dt;
                }
                const uint64_t f_us10 = (frame_tk * 100ull) / 192ull;
                const uint64_t s_us10 = (sum_tk * 100ull) / 192ull;
                const uint64_t g_us10 = (frame_tk > sum_tk) ? (((frame_tk - sum_tk) * 100ull) / 192ull) : 0ull;
                const uint64_t gm_us10 = (gmem_tk * 100ull) / 192ull;
                const uint64_t sy_us10 = (sys_tk * 100ull) / 192ull;
                const uint64_t cs_us10 = (cs_tk * 100ull) / 192ull;
                const uint64_t ratio10 = frame_tk ? ((sum_tk * 1000ull) / frame_tk) : 0ull;
                GJ_APPEND("PASS_TS patched=%u passes=%u frame=%llu.%lluus sum=%llu.%lluus ratio=%llu.%llu%% gap=%llu.%lluus gmem=%llu.%lluus sys=%llu.%lluus cs=%llu.%lluus\n",
                          pdx_ts_patched, n_ts_pass,
                          (unsigned long long)(f_us10 / 10), (unsigned long long)(f_us10 % 10),
                          (unsigned long long)(s_us10 / 10), (unsigned long long)(s_us10 % 10),
                          (unsigned long long)(ratio10 / 10), (unsigned long long)(ratio10 % 10),
                          (unsigned long long)(g_us10 / 10), (unsigned long long)(g_us10 % 10),
                          (unsigned long long)(gm_us10 / 10), (unsigned long long)(gm_us10 % 10),
                          (unsigned long long)(sy_us10 / 10), (unsigned long long)(sy_us10 % 10),
                          (unsigned long long)(cs_us10 / 10), (unsigned long long)(cs_us10 % 10));
                for (unsigned p = 0; p < n_ts_pass && p < 60u; ++p) {
                    const uint64_t a = ts[2u + 2u * p], b = ts[3u + 2u * p];
                    const uint64_t dt = (b > a) ? (b - a) : 0ull;
                    const uint64_t us10 = (dt * 100ull) / 192ull;
                    const uint64_t pct10 = frame_tk ? ((dt * 1000ull) / frame_tk) : 0ull;
                    const uint32_t meta = pdx_ts_meta[2u + 2u * p];
                    GJ_APPEND("TS[%u] k=%u t=%u w=%u hw=%llu.%lluus (%llu.%llu%%)\n",
                              p, meta >> 24, (meta >> 16) & 0xFFu, meta & 0xFFFFu,
                              (unsigned long long)(us10 / 10), (unsigned long long)(us10 % 10),
                              (unsigned long long)(pct10 / 10), (unsigned long long)(pct10 % 10));
                }
            }
        }
        #undef GJ_APPEND
        pdx_sock_send_all(cli, gj_resp, len);
        sock_close(cli);
        return;
    }
#endif

    if (!strcmp(cmd, "PERF")) {
        /* nm-r9d: 4096 truncated the section (it measured 3,913 bytes before this run's three
         * ledgers), so the buffer doubles; nothing else about the framing changes. */
        static char perf_resp[8192];
        size_t len = 0;
        int n = 0;
        #define PERF_APPEND(...) do { \
            if (len < sizeof(perf_resp) - 1) { \
                n = snprintf(perf_resp + len, sizeof(perf_resp) - len, __VA_ARGS__); \
                if (n > 0) { \
                    size_t avail = sizeof(perf_resp) - 1 - len; \
                    len += ((size_t)n < avail) ? (size_t)n : avail; \
                } \
            } \
        } while (0)

        if (&native_adreno_submit_us) {
            const volatile uint64_t *u = native_adreno_submit_us;
            uint64_t cnt = u[0], tot = u[6], maint = u[3];
            uint64_t avg = cnt ? (tot / cnt) : 0;
            uint64_t maint_pct10 = tot ? ((maint * 1000ULL) / tot) : 0;
            PERF_APPEND("submit_us: n=%llu validate=%llu audit=%llu maint=%llu (%llu.%llu%%) log=%llu ring=%llu total=%llu avg=%llu\n",
                (unsigned long long)cnt, (unsigned long long)u[1], (unsigned long long)u[2],
                (unsigned long long)maint, (unsigned long long)(maint_pct10 / 10), (unsigned long long)(maint_pct10 % 10),
                (unsigned long long)u[4], (unsigned long long)u[5], (unsigned long long)tot, (unsigned long long)avg);
        }
        {
            const volatile uint64_t *w = native_adreno_fence_wake;
            PERF_APPEND("fence_wake: irqs=%llu ts=%llu pass=%llu woken=%llu periodic=%llu slept=%llu deadline=%llu switches=%llu\n",
                (unsigned long long)w[0], (unsigned long long)w[1], (unsigned long long)w[2],
                (unsigned long long)w[3], (unsigned long long)w[6], (unsigned long long)w[4],
                (unsigned long long)w[5], (unsigned long long)w[7]);
        }
        if (&native_adreno_job_time) {
            const volatile uint32_t *t = native_adreno_job_time;
            PERF_APPEND("gpu_jobs: timed=%u stamped=%u >8ms=%u >16ms=%u >33ms=%u >100ms=%u longest=%uus slow=%u sum_us=%llu\n",
                t[0], t[1], t[2], t[3], t[4], t[5], t[6], t[7], (unsigned long long)__atomic_load_n(&r127_job_sum_us, __ATOMIC_RELAXED));
        }
        if (&native_adreno_pool_state) {
            const volatile uint32_t *s = native_adreno_pool_state;
            PERF_APPEND("gpu_pool: arg=%u ranges=%u refused=%u total=%uKiB free=%uKiB lowest=%uKiB alive=%u grants=%uKiB served=%u freed=%u retired=%u(%uKiB) outside_pages=%u board=%u/%u/%uKiB stock_res=%uKiB\n",
                s[10], s[0], s[11], s[1], s[2], s[3], s[4], s[5], s[6], s[7], s[8], s[9],
                &ml_outside_memory_pages ? ml_outside_memory_pages : 0u,
                &native_gpu_pool_board ? native_gpu_pool_board[0] : 0u,
                &native_gpu_pool_board ? native_gpu_pool_board[1] : 0u,
                &native_gpu_pool_board ? native_gpu_pool_board[2] : 0u,
                &native_gpu_pool_reserved_kib ? native_gpu_pool_reserved_kib : 0u);
        }
        if (&native_adreno_pool_fallbacks) {
            const volatile uint32_t *f = native_adreno_pool_fallbacks;
            PERF_APPEND("gpu_pool_fb: no_range=%u large=%u exhaust=%u frag=%u limit=%u meta=%u kind=%u scrub=%u views=%u/%u/%u\n",
                f[0], f[1], f[2], f[3], f[4], f[5], f[6], f[7],
                &native_adreno_pool_views ? native_adreno_pool_views[0] : 0u,
                &native_adreno_pool_views ? native_adreno_pool_views[1] : 0u,
                &native_adreno_pool_views ? native_adreno_pool_views[2] : 0u);
        }
        if (&native_adreno_pool_scrubbing) {
            for (unsigned c = 0; c < 16; ++c) {
                uint64_t pa = native_adreno_pool_scrubbing[c][0];
                if (pa) {
                    PERF_APPEND("gpu_pool_scrubbing: cpu=%u pa=0x%llx bytes=%llu\n",
                        c, (unsigned long long)pa, (unsigned long long)native_adreno_pool_scrubbing[c][1]);
                }
            }
        }
        if (&native_adreno_recovery) {
            const volatile uint32_t *r = native_adreno_recovery;
            PERF_APPEND("gpu_recovery: hangs=%u restarts=%u failed=%u fence=%u status=%x replayed=%u guilty=%u kernel=%u board=%u/%u faults=%u\n",
                r[0], r[1], r[2], r[3], r[4], r[5], r[6], r[7],
                &native_gpu_restart ? native_gpu_restart[0] : 0u,
                &native_gpu_restart ? native_gpu_restart[1] : 0u,
                &native_adreno_recovery_fault ? native_adreno_recovery_fault[0] : 0u);
        }
        if (&native_legacy_swapstat) {
            const volatile uint32_t *w = native_legacy_swapstat;
            PERF_APPEND("swap: validated=%u kicks=%u refused=%u/%u/%u/%u fence_waits=%u copy=%u blank=%u flips=%u latches=%u retires=%u slow=%u longest=%uus max_depth=%u\n",
                w[0], w[1], w[2], w[3], w[4], w[5], w[6], w[7], w[8], w[9], w[10], w[11], w[12], w[13], w[15]);
        }
        PERF_APPEND("coherence: io_coherent=%u (%s) skip=%u/%u/%u/%u sync_skip=%u/%u sync_audit=%u/%u/%u/%u/%u/%x wc_audit=%u/%u/%u/%u/%u/%u dcvs=%u/%u/%u\n",
            &native_adreno_io_coherent ? native_adreno_io_coherent : 0u,
            (&native_gpu_coherence_row && native_gpu_coherence_row[0]) ? native_gpu_coherence_row : "none",
            &native_adreno_coherent_skips ? native_adreno_coherent_skips[0] : 0u,
            &native_adreno_coherent_skips ? native_adreno_coherent_skips[1] : 0u,
            &native_adreno_coherent_skips ? native_adreno_coherent_skips[2] : 0u,
            &native_adreno_coherent_skips ? native_adreno_coherent_skips[3] : 0u,
            &native_adreno_sync_skips ? native_adreno_sync_skips[0] : 0u,
            &native_adreno_sync_skips ? native_adreno_sync_skips[1] : 0u,
            &native_adreno_sync_audit ? native_adreno_sync_audit[0] : 0u,
            &native_adreno_sync_audit ? native_adreno_sync_audit[1] : 0u,
            &native_adreno_sync_audit ? native_adreno_sync_audit[2] : 0u,
            &native_adreno_sync_audit ? native_adreno_sync_audit[3] : 0u,
            &native_adreno_sync_audit ? native_adreno_sync_audit[4] : 0u,
            &native_adreno_sync_audit ? native_adreno_sync_audit[5] : 0u,
            &native_adreno_wc_audit ? native_adreno_wc_audit[0] : 0u,
            &native_adreno_wc_audit ? native_adreno_wc_audit[1] : 0u,
            &native_adreno_wc_audit ? native_adreno_wc_audit[2] : 0u,
            &native_adreno_wc_audit ? native_adreno_wc_audit[3] : 0u,
            &native_adreno_wc_audit ? native_adreno_wc_audit[4] : 0u,
            &native_adreno_wc_audit ? native_adreno_wc_audit[5] : 0u,
            &native_gpu_dcvs ? native_gpu_dcvs[0] : 0u,
            &native_gpu_dcvs ? native_gpu_dcvs[1] : 0u,
            &native_gpu_dcvs ? native_gpu_dcvs[2] : 0u);
        if (&native_adreno_maint_kind) {
            PERF_APPEND("maint_kinds:");
            for (unsigned k = 0; k < 7; ++k) {
                PERF_APPEND(" k%u=%llu/%lluKiB/%llu", k,
                    (unsigned long long)native_adreno_maint_kind[k][0],
                    (unsigned long long)native_adreno_maint_kind[k][1],
                    (unsigned long long)native_adreno_maint_kind[k][2]);
            }
            PERF_APPEND("\n");
        }
        if (&native_adreno_maint_walk) {
            const volatile uint64_t *mw = native_adreno_maint_walk;
            PERF_APPEND("maint_walk: subs=%llu vis=%llu held=%llu comp=%llu comp_vis=%llu reclass=%llu reassert=%llu all=%u\n",
                (unsigned long long)mw[0], (unsigned long long)mw[1], (unsigned long long)mw[2],
                (unsigned long long)mw[3], (unsigned long long)mw[4], (unsigned long long)mw[5],
                (unsigned long long)mw[6], &native_adreno_maint_all ? native_adreno_maint_all : 0u);
        }
        if (&native_buttons_stats) {
            PERF_APPEND("buttons: stage=%d irqs=%d reports=%d mask=0x%x pon=%d gpio=%d other=%d pdc=0x%x err=%d spurious=%d pwr=%u vol+=%u vol-=%u bounce=%u pon_rt=0x%x pon_irq=0x%x\n",
                native_buttons_stats[0], native_buttons_stats[1], native_buttons_stats[2],
                (unsigned)native_buttons_stats[3], native_buttons_stats[4], native_buttons_stats[5],
                native_buttons_stats[6], (unsigned)native_buttons_stats[7],
                native_buttons_stats[8], native_buttons_stats[9],
                &native_buttons_keys ? native_buttons_keys[0] : 0u,
                &native_buttons_keys ? native_buttons_keys[1] : 0u,
                &native_buttons_keys ? native_buttons_keys[2] : 0u,
                &native_buttons_keys ? native_buttons_keys[3] : 0u,
                &native_buttons_keys ? native_buttons_keys[4] : 0u,
                &native_buttons_keys ? native_buttons_keys[5] : 0u);
        }
        if (&native_sony_oled_stats) {
            PERF_APPEND("backlight: stage=%d reqs=%d level=%d dbv=%d/%d fail=%d err=%d to=%d done=%d pois=%d v0=%x v1=%x r0=%x/%x/%x/%x/%x r1=%x/%x/%x/%x/%x u=%d/%d,%d/%d\n",
                native_sony_oled_stats[0], native_sony_oled_stats[1], native_sony_oled_stats[2],
                native_sony_oled_stats[3], native_sony_oled_stats[4], native_sony_oled_stats[5],
                native_sony_oled_stats[8], native_sony_oled_stats[9], native_sony_oled_stats[10],
                native_sony_oled_stats[11], (unsigned)native_sony_oled_stats[16],
                (unsigned)native_sony_oled_stats[17],
                &native_sony_oled_regs ? native_sony_oled_regs[0] : 0u,
                &native_sony_oled_regs ? native_sony_oled_regs[1] : 0u,
                &native_sony_oled_regs ? native_sony_oled_regs[2] : 0u,
                &native_sony_oled_regs ? native_sony_oled_regs[3] : 0u,
                &native_sony_oled_regs ? native_sony_oled_regs[4] : 0u,
                &native_sony_oled_regs ? native_sony_oled_regs[5] : 0u,
                &native_sony_oled_regs ? native_sony_oled_regs[6] : 0u,
                &native_sony_oled_regs ? native_sony_oled_regs[7] : 0u,
                &native_sony_oled_regs ? native_sony_oled_regs[8] : 0u,
                &native_sony_oled_regs ? native_sony_oled_regs[9] : 0u,
                &native_bl_lib_stage ? native_bl_lib_stage : -1,
                &native_bl_lib_status ? native_bl_lib_status : -1,
                &native_bb_union_stage ? native_bb_union_stage : -1,
                &native_bb_union_status ? native_bb_union_status : -1);
        }
        if (&native_r29_vsync) PERF_APPEND("r29_vsync: head=%llu headless_sent=%llu\n",
            (unsigned long long)native_r29_vsync[0], (unsigned long long)native_r29_vsync[1]);
        if (&native_r29_notify) PERF_APPEND("r29_notify: t0=%llu t1=%llu t2=%llu t3=%llu t4=%llu t5=%llu t6=%llu t7+=%llu\n",
            (unsigned long long)native_r29_notify[0], (unsigned long long)native_r29_notify[1], (unsigned long long)native_r29_notify[2],
            (unsigned long long)native_r29_notify[3], (unsigned long long)native_r29_notify[4], (unsigned long long)native_r29_notify[5],
            (unsigned long long)native_r29_notify[6], (unsigned long long)native_r29_notify[7]);
        if (&native_r29_iomfb_sel) {
            PERF_APPEND("iomfb_sel:");
            for (unsigned i = 0; i < 64; i++) if (native_r29_iomfb_sel[i][0])
                PERF_APPEND(" s%u=%u/%u/%x/%u", i, native_r29_iomfb_sel[i][0], native_r29_iomfb_sel[i][1],
                    native_r29_iomfb_sel[i][2], native_r29_iomfb_sel[i][3]);
            PERF_APPEND("\niomfb_port:");
            for (unsigned i = 0; i < 8; i++) if (native_r29_iomfb_port[i][0])
                PERF_APPEND(" t%u=%u/%u/%x", i, native_r29_iomfb_port[i][0], native_r29_iomfb_port[i][1], native_r29_iomfb_port[i][2]);
            PERF_APPEND("\n");
        }
        PERF_APPEND("disp_pm: sleep=%u sleeping=%u wake=%u\n",
            &native_legacy_sleep_requests ? native_legacy_sleep_requests : 0u,
            &native_legacy_display_sleeping ? native_legacy_display_sleeping : 0u,
            &native_hid_wake_requests ? native_hid_wake_requests : 0u);
        if (&native_sony_display069_stats) {
            const volatile int32_t *d = native_sony_display069_stats;
            PERF_APPEND("panel_dsi: stage=%d error=%d provider_error=%d requested=%d transmitted=%d observed_hz=%d state=%d packets=%d failures=%d poisoned=%d mdp_over=%d te=%u/%u\n",
                d[0], d[1], d[10], d[2], d[3], d[5], d[6], d[7], d[8], d[9], d[11],
                (unsigned)d[12], (unsigned)d[13]);
        }
        PERF_APPEND("data_persist: mode=%u state=%u hdr=%u wr=%llu sync=%llu err=%llu pres=%llu\n",
            &native_ufs_store_mode ? native_ufs_store_mode() : 0u,
            &native_data_persist_state ? native_data_persist_state : 0u,
            &native_data_persist_header ? native_data_persist_header : 9u,
            &native_data_persist_writes ? (unsigned long long)native_data_persist_writes : 0ULL,
            &native_data_persist_syncs ? (unsigned long long)native_data_persist_syncs : 0ULL,
            &native_data_persist_errors ? (unsigned long long)native_data_persist_errors : 0ULL,
            &native_data_persist_present ? (unsigned long long)native_data_persist_present : 0ULL);
        PERF_APPEND("ux_fixes: metal_sb=%u poster_jetsam=%u dp=g%u/z%u/r%u s%u/e%u(%d)/u%u f%u/%u\n",
            &native_metal_sandbox_grants ? native_metal_sandbox_grants : 0u,
            &native_poster_jetsam_raised ? native_poster_jetsam_raised : 0u,
                     &native_dp_get_unsup ? native_dp_get_unsup : 0u, &native_dp_get_zero ? native_dp_get_zero : 0u,
                     &native_dp_get_real ? native_dp_get_real : 0u, &native_dp_set ? native_dp_set : 0u,
                     &native_dp_set_err ? native_dp_set_err : 0u, &native_dp_set_last_err ? native_dp_set_last_err : 0,
                     &native_dp_set_unsup ? native_dp_set_unsup : 0u, &native_dp_fget_fake ? native_dp_fget_fake : 0u,
                     &native_dp_fset_err ? native_dp_fset_err : 0u);
        if (&native_cpufreq_stage) {
            if (&sheng_cpufreq_poll) sheng_cpufreq_poll();
            PERF_APPEND("cpufreq: stage=%u boosts=%u frame=%u/%u gov=d0:%uMHz/%u%%,d1:%uMHz/%u%%,d2:%uMHz/%u%% row=%s\n",
                native_cpufreq_stage,
                &native_cpufreq_boosts ? native_cpufreq_boosts : 0u,
                &native_cpufreq_frame ? native_cpufreq_frame[0] : 0u,
                &native_cpufreq_frame ? native_cpufreq_frame[1] : 0u,
                &native_cpufreq_gov ? native_cpufreq_gov[1] : 0u,
                &native_cpufreq_gov ? native_cpufreq_gov[2] : 0u,
                &native_cpufreq_gov ? native_cpufreq_gov[4] : 0u,
                &native_cpufreq_gov ? native_cpufreq_gov[5] : 0u,
                &native_cpufreq_gov ? native_cpufreq_gov[7] : 0u,
                &native_cpufreq_gov ? native_cpufreq_gov[8] : 0u,
                (&native_cpufreq_row && native_cpufreq_row[0]) ? native_cpufreq_row : "none");
        }
        if (&native_sony_wifi_stats) {
            const volatile uint32_t *w = native_sony_wifi_stats;
            PERF_APPEND("wifi: st=%d v8=0x%x v0=0x%x gdsc=0x%x/0x%x halt=0x%x gpio=0x%08x ltssm=0x%x dbi=0x%x lnk=0x%x cmddb=0x%x ep=0x%x ms=%u err=%u rails=%x/%x/%x/%x/%x/%x\n",
                (int)w[0], w[1], w[2], w[3], w[4], w[5], w[6], w[7], w[8], w[9], w[17],
                w[18], w[19] & 0xffffu, w[19] >> 16,
                w[11], w[12], w[13], w[14], w[15], w[16]);
        }
        if (&native_sony_wifi_ep && native_sony_wifi_ep[0]) {
            const volatile uint32_t *e = native_sony_wifi_ep;
            PERF_APPEND("wifi_ep: st=%u mask=0x%x bar0=0x%x cmd=0x%x win=0x%x mhi=%x/%x/%x bhi=%x/%x ctrl=%x/%x ver=0x%x ee=0x%x bst=0x%x berr=0x%x\n",
                e[0], e[1], e[2], e[3], e[4], e[5], e[6], e[7], e[8], e[9], e[10], e[11], e[12], e[13], e[14], e[15]);
        }
        if (&native_sony_wifi_mhi && native_sony_wifi_mhi[0]) {
            const volatile uint32_t *m = native_sony_wifi_mhi;
            PERF_APPEND("wifi_mhi: st=%d smmu=0x%x iova=0x%x sz=%u seg=%u ph=0x%x ee=0x%x mst=0x%x bst=0x%x berr=0x%x mhis=0x%x bhies=0x%x ms=%u\n",
                (int)m[0], m[1], m[2], m[3], m[4], m[5], m[6], m[7], m[8], m[9], m[13], m[15], m[14]);
        }
        if (&native_sony_wifi_diag && (native_sony_wifi_diag[0] || native_sony_wifi_diag[1])) {
            const volatile uint32_t *g = native_sony_wifi_diag;
            PERF_APPEND("wifi_diag: bhi=0x%x bhie=0x%x tx=%x/%x/%x/%x/%x/%x er0=%x/%x er1=%x/%x erdb=0x%x ack=%u smmu_f=%x/%x/%x/%x/%x/%x\n",
                g[0], g[1], g[2], g[3], g[4], g[5], g[6], g[7], g[8], g[9], g[10], g[11], g[12], g[13], g[14], g[15], g[16], g[17], g[18], g[19]);
        }
        if (&native_sony_wifi_nw && native_sony_wifi_nw[0]) {
            const volatile uint32_t *nw = native_sony_wifi_nw;
            PERF_APPEND("wifi_nw: st=0x%x stage=%u scans=%u bss=%u/%u beacons=%u frames=%u err=%d ch=%u state=%u mac=%02x:%02x:%02x:%02x:%02x:%02x dma_pk=%uKiB/%u\n",
                nw[0], nw[1], nw[2], nw[3], nw[4], nw[5], nw[6], (int)nw[7], nw[8], nw[10] >> 16,
                nw[9] & 0xffu, (nw[9] >> 8) & 0xffu, (nw[9] >> 16) & 0xffu, (nw[9] >> 24) & 0xffu,
                nw[10] & 0xffu, (nw[10] >> 8) & 0xffu, nw[11] & 0xffffffu, nw[11] >> 24);
            if (&native_sony_wifi_ssids && native_sony_wifi_ssids[0]) {
                PERF_APPEND("wifi_scan: %s\n", native_sony_wifi_ssids);
            }
            if (&native_sony_wifi_net && (native_sony_wifi_net[0] || native_sony_wifi_net[1])) {
                const volatile uint32_t *en = native_sony_wifi_net;
                PERF_APPEND("wifi_en0: ctl=0x%x net=%d conn=%u last=%u/%u\n", en[0], (int)en[1], en[2], en[3] & 0xffffu, en[3] >> 16);
            }
            if (&native_sony_wifi_log_n && native_sony_wifi_log_n) {
                uint32_t total = native_sony_wifi_log_n;
                uint32_t start = total > 12 ? total - 12 : 0;
                for (uint32_t i = start; i < total; ++i) {
                    PERF_APPEND("wifi_log: %s\n", native_sony_wifi_log[i & 15u]);
                }
            }
        }
        if (&boot_kcpu_rows) {
            static char rows[6][120];
            unsigned nrows = boot_kcpu_rows(rows, 6);
            if (nrows == 0) {
                PERF_APPEND("kernel_cpu: none\n");
            } else {
                for (unsigned i = 0; i < nrows && i < 6; ++i) {
                    PERF_APPEND("kernel_cpu: %s\n", rows[i]);
                }
            }
        }
        {
            uint32_t t0[8][3], t1[8][3];
            memset(t0, 0, sizeof(t0)); memset(t1, 0, sizeof(t1));
            for (int c = 0; c < 8; ++c) {
                if (!processor_array[c]) continue;
                host_t h = HOST_NULL;
                processor_cpu_load_info_data_t li;
                mach_msg_type_number_t cnt = PROCESSOR_CPU_LOAD_INFO_COUNT;
                if (processor_info(processor_array[c], PROCESSOR_CPU_LOAD_INFO, &h, (processor_info_t)&li, &cnt) == KERN_SUCCESS) {
                    t0[c][0] = li.cpu_ticks[CPU_STATE_USER];
                    t0[c][1] = li.cpu_ticks[CPU_STATE_SYSTEM];
                    t0[c][2] = li.cpu_ticks[CPU_STATE_IDLE];
                }
            }
            IOSleep(250);
            PERF_APPEND("cpu_util:");
            for (int c = 0; c < 8; ++c) {
                if (!processor_array[c]) continue;
                host_t h = HOST_NULL;
                processor_cpu_load_info_data_t li;
                mach_msg_type_number_t cnt = PROCESSOR_CPU_LOAD_INFO_COUNT;
                if (processor_info(processor_array[c], PROCESSOR_CPU_LOAD_INFO, &h, (processor_info_t)&li, &cnt) == KERN_SUCCESS) {
                    uint32_t du = li.cpu_ticks[CPU_STATE_USER] - t0[c][0];
                    uint32_t dk = li.cpu_ticks[CPU_STATE_SYSTEM] - t0[c][1];
                    uint32_t di = li.cpu_ticks[CPU_STATE_IDLE] - t0[c][2];
                    uint32_t dt = du + dk + di;
                    uint32_t pu = dt ? (du * 100u / dt) : 0u;
                    uint32_t pk = dt ? (dk * 100u / dt) : 0u;
                    uint32_t pi = dt ? (di * 100u / dt) : 100u;
                    PERF_APPEND(" c%d=%u/%u/%u%%", c, pu, pk, pi);
                }
            }
            PERF_APPEND(" (u/k/i)\n");
        }
        /* nm-r9d Candidate 1: three read-only ledgers appended to the end of PERF. Nothing above
         * changed meaning, so every existing parser keeps working. */
        if (&native_legacy_pace) {
            volatile uint64_t (*f)[3] = native_legacy_pace;
            unsigned long long pn = (unsigned long long)f[0][0], ps = (unsigned long long)f[0][1];
            unsigned long long gn = (unsigned long long)f[1][0], gs = (unsigned long long)f[1][1];
            unsigned long long rn = (unsigned long long)f[2][0], rs = (unsigned long long)f[2][1];
            unsigned long long fn = (unsigned long long)f[3][0], fs = (unsigned long long)f[3][1];
            unsigned long long sn = (unsigned long long)f[5][0], ss = (unsigned long long)f[5][1];
            PERF_APPEND("frame_pace: n=%llu period_us=%llu/%llu gap_us=%llu/%llu hold_us=%llu/%llu"
                        " gate_us=%llu/%llu flips=%llu flip_us=%llu/%llu retry250=%llu fallback=%llu\n",
                (unsigned long long)f[4][0],
                pn ? ps / pn : 0ull, (unsigned long long)f[0][2],
                gn ? gs / gn : 0ull, (unsigned long long)f[1][2],
                rn ? rs / rn : 0ull, (unsigned long long)f[2][2],
                fn ? fs / fn : 0ull, (unsigned long long)f[3][2],
                fn, sn ? ss / sn : 0ull, (unsigned long long)f[5][2],
                (unsigned long long)f[6][0], (unsigned long long)f[7][0]);
            /* nm-r9d Candidate 2: the same five rows as exact cumulative (count, sum) pairs, so a window
             * is an exact subtraction instead of an average of averages. */
            PERF_APPEND("frame_sums: period=%llu/%llu gap=%llu/%llu hold=%llu/%llu gate=%llu/%llu"
                        " flip=%llu/%llu n=%llu flips=%llu\n",
                pn, ps, gn, gs, rn, rs, fn, fs, sn, ss,
                (unsigned long long)f[4][0], fn);
        }
        if (&native069_pace) {
            volatile uint64_t (*d)[3] = native069_pace;
            unsigned long long gn = (unsigned long long)d[0][0], gs = (unsigned long long)d[0][1];
            unsigned long long ln = (unsigned long long)d[1][0], ls = (unsigned long long)d[1][1];
            unsigned long long dn = (unsigned long long)d[2][0], ds = (unsigned long long)d[2][1];
            unsigned long long vn = (unsigned long long)d[3][0], vs = (unsigned long long)d[3][1];
            unsigned long long cn = (unsigned long long)d[4][0], cs = (unsigned long long)d[4][1];
            unsigned long long on = (unsigned long long)d[5][0], os = (unsigned long long)d[5][1];
            PERF_APPEND("flip_pace: fence_us=%llu/%llu latch_us=%llu/%llu dual_us=%llu/%llu"
                        " geometry_us=%llu/%llu cb5_us=%llu/%llu slot_us=%llu/%llu"
                        " gate_rej=%llu/%llu/%llu latch_rej=%llu\n",
                gn ? gs / gn : 0ull, (unsigned long long)d[0][2],
                ln ? ls / ln : 0ull, (unsigned long long)d[1][2],
                dn ? ds / dn : 0ull, (unsigned long long)d[2][2],
                vn ? vs / vn : 0ull, (unsigned long long)d[3][2],
                cn ? cs / cn : 0ull, (unsigned long long)d[4][2],
                on ? os / on : 0ull, (unsigned long long)d[5][2],
                (unsigned long long)d[6][0], (unsigned long long)d[6][1], (unsigned long long)d[6][2],
                (unsigned long long)d[7][0]);
            PERF_APPEND("flip_sums: fence=%llu/%llu latch=%llu/%llu dual=%llu/%llu geom=%llu/%llu"
                        " cb5=%llu/%llu slot=%llu/%llu\n",
                gn, gs, ln, ls, dn, ds, vn, vs, cn, cs, on, os);
        }
        /* nm-r24: cumulative count/sum/max per segment, so a window is an exact subtraction. */
        if (&native_r24_tl && &native_r24_hist) {
            volatile uint64_t (*t)[3] = native_r24_tl;
            volatile uint64_t *h = native_r24_hist;
            PERF_APPEND("frame_tl: period=%llu/%llu/%llu sub2val=%llu/%llu/%llu val2kick=%llu/%llu/%llu"
                        " kick2latch=%llu/%llu/%llu done2latch=%llu/%llu/%llu latch2done=%llu/%llu/%llu"
                        " turnaround=%llu/%llu/%llu overlap=%llu hist=%llu/%llu/%llu/%llu/%llu/%llu\n",
                (unsigned long long)t[0][0], (unsigned long long)t[0][1], (unsigned long long)t[0][2],
                (unsigned long long)t[1][0], (unsigned long long)t[1][1], (unsigned long long)t[1][2],
                (unsigned long long)t[2][0], (unsigned long long)t[2][1], (unsigned long long)t[2][2],
                (unsigned long long)t[3][0], (unsigned long long)t[3][1], (unsigned long long)t[3][2],
                (unsigned long long)t[4][0], (unsigned long long)t[4][1], (unsigned long long)t[4][2],
                (unsigned long long)t[5][0], (unsigned long long)t[5][1], (unsigned long long)t[5][2],
                (unsigned long long)t[6][0], (unsigned long long)t[6][1], (unsigned long long)t[6][2],
                (unsigned long long)t[7][0],
                (unsigned long long)h[0], (unsigned long long)h[1], (unsigned long long)h[2],
                (unsigned long long)h[3], (unsigned long long)h[4], (unsigned long long)h[5]);
        }
        if (&r24_frame_cpu) {
            volatile uint64_t *c = r24_frame_cpu;
            PERF_APPEND("frame_cpu: n=%llu wall=%llu thr=%llu task=%llu wall_max=%llu task_max=%llu"
                        " thr_switch=%llu busy50=%llu\n",
                (unsigned long long)c[0], (unsigned long long)c[1], (unsigned long long)c[2],
                (unsigned long long)c[3], (unsigned long long)c[4], (unsigned long long)c[5],
                (unsigned long long)c[6], (unsigned long long)c[7]);
        }
        if (&r25_frame) {
            volatile uint64_t *r = r25_frame;
            PERF_APPEND("frame_r25: cl=%llu/%llu/%llu perf_task=%llu/%llu c2call=%llu/%llu/%llu"
                        " call2sub=%llu/%llu/%llu calls=%llu\n",
                (unsigned long long)r[0], (unsigned long long)r[1], (unsigned long long)r[2],
                (unsigned long long)r[11], (unsigned long long)r[3],
                (unsigned long long)r[4], (unsigned long long)r[5], (unsigned long long)r[6],
                (unsigned long long)r[7], (unsigned long long)r[8], (unsigned long long)r[9],
                (unsigned long long)r[10]);
        }
        if (&native_r25_k5) {
            volatile uint64_t *k = native_r25_k5;
            PERF_APPEND("k5_r25: ro=%llu/%lluKiB rw=%llu/%lluKiB big=%llu subs=%llu\n",
                (unsigned long long)k[0], (unsigned long long)k[1], (unsigned long long)k[2],
                (unsigned long long)k[3], (unsigned long long)k[4], (unsigned long long)k[5]);
        }
        if (&native_r26_guard) {
            volatile uint64_t *g = native_r26_guard;
            PERF_APPEND("r26_guard: arms=%llu rel=%llu waits=%llu/%llu/%llu timeouts=%llu nopid=%llu expired=%llu\n",
                (unsigned long long)g[0], (unsigned long long)g[1], (unsigned long long)g[2], (unsigned long long)g[3],
                (unsigned long long)g[4], (unsigned long long)g[5], (unsigned long long)g[6], (unsigned long long)g[7]);
        }
        if (&native_r26_c1) {
            volatile uint64_t *c = native_r26_c1;
            PERF_APPEND("r26_c1: early=%llu confirm=%llu abort=%llu oldpath=%llu\n",
                (unsigned long long)c[0], (unsigned long long)c[1], (unsigned long long)c[2], (unsigned long long)c[3]);
        }
        if (&native_r26_k5skip) {
            PERF_APPEND("r26_k5skip: n=%llu kib=%llu\n",
                (unsigned long long)native_r26_k5skip[0], (unsigned long long)native_r26_k5skip[1]);
        }
        if (&native_adreno_maint_seed) {
            const volatile uint64_t *m = native_adreno_maint_seed;
            PERF_APPEND("maint_seed: skip_ops=%llu skip_kib=%llu miss_tag0=%llu miss_tag_diff=%llu"
                        " miss_range=%llu miss_ineligible=%llu\n",
                (unsigned long long)m[0], (unsigned long long)m[1], (unsigned long long)m[2],
                (unsigned long long)m[3], (unsigned long long)m[4], (unsigned long long)m[5]);
        }
        if (&native_adreno_tag0_split) {
            const volatile uint64_t *t=native_adreno_tag0_split;
            PERF_APPEND("maint_tag0_split: no_hdr=%llu alias=%llu mismatch=%llu user0=%llu user0_bos=%llu user0_avg_kib=%llu\n",
                (unsigned long long)t[0],(unsigned long long)t[1],(unsigned long long)t[2],
                (unsigned long long)t[3],(unsigned long long)t[4],t[4]?(unsigned long long)(t[5]/t[4]):0ull);
        }
        if (&native_gpu_dcvs) {
            const volatile uint32_t *v = native_gpu_dcvs;
            unsigned lv;
            PERF_APPEND("dcvs_detail: busy=%u%% level=%u changes=%u failed=%u resid=",
                v[4], v[1], v[2], v[3]);
            for (lv = 1; lv <= 9; ++lv) PERF_APPEND("%u%s", lv == 9 ? v[15] : v[4 + lv], lv < 9 ? "/" : "");
            PERF_APPEND(" reasons=");
            if (&native_gpu_dcvs_reasons) {
                const volatile uint32_t *z = native_gpu_dcvs_reasons;
                for (lv = 1; lv <= 8; ++lv) PERF_APPEND("%u%s", z[lv], lv < 8 ? "/" : "");
            } else {
                PERF_APPEND("none");
            }
            PERF_APPEND(" touch=%u wake=%u\n", v[13], v[14]);
        }
        #undef PERF_APPEND
        pdx_sock_send_all(cli, perf_resp, len);
        sock_close(cli);
        return;
    }

#if PDX_DEV_DIAG
    if (!strncmp(cmd, "WIFIPHY", 7)) {   /* NM-R48: WIFIPHY [hex]: the PHY mode reported to the wireless daemon (0: derived) */
        static char pr[160]; size_t o = 0;
        if (&native_wifi_phy) {
            const char *a = cmd + 7; while (*a == ' ') ++a;
            if (*a) { uint32_t v = 0; if (a[0] == '0' && (a[1] == 'x' || a[1] == 'X')) a += 2;
                for (; *a; ++a) { const char c = *a; v = v * 16u + (uint32_t)(c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : c >= 'A' && c <= 'F' ? c - 'A' + 10 : 0); }
                native_wifi_phy[0] = v; }
            o = pdx_append(pr, sizeof(pr), o, "WIFIPHY override=0x%x reported=0x%x supported=0x%x queries=%u\n",
                           native_wifi_phy[0], native_wifi_phy[1], native_wifi_phy[2], native_wifi_phy[3]);
        } else o = pdx_append(pr, sizeof(pr), o, "WIFIPHY unsupported\n");
        pdx_sock_send_all(cli, pr, o);
        sock_close(cli);
        return;
    }

    if (!strcmp(cmd, "WIFIBSS")) {   /* NM-R49: every network the module holds: channel, signal, age, told of (+), stale (s) */
        static char wb[96 * 64 + 64]; size_t o = 0;
        if (&native_wifi_bss_text) o = native_wifi_bss_text(wb, sizeof(wb));
        else o = pdx_append(wb, sizeof(wb), o, "WIFIBSS unsupported\n");
        pdx_sock_send_all(cli, wb, o);
        sock_close(cli);
        return;
    }

    if (!strcmp(cmd, "WIFIREQ")) {   /* NM-R49: the Apple80211 request kinds seen: type, S/G, count, length, answer, a set's first 24 bytes */
        static char wq[64 * 112 + 64]; size_t o = 0;
        if (&native_wifi_req && &native_wifi_req_n) {
            const uint32_t n = native_wifi_req_n < 64u ? native_wifi_req_n : 64u;
            o = pdx_append(wq, sizeof(wq), o, "WIFIREQ kinds=%u\n", native_wifi_req_n);
            for (uint32_t i = 0; i < n; ++i) { volatile uint32_t *r = native_wifi_req[i];
                o = pdx_append(wq, sizeof(wq), o, "%u %c n=%u len=%u ret=%d %08x %08x %08x %08x %08x %08x\n", r[0] & 0x7fffffffu, (r[0] & 0x80000000u) ? 'S' : 'G',
                               r[1], r[2], (int)r[3], r[4], r[5], r[6], r[7], r[8], r[9]); }
        } else o = pdx_append(wq, sizeof(wq), o, "WIFIREQ unsupported\n");
        pdx_sock_send_all(cli, wq, o);
        sock_close(cli);
        return;
    }

    if (!strcmp(cmd, "WIFILOG")) {   /* NM-R47: WiFi event ring, oldest first */
        static char wl[64 * 168 + 64];
        size_t o = 0;
        if (&native_sony_wifi_ev_n && &native_sony_wifi_ev) {
            const uint32_t total = native_sony_wifi_ev_n;
            const uint32_t first = total > 64u ? total - 64u : 0u;
            o = pdx_append(wl, sizeof(wl), o, "WIFILOG total=%u\n", total);
            for (uint32_t i = first; i < total; ++i) o = pdx_append(wl, sizeof(wl), o, "%u\t%s\n", i, native_sony_wifi_ev[i & 63u]);
        } else {
            o = pdx_append(wl, sizeof(wl), o, "WIFILOG unsupported\n");
        }
        pdx_sock_send_all(cli, wl, o);
        sock_close(cli);
        return;
    }
#endif

    if (!strncmp(cmd, "LOG", 3) && (cmd[3] == '\0' || cmd[3] == ' ')) {
        /* NM-R50 c18: "LOG [n]" is the n-th 8 KB chunk back from the newest (0 = the newest; the message buffer holds msg_size bytes) */
        static char log_resp[8192];
        size_t out_len = 0;
        unsigned page = 0;
        for (const char *q = cmd + 3; *q; ++q) if (*q >= '0' && *q <= '9') page = page * 10 + (unsigned)(*q - '0');
        struct pdx_msgbuf *mb = msgbufp;
        if (mb && mb->msg_bufc && mb->msg_size > 0 && (uint64_t)page * (sizeof(log_resp) - 1) < (uint64_t)mb->msg_size) {
            int sz = mb->msg_size;
            int wx = mb->msg_bufx;
            if (wx < 0 || wx >= sz) wx = 0;
            size_t want = sizeof(log_resp) - 1;
            if ((size_t)sz < want) want = (size_t)sz;
            int start = wx - (int)(want * (page + 1));
            while (start < 0) start += sz;
            for (size_t i = 0; i < want; ++i) {
                char c = mb->msg_bufc[(start + (int)i) % sz];
                if (c != '\0') log_resp[out_len++] = c;
            }
        }
        if (out_len == 0) {
            const char *empty = "LOG_EMPTY\n";
            pdx_sock_send_all(cli, empty, strlen(empty));
        } else {
            pdx_sock_send_all(cli, log_resp, out_len);
        }
        sock_close(cli);
        return;
    }

    if (!strcmp(cmd, "PWR")) {
        static char resp[96];
        bool ok = (&sheng_buttons_press) ? sheng_buttons_press(2u, 80u) : false;
        int n = snprintf(resp, sizeof(resp), "OK PWR sent=%d\n", ok ? 1 : 0);
        if (n > 0) pdx_sock_send_all(cli, resp, (size_t)n);
        sock_close(cli);
        return;
    }

    /* NM-R70 c1: BTN <mask> [ms] — synthetic press of report-2 bits (2 Power, 4 Volume Up, 8 Volume Down), held ms (default 80). */
#if PDX_DEV_DIAG
    if (!strncmp(cmd, "BTN ", 4)) {
        static char resp[96];
        const char *q = cmd + 4;
        uint32_t mask = 0, ms = 0;
        while (*q == ' ') ++q;
        while (*q >= '0' && *q <= '9') mask = mask * 10u + (uint32_t)(*q++ - '0');
        while (*q == ' ') ++q;
        while (*q >= '0' && *q <= '9') ms = ms * 10u + (uint32_t)(*q++ - '0');
        if (!ms || ms > 3000u) ms = 80u;
        mask &= 0x0eu;
        bool ok = (mask && &sheng_buttons_press) ? sheng_buttons_press(mask, ms) : false;
        int n = snprintf(resp, sizeof(resp), "OK BTN mask=%u ms=%u sent=%d\n", mask, ms, ok ? 1 : 0);
        if (n > 0) pdx_sock_send_all(cli, resp, (size_t)n);
        sock_close(cli);
        return;
    }
#endif

    if (!strcmp(cmd, "FASTBOOT")) {
        printf("[pdx-usb] ctl: FASTBOOT requested via 127.0.0.1:%u — syncing filesystems\n", PDX_CTL_PORT);
        int32_t rv = 0;
        if (kernproc) (void)sync(kernproc, NULL, &rv);
        IOSleep(300);
        int ufs_rc = (&native_ufs_store_sync) ? native_ufs_store_sync() : -1;
        IOSleep(250);
        printf("[pdx-usb] ctl: FASTBOOT pre-reset sync done (ufs_sync=%d)\n", ufs_rc);
        char ok_buf[64];
        int ok_n = snprintf(ok_buf, sizeof(ok_buf), "OK FASTBOOT sync=1 ufs=%d\n", ufs_rc);
        if (ok_n > 0) pdx_sock_send_all(cli, ok_buf, (size_t)ok_n);
        sock_close(cli);
        IOSleep(150);
        if (&boot_reset_bootloader) {
            static char res[128];
            memset(res, 0, sizeof(res));
            int rc = boot_reset_bootloader(res, (unsigned)sizeof(res));
            printf("[pdx-usb] ctl: boot_reset_bootloader rc=%d (%s)\n", rc, res);
        }
        if (PE_halt_restart) {
            (*PE_halt_restart)(PDX_PE_RESTART_CPU);
        }
        return;
    }

#if PDX_DEV_DIAG
    if (!strcmp(cmd, "REBOOT")) {
        printf("[pdx-usb] ctl: REBOOT requested via 127.0.0.1:%u — syncing filesystems\n", PDX_CTL_PORT);
        int32_t rv = 0;
        if (kernproc) (void)sync(kernproc, NULL, &rv);
        IOSleep(300);
        int ufs_rc = (&native_ufs_store_sync) ? native_ufs_store_sync() : -1;
        IOSleep(250);
        char ok_buf[64];
        int ok_n = snprintf(ok_buf, sizeof(ok_buf), "OK REBOOT sync=1 ufs=%d\n", ufs_rc);
        if (ok_n > 0) pdx_sock_send_all(cli, ok_buf, (size_t)ok_n);
        sock_close(cli);
        IOSleep(150);
        if (PE_halt_restart) {
            (*PE_halt_restart)(PDX_PE_RESTART_CPU);
        }
        return;
    }

    /* NM-R37: MEM prints XNU-managed physical ranges and whether ADSP/firmware pages are managed (read only). */
    if (!strncmp(cmd, "MEM", 3)) {
        static char r[1024];
        int n = 0;
#define PDX_W(sym) (&(sym) ? (unsigned long long)(sym) : 0xdeadull)
        n += snprintf(r + n, sizeof(r) - n, "MEM physBase=%llx physSize=%llx virtBase=%llx\n",
            PDX_W(r37_gPhysBase), PDX_W(r37_gPhysSize), PDX_W(r37_gVirtBase));
        n += snprintf(r + n, sizeof(r) - n, "MEM first_phys=%llx last_phys=%llx avail=%llx-%llx real_end=%llx\n",
            PDX_W(r37_vm_first_phys), PDX_W(r37_vm_last_phys), PDX_W(r37_avail_start), PDX_W(r37_avail_end), PDX_W(r37_real_avail_end));
        n += snprintf(r + n, sizeof(r) - n, "MEM mem_size=%llx max_mem=%llx\n", PDX_W(r37_mem_size), PDX_W(r37_max_mem));
#undef PDX_W
        if (&r37_BootArgs && r37_BootArgs) {
            const volatile uint64_t *ba = (const volatile uint64_t *)r37_BootArgs;
            n += snprintf(r + n, sizeof(r) - n, "MEM bootargs virt=%llx phys=%llx size=%llx top=%llx\n",
                (unsigned long long)ba[1], (unsigned long long)ba[2], (unsigned long long)ba[3], (unsigned long long)ba[4]);
        }
        static const uint64_t probes[] = {0x80000000ull, 0x811d0000ull, 0x9e980000ull, 0x9ea00000ull, 0xa0000000ull,
            0xa2a7f000ull, 0xb8000000ull, 0xd7fff000ull, 0x880000000ull, 0x980000000ull, 0xaffff0000ull};
        for (unsigned i = 0; i < sizeof(probes) / sizeof(probes[0]); ++i) {
            const uint64_t pa = probes[i];
            int valid = &r37_pmap_valid_address ? (int)r37_pmap_valid_address(pa) : -1;
            int managed = (&r37_vm_first_phys && &r37_vm_last_phys) ? (pa >= r37_vm_first_phys && pa < r37_vm_last_phys) : -1;
            int inphys = (&r37_gPhysBase && &r37_gPhysSize) ? (pa >= r37_gPhysBase && pa < r37_gPhysBase + r37_gPhysSize) : -1;
            n += snprintf(r + n, sizeof(r) - n, "MEM pa=%llx valid=%d managed=%d inphys=%d\n",
                (unsigned long long)pa, valid, managed, inphys);
        }
        pdx_sock_send_all(cli, r, (size_t)n);
        sock_close(cli);
        return;
    }
#endif

    /* NM-R36/R38: BATT [survey|start|keep|step N|pas|peek 0-3] — ADSP battery bring-up; pas/peek are read-only. */
    if ((!strncmp(cmd, "BATT", 4) && (PDX_DEV_DIAG || !cmd[4] || cmd[4] == ' '))) {
        static char r[4096];
        unsigned c = !strcmp(cmd + 4, " survey") ? 1 : !strcmp(cmd + 4, " start") ? 2 : !strcmp(cmd + 4, " keep") ? 3
                   : !strcmp(cmd + 4, " pas") ? 4 : !strcmp(cmd + 4, " segs") ? 5 : !strcmp(cmd + 4, " trace") ? 6
                   : !strcmp(cmd + 4, " log") ? 7 : !strcmp(cmd + 4, " fake off") ? 8000 : 0;
        if (!strncmp(cmd + 4, " fake ", 6) && cmd[10] >= '0' && cmd[10] <= '2' && cmd[11] == ' ') {  /* NM-R44 */
            unsigned pct = 0, k = 12;
            while (cmd[k] >= '0' && cmd[k] <= '9' && k < 15) pct = pct * 10 + (unsigned)(cmd[k++] - '0');
            if (k > 12 && pct >= 3 && pct <= 100) c = 5000 + (unsigned)(cmd[10] - '0') * 1000 + pct;
        }
        if (!strncmp(cmd + 4, " step ", 6) && cmd[10] >= '0' && cmd[10] <= '9')
            c = 100 + (cmd[11] >= '0' && cmd[11] <= '9' ? (cmd[10] - '0') * 10 + cmd[11] - '0' : cmd[10] - '0');
        if (!strncmp(cmd + 4, " peek ", 6) && cmd[10] >= '0' && cmd[10] <= '3')
            c = 210 + (unsigned)(cmd[10] - '0');
        if (!strncmp(cmd + 4, " sub ", 5) && cmd[9] >= '0' && cmd[9] <= '9')
            c = 300 + (unsigned)(cmd[9] - '0');
        if (!strncmp(cmd + 4, " ilim ", 6)) {  /* NM-R43: BATT ilim <mA> (0..3000), SDP input current limit */
            unsigned ma = 0, k = 10;
            while (cmd[k] >= '0' && cmd[k] <= '9' && k < 15) ma = ma * 10 + (unsigned)(cmd[k++] - '0');
            if (k > 10 && ma <= 3000) c = 1000 + ma;
        }
        if (!pdx_battery_ctl) snprintf(r, sizeof(r), "ERR BATT unavailable\n");
        else pdx_battery_ctl(c, r, sizeof(r));
        pdx_sock_send_all(cli, r, strlen(r));
        sock_close(cli);
        return;
    }

    if (!strncmp(cmd, "VPU", 3) && (cmd[3] == 0 || cmd[3] == ' ')) {   /* NM-VPU-V1 (pdxvpu/PdxVpuBoard.cpp) */
        static char vpur[28672];
        if (!pdx_vpu_ctl) snprintf(vpur, sizeof(vpur), "ERR VPU unavailable\n");
        else pdx_vpu_ctl(cmd + 3, vpur, sizeof(vpur));
        pdx_sock_send_all(cli, vpur, strlen(vpur));
        sock_close(cli);
        return;
    }

    /* NM-CAM c10: CAMHW ... -- staged sensor chip-ID probe and c12 single-frame capture (pdxcam/PdxCamSensorProbe.cpp). */
    if (!strncmp(cmd, "CAMHW", 5) && (cmd[5] == 0 || cmd[5] == ' ')) {
        static char camr[32768];   /* c12: DUMP sends 28 KiB of base64 */
        if (!pdx_cam_hw_ctl) snprintf(camr, sizeof(camr), "ERR CAMHW unavailable\n");
        else {
            if (pdx_cam_step_sink) pdx_cam_step_sink(pdx_cam_step_send, cli);
            pdx_cam_hw_ctl(cmd + 5, camr, sizeof(camr));
            if (pdx_cam_step_sink) pdx_cam_step_sink(NULL, NULL);
        }
        pdx_sock_send_all(cli, camr, strlen(camr));
        sock_close(cli);
        return;
    }

    /* NM-R50: AUDIO [start [nosmmu] [noclear] [upto N] | tone [ms] | i2s <intf> <line> | atten <dB> | pa <hex> | scan [hex] | smmu] — speaker path (pdxaudio/PdxAudioProbe.cpp). */
    if ((!strncmp(cmd, "AUDIO", 5) && (PDX_DEV_DIAG || !cmd[5] || cmd[5] == ' '))) {
        static char r[2048];
        if (!pdx_audio_ctl) snprintf(r, sizeof(r), "ERR AUDIO unavailable\n");
        else pdx_audio_ctl(cmd + 5, r, sizeof(r));
        pdx_sock_send_all(cli, r, strlen(r));
        sock_close(cli);
        return;
    }

    /* NM-R72 c75: FSOBS -> baseband placeholder status and open/stat/access outcomes under preboot/hardware/wireless. */
#if PDX_DEV_DIAG
    if (!strncmp(cmd, "FSOBS", 5)) {
        static char fr[16384];
        extern uint32_t native_fsobs_stat[3][4] __attribute__((weak_import));
        extern uint32_t native_fsobs_noise __attribute__((weak_import));
        extern char native_fsobs_last[3][128] __attribute__((weak_import));
        extern char native_fsobs_lastcomm[3][20] __attribute__((weak_import));
        extern char native_fsobs_path[3][16][128] __attribute__((weak_import));
        extern char native_fsobs_comm[3][16][20] __attribute__((weak_import));
        extern int32_t native_fsobs_meta[3][16][4] __attribute__((weak_import));
        extern volatile int native_bb_shadow_stage __attribute__((weak_import));
        extern volatile int native_bb_shadow_status __attribute__((weak_import));
        extern volatile uint32_t native_bb_shadow_mask __attribute__((weak_import));
        extern char native_bb_shadow_ticket[160] __attribute__((weak_import));
        static const char *const bn[3] = {"preboot", "hardware", "wireless"};
        size_t o = 0;
        if (!&native_fsobs_stat || !&native_bb_shadow_mask) {
            o = (size_t)snprintf(fr, sizeof(fr), "ERR FSOBS unavailable\n");
        } else {
            o = (size_t)snprintf(fr, sizeof(fr), "BBSHADOW stage=%d status=%d mask=0x%x ticket=%s\nFSNOISE %u\n",
                native_bb_shadow_stage, native_bb_shadow_status, native_bb_shadow_mask, native_bb_shadow_ticket, native_fsobs_noise);
            for (unsigned b = 0; b < 3 && o < sizeof(fr); ++b) {
                o += (size_t)snprintf(fr + o, sizeof(fr) - o, "FSB %s n=%u err=%u last_errno=%u pid=%u comm=%s path=%s\n", bn[b],
                    native_fsobs_stat[b][0], native_fsobs_stat[b][1], native_fsobs_stat[b][2], native_fsobs_stat[b][3],
                    native_fsobs_lastcomm[b], native_fsobs_last[b]);
                for (unsigned i = 0; i < 16 && o < sizeof(fr); ++i) {
                    if (!native_fsobs_meta[b][i][3]) continue;
                    o += (size_t)snprintf(fr + o, sizeof(fr) - o, "FSR %s k=%d e=%d pid=%d x%d %s %s\n", bn[b],
                        native_fsobs_meta[b][i][0], native_fsobs_meta[b][i][1], native_fsobs_meta[b][i][2], native_fsobs_meta[b][i][3],
                        native_fsobs_comm[b][i], native_fsobs_path[b][i]);
                }
            }
        }
        if (o > sizeof(fr) - 1) o = sizeof(fr) - 1;
        pdx_sock_send_all(cli, fr, o);
        sock_close(cli);
        return;
    }
#endif

    /* NM-R72: MODEM [survey | start [N]] (pdxpower/AdspProbe.cpp); MODEM part <modemst1|modemst2|fsg|fsc|persist> <off>
     * -> "PART err= size= off= len=\n" + up to 256 KiB raw bytes (read-only EFS backup). */
    if ((!strncmp(cmd, "MODEM", 5) && (PDX_DEV_DIAG || !cmd[5] || cmd[5] == ' '))) {
        static char mr[4096];
        if (!strncmp(cmd + 5, " part ", 6) && pdx_modem_part) {
            static char mpb[262144];
            const char *q = cmd + 11;
            char name[24];
            unsigned i = 0;
            while (*q > ' ' && i < sizeof(name) - 1) name[i++] = *q++;
            name[i] = 0;
            while (*q == ' ') q++;
            uint64_t off = 0;
            while (*q >= '0' && *q <= '9') off = off * 10 + (uint64_t)(*q++ - '0');
            uint32_t n = 0;
            uint64_t size = 0;
            int err = pdx_modem_part(name, off, mpb, sizeof(mpb), &n, &size);
            int w = snprintf(mr, sizeof(mr), "PART err=%d size=%llu off=%llu len=%u\n", err, (unsigned long long)size,
                             (unsigned long long)off, n);
            if (w > 0) pdx_sock_send_all(cli, mr, (size_t)w);
            if (!err && n) pdx_sock_send_all(cli, mpb, n);
        } else {
            if (!pdx_modem_ctl) snprintf(mr, sizeof(mr), "ERR MODEM unavailable\n");
            else pdx_modem_ctl(cmd + 5, mr, sizeof(mr));
            pdx_sock_send_all(cli, mr, strlen(mr));
        }
        sock_close(cli);
        return;
    }

    /* FP-F1: On-demand zero-write fingerprint Go/No-Go probes (pdxpower/PdxFpF1Probe.cpp). */
    if (!strncmp(cmd, "FP", 2) && (cmd[2] == 0 || cmd[2] == ' ')) {
        static char fpr[4096];
        if (!pdx_fp_ctl) snprintf(fpr, sizeof(fpr), "ERR FP unavailable\n");
        else pdx_fp_ctl(cmd + 2, fpr, sizeof(fpr));
        pdx_sock_send_all(cli, fpr, strlen(fpr));
        sock_close(cli);
        return;
    }

    /* FP-F1b3: On-demand stock-SHA256-locked egisap.mbn WC low-DRAM staging over 27027 (zero DC ZVA / zero UFS write). */
    if (!strncmp(cmd, "FP_PUT ", 7)) {
        static char pr[256];
        unsigned want = 0;
        const char *p = cmd + 7;
        while (*p >= '0' && *p <= '9') { want = want * 10u + (unsigned)(*p - '0'); ++p; }
        int prc = (pdx_fp_ta_prepare && pdx_fp_ta_write && pdx_fp_ta_finish) ? pdx_fp_ta_prepare(want) : -19;
        if (prc != 0) {
            snprintf(pr, sizeof(pr), "ERR FP_PUT prep_rc=%d want=%u\n", prc, want);
            pdx_sock_send_all(cli, pr, strlen(pr));
            sock_close(cli);
            return;
        }
        static uint8_t fp_chunk[32768];
        struct pdx_timeval tv_put;
        memset(&tv_put, 0, sizeof(tv_put));
        tv_put.tv_sec = 15;
        (void)sock_setsockopt(cli, PDX_SOL_SOCKET, PDX_SO_RCVTIMEO, &tv_put, (int)sizeof(tv_put));
        pdx_sock_send_all(cli, "READY\n", 6);
        unsigned got = 0;
        while (got < want) {
            unsigned chunk = want - got;
            if (chunk > (unsigned)sizeof(fp_chunk)) chunk = (unsigned)sizeof(fp_chunk);
            struct pdx_iovec riov;
            riov.iov_base = fp_chunk;
            riov.iov_len = chunk;
            struct pdx_msghdr rmsg;
            memset(&rmsg, 0, sizeof(rmsg));
            rmsg.msg_iov = &riov;
            rmsg.msg_iovlen = 1;
            size_t rlen = 0;
            pdx_errno_t rerr = sock_receive(cli, &rmsg, 0, &rlen);
            if (rerr != 0 || rlen == 0) break;
            if (pdx_fp_ta_write(got, fp_chunk, (unsigned)rlen) != 0) break;
            got += (unsigned)rlen;
        }
        memset(fp_chunk, 0, sizeof(fp_chunk));
        pdx_fp_ta_finish(got, pr, sizeof(pr));
        pdx_sock_send_all(cli, pr, strlen(pr));
        sock_close(cli);
        return;
    }


    /* FP-F2: Opaque 58-byte Gatekeeper password_handle upload/download (zero secret bytes logged). */
    if (!strncmp(cmd, "FP_GK_HANDLE_PUT ", 17)) {
        static char pr[128];
        unsigned want = 0;
        const char *p = cmd + 17;
        while (*p >= '0' && *p <= '9') { want = want * 10u + (unsigned)(*p - '0'); ++p; }
        if (want != 58u || !pdx_fp_gk_handle_put) {
            snprintf(pr, sizeof(pr), "ERR FP_GK_HANDLE_PUT bad_len=%u\n", want);
            pdx_sock_send_all(cli, pr, strlen(pr));
            sock_close(cli);
            return;
        }
        uint8_t hbuf[64];
        memset(hbuf, 0, sizeof(hbuf));
        struct pdx_timeval tv_gk;
        memset(&tv_gk, 0, sizeof(tv_gk));
        tv_gk.tv_sec = 5;
        (void)sock_setsockopt(cli, PDX_SOL_SOCKET, PDX_SO_RCVTIMEO, &tv_gk, (int)sizeof(tv_gk));
        pdx_sock_send_all(cli, "READY\n", 6);
        unsigned got = 0;
        while (got < want) {
            struct pdx_iovec riov;
            riov.iov_base = hbuf + got;
            riov.iov_len = want - got;
            struct pdx_msghdr rmsg;
            memset(&rmsg, 0, sizeof(rmsg));
            rmsg.msg_iov = &riov;
            rmsg.msg_iovlen = 1;
            size_t rlen = 0;
            pdx_errno_t rerr = sock_receive(cli, &rmsg, 0, &rlen);
            if (rerr != 0 || rlen == 0) break;
            got += (unsigned)rlen;
        }
        int hrc = (got == 58u) ? pdx_fp_gk_handle_put(hbuf, 58u) : -22;
        volatile uint8_t *vh = hbuf;
        for (unsigned i = 0; i < sizeof(hbuf); ++i) vh[i] = 0;
        if (hrc == 0) snprintf(pr, sizeof(pr), "OK FP_GK_HANDLE_PUT len=58\n");
        else snprintf(pr, sizeof(pr), "ERR FP_GK_HANDLE_PUT rc=%d got=%u\n", hrc, got);
        pdx_sock_send_all(cli, pr, strlen(pr));
        sock_close(cli);
        return;
    }

    if (!strcmp(cmd, "FP_GK_HANDLE_GET")) {
        uint8_t hbuf[64];
        memset(hbuf, 0, sizeof(hbuf));
        int hrc = pdx_fp_gk_handle_get ? pdx_fp_gk_handle_get(hbuf, 58u) : -19;
        if (hrc == 0) {
            pdx_sock_send_all(cli, "OK 58\n", 6);
            pdx_sock_send_all(cli, hbuf, 58u);
        } else {
            static char pr[96];
            snprintf(pr, sizeof(pr), "ERR FP_GK_HANDLE_GET rc=%d\n", hrc);
            pdx_sock_send_all(cli, pr, strlen(pr));
        }
        volatile uint8_t *vh = hbuf;
        for (unsigned i = 0; i < sizeof(hbuf); ++i) vh[i] = 0;
        sock_close(cli);
        return;
    }

    /* NM-CAM c41r3: CAMUHD [0|1] sets the 4K30 switch, handed to the next cameracaptured as UNIXNU_CAM_UHD; also shows the H8 mount. */
    if (!strcmp(cmd, "CAMUHD") || !strncmp(cmd, "CAMUHD ", 7)) {
        static char r[96];
        if (cmd[6] == ' ' && (cmd[7] == '0' || cmd[7] == '1') && &native_cam_uhd) native_cam_uhd = cmd[7] - '0';
        snprintf(r, sizeof(r), "CAMUHD on=%d h8=%d/%d\n", &native_cam_uhd ? native_cam_uhd : -1,
            &native_h8_stage ? native_h8_stage : -1, &native_h8_status ? native_h8_status : -1);
        pdx_sock_send_all(cli, r, strlen(r));
        sock_close(cli);
        return;
    }

    /* NM-R79: AUTOLOCK [0|1] runtime toggle & status for idle auto-lock + OLED sleep-off coupling. */
    if (!strcmp(cmd, "AUTOLOCK") || !strncmp(cmd, "AUTOLOCK ", 9)) {
        static char r[256];
        int wr = 0;
        if (cmd[8] == ' ' && (cmd[9] == '0' || cmd[9] == '1')) {
            uint32_t v = (uint32_t)(cmd[9] - '0');
            if (&native_pdx_autolock_en) __atomic_store_n(&native_pdx_autolock_en, v, __ATOMIC_RELEASE);
            if (&native_fs_write_autolock) wr = native_fs_write_autolock(v);
        }
        uint32_t en = (&native_pdx_autolock_en) ? __atomic_load_n(&native_pdx_autolock_en, __ATOMIC_ACQUIRE) : 0u;
        snprintf(r, sizeof(r), "AUTOLOCK en=%u bl_sleep=%d bl_drop=%d bl_wake=%d disp_sleeping=%u level=%d dbv=%d/%d wr=%d\n",
            en,
            &native_sony_oled_request ? native_sony_oled_request[4] : -1,
            &native_sony_oled_request ? native_sony_oled_request[5] : -1,
            &native_sony_oled_request ? native_sony_oled_request[3] : -1,
            &native_legacy_display_sleeping ? native_legacy_display_sleeping : 0u,
            &native_sony_oled_stats ? native_sony_oled_stats[2] : -1,
            &native_sony_oled_stats ? native_sony_oled_stats[3] : -1,
            &native_sony_oled_stats ? native_sony_oled_stats[4] : -1,
            wr);
        pdx_sock_send_all(cli, r, strlen(r));
        sock_close(cli);
        return;
    }

    /* NM-R35: BLPOL [0|1] sets/reads the brightness-key arbitration; BLTRACE dumps the backlight timeline. */
    if ((!strncmp(cmd, "BLPOL", 5) && (PDX_DEV_DIAG || !cmd[5] || cmd[5] == ' '))) {
        static char r[320];
        extern volatile uint32_t native_sony_dsi_diag[8] __attribute__((weak_import));
        extern volatile uint32_t native_sony_dsi_inject __attribute__((weak_import));
        if (!&native_sony_oled_policy || !&native_sony_oled_src) {
            snprintf(r, sizeof(r), "ERR BLPOL unavailable\n");
        } else {
            if (cmd[5] == ' ' && (cmd[6] == '0' || cmd[6] == '1'))
                native_sony_oled_policy = (uint32_t)(cmd[6] - '0');
            /* NM-R45: BLPOL 3 drops the DMA trigger of the next panel write (recovery test). */
            if (cmd[5] == ' ' && cmd[6] == '3' && &native_sony_dsi_inject) native_sony_dsi_inject = 1;
            snprintf(r, sizeof(r), "BLPOL policy=%u req=%u nits=%u bri=%u drop=%u\n", native_sony_oled_policy,
                native_sony_oled_src[1], native_sony_oled_src[2], native_sony_oled_src[3], native_sony_oled_src[4]);
            if (&native_sony_dsi_diag) {
                const size_t n = strlen(r);
                snprintf(r + n, sizeof(r) - n, "BLDSI late=%u sent=%u busy=%u lost=%u int=%08x/%08x st=%08x/%08x\n",
                    native_sony_dsi_diag[0], native_sony_dsi_diag[1], native_sony_dsi_diag[2], native_sony_dsi_diag[3],
                    native_sony_dsi_diag[4], native_sony_dsi_diag[5], native_sony_dsi_diag[6], native_sony_dsi_diag[7]);
            }
        }
        pdx_sock_send_all(cli, r, strlen(r));
        sock_close(cli);
        return;
    }

    if ((!strncmp(cmd, "BLTRACE", 7) && (PDX_DEV_DIAG || !cmd[7] || cmd[7] == ' '))) {
        static char r[512];
        if (!&native_sony_oled_trace || !&native_sony_oled_trace_n) {
            snprintf(r, sizeof(r), "ERR BLTRACE unavailable\n");
            pdx_sock_send_all(cli, r, strlen(r));
        } else {
            const uint32_t total = native_sony_oled_trace_n;
            int n = snprintf(r, sizeof(r), "BLTRACE total=%u\n", total);
            for (uint32_t i = total > 1024u ? total - 1024u : 0u; i != total; ++i) {
                const volatile uint32_t *e = native_sony_oled_trace[i & 1023u];
                n += snprintf(r + n, sizeof(r) - n, "%u %u %08x %u %u\n", i, e[0], e[1], e[2], e[3]);
                if (n > (int)sizeof(r) - 64) {
                    pdx_sock_send_all(cli, r, (size_t)n);
                    n = 0;
                }
            }
            if (n) pdx_sock_send_all(cli, r, (size_t)n);
        }
        sock_close(cli);
        return;
    }

    if (cmd[0] == 'B' && cmd[1] == 'L' && (cmd[2] == ' ' || cmd[2] == '\0')) {
        static char bl_resp[128];
        if (!&native_sony_oled_set_level) {
            snprintf(bl_resp, sizeof(bl_resp), "ERR BL unavailable\n");
        } else if (cmd[2] == '\0') {
            snprintf(bl_resp, sizeof(bl_resp), "BL stage=%d level=%d dbv=%d/%d\n",
                &native_sony_oled_stats ? native_sony_oled_stats[0] : 0,
                &native_sony_oled_stats ? native_sony_oled_stats[2] : 0,
                &native_sony_oled_stats ? native_sony_oled_stats[3] : 0,
                &native_sony_oled_stats ? native_sony_oled_stats[4] : 0);
        } else {
            uint32_t val = 0;
            const char *p = cmd + 3;
            while (*p == ' ') ++p;
            while (*p >= '0' && *p <= '9') { val = val * 10u + (uint32_t)(*p - '0'); ++p; }
            if (val > 2047u) val = 2047u;
            int rc = native_sony_oled_set_level(val);
            snprintf(bl_resp, sizeof(bl_resp), "OK BL %u rc=%d stage=%d\n", val, rc,
                &native_sony_oled_stats ? native_sony_oled_stats[0] : 0);
        }
        pdx_sock_send_all(cli, bl_resp, strlen(bl_resp));
        sock_close(cli);
        return;
    }

    /* NM-R29 c5: syscall / mach-trap ledger for one target process (see sleh.c native_r30_*).
     * SYSC: dump; SYSC_RESET: zero; SYSC_TARGET <name>: set target + zero; SYSC_RING <tid>: ring filter (0 = all). */
#if PDX_DEV_DIAG
    if (!strncmp(cmd, "SYSC", 4) && &native_r30_total) {
        static char sc_resp[40960];
        size_t len = 0;
        int n = 0;
        #define SC_APPEND(...) do { \
            if (len < sizeof(sc_resp) - 1) { \
                n = snprintf(sc_resp + len, sizeof(sc_resp) - len, __VA_ARGS__); \
                if (n > 0) { \
                    size_t avail = sizeof(sc_resp) - 1 - len; \
                    len += ((size_t)n < avail) ? (size_t)n : avail; \
                } \
            } \
        } while (0)
        const char *arg = NULL;
        int reset = 0;
        if (!strcmp(cmd, "SYSC_RESET")) reset = 1;
        else if (!strncmp(cmd, "SYSC_TARGET ", 12)) {
            arg = cmd + 12; while (*arg == ' ') ++arg;
            native_r30_enable = 0;
            strlcpy(native_r30_target, arg, sizeof(native_r30_target));
            reset = 1;
        } else if (!strncmp(cmd, "SYSC_RING ", 10)) {
            uint64_t v = 0; arg = cmd + 10; while (*arg == ' ') ++arg;
            while (*arg >= '0' && *arg <= '9') v = v * 10 + (uint64_t)(*arg++ - '0');
            native_r30_ring_tid = v;
            for (unsigned i = 0; i < 64; i++) native_r30_ring[i][1] = 0;
        }
        if (reset) {
            uint32_t was = native_r30_enable;
            native_r30_enable = 0;
            memset((void *)native_r30_bsd, 0, sizeof(native_r30_bsd));
            memset((void *)native_r30_bsd_lasterr, 0, sizeof(native_r30_bsd_lasterr));
            memset((void *)native_r30_bsd_ticks, 0, sizeof(native_r30_bsd_ticks));
            memset((void *)native_r30_mach, 0, sizeof(native_r30_mach));
            memset((void *)native_r30_mach_lastret, 0, sizeof(native_r30_mach_lastret));
            memset((void *)native_r30_mach_ticks, 0, sizeof(native_r30_mach_ticks));
            memset((void *)native_r30_tid, 0, sizeof(native_r30_tid));
            memset((void *)native_r30_ring, 0, sizeof(native_r30_ring));
            native_r30_ring_idx = 0;
            if (&native_r30_path_n) {
                memset((void *)native_r30_path_n, 0, sizeof(native_r30_path_n));
                memset((void *)native_r30_path, 0, sizeof(native_r30_path));
                native_r30_path_drop = 0;
            }
            if (&native_r32_bt) {
                memset((void *)native_r32_bt, 0, sizeof(native_r32_bt));
                native_r32_bt_hits = 0;
            }
            if (&native_r32_ev) {
                memset((void *)native_r32_ev, 0, sizeof(native_r32_ev));
                native_r32_ev_hits[0] = native_r32_ev_hits[1] = 0;
            }
            native_r30_total[0] = native_r30_total[1] = 0;
            native_r30_total[2] = mach_absolute_time();
            native_r30_enable = arg ? 1 : (was ? was : 1);
        }
        uint64_t now = mach_absolute_time(), win_ns = 0, ns = 0;
        absolutetime_to_nanoseconds(now - native_r30_total[2], &win_ns);
        SC_APPEND("SYSC target=%s enable=%u window_us=%llu enters=%llu returns=%llu ring_tid=%llu now=%llu\n",
            native_r30_target, native_r30_enable, (unsigned long long)(win_ns / 1000),
            (unsigned long long)native_r30_total[0], (unsigned long long)native_r30_total[1],
            (unsigned long long)native_r30_ring_tid, (unsigned long long)now);
        SC_APPEND("tid: tid enters ret_kus last\n");
        for (unsigned i = 0; i < 16; i++) if (native_r30_tid[i][0]) {
            absolutetime_to_nanoseconds(native_r30_tid[i][2], &ns);
            SC_APPEND(" T %llu %llu %llu %lld\n", (unsigned long long)native_r30_tid[i][0],
                (unsigned long long)native_r30_tid[i][1], (unsigned long long)(ns / 1000), (long long)native_r30_tid[i][3]);
        }
        static uint8_t used_b[576], used_m[128];
        memset(used_b, 0, sizeof(used_b)); memset(used_m, 0, sizeof(used_m));
        SC_APPEND("bsd: code enters returned failed lasterr ret_kus\n");
        for (unsigned k = 0; k < 48; k++) {
            unsigned best = 576; uint32_t bv = 0;
            for (unsigned c = 0; c < 576; c++) if (!used_b[c] && native_r30_bsd[c][0] > bv) { bv = native_r30_bsd[c][0]; best = c; }
            if (best == 576) break;
            used_b[best] = 1;
            absolutetime_to_nanoseconds(native_r30_bsd_ticks[best], &ns);
            SC_APPEND(" B %u %u %u %u %u %llu\n", best, native_r30_bsd[best][0], native_r30_bsd[best][1],
                native_r30_bsd[best][2], native_r30_bsd_lasterr[best], (unsigned long long)(ns / 1000));
        }
        SC_APPEND("mach: trap enters returned nonzero lastret ret_kus\n");
        for (unsigned k = 0; k < 32; k++) {
            unsigned best = 128; uint32_t bv = 0;
            for (unsigned c = 0; c < 128; c++) if (!used_m[c] && native_r30_mach[c][0] > bv) { bv = native_r30_mach[c][0]; best = c; }
            if (best == 128) break;
            used_m[best] = 1;
            absolutetime_to_nanoseconds(native_r30_mach_ticks[best], &ns);
            SC_APPEND(" M %u %u %u %u %x %llu\n", best, native_r30_mach[best][0], native_r30_mach[best][1],
                native_r30_mach[best][2], native_r30_mach_lastret[best], (unsigned long long)(ns / 1000));
        }
        if (&native_r30_path_n) {
            SC_APPEND("path: count code errno path (drop=%u)\n", native_r30_path_drop);
            for (unsigned i = 0; i < 8; i++) if (native_r30_path_n[i][0])
                SC_APPEND(" P %u %u %u %.111s\n", native_r30_path_n[i][0], native_r30_path_n[i][1],
                    native_r30_path_n[i][2], native_r30_path[i]);
        }
        if (&native_r32_bt) {
            SC_APPEND("stack: hits=%u\n", native_r32_bt_hits);
            for (unsigned i = 0; i < 8; i++) if (native_r32_bt[i][0]) {
                SC_APPEND(" S %u", i);
                for (unsigned d = 0; d < 40 && native_r32_bt[i][d]; d++)
                    SC_APPEND(" %llx", (unsigned long long)native_r32_bt[i][d]);
                SC_APPEND("\n");
            }
        }
        if (&native_r32_ev) {
            SC_APPEND("event: kevent_id=%u msg_send=%u\n", native_r32_ev_hits[0], native_r32_ev_hits[1]);
            for (unsigned k = 0; k < 2; k++) for (unsigned i = 0; i < 8; i++) if (native_r32_ev[k][i][0]) {
                SC_APPEND(" %s %u", k ? "W" : "K", i);
                for (unsigned d = 0; d < 40 && native_r32_ev[k][i][d]; d++)
                    SC_APPEND(" %llx", (unsigned long long)native_r32_ev[k][i][d]);
                SC_APPEND("\n");
            }
        }
        SC_APPEND("ring: ts tid code x0 x1 x2 res\n");
        uint32_t head = native_r30_ring_idx;
        for (unsigned k = 0; k < 64; k++) {
            unsigned s = (head + k) & 63u;
            if (!native_r30_ring[s][1]) continue;
            SC_APPEND(" R %llu %llu %lld %llx %llx %llx %llx\n", (unsigned long long)native_r30_ring[s][0],
                (unsigned long long)native_r30_ring[s][1], (long long)native_r30_ring[s][2],
                (unsigned long long)native_r30_ring[s][3], (unsigned long long)native_r30_ring[s][4],
                (unsigned long long)native_r30_ring[s][5], (unsigned long long)native_r30_ring[s][6]);
        }
        #undef SC_APPEND
        pdx_sock_send_all(cli, sc_resp, len);
        sock_close(cli);
        return;
    }
#endif

    /* NM-R33 c7: PT -> per-process on-core ticks: pid name s m b hs hm hb stints (hs..=pri>=47). */
    if (!strcmp(cmd, "PT") && &native_r35_pt) {
        static char pr[16384];
        uint64_t now_ns = 0;
        absolutetime_to_nanoseconds(mach_absolute_time(), &now_ns);
        int w = snprintf(pr, sizeof(pr), "PT now_us=%llu tb=%llu drop=%llu\n", (unsigned long long)(now_ns / 1000),
            (unsigned long long)mach_absolute_time(), (unsigned long long)(&native_r35_drop ? native_r35_drop : 0));
        unsigned len = w > 0 ? (unsigned)w : 0;
        for (int i = 0; i < 128 && len + 200 < sizeof(pr); i++) {
            const uint64_t pid = native_r35_pt[i][0];
            if (!pid) continue;
            char nm[17];
            uint64_t w0 = native_r35_pt[i][1], w1 = native_r35_pt[i][2];
            __builtin_memcpy(nm, &w0, 8); __builtin_memcpy(nm + 8, &w1, 8); nm[16] = 0;
            for (int j = 0; j < 16 && nm[j]; j++) if (nm[j] <= ' ' || nm[j] > '~') nm[j] = '_';
            if (!nm[0]) { nm[0] = '?'; nm[1] = 0; }
            w = snprintf(pr + len, sizeof(pr) - len, "%llu %s %llu %llu %llu %llu %llu %llu %llu\n",
                (unsigned long long)pid, nm,
                (unsigned long long)native_r35_pt[i][3], (unsigned long long)native_r35_pt[i][4],
                (unsigned long long)native_r35_pt[i][5], (unsigned long long)native_r35_pt[i][6],
                (unsigned long long)native_r35_pt[i][7], (unsigned long long)native_r35_pt[i][8],
                (unsigned long long)native_r35_pt[i][9]);
            if (w > 0) len += (unsigned)w;
        }
        pdx_sock_send_all(cli, pr, len);
        sock_close(cli);
        return;
    }

    /* NM-R33 c3: RT -> per-CPU on-core ticks: busy[8], then bbd_hi / bbd_lo / isa rows of ticks:stints. */
    if ((!strncmp(cmd, "RT", 2) && (PDX_DEV_DIAG || !cmd[2] || cmd[2] == ' ')) && &native_r33_rt && &native_r33_busy) {
        static char rr[1536];
        uint64_t now_ns = 0;
        absolutetime_to_nanoseconds(mach_absolute_time(), &now_ns);
        int w = snprintf(rr, sizeof(rr), "RT now_us=%llu tb=%llu\nbusy", (unsigned long long)(now_ns / 1000),
            (unsigned long long)mach_absolute_time());
        unsigned len = w > 0 ? (unsigned)w : 0;
        for (int c = 0; c < 8; c++) {
            w = snprintf(rr + len, sizeof(rr) - len, " %llu", (unsigned long long)native_r33_busy[c]);
            if (w > 0) len += (unsigned)w;
        }
        static const char *const rn[3] = {"bbd_hi", "bbd_lo", "isa"};
        for (int k = 0; k < 3; k++) {
            w = snprintf(rr + len, sizeof(rr) - len, "\n%s", rn[k]);
            if (w > 0) len += (unsigned)w;
            for (int c = 0; c < 8; c++) {
                w = snprintf(rr + len, sizeof(rr) - len, " %llu:%llu",
                    (unsigned long long)native_r33_rt[k][c][0], (unsigned long long)native_r33_rt[k][c][1]);
                if (w > 0) len += (unsigned)w;
            }
        }
        if (&native_r34_mig) {
            w = snprintf(rr + len, sizeof(rr) - len, "\nmig");
            if (w > 0) len += (unsigned)w;
            for (int k = 0; k < 6; k++) {
                w = snprintf(rr + len, sizeof(rr) - len, " %llu", (unsigned long long)native_r34_mig[k]);
                if (w > 0) len += (unsigned)w;
            }
        }
        if (len < sizeof(rr) - 1) rr[len++] = '\n';
        pdx_sock_send_all(cli, rr, len);
        sock_close(cli);
        return;
    }

    /* NM-R53: USTK_ARM <name> [period_us] [tid] -> zero + arm interrupt-entry user-stack sampling of <name>;
     * USTK_OFF -> disarm; USTK [start] -> header + samples from <start> (ts_us tid pc lr chain..., hex). Read-only. */
#if PDX_DEV_DIAG
    if (!strncmp(cmd, "USTK", 4) && &native_r53_us && &native_r53_us_enable) {
        static char ur[65536];
        const char *a = cmd + 4;
        uint64_t start = 0;
        if (!strncmp(a, "_ARM ", 5)) {
            a += 5; while (*a == ' ') ++a;
            native_r53_us_enable = 0;
            char nm[17]; unsigned k = 0;
            while (*a && *a != ' ' && k < 16) nm[k++] = *a++;
            nm[k] = 0;
            if (k) strlcpy(native_r53_us_target, nm, sizeof(native_r53_us_target));
            uint64_t per = 1000, tid = 0;
            while (*a == ' ') ++a;
            if (*a >= '0' && *a <= '9') { per = 0; while (*a >= '0' && *a <= '9') per = per * 10 + (uint64_t)(*a++ - '0'); }
            while (*a == ' ') ++a;
            while (*a >= '0' && *a <= '9') tid = tid * 10 + (uint64_t)(*a++ - '0');
            native_r53_us_n = 0;
            for (unsigned i = 0; i < 6; i++) native_r53_us_cnt[i] = 0;
            native_r53_us_period_us = (uint32_t)(per > 100000 ? 100000 : (per && per < 250 ? 250 : per));
            native_r53_us_tid = tid;
            native_r53_us_enable = 1;
        } else if (!strncmp(a, "_OFF", 4)) {
            native_r53_us_enable = 0;
        } else {
            while (*a == ' ') ++a;
            while (*a >= '0' && *a <= '9') start = start * 10 + (uint64_t)(*a++ - '0');
        }
        uint64_t now_ns = 0, ns = 0;
        absolutetime_to_nanoseconds(mach_absolute_time(), &now_ns);
        uint32_t n = native_r53_us_n; if (n > 4096u) n = 4096u;
        int w = snprintf(ur, sizeof(ur), "USTK en=%u target=%s period_us=%u tid=%llu n=%u user=%llu kern=%llu full=%llu cut=%llu tc_arm=%llu tc_fire=%llu now_us=%llu\n",
            native_r53_us_enable, native_r53_us_target, native_r53_us_period_us, (unsigned long long)native_r53_us_tid, n,
            (unsigned long long)native_r53_us_cnt[0], (unsigned long long)native_r53_us_cnt[1], (unsigned long long)native_r53_us_cnt[2],
            (unsigned long long)native_r53_us_cnt[3], (unsigned long long)native_r53_us_cnt[4], (unsigned long long)native_r53_us_cnt[5],
            (unsigned long long)(now_ns / 1000));
        unsigned len = w > 0 ? (unsigned)w : 0;
        for (uint64_t i = start; i < n && len + 480 < sizeof(ur); i++) {
            absolutetime_to_nanoseconds(native_r53_us[i][0], &ns);
            w = snprintf(ur + len, sizeof(ur) - len, "U %llu %llu %llu", (unsigned long long)i, (unsigned long long)(ns / 1000),
                (unsigned long long)native_r53_us[i][1]);
            if (w > 0) len += (unsigned)w;
            for (unsigned d = 2; d < 28 && native_r53_us[i][d]; d++) {
                w = snprintf(ur + len, sizeof(ur) - len, " %llx", (unsigned long long)native_r53_us[i][d]);
                if (w > 0) len += (unsigned)w;
            }
            if (len < sizeof(ur) - 1) ur[len++] = '\n';
        }
        pdx_sock_send_all(cli, ur, len);
        sock_close(cli);
        return;
    }

    /* NM-R61 c1: MKTA_ARM <en> <budget> -> zero + arm (en bit0 S mk_timer traps, bit1 + all SB threads; budget = syscalls
     * logged after each SBLK wake of S); MKTA_OFF; MKTA [start] -> header + "M i t_us trap kind x0 x1 x2 x3 wix tid dl_us | ubt..".
     * dl_us = expire - now for arm (-93: x1, -95: x2), else 0. Read-only. */
    if (!strncmp(cmd, "MKTA", 4) && &native_r61_mk && &native_r61_en) {
        static char mr[65536];
        const char *a = cmd + 4;
        uint64_t start = 0;
        if (!strncmp(a, "_ARM", 4)) {
            a += 4; while (*a == ' ') ++a;
            uint64_t e = 0, bu = 0;
            while (*a >= '0' && *a <= '9') e = e * 10 + (uint64_t)(*a++ - '0');
            while (*a == ' ') ++a;
            while (*a >= '0' && *a <= '9') bu = bu * 10 + (uint64_t)(*a++ - '0');
            native_r61_en = 0;
            native_r61_pw = 0;
            native_r61_n = 0;
            for (unsigned i = 0; i < 4; i++) native_r61_cnt[i] = 0;
            native_r61_budget = (uint32_t)(bu > 64 ? 64 : bu);
            native_r61_en = (uint32_t)(e ? (e & 3) : 1);
        } else if (!strncmp(a, "_OFF", 4)) {
            native_r61_en = 0;
            native_r61_pw = 0;
        } else {
            while (*a == ' ') ++a;
            while (*a >= '0' && *a <= '9') start = start * 10 + (uint64_t)(*a++ - '0');
        }
        uint64_t now_ns = 0;
        absolutetime_to_nanoseconds(mach_absolute_time(), &now_ns);
        uint32_t n = native_r61_n; if (n > 8192u) n = 8192u;
        int w = snprintf(mr, sizeof(mr), "MKTA en=%u n=%u budget=%u mk=%llu pw=%llu full=%llu now_us=%llu\n",
            native_r61_en, n, native_r61_budget, (unsigned long long)native_r61_cnt[0], (unsigned long long)native_r61_cnt[1],
            (unsigned long long)native_r61_cnt[2], (unsigned long long)(now_ns / 1000));
        unsigned len = w > 0 ? (unsigned)w : 0;
        for (uint64_t i = start; i < n && len + 700 < sizeof(mr); i++) {
            volatile uint64_t *r = native_r61_mk[i];
            uint64_t t0 = 0, dl = 0;
            int32_t tr = (int32_t)(uint32_t)r[1];
            absolutetime_to_nanoseconds(r[0], &t0);
            uint64_t ex = (tr == -93) ? r[3] : (tr == -95) ? r[4] : 0;
            long long dls = 0;
            if (ex) {
                if (ex >= r[0]) { absolutetime_to_nanoseconds(ex - r[0], &dl); dls = (long long)(dl / 1000); }
                else { absolutetime_to_nanoseconds(r[0] - ex, &dl); dls = -(long long)(dl / 1000); }
            }
            w = snprintf(mr + len, sizeof(mr) - len, "M %llu %llu %d %u %llx %llx %llx %llx %u %u %lld |",
                (unsigned long long)i, (unsigned long long)(t0 / 1000), tr, (unsigned)((r[1] >> 32) & 0xff),
                (unsigned long long)r[2], (unsigned long long)r[3], (unsigned long long)r[4], (unsigned long long)r[5],
                (unsigned)(r[6] & 0xffffffffULL), (unsigned)(r[6] >> 32), dls);
            if (w > 0) len += (unsigned)w;
            for (unsigned d = 7; d < 28 && r[d]; d++) {
                w = snprintf(mr + len, sizeof(mr) - len, " %llx", (unsigned long long)r[d]);
                if (w > 0) len += (unsigned)w;
            }
            if (len < sizeof(mr) - 1) mr[len++] = '\n';
        }
        pdx_sock_send_all(cli, mr, len);
        sock_close(cli);
        return;
    }

    /* NM-R60 c2: SBLK_ARM <min_us> -> zero + log S blocks >= min_us; SBLK_OFF; SBLK [start] -> header + records
     * "B i blk_us wake_us run_us ev wq meta wtid msg | kbt.. | ubt.." (hex after run_us). Read-only. */
    if (!strncmp(cmd, "SBLK", 4) && &native_r60_bl && &native_r60_bl_en) {
        static char sr[65536];
        const char *a = cmd + 4;
        uint64_t start = 0;
        if (!strncmp(a, "_ARM", 4)) {
            a += 4; while (*a == ' ') ++a;
            uint64_t mn = 0;
            while (*a >= '0' && *a <= '9') mn = mn * 10 + (uint64_t)(*a++ - '0');
            native_r60_bl_en = 0;
            native_r60_bl_n = 0;
            for (unsigned i = 0; i < 4; i++) native_r60_bl_cnt[i] = 0;
            native_r60_bl_en = (uint32_t)(mn ? (mn > 1000000 ? 1000000 : mn) : 1);
        } else if (!strncmp(a, "_OFF", 4)) {
            native_r60_bl_en = 0;
        } else {
            while (*a == ' ') ++a;
            while (*a >= '0' && *a <= '9') start = start * 10 + (uint64_t)(*a++ - '0');
        }
        uint64_t now_ns = 0, ns = 0;
        absolutetime_to_nanoseconds(mach_absolute_time(), &now_ns);
        uint32_t n = native_r60_bl_n; if (n > 2048u) n = 2048u;
        int w = snprintf(sr, sizeof(sr), "SBLK en=%u n=%u wakes=%llu logged=%llu full=%llu ustk=%llu stid=%llu now_us=%llu\n",
            native_r60_bl_en, n, (unsigned long long)native_r60_bl_cnt[0], (unsigned long long)native_r60_bl_cnt[1],
            (unsigned long long)native_r60_bl_cnt[2], (unsigned long long)native_r60_bl_cnt[3],
            (unsigned long long)(&native_r59_sk ? native_r59_sk[15] : 0), (unsigned long long)(now_ns / 1000));
        unsigned len = w > 0 ? (unsigned)w : 0;
        for (uint64_t i = start; i < n && len + 800 < sizeof(sr); i++) {
            volatile uint64_t *r = native_r60_bl[i];
            uint64_t t0 = 0, t1 = 0, t2 = 0;
            absolutetime_to_nanoseconds(r[0], &t0);
            absolutetime_to_nanoseconds(r[1], &t1);
            if (r[2]) absolutetime_to_nanoseconds(r[2], &t2);
            w = snprintf(sr + len, sizeof(sr) - len, "B %llu %llu %llu %llu %llx %llx %llx %llx %llx |",
                (unsigned long long)i, (unsigned long long)(t0 / 1000), (unsigned long long)(t1 / 1000), (unsigned long long)(t2 / 1000),
                (unsigned long long)r[3], (unsigned long long)r[4], (unsigned long long)r[5], (unsigned long long)r[6], (unsigned long long)r[7]);
            if (w > 0) len += (unsigned)w;
            for (unsigned d = 8; d < 20 && r[d]; d++) {
                w = snprintf(sr + len, sizeof(sr) - len, " %llx", (unsigned long long)r[d]);
                if (w > 0) len += (unsigned)w;
            }
            w = snprintf(sr + len, sizeof(sr) - len, " |");
            if (w > 0) len += (unsigned)w;
            for (unsigned d = 20; d < 40 && r[d]; d++) {
                w = snprintf(sr + len, sizeof(sr) - len, " %llx", (unsigned long long)r[d]);
                if (w > 0) len += (unsigned)w;
            }
            if (len < sizeof(sr) - 1) sr[len++] = '\n';
        }
        pdx_sock_send_all(cli, sr, len);
        sock_close(cli);
        return;
    }

    /* NM-R53: SCST <kind 0=madvise 1=bsdthread_ctl> -> histograms + sampled user stacks of the SYSC target;
     * SCST_RESET -> zero; SCST_STRIDE <a> <b> -> set sampling strides and zero. Read-only. */
    if (!strncmp(cmd, "SCST", 4) && &native_r53_sc && &native_r53_sc_hits) {
        static char sr[49152];
        const char *a = cmd + 4;
        unsigned kind = 0, reset = 0;
        if (!strncmp(a, "_RESET", 6)) reset = 1;
        else if (!strncmp(a, "_STRIDE ", 8)) {
            uint32_t v[2] = {0, 0}; a += 8;
            for (unsigned j = 0; j < 2; j++) { while (*a == ' ') ++a; while (*a >= '0' && *a <= '9') v[j] = v[j] * 10 + (uint32_t)(*a++ - '0'); }
            if (v[0]) native_r53_sc_stride[0] = v[0];
            if (v[1]) native_r53_sc_stride[1] = v[1];
            reset = 1;
        } else { while (*a == ' ') ++a; if (*a == '1') kind = 1; }
        if (reset) {
            native_r53_sc_hits[0] = native_r53_sc_hits[1] = 0;
            memset((void *)native_r53_sc, 0, sizeof(native_r53_sc));
            memset((void *)native_r53_madv, 0, sizeof(native_r53_madv));
            memset((void *)native_r53_tctl, 0, sizeof(native_r53_tctl));
        }
        uint64_t ns = 0;
        int w = snprintf(sr, sizeof(sr), "SCST kind=%u target=%s hits=%u,%u stride=%u,%u\nmadv:", kind, native_r30_target,
            native_r53_sc_hits[0], native_r53_sc_hits[1], native_r53_sc_stride[0], native_r53_sc_stride[1]);
        unsigned len = w > 0 ? (unsigned)w : 0;
        for (unsigned i = 0; i < 16; i++) if (native_r53_madv[i][0]) {
            w = snprintf(sr + len, sizeof(sr) - len, " a%u=%llu/%lluK", i, (unsigned long long)native_r53_madv[i][0], (unsigned long long)native_r53_madv[i][1]);
            if (w > 0) len += (unsigned)w;
        }
        w = snprintf(sr + len, sizeof(sr) - len, "\ntctl:");
        if (w > 0) len += (unsigned)w;
        for (unsigned i = 0; i < 16; i++) if (native_r53_tctl[i]) {
            w = snprintf(sr + len, sizeof(sr) - len, " b%u=%llu", i, (unsigned long long)native_r53_tctl[i]);
            if (w > 0) len += (unsigned)w;
        }
        if (len < sizeof(sr) - 1) sr[len++] = '\n';
        for (unsigned i = 0; i < 64 && len + 640 < sizeof(sr); i++) {
            if (!native_r53_sc[kind][i][0]) continue;
            absolutetime_to_nanoseconds(native_r53_sc[kind][i][0], &ns);
            w = snprintf(sr + len, sizeof(sr) - len, "C %u %llu %llu %llx %llx %llx", i, (unsigned long long)(ns / 1000),
                (unsigned long long)native_r53_sc[kind][i][1], (unsigned long long)native_r53_sc[kind][i][2],
                (unsigned long long)native_r53_sc[kind][i][3], (unsigned long long)native_r53_sc[kind][i][4]);
            if (w > 0) len += (unsigned)w;
            for (unsigned d = 5; d < 40 && native_r53_sc[kind][i][d]; d++) {
                w = snprintf(sr + len, sizeof(sr) - len, " %llx", (unsigned long long)native_r53_sc[kind][i][d]);
                if (w > 0) len += (unsigned)w;
            }
            if (len < sizeof(sr) - 1) sr[len++] = '\n';
        }
        pdx_sock_send_all(cli, sr, len);
        sock_close(cli);
        return;
    }
#endif

    /* NM-R60: SBAF [0-7] -> pin SpringBoard pri>=47 threads (bit0) + force preempt (bit1) + only S thread (bit2). */
    if ((!strncmp(cmd, "SBAF", 4) && (PDX_DEV_DIAG || !cmd[4] || cmd[4] == ' ')) && &native_r60_sb_en && &native_r60) {
        static char br[320];
        const char *a = cmd + 4;
        if (!strncmp(a, "_RESET", 6)) {
            for (int i = 0; i < 10; ++i) if (i != 7) native_r60[i] = 0;
            a += 6;
        }
        while (*a == ' ') ++a;
        if (*a >= '0' && *a <= '7') native_r60_sb_en = (uint32_t)(*a - '0');
        int w = snprintf(br, sizeof(br), "SBAF en=%u pid=%llu idleP=%llu preP=%llu busyP=%llu unbind=%llu noP=%llu runE=%llu runP=%llu same=%llu forced=%llu\n",
            (unsigned)native_r60_sb_en, (unsigned long long)native_r60[7], (unsigned long long)native_r60[0],
            (unsigned long long)native_r60[1], (unsigned long long)native_r60[2], (unsigned long long)native_r60[3],
            (unsigned long long)native_r60[4], (unsigned long long)native_r60[5], (unsigned long long)native_r60[6],
            (unsigned long long)native_r60[8], (unsigned long long)native_r60[9]);
        pdx_sock_send_all(cli, br, w > 0 ? (unsigned)w : 0);
        sock_close(cli);
        return;
    }

    /* NM-R58: BBDAF [0-3] -> pin backboardd pri>=47 threads to P cores (bit0) + force preempt IPI (bit1); BBDAF_RESET zeroes counters. */
    if ((!strncmp(cmd, "BBDAF", 5) && (PDX_DEV_DIAG || !cmd[5] || cmd[5] == ' ')) && &native_r58_bbd_en && &native_r58) {
        static char br[320];
        const char *a = cmd + 5;
        if (!strncmp(a, "_RESET", 6)) {
            for (int i = 0; i < 10; ++i) if (i != 7) native_r58[i] = 0;
            a += 6;
        }
        while (*a == ' ') ++a;
        if (*a >= '0' && *a <= '3') native_r58_bbd_en = (uint32_t)(*a - '0');
        uint64_t now_ns = 0;
        absolutetime_to_nanoseconds(mach_absolute_time(), &now_ns);
        int w = snprintf(br, sizeof(br), "BBDAF en=%u pid=%llu idleP=%llu preP=%llu busyP=%llu unbind=%llu noP=%llu runE=%llu runP=%llu same=%llu forced=%llu now_us=%llu\n",
            (unsigned)native_r58_bbd_en, (unsigned long long)native_r58[7], (unsigned long long)native_r58[0],
            (unsigned long long)native_r58[1], (unsigned long long)native_r58[2], (unsigned long long)native_r58[3],
            (unsigned long long)native_r58[4], (unsigned long long)native_r58[5], (unsigned long long)native_r58[6],
            (unsigned long long)native_r58[8], (unsigned long long)native_r58[9], (unsigned long long)(now_ns / 1000));
        pdx_sock_send_all(cli, br, w > 0 ? (unsigned)w : 0);
        sock_close(cli);
        return;
    }

    /* NM-R55: UINOE [mask] -> UI(pri>=47) off-A510 policy (bit0 choose busy P, bit1 E-core yield); UINOE_RESET zeroes. */
#if PDX_DEV_DIAG
    if (!strncmp(cmd, "UINOE", 5) && &native_r55_ui_en && &native_r55_ui) {
        static char ur[256];
        const char *a = cmd + 5;
        if (!strncmp(a, "_RESET", 6)) {
            memset((void *)native_r55_ui, 0, sizeof(native_r55_ui));
            a += 6;
        }
        while (*a == ' ') ++a;
        if (*a >= '0' && *a <= '3') native_r55_ui_en = (uint32_t)(*a - '0');
        uint64_t now_ns = 0;
        absolutetime_to_nanoseconds(mach_absolute_time(), &now_ns);
        int w = snprintf(ur, sizeof(ur), "UINOE en=%u pickP=%llu allP47=%llu eskip=%llu ecap=%llu eallP47=%llu ekeep=%llu now_us=%llu\n",
            (unsigned)native_r55_ui_en, (unsigned long long)native_r55_ui[0], (unsigned long long)native_r55_ui[1],
            (unsigned long long)native_r55_ui[2], (unsigned long long)native_r55_ui[3], (unsigned long long)native_r55_ui[4],
            (unsigned long long)native_r55_ui[5], (unsigned long long)(now_ns / 1000));
        pdx_sock_send_all(cli, ur, w > 0 ? (unsigned)w : 0);
        sock_close(cli);
        return;
    }

    /* NM-R64: VSPH [us|-1] [src 0|1] -> set the refresh-tick TE phase (-1 = free-running R29 tick) and print the TE counters;
     * VSTE -> counters + the last 64 tick samples "R i now cnt stamp other cfg flags report" (raw 19.2 MHz ticks). */
    if ((!strncmp(cmd, "VSPH", 4) || !strcmp(cmd, "VSTE")) && &native_r64_vsph && &native_r64_te && &native_r64_ring) {
        static char vr[8192];
        if (cmd[2] == 'P') {
            const char *a = cmd + 4;
            while (*a == ' ') ++a;
            if (*a == '-' || (*a >= '0' && *a <= '9')) {
                int neg = 0; long long v = 0;
                if (*a == '-') { neg = 1; ++a; }
                while (*a >= '0' && *a <= '9') { v = v * 10 + (*a - '0'); ++a; }
                if (neg) v = -1;
                if (v > 16667) v = 16667;
                while (*a == ' ') ++a;
                if (*a == '0' || *a == '1') native_r64_vsrc = (uint32_t)(*a - '0');
                native_r64_vsph = v;
            }
        }
        static uint64_t per[32]; unsigned np = (unsigned)(native_r64_te[21] < 32 ? native_r64_te[21] : 32);
        for (unsigned i = 0; i < np; ++i) per[i] = native_r64_per[i];
        for (unsigned i = 1; i < np; ++i) { uint64_t x = per[i]; unsigned j = i; while (j && per[j - 1] > x) { per[j] = per[j - 1]; --j; } per[j] = x; }
        uint64_t now_ns = 0;
        absolutetime_to_nanoseconds(mach_absolute_time(), &now_ns);
        int w = snprintf(vr, sizeof(vr), "VSPH ph=%lld src=%u n=%llu reads=%llu refused=%llu cfgoff=%llu stale=%llu oow=%llu preset=%llu locked=%llu fallback=%llu late=%llu nonmono=%llu cfg=%llx stamp=%llu cnt_stamp=%lld cnt_mach=%lld pq16=%llu anchor_n=%llu seasoned=%llu ivl=%llu frq=%llu k1n=%llu k1min=%llu k1med=%llu k1max=%llu ring=%llu now_us=%llu\n",
            (long long)native_r64_vsph, (unsigned)native_r64_vsrc, (unsigned long long)native_r64_te[0], (unsigned long long)native_r64_te[1],
            (unsigned long long)native_r64_te[2], (unsigned long long)native_r64_te[3], (unsigned long long)native_r64_te[4],
            (unsigned long long)native_r64_te[5], (unsigned long long)native_r64_te[6], (unsigned long long)native_r64_te[7],
            (unsigned long long)native_r64_te[8], (unsigned long long)native_r64_te[9], (unsigned long long)native_r64_te[20],
            (unsigned long long)native_r64_te[10], (unsigned long long)native_r64_te[11], (long long)native_r64_te[12],
            (long long)native_r64_te[13], (unsigned long long)native_r64_te[14], (unsigned long long)native_r64_te[15],
            (unsigned long long)native_r64_te[23], (unsigned long long)native_r64_te[18], (unsigned long long)native_r64_te[19],
            (unsigned long long)native_r64_te[21], (unsigned long long)native_r64_te[16], (unsigned long long)(np ? per[np / 2] : 0),
            (unsigned long long)native_r64_te[17], (unsigned long long)native_r64_ring_n, (unsigned long long)(now_ns / 1000));
        if (w < 0) w = 0;
        if (cmd[2] == 'T') {
            const uint64_t total = native_r64_ring_n, cnt = total < 64 ? total : 64;
            for (uint64_t k = 0; k < cnt && (unsigned)w + 160 < sizeof(vr); ++k) {
                const uint64_t idx = total - cnt + k, r = idx % 64;
                int n = snprintf(vr + w, sizeof(vr) - (unsigned)w, "R %llu %llu %llu %llu %llu %llx %llu %llu\n", (unsigned long long)idx,
                    (unsigned long long)native_r64_ring[r][0], (unsigned long long)native_r64_ring[r][1], (unsigned long long)native_r64_ring[r][2],
                    (unsigned long long)native_r64_ring[r][3], (unsigned long long)(native_r64_ring[r][4] & 0xffffffffull),
                    (unsigned long long)(native_r64_ring[r][4] >> 32), (unsigned long long)native_r64_ring[r][5]);
                if (n > 0) w += n;
            }
        }
        pdx_sock_send_all(cli, vr, (unsigned)w < sizeof(vr) ? (unsigned)w : sizeof(vr) - 1);
        sock_close(cli);
        return;
    }

    /* NM-R54 c1: K5SKIP [0|1] -> arm/disarm the k5 submit-time clean skip; prints its counters. */
    if (!strncmp(cmd, "K5SKIP", 6) && &native_r54_k5 && &native_r54_k5skip_en) {
        static char kr[256];
        const char *a = cmd + 6;
        while (*a == ' ') ++a;
        if (*a == '0' || *a == '1') native_r54_k5skip_en = (uint32_t)(*a - '0');
        uint64_t now_ns = 0;
        absolutetime_to_nanoseconds(mach_absolute_time(), &now_ns);
        int w = snprintf(kr, sizeof(kr), "K5SKIP en=%u unprimed=%llu skipped=%llu primed_off=%llu primes=%llu skip_n=%llu skip_kib=%llu now_us=%llu\n",
            (unsigned)native_r54_k5skip_en, (unsigned long long)native_r54_k5[0], (unsigned long long)native_r54_k5[1],
            (unsigned long long)native_r54_k5[2], (unsigned long long)native_r54_k5[3],
            (unsigned long long)(&native_r26_k5skip ? native_r26_k5skip[0] : 0),
            (unsigned long long)(&native_r26_k5skip ? native_r26_k5skip[1] : 0), (unsigned long long)(now_ns / 1000));
        pdx_sock_send_all(cli, kr, w > 0 ? (unsigned)w : 0);
        sock_close(cli);
        return;
    }

    /* NM-R53: K5 -> k5 (ImportWritten) submit-time work by BO size + top BOs; K5_RESET -> zero. Read-only. */
    if ((!strcmp(cmd, "K5") || !strcmp(cmd, "K5_RESET")) && &native_r53_k5 && &native_r53_k5bo) {
        static char kr[8192];
        if (cmd[2] == '_') {
            memset((void *)native_r53_k5, 0, sizeof(native_r53_k5));
            memset((void *)native_r53_k5bo, 0, sizeof(native_r53_k5bo));
            native_r53_k5bo_drop = 0;
        }
        uint64_t now_ns = 0;
        absolutetime_to_nanoseconds(mach_absolute_time(), &now_ns);
        int w = snprintf(kr, sizeof(kr), "K5 now_us=%llu bo_drop=%llu\nbucket matched cleaned kib tag0 no_hdr alias conflict user0 seed gpuw partial ws\n",
            (unsigned long long)(now_ns / 1000), (unsigned long long)native_r53_k5bo_drop);
        unsigned len = w > 0 ? (unsigned)w : 0;
        for (unsigned b = 0; b < 8; b++) {
            w = snprintf(kr + len, sizeof(kr) - len, " B%u", b);
            if (w > 0) len += (unsigned)w;
            for (unsigned f = 0; f < 12; f++) {
                w = snprintf(kr + len, sizeof(kr) - len, " %llu", (unsigned long long)native_r53_k5[b][f]);
                if (w > 0) len += (unsigned)w;
            }
            if (len < sizeof(kr) - 1) kr[len++] = '\n';
        }
        w = snprintf(kr + len, sizeof(kr) - len, "bo: key bytes matched cleaned kib tag0 flags vm\n");
        if (w > 0) len += (unsigned)w;
        for (unsigned i = 0; i < 24 && len + 200 < sizeof(kr); i++) if (native_r53_k5bo[i][0]) {
            w = snprintf(kr + len, sizeof(kr) - len, " O %llx %llu %llu %llu %llu %llu %llx %llx\n",
                (unsigned long long)(native_r53_k5bo[i][0] & 0xffffffffull), (unsigned long long)native_r53_k5bo[i][1],
                (unsigned long long)native_r53_k5bo[i][2], (unsigned long long)native_r53_k5bo[i][3],
                (unsigned long long)native_r53_k5bo[i][4], (unsigned long long)native_r53_k5bo[i][5],
                (unsigned long long)native_r53_k5bo[i][6], (unsigned long long)native_r53_k5bo[i][7]);
            if (w > 0) len += (unsigned)w;
        }
        pdx_sock_send_all(cli, kr, len);
        sock_close(cli);
        return;
    }
#endif

    /* NM-R57: FRM_PID <pid> -> track only this GPU owner (0 = any).
     * FRM [since] -> "FRM now_us= idx= pid=\n" then one line per frame after <since> (max 512, oldest first):
     * "i v c0 call sub0 sub1 pack kick done latch cmpl" (us; c0/call/sub0/sub1/kick/done/latch/cmpl as v-relative signed, 'x' = 0). */
    if ((!strncmp(cmd, "FRM_PID", 7) && (PDX_DEV_DIAG || !cmd[7] || cmd[7] == ' ')) && &r57_pid) {
        static char pr[96];
        const char *a = cmd + 7;
        while (*a == ' ') a++;
        if (*a >= '0' && *a <= '9') { uint32_t v = 0; while (*a >= '0' && *a <= '9') v = v * 10 + (uint32_t)(*a++ - '0'); r57_pid = v; }
        int w = snprintf(pr, sizeof(pr), "FRM_PID pid=%u\n", (unsigned)r57_pid);
        pdx_sock_send_all(cli, pr, w > 0 ? (size_t)w : 0);
        sock_close(cli);
        return;
    }
    if ((!strncmp(cmd, "FRM", 3) && (PDX_DEV_DIAG || !cmd[3] || cmd[3] == ' ')) && &native_r57_frm && &native_r57_idx) {
        static char fr[8192];
        uint64_t now_ns = 0, since = 0;
        absolutetime_to_nanoseconds(mach_absolute_time(), &now_ns);
        const char *a = cmd + 3;
        while (*a == ' ') a++;
        while (*a >= '0' && *a <= '9') since = since * 10 + (uint64_t)(*a++ - '0');
        const uint64_t n = native_r57_idx;
        uint64_t k = n > 512 ? n - 512 : 0;
        if (since + 1 > k) k = since + 1 > n ? n : since + 1;
        if (since == 0) k = n > 512 ? n - 512 : 0;
        int w = snprintf(fr, sizeof(fr), "FRM now_us=%llu idx=%llu pid=%u\n", (unsigned long long)(now_ns / 1000),
            (unsigned long long)n, &r57_pid ? (unsigned)r57_pid : 0u);
        unsigned len = w > 0 ? (unsigned)w : 0;
        for (; k < n; k++) {
            volatile uint64_t *e = native_r57_frm[k & 511];
            const uint64_t v = e[0];
            long long d[8];
            const int ix[8] = {1, 2, 3, 4, 6, 7, 8, 9};
            for (int j = 0; j < 8; j++) d[j] = e[ix[j]] ? (long long)(e[ix[j]] - v) : 0x7fffffffLL;
            char t[8][16];
            for (int j = 0; j < 8; j++) { if (d[j] == 0x7fffffffLL) { t[j][0] = 'x'; t[j][1] = 0; } else snprintf(t[j], sizeof(t[j]), "%lld", d[j]); }
            if (len + 200 > sizeof(fr)) { pdx_sock_send_all(cli, fr, len); len = 0; }
            w = snprintf(fr + len, sizeof(fr) - len, "%llu %llu %s %s %s %s %llx %s %s %s %s\n",
                (unsigned long long)k, (unsigned long long)v, t[0], t[1], t[2], t[3], (unsigned long long)e[5],
                t[4], t[5], t[6], t[7]);
            if (w > 0) len += (unsigned)w;
        }
        pdx_sock_send_all(cli, fr, len);
        sock_close(cli);
        return;
    }

    /* NM-R59 c1: FRX [since] -> "FRX idx=\n" then "i x0 .. x21" (hex) per frame after <since> (same index as FRM). */
    if ((!strncmp(cmd, "FRX", 3) && (PDX_DEV_DIAG || !cmd[3] || cmd[3] == ' ')) && &native_r59_frm && &native_r57_idx) {
        static char xr[8192];
        uint64_t since = 0;
        const char *a = cmd + 3;
        while (*a == ' ') a++;
        while (*a >= '0' && *a <= '9') since = since * 10 + (uint64_t)(*a++ - '0');
        const uint64_t n = native_r57_idx;
        uint64_t k = n > 512 ? n - 512 : 0;
        if (since + 1 > k) k = since + 1 > n ? n : since + 1;
        if (since == 0) k = n > 512 ? n - 512 : 0;
        int w = snprintf(xr, sizeof(xr), "FRX idx=%llu n=52\n", (unsigned long long)n);
        unsigned len = w > 0 ? (unsigned)w : 0;
        for (; k < n; k++) {
            volatile uint64_t *e = native_r59_frm[k & 511];
            if (len + 1000 > sizeof(xr)) { pdx_sock_send_all(cli, xr, len); len = 0; }
            w = snprintf(xr + len, sizeof(xr) - len, "%llu", (unsigned long long)k);
            if (w > 0) len += (unsigned)w;
            for (int j = 0; j < 52; j++) {
                w = snprintf(xr + len, sizeof(xr) - len, " %llx", (unsigned long long)e[j]);
                if (w > 0) len += (unsigned)w;
            }
            xr[len++] = '\n';
        }
        pdx_sock_send_all(cli, xr, len);
        sock_close(cli);
        return;
    }

    /* NM-R33 c1: LONG -> long frame counters + 64-entry ring (end_us:period_us), oldest first. */
    if ((!strncmp(cmd, "LONG", 4) && (PDX_DEV_DIAG || !cmd[4] || cmd[4] == ' ')) && &native_r33_lc && &native_r33_long) {
        static char lr[2560];
        uint64_t now_ns = 0;
        absolutetime_to_nanoseconds(mach_absolute_time(), &now_ns);
        const uint64_t n = native_r33_lc[3];
        int w = snprintf(lr, sizeof(lr), "LONG now_us=%llu n25=%llu n50=%llu n100=%llu idx=%llu\n",
            (unsigned long long)(now_ns / 1000), (unsigned long long)native_r33_lc[0],
            (unsigned long long)native_r33_lc[1], (unsigned long long)native_r33_lc[2], (unsigned long long)n);
        unsigned len = w > 0 ? (unsigned)w : 0;
        for (uint64_t k = (n > 64 ? n - 64 : 0); k < n && len + 48 < sizeof(lr); k++) {
            w = snprintf(lr + len, sizeof(lr) - len, "%llu:%llu\n",
                (unsigned long long)native_r33_long[k & 63][0], (unsigned long long)native_r33_long[k & 63][1]);
            if (w > 0) len += (unsigned)w;
        }
        pdx_sock_send_all(cli, lr, len);
        sock_close(cli);
        return;
    }

    /* NM-R34: SHOT [step 1-8] -> text header line + raw BGRA rows of the GOP scanout (read-only).
     * Reads SSPP0/1 SRC0 (+0x14) and stride (+0x24); only copies when both scan the GOP 0xb8000000 surface,
     * otherwise replies "SHOT busy" (direct flip in progress; host retries). Never writes DPU registers. */
    if ((!strncmp(cmd, "SHOT", 4) && (PDX_DEV_DIAG || !cmd[4] || cmd[4] == ' '))) {
        static volatile uint32_t *shot_mdp;
        static const volatile uint32_t *shot_fb;
        const uint32_t shot_w = 1096, shot_h = 2560, shot_stride = 4384;
        unsigned step = 1;
        const char *q = cmd + 4;
        while (*q == ' ') q++;
        if (*q >= '1' && *q <= '8') step = (unsigned)(*q - '0');
        if (!shot_mdp) shot_mdp = (volatile uint32_t *)ml_io_map(0xae05000, 0x3000);
        if (!shot_fb) shot_fb = (const volatile uint32_t *)ml_io_map(0xb8000000, (vm_size_t)shot_stride * shot_h);
        static char hdr[160];
        const uint32_t a0 = shot_mdp ? shot_mdp[0x14 / 4] : 0, a1 = shot_mdp ? shot_mdp[(0x2000 + 0x14) / 4] : 0;
        const uint32_t s0 = shot_mdp ? shot_mdp[0x24 / 4] : 0;
        extern void *pdx_cb5_shot_acquire(uint32_t, unsigned *) __attribute__((weak_import));
        extern unsigned pdx_cb5_shot_read(void *, uint64_t, void *, unsigned) __attribute__((weak_import));
        extern void pdx_cb5_shot_release(void *) __attribute__((weak_import));
        void *slot = 0;
        unsigned slot_stride = 0;
        const bool gop = shot_mdp && shot_fb && a0 == 0xb8000000u && a1 == 0xb8000000u && s0 == shot_stride;
        if (!gop && shot_mdp && a0 == a1 && &pdx_cb5_shot_acquire)
            slot = pdx_cb5_shot_acquire(a0, &slot_stride);
        if (!gop && !slot) {
            int w = snprintf(hdr, sizeof(hdr), "SHOT busy a0=%08x a1=%08x stride=%u\n", a0, a1, s0);
            if (w > 0) pdx_sock_send_all(cli, hdr, (size_t)w);
            sock_close(cli);
            return;
        }
        const uint32_t ow = shot_w / step, oh = shot_h / step;
        int w = snprintf(hdr, sizeof(hdr), "SHOT ok w=%u h=%u step=%u fmt=bgra src=%s a0=%08x\n",
                         ow, oh, step, gop ? "gop" : "slot", a0);
        if (w > 0) pdx_sock_send_all(cli, hdr, (size_t)w);
        static uint32_t shot_row[1096], shot_line[1152];
        for (uint32_t y = 0; y < oh; y++) {
            if (gop) {
                const volatile uint32_t *src = shot_fb + (size_t)y * step * (shot_stride / 4);
                for (uint32_t x = 0; x < ow; x++) shot_row[x] = src[x * step];
            } else {
                memset(shot_line, 0, sizeof(shot_line));
                pdx_cb5_shot_read(slot, (uint64_t)y * step * slot_stride, shot_line, shot_w * 4);
                for (uint32_t x = 0; x < ow; x++) shot_row[x] = shot_line[x * step];
            }
            pdx_sock_send_all(cli, (const char *)shot_row, (size_t)ow * 4);
        }
        if (slot) pdx_cb5_shot_release(slot);
        sock_close(cli);
        return;
    }

    /* NM-R56: read-only export under /var: FLS <dir> [start] -> "<d_type>\t<name>" lines + "err= next=";
     * FGET <file> [off] -> "FGET err= size= off= len=\n" + up to 256 KiB raw bytes. */
    if ((!strncmp(cmd, "FLS ", 4) || !strncmp(cmd, "FGET ", 5)) && &native_fs_ls && &native_fs_read) {
        static char fs_buf[262144];
        const bool get = cmd[1] == 'G';
        const char *q = cmd + (get ? 5 : 4);
        while (*q == ' ') q++;
        static char path[232];
        unsigned i = 0;
        while (*q > ' ' && i < sizeof(path) - 1) {
            char c = *q++;
            if (c == '%' && q[0] == '2' && q[1] == '0') { c = ' '; q += 2; } /* NM-R67 */
            path[i++] = c;
        }
        path[i] = 0;
        while (*q == ' ') q++;
        uint64_t num = 0;
        while (*q >= '0' && *q <= '9') num = num * 10 + (uint64_t)(*q++ - '0');
        bool dotdot = false;
        for (unsigned k = 0; k + 1 < i; k++) dotdot |= path[k] == '.' && path[k + 1] == '.';
        if ((strncmp(path, "/var/", 5) && strncmp(path, "/private/var/", 13)) || dotdot) {
            pdx_sock_send_all(cli, "FS denied\n", 10);
        } else if (!get) {
            unsigned len = native_fs_ls(path, (unsigned)num, fs_buf, sizeof(fs_buf));
            pdx_sock_send_all(cli, fs_buf, len);
        } else {
            unsigned n = 0;
            uint64_t size = 0;
            int err = native_fs_read(path, num, fs_buf, sizeof(fs_buf), &n, &size);
            static char hdr[112];
            int w = snprintf(hdr, sizeof(hdr), "FGET err=%d size=%llu off=%llu len=%u\n", err,
                             (unsigned long long)size, (unsigned long long)num, n);
            if (w > 0) pdx_sock_send_all(cli, hdr, (size_t)w);
            if (!err && n) pdx_sock_send_all(cli, fs_buf, n);
        }
        sock_close(cli);
        return;
    }

    /* NM-R69 c1: LSDW [start] | LSDW_RESET | LSDW_ON | LSDW_OFF | LSDW_TARGET <name>: write-class syscall table */
#if PDX_DEV_DIAG
    if (!strncmp(cmd, "LSDW", 4) && &native_r69_dump) {
        static char lw_resp[32768];
        const char *q = cmd + 4;
        char what[24];
        unsigned start = 0;
        what[0] = 0;
        if (*q == '_') {
            q++;
            if (!strncmp(q, "TARGET ", 7)) {
                q += 7;
                while (*q == ' ') q++;
                memcpy(what, "TARGET ", 7);
                strlcpy(what + 7, q, sizeof(what) - 7);
            } else {
                strlcpy(what, q, sizeof(what));
            }
        } else {
            while (*q == ' ') q++;
            while (*q >= '0' && *q <= '9') start = start * 10 + (unsigned)(*q++ - '0');
        }
        unsigned len = native_r69_dump(what, start, lw_resp, sizeof(lw_resp));
        pdx_sock_send_all(cli, lw_resp, len);
        sock_close(cli);
        return;
    }
#endif

    /* NM-R31: HEALTH PATHS|EXITS|CPU <start> */
    if ((!strncmp(cmd, "HEALTH ", 7) || (!PDX_DEV_DIAG && !strcmp(cmd, "HEALTH"))) && &native_health_dump) {
        static char nh_resp[32768];
        const char *q = (PDX_DEV_DIAG || cmd[6]) ? cmd + 7 : "CPU";
        char what[8];
        unsigned i = 0, start = 0;
        while (*q > ' ' && i < sizeof(what) - 1) what[i++] = *q++;
        what[i] = 0;
        while (*q == ' ') q++;
        while (*q >= '0' && *q <= '9') start = start * 10 + (unsigned)(*q++ - '0');
        unsigned len = native_health_dump(what, start, nh_resp, sizeof(nh_resp));
        pdx_sock_send_all(cli, nh_resp, len);
        sock_close(cli);
        return;
    }

#if PDX_DEV_DIAG
    if (!strncmp(cmd, "KILL ", 5)) {   /* NM-R50 c33 */
        const char *target = cmd + 5;
        while (*target == ' ') ++target;
        static char kb[96];
        size_t n = pdx_kill(kb, sizeof(kb), target);
        pdx_sock_send_all(cli, kb, n);
        sock_close(cli);
        return;
    }
#endif

    if (!strncmp(cmd, "IMAGES ", 7)) {
        const char *target = cmd + 7;
        while (*target == ' ') ++target;
        static char im_buf[16384];
        size_t n = pdx_format_images(im_buf, sizeof(im_buf), target);
        pdx_sock_send_all(cli, im_buf, n);
        sock_close(cli);
        return;
    }

#if PDX_DEV_DIAG
    if (!strncmp(cmd, "BT ", 3)) {
        const char *target = cmd + 3;
        while (*target == ' ') ++target;
        static char bt_buf[8192];
        size_t n = !strcmp(target,"SBONCE") ? pdx_once87(bt_buf,sizeof(bt_buf)) : pdx_format_bt(bt_buf, sizeof(bt_buf), target);
        pdx_sock_send_all(cli, bt_buf, n);
        sock_close(cli);
        return;
    }
#endif

    if (!strcmp(cmd, "BENCH_SWIPE")) {
        int result = &native_hid_input_test_gesture
            ? native_hid_input_test_gesture(822u, 3750u, 822u, 300u, 20000u)
            : -1;
        const char *response = result == 0 ? "OK BENCH_SWIPE queued duration_ms=20000\n" :
            (result == -2 ? "ERR BENCH_SWIPE busy\n" : "ERR BENCH_SWIPE unavailable\n");
        pdx_sock_send_all(cli, response, strlen(response));
        sock_close(cli);
        return;
    }

#if PDX_DEV_DIAG
    const char *help = "ERR cmds: STATUS PERF BT BL LOG GESTURE GESTURE_STATUS BENCH_SWIPE VSYNC FASTBOOT REBOOT\n";
#else
    const char *help = "ERR unknown or disabled command\n";
#endif
    pdx_sock_send_all(cli, help, strlen(help));
    sock_close(cli);
}

static void pdx_usb_ctl_thread(void *arg, wait_result_t wr) {
    (void)arg;
    (void)wr;
    pdx_socket_t srv = NULL;
    pdx_errno_t err = 0;

    for (unsigned attempt = 0; attempt < 120; ++attempt) {
        if (srv) {
            sock_close(srv);
            srv = NULL;
        }
        err = sock_socket(PDX_PF_INET, PDX_SOCK_STREAM, PDX_IPPROTO_TCP, NULL, NULL, &srv);
        if (err != 0 || !srv) {
            IOSleep(1000);
            continue;
        }
        int one = 1;
        (void)sock_setsockopt(srv, PDX_SOL_SOCKET, PDX_SO_REUSEADDR, &one, (int)sizeof(one));
        struct pdx_sockaddr_in sin;
        memset(&sin, 0, sizeof(sin));
        sin.sin_len = (uint8_t)sizeof(sin);
        sin.sin_family = (uint8_t)PDX_PF_INET;
        sin.sin_port = (uint16_t)(((PDX_CTL_PORT & 0xffu) << 8) | ((PDX_CTL_PORT >> 8) & 0xffu));
        sin.sin_addr = 0x0100007fu; /* 127.0.0.1 in network byte order */
        err = sock_bind(srv, &sin);
        if (err == 0) {
            err = sock_listen(srv, 4);
            if (err == 0) break;
        }
        if ((attempt % 10u) == 0u) {
            printf("[pdx-usb] ctl bind/listen retry=%u err=%d\n", attempt, (int)err);
        }
        IOSleep(1000);
    }

    if (err != 0 || !srv) {
        printf("[pdx-usb] ctl failed to listen on 127.0.0.1:%u err=%d\n", PDX_CTL_PORT, (int)err);
        if (srv) sock_close(srv);
        thread_terminate(current_thread());
        return;
    }

    printf("[pdx-usb] ctl listening on 127.0.0.1:%u\n", PDX_CTL_PORT);
    for (;;) {
        pdx_socket_t cli = NULL;
        struct pdx_sockaddr_in peer;
        memset(&peer, 0, sizeof(peer));
        err = sock_accept(srv, &peer, (int)sizeof(peer), 0, NULL, NULL, &cli);
        if (err != 0 || !cli) {
            IOSleep(100);
            continue;
        }
        pdx_handle_ctl_client(cli);
    }
}

void pdx_usb_start_ctl_server(void) {
    thread_t thr = NULL;
    if (kernel_thread_start(pdx_usb_ctl_thread, NULL, &thr) == KERN_SUCCESS) {
        thread_deallocate(thr);
    }
}
'''
    import c41_hwm
    import os
    if os.environ.get("PDX_HOTPATH_DIAG", os.environ.get("PDX_DEV_DIAG", "1")) == "0":
        start = code.index("        if (&native_r29_iomfb_sel) {")
        end = code.index('        PERF_APPEND("disp_pm:', start)
        code = code[:start] + code[end:]
        # This patch can be used without the wider device-command trim.
        for name in ("FSOBS", "SYSC", "USTK", "MKTA", "SBLK", "SCST", "LSDW"):
            needle = 'cmd, "' + name + '"'
            pos = code.index(needle, code.index("static void pdx_handle_ctl_client("))
            start = code.rindex("\n    if (", 0, pos)
            end = code.index("\n    }", pos) + len("\n    }")
            code = code[:start] + code[end:]
        for decl in ("static char pr[16384];", "static char rr[1536];"):
            assert code.count(decl) == 1
            code = code.replace(decl, "extern void pdx_arm_accounting(void);\n        pdx_arm_accounting();\n        " + decl)
    out_path.write_text(c41_hwm.reader(code))
    return out_path

def verify_xdci_vtable_and_build_bindings(
    dwc3_raw_obj: Path,
    abi: dict,
    out_dir: Path,
    display_tools_mod,
    clang_bin: Path,
    sysroot: Path,
    run_cmd,
    cwd: Path,
    log_dir: Path,
) -> tuple[Path, Path]:
    """Verify all 280 QcomDwc3Xdci vtable PAC discriminators and emit AppleUSBXDCI bindings."""
    slots = [(int(t, 16), int(d, 16)) for t, d in abi['slots']]
    pure = set(abi['pure_slots'])
    base = abi['base_slots']
    bindings = {n: int(v, 16) for n, v in abi['bindings'].items()}

    raw = dwc3_raw_obj.read_bytes()
    found = display_tools_mod._macho_object_symbols(raw)
    vtable = display_tools_mod._macho_object_vtable(raw, found, '__ZTV12QcomDwc3Xdci', len(slots))
    if not all(vtable):
        missing = [i for i, e in enumerate(vtable) if e is None]
        raise ValueError(f'Missing vtable slots in QcomDwc3.o (__ZTV12QcomDwc3Xdci): {missing[:10]}')

    owned, inherited = [], []
    for i, (name, word) in enumerate(vtable):
        # Verify ARM64_RELOC_AUTHENTICATED_POINTER: auth=1 (bit 63), addr_div=1 (bit 48), key=IA (bits 50:49 == 0)
        is_auth = bool((word >> 63) and ((word >> 48) & 1) and (((word >> 49) & 3) == 0))
        div = (word >> 32) & 0xffff
        if not is_auth or div != slots[i][1]:
            raise ValueError(
                f'__ZTV12QcomDwc3Xdci slot {i} ({name}) PAC mismatch: '
                f'auth={is_auth} div={div:#x} expected={slots[i][1]:#x}'
            )
        if name.startswith(('__ZN12QcomDwc3Xdci', '__ZNK12QcomDwc3Xdci')):
            owned.append(i)
        elif '12AppleUSBXDCI' in name:
            if i in pure:
                raise ValueError(f'Pure slot {i} ({name}) not overridden by QcomDwc3Xdci')
            if name in bindings and bindings[name] != slots[i][0]:
                raise ValueError(f'Conflicting binding for {name}: {bindings[name]:#x} != {slots[i][0]:#x}')
            bindings[name] = slots[i][0]
        else:
            if i >= base:
                raise ValueError(f'Unexpected inherited non-XDCI slot {i} ({name}) >= {base}')
            inherited.append(i)

    if not (pure <= set(owned)):
        raise ValueError(f'Pure slots not implemented by QcomDwc3Xdci: {sorted(pure - set(owned))}')

    # Bind any direct super-calls (e.g. AppleUSBXDCI::start, XDCI_DESIRED_POWER, XDCI_CONTROLLER_RESET)
    slot_by_div = {d: i for i, (_, d) in enumerate(slots)}
    undefined = {n for n, _, k in found if k == 1 and '12AppleUSBXDCI' in n}
    for name in sorted(undefined - set(bindings)):
        div = display_tools_mod.discriminator(name[1:])
        slot = slot_by_div.get(div)
        if slot is None or slot in pure:
            raise ValueError(f'Unbound AppleUSBXDCI import {name} (div={div:#x}, slot={slot})')
        bindings[name] = slots[slot][0]

    DATA = {'__ZN12AppleUSBXDCI10gMetaClassE', '__ZTV12AppleUSBXDCI'}
    text_s, addr_s = '.text\n.p2align 2\n', ''
    for name, va in sorted(bindings.items()):
        if name in DATA:
            addr_s += f'.globl {name}\n.set {name}, {va:#x}\n'
        else:
            addr_s += f'.globl {name}.original\n.set {name}.original, {va:#x}\n'
            text_s += f'.globl {name}\n{name}:\n bti c\n b {name}.original\n'

    bind_s = out_dir / 'usb-bindings.S'
    addr_path_s = out_dir / 'usb-addresses.S'
    bind_s.write_text(text_s)
    addr_path_s.write_text(addr_s)
    bind_o = out_dir / 'usb-bindings.o'
    addr_o = out_dir / 'usb-addresses.o'
    for src_s, dst_o, label in ((bind_s, bind_o, 'usb-bindings'), (addr_path_s, addr_o, 'usb-addresses')):
        cmd = [str(clang_bin), '--target=arm64e-apple-ios27.0', '-isysroot', str(sysroot), '-c', str(src_s), '-o', str(dst_o)]
        run_cmd(cmd, cwd, log_dir / f'asm-{label}.log')

    print(
        f'Verified QcomDwc3Xdci PAC vtable ({len(slots)} slots: {len(owned)} owned, '
        f'{len(inherited)} inherited, {len(bindings)} bindings)',
        flush=True,
    )
    return bind_o, addr_o


def build_pdx_usb_archive(
    *,
    sheng: Path,
    tree: Path,
    kc_path: Path,
    prelink_dir: Path,
    out_dir: Path,
    log_dir: Path,
    c_rec: dict,
    cpp_rec: dict,
    ar_bin: Path,
    objcopy_bin: Path,
    build_cmd_from_record,
    strip_mod_init,
    run_cmd,
) -> Path:
    """Build PDX234 Device-only QcomDwc3 + AppleUSBXDCI bindings + QcomRpmh + PdxUsbProbe archive."""
    import stage3_display_builder

    out_dir.mkdir(parents=True, exist_ok=True)
    log_dir.mkdir(parents=True, exist_ok=True)

    dwc3_dir = sheng / 'drivers/QcomDwc3'
    if not (dwc3_dir / 'QcomDwc3.cpp').is_file():
        raise FileNotFoundError(f'Missing QcomDwc3.cpp in {dwc3_dir}')

    abi = build_d27_usb_xdci_abi(
        kc_path=kc_path,
        template_abi_path=sheng / 'scripts/usb-xdci-24A446.json',
        prelink_dir=prelink_dir,
        display_tools_mod=stage3_display_builder,
        out_abi_path=out_dir / 'usb-xdci-24A446.json',
    )
    generate_xdci_header(abi, out_dir / 'OriginalUsbXdciABI.h')
    dwc3_cpp = stage_pdx234_dwc3_sources(dwc3_dir, out_dir)
    probe_cpp = generate_pdx_usb_probe_cpp(out_dir / 'PdxUsbProbe.cpp')

    inc = [
        '-I', str(out_dir),
        '-I', str(dwc3_dir),
        '-I', str(sheng / 'package'),
    ]
    warn = [
        '-Wno-unused-function',
        '-Wno-unused-parameter',
        '-Wno-shadow-header',
        '-Wno-missing-designated-field-initializers',
        '-Wno-unused-but-set-global',
        '-Wno-deprecated-declarations',
        '-Wno-sign-conversion',
        '-Wno-c99-designator',
        '-Wno-missing-braces',
    ]

    cwd_cpp = Path(cpp_rec['directory'])
    cwd_c = Path(c_rec['directory'])

    dwc3_raw_obj = out_dir / 'QcomDwc3.o'
    cmd_dwc3 = build_cmd_from_record(cpp_rec, dwc3_cpp, dwc3_raw_obj, inc, {}, warn)
    run_cmd(cmd_dwc3, cwd_cpp, log_dir / 'compile-QcomDwc3.log')
    dwc3_late_obj = out_dir / 'QcomDwc3.late.o'
    strip_mod_init(objcopy_bin, dwc3_raw_obj, dwc3_late_obj, 'QcomDwc3.cpp')

    clang_bin = Path(cpp_rec['arguments'][0])
    bind_o, addr_o = verify_xdci_vtable_and_build_bindings(
        dwc3_raw_obj,
        abi,
        out_dir,
        stage3_display_builder,
        clang_bin=clang_bin,
        sysroot=tree / '.cache/fakeroot',
        run_cmd=run_cmd,
        cwd=cwd_cpp,
        log_dir=log_dir,
    )

    probe_obj = out_dir / 'PdxUsbProbe.o'
    run_cmd(build_cmd_from_record(cpp_rec, probe_cpp, probe_obj, inc, {}, warn), cwd_cpp, log_dir / 'compile-PdxUsbProbe.log')

    daemon_probe_c = generate_pdx_usb_daemon_probe_c(out_dir / 'PdxUsbDaemonProbe.c')
    from sysfix import pdx_hotload
    pdx_hotload.add_usb_command(daemon_probe_c)
    import os as _os
    if _os.getenv('PDX_HAP_MODE')=='3' and _os.getenv('PDX_HAP_IOS_BRIDGE')=='1':
        import secrets
        ticket=secrets.token_hex(24)
        dest=out_dir / '.c5-ticket'
        dest.write_text(ticket)
        dest.chmod(0o600)
        hook='    if (!strcmp(cmd, "PWR")) {'
        once=r'''    if (!strcmp(cmd, "HAP_ONCE @ticket@")) {
        extern int pdx_hap_once(void);
        const char *answer=pdx_hap_once() ? "OK ONCE\n" : "ERR CLOSED\n";
        pdx_sock_send_all(cli,answer,strlen(answer));
        sock_close(cli);
        return;
    }
'''
        src=daemon_probe_c.read_text()
        assert src.count(hook)==1
        daemon_probe_c.write_text(src.replace(hook,once.replace('@ticket@',ticket)+hook))

    daemon_probe_obj = out_dir / 'PdxUsbDaemonProbe.o'
    run_cmd(build_cmd_from_record(c_rec, daemon_probe_c, daemon_probe_obj, inc, {}, [*warn, '-mgeneral-regs-only', '-fstack-usage']), cwd_c, log_dir / 'compile-PdxUsbDaemonProbe.log')

    rpmh_obj = out_dir / 'QcomRpmh.o'
    run_cmd(build_cmd_from_record(c_rec, sheng / 'package/QcomRpmh.c', rpmh_obj, inc, {}, warn), cwd_c, log_dir / 'compile-QcomRpmh.log')

    objs = [dwc3_late_obj, bind_o, addr_o, probe_obj, daemon_probe_obj, rpmh_obj]
    archive = out_dir / 'libQcomDwc3.late.a'
    archive.unlink(missing_ok=True)
    subprocess.run([str(ar_bin), 'rcs', str(archive), *(str(o) for o in objs)], check=True)
    print(f'Built {archive} ({archive.stat().st_size} bytes, {len(objs)} objects)', flush=True)
    return archive


def emit_d27_usb_symbols_fixture(
    *,
    kc_path: Path,
    native_macho: Path,
    prelink_dir: Path,
    out_fixture_path: Path,
) -> Path:
    """Emit verified D27 24A446 USB Device KPI symbol overrides before prelink probe."""
    sys.path.insert(0, str(prelink_dir))
    from kc_image import Image

    kc_raw = kc_path.read_bytes()
    kc_sha = hashlib.sha256(kc_raw).hexdigest()
    if kc_sha != D27_KC_SHA256:
        raise ValueError(f'Unexpected D27 kernelcache sha256: {kc_sha}')

    kc = Image(kc_raw)
    kern = Image(kc_raw, kc.entries['com.apple.kernel'][1])
    fstarts = kern.function_starts()
    fend = {fstarts[i]: fstarts[i + 1] for i in range(len(fstarts) - 1)}

    usb_kpi = [
        (
            0xfffffff00a1f52f8,
            '_ml_io_read32',
            '12-byte bti c; ldr w0, [x0]; ret immediately preceding _ml_io_read64 and _ml_io_write.',
        ),
        (
            0xfffffff00a1f5304,
            '_ml_io_read64',
            '12-byte bti c; ldr x0, [x0]; ret immediately preceding _ml_io_write.',
        ),
        (
            0xfffffff00a71ebf4,
            '_mbuf_datastart',
            '48-byte helper after _mbuf_len returning m_dat (+224) or ext_buf (+32) by M_EXT bit.',
        ),
        (
            0xfffffff00a71ec24,
            '_mbuf_setdata',
            '104-byte helper between _mbuf_datastart and _mbuf_maxlen validating data bounds or returning EINVAL (22).',
        ),
        (
            0xfffffff00a9269bc,
            '__ZN24IOBufferMemoryDescriptor22inTaskWithPhysicalMaskEP4taskjyy',
            '208-byte 4-arg factory allocating IOBufferMemoryDescriptor and calling initWithPhysicalMask(task, options, capacity, 1, physicalMask) at slot +0x128/0x1c03.',
        ),
        (
            0xfffffff00a946990,
            '_PEGetMachineName',
            '84-byte wrapper after printDictionaryKeys dispatching IOPlatformExpert::getMachineName at slot +0x5b0 (div 0x69ff).',
        ),
    ]

    nm_out = subprocess.check_output(
        ['/opt/unixnu-linux/llvm/bin/llvm-nm', '--defined-only', str(native_macho)],
        text=True,
    )
    native_syms = {ln.split()[2] for ln in nm_out.splitlines() if len(ln.split()) >= 3}
    functions = []
    for orig, sym, evidence in usb_kpi:
        if sym not in native_syms:
            raise ValueError(f'Missing native USB KPI symbol {sym} in {native_macho}')
        orig_sha = hashlib.sha256(kc.read(orig, fend[orig] - orig)).hexdigest()
        functions.append({
            'original': hex(orig),
            'original_sha256': orig_sha,
            'native_symbol': sym,
            'addend': 0,
            'evidence': evidence,
        })

    payload = {
        'inputs': {'kernelcache_sha256': kc_sha, 'entry': 'com.apple.kernel'},
        'functions': functions,
        'data': [],
    }
    out_fixture_path.parent.mkdir(parents=True, exist_ok=True)
    out_fixture_path.write_text(json.dumps(payload, indent=2) + '\n')
    print(f'Emitted {out_fixture_path}: {len(functions)} USB KPI functions', flush=True)

    # Fix mis-mapped IOEventSource::C2 in staged fileset-24A446-clean-symbols.json:
    # D27 0xfffffff00a91d48c sets [x0+8]=1 (retainCount) and [x0]=IOEventSource::vtable,
    # which is __ZN13IOEventSourceC2EPK11OSMetaClass (called by AppleUSBDeviceMux's
    # IOSocketEventSource::withSocket), NOT __ZN13IOEventSource9MetaClassC1Ev.
    clean_fixture = out_fixture_path.parent / 'fileset-24A446-clean-symbols.json'
    if clean_fixture.exists():
        c2_sym = '__ZN13IOEventSourceC2EPK11OSMetaClass'
        if c2_sym not in native_syms:
            raise ValueError(f'Missing native symbol {c2_sym} in {native_macho}')
        clean_data = json.loads(clean_fixture.read_text())
        patched = False
        for entry in clean_data.get('functions', []):
            if entry.get('original') == '0xfffffff00a91d48c':
                entry['native_symbol'] = c2_sym
                entry['evidence'] = (
                    'Disassembled D27 0xfffffff00a91d48c: mov w8,#1; str w8,[x0,#8]; '
                    'pacda+str IOEventSource::vtable,[x0]; ret -> IOEventSource::IOEventSource(const OSMetaClass *).'
                )
                patched = True
                break
        if not patched:
            raise ValueError(f'Expected 0xfffffff00a91d48c entry in {clean_fixture}')
        clean_fixture.write_text(json.dumps(clean_data, indent=2) + '\n')
        print(f'Patched {clean_fixture}: 0xfffffff00a91d48c -> {c2_sym}', flush=True)

    return out_fixture_path

