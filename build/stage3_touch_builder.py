#!/usr/bin/env python3
"""D27 Stage 3 touch (Sony SW82907 GENI I2C + IOHIDDevice HID delivery) builder."""
import hashlib
import json
import struct
import subprocess
import sys
from pathlib import Path
import os
_PDX_CLEAN_ROOT = Path(os.environ.get('PDX_CLEAN_ROOT', '${PDX_CLEAN_ROOT}'))

D27_KC_SHA256 = 'c28f4fc9b83cde00087e81f890c82d566b9e98b5ac228dfecd83afdf34070445'
IOHIDDEVICE_INSTANCE_SIZE = 0xd0  # 208 bytes


def build_d27_iohiddevice_abi(
    kc_path: Path,
    prelink_dir: Path,
    display_tools_mod,
    out_abi_path: Path,
) -> dict:
    """Derive IOHIDDevice vtable, gMetaClass, C2, and D2 from the unslid D27 kernelcache."""
    sys.path.insert(0, str(prelink_dir))
    from kc_image import Image

    kc_raw = kc_path.read_bytes()
    kc_sha = hashlib.sha256(kc_raw).hexdigest()
    if kc_sha != D27_KC_SHA256:
        raise ValueError(f'Unexpected D27 kernelcache sha256: {kc_sha}')

    kc = Image(kc_raw)
    fix = kc.fixups()
    hid_img = Image(kc_raw, kc.entries['com.apple.iokit.IOHIDFamily'][1])
    hid_const = next(s for s in hid_img.sections if s['segment'] == '__DATA_CONST' and s['name'] == '__const')
    hid_text = next(s for s in hid_img.sections if s['segment'] == '__TEXT_EXEC' and s['name'] == '__text')

    disc = display_tools_mod.discriminator
    div_report_desc = disc('_ZNK11IOHIDDevice19newReportDescriptorEPP18IOMemoryDescriptor')
    div_handle_report = disc('_ZN11IOHIDDevice12handleReportEP18IOMemoryDescriptor15IOHIDReportTypej')
    div_transport = disc('_ZNK11IOHIDDevice18newTransportStringEv')
    div_product = disc('_ZNK11IOHIDDevice16newProductStringEv')

    # Locate the unique IOHIDDevice vtable by its known D27 method discriminators
    hits = []
    for va in range(hid_const['va'], hid_const['va'] + hid_const['size'] - 207 * 8, 8):
        f180 = fix.get(va + 8 * 180)
        f181 = fix.get(va + 8 * 181)
        f171 = fix.get(va + 8 * 171)
        f173 = fix.get(va + 8 * 173)
        if not (f180 and f181 and f171 and f173):
            continue
        if hid_text['va'] <= f180[0] < hid_text['va'] + hid_text['size']:
            continue
        if (f180[1:4], f181[1:4], f171[1:4], f173[1:4]) == (
            (1, 0, div_report_desc),
            (1, 0, div_handle_report),
            (1, 0, div_transport),
            (1, 0, div_product),
        ):
            hits.append(va)
    if len(hits) != 1:
        raise ValueError(f'Expected unique D27 IOHIDDevice vtable, got {[hex(h) for h in hits]}')

    vt = hits[0]
    tv = vt - 16
    slots = []
    i = 0
    while (vt + 8 * i) in fix:
        slots.append(fix[vt + 8 * i])
        i += 1
    if len(slots) != 207:
        raise ValueError(f'Expected 207 IOHIDDevice vtable slots, got {len(slots)}')

    g_meta = display_tools_mod._decode_adrp_add(slots[7][0], kc.read(slots[7][0], 16))
    pure_target = slots[180][0]

    # Locate IOHIDDevice::C2 (stores tv right after BL IOService::C2) and its adjacent D2 thunk
    tbytes = kc.read(hid_text['va'], hid_text['size'])
    c2_candidates = []
    for off in range(0, len(tbytes) - 4, 4):
        w0, w1 = struct.unpack_from('<II', tbytes, off)
        if (w0 & 0x9f000000) == 0x90000000 and (w1 & 0xffc00000) == 0x91000000 and (w0 & 0x1f) == ((w1 >> 5) & 0x1f):
            pc = hid_text['va'] + off
            imm21 = (((w0 >> 5) & 0x7ffff) << 2) | ((w0 >> 29) & 3)
            if imm21 & (1 << 20):
                imm21 -= (1 << 21)
            page = (pc & ~0xfff) + (imm21 << 12)
            imm12 = (w1 >> 10) & 0xfff
            if (w1 >> 22) & 1:
                imm12 <<= 12
            if page + imm12 == tv:
                c2_candidates.append(pc)

    fstarts = hid_img.function_starts()
    c2_va = None
    d2_va = None
    for pc in c2_candidates:
        # Find enclosing function start
        idx = max(j for j, s in enumerate(fstarts) if s <= pc)
        fn = fstarts[idx]
        sz = fstarts[idx + 1] - fn
        # C2 is small (< 80B) and immediately followed by D2 (8B tail-branch to IOService::~IOService())
        if sz <= 80 and idx + 2 < len(fstarts) and (fstarts[idx + 2] - fstarts[idx + 1]) == 8:
            c2_va = fn
            d2_va = fstarts[idx + 1]
            break
    if c2_va is None or d2_va is None:
        raise ValueError(f'Could not locate IOHIDDevice::C2/D2 from {[hex(x) for x in c2_candidates]}')

    bindings = {
        '__ZTV11IOHIDDevice': hex(tv),
        '__ZN11IOHIDDevice10gMetaClassE': hex(g_meta),
        '__ZN11IOHIDDeviceC2EPK11OSMetaClass': hex(c2_va),
        '__ZN11IOHIDDeviceD2Ev': hex(d2_va),
    }

    abi = {
        'kernelcache_sha256': kc_sha,
        'vtable': hex(vt),
        'table_value': hex(tv),
        'g_metaclass': hex(g_meta),
        'instance_size': IOHIDDEVICE_INSTANCE_SIZE,
        'pure_target': hex(pure_target),
        'slots': [[hex(t), hex(d)] for t, _, _, d, _ in slots],
        'bindings': bindings,
    }
    out_abi_path.parent.mkdir(parents=True, exist_ok=True)
    out_abi_path.write_text(json.dumps(abi, indent=2) + '\n')
    print(
        f'Derived D27 IOHIDDevice ABI: vtable={hex(vt)}, gMetaClass={hex(g_meta)}, '
        f'C2={hex(c2_va)}, D2={hex(d2_va)}',
        flush=True,
    )
    return abi


def build_d27_edge_abi(
    kc_path: Path,
    prelink_dir: Path,
    display_tools_mod,
    out_abi_path: Path,
) -> dict:
    """Verify D27 IOHIDEventDriver, AppleUserHIDEventService, and IOHIDEvent vtable PAC schemas."""
    sys.path.insert(0, str(prelink_dir))
    from kc_image import Image, scan

    kc_raw = kc_path.read_bytes()
    kc_sha = hashlib.sha256(kc_raw).hexdigest()
    if kc_sha != D27_KC_SHA256:
        raise ValueError(f'Unexpected D27 kernelcache sha256: {kc_sha}')

    kc = Image(kc_raw)
    fix = kc.fixups()
    disc = display_tools_mod.discriminator

    classes = {
        'IOHIDEventDriver': (0xfffffff008000b60, 0xfffffff00aee3f20, 0xfffffff0099ccd40, 96, 0xfffffff0078412ba),
        'AppleUserHIDEventService': (0xfffffff007ff7978, 0xfffffff00aee37c0, 0xfffffff009990728, 64, 0xfffffff00783ea5a),
        'IOHIDEvent': (0xfffffff008001410, 0xfffffff00aee3f48, 0xfffffff0099d8ce4, 64, 0xfffffff0078414cb),
    }

    for classname, (vptr, meta, ctor, length, name_va) in classes.items():
        if kc.read(name_va, len(classname) + 1) != classname.encode() + b'\0':
            raise ValueError(f'Edge ABI class name mismatch: {classname}')
        getter = fix[vptr + 7 * 8][0]
        getter_body = kc.read(getter, 16)
        if not any(target == meta for _, target, _ in scan(getter_body, getter)[1]):
            raise ValueError(f'Edge ABI getMetaClass mismatch: {classname}')
        ctor_refs = scan(kc.read(ctor, length), ctor)[1]
        if not all(any(target == addr for _, target, _ in ctor_refs) for addr in (meta, name_va)):
            raise ValueError(f'Edge ABI constructor mismatch: {classname}')

    def read_divs(vt: int, expected_count: int) -> list[int]:
        divs = []
        i = 0
        while (vt + 8 * i) in fix:
            row = fix[vt + 8 * i]
            if row[1:3] != (1, 0) or row[4] != 1 or row[0] == 0:
                raise ValueError(f'Edge ABI slot {i} schema mismatch at {vt:#x}')
            divs.append(row[3])
            i += 1
        if i != expected_count:
            raise ValueError(f'Edge ABI slot count {i} != {expected_count} at {vt:#x}')
        return divs

    ed_divs = read_divs(classes['IOHIDEventDriver'][0], 220)
    us_divs = read_divs(classes['AppleUserHIDEventService'][0], 220)
    if ed_divs != us_divs:
        raise ValueError('Edge ABI IOHIDEventDriver vs AppleUserHIDEventService slot diversities differ')
    dispatch_div = disc('_ZN17IOHIDEventService13dispatchEventEP10IOHIDEventj')
    if ed_divs[198] != dispatch_div:
        raise ValueError(f'Edge ABI slot 198 diversity {ed_divs[198]:#x} != {dispatch_div:#x}')

    ev_divs = read_divs(classes['IOHIDEvent'][0], 37)
    expected_ev = {
        18: disc('_ZN10IOHIDEvent7getTypeEv'),
        23: 0x02c5,
        24: 0x130e,
        25: 0xf637,
    }
    for slot, div in expected_ev.items():
        if ev_divs[slot] != div:
            raise ValueError(f'Edge ABI IOHIDEvent slot {slot} div {ev_divs[slot]:#x} != {div:#x}')

    abi = {
        'kernelcache_sha256': kc_sha,
        'driver_vtable': hex(classes['IOHIDEventDriver'][0]),
        'driver_meta': hex(classes['IOHIDEventDriver'][1]),
        'usersvc_vtable': hex(classes['AppleUserHIDEventService'][0]),
        'usersvc_meta': hex(classes['AppleUserHIDEventService'][1]),
        'event_vtable': hex(classes['IOHIDEvent'][0]),
        'event_meta': hex(classes['IOHIDEvent'][1]),
        'driver_slots': 220,
        'dispatch_slot': 198,
        'dispatch_diversity': hex(dispatch_div),
        'vptr_diversity': hex(0xcda1),
        'event_slots': 37,
        'event_slot_get_type': 18,
        'event_div_get_type': hex(ev_divs[18]),
        'event_slot_get_int': 23,
        'event_div_get_int': hex(ev_divs[23]),
        'event_slot_set_int': 24,
        'event_div_set_int': hex(ev_divs[24]),
        'event_slot_get_fixed': 25,
        'event_div_get_fixed': hex(ev_divs[25]),
        'driver_diversities': [hex(d) for d in ed_divs],
    }
    out_abi_path.write_text(json.dumps(abi, indent=2) + '\n')
    print(f'Verified D27 edge PAC ABI (220 service slots, slot 198={dispatch_div:#x}, 4 IOHIDEvent slots)', flush=True)
    return abi


def generate_edge_abi_header(abi: dict, out_path: Path) -> Path:
    """Emit OriginalEdgeABI.h from verified D27 kernelcache vtables."""
    divs = ', '.join(abi['driver_diversities'])
    lines = [
        '#pragma once',
        '#include <stdint.h>',
        f'static constexpr uintptr_t kEdgeDriverVtable = {abi["driver_vtable"]}ULL;',
        f'static constexpr uintptr_t kEdgeDriverMeta = {abi["driver_meta"]}ULL;',
        f'static constexpr uintptr_t kEdgeUserServiceVtable = {abi["usersvc_vtable"]}ULL;',
        f'static constexpr uintptr_t kEdgeUserServiceMeta = {abi["usersvc_meta"]}ULL;',
        f'static constexpr uintptr_t kEdgeEventVtable = {abi["event_vtable"]}ULL;',
        f'static constexpr uintptr_t kEdgeEventMeta = {abi["event_meta"]}ULL;',
        f'static constexpr unsigned kEdgeVtableSlots = {abi["driver_slots"]};',
        f'static constexpr unsigned kEdgeSlotDispatch = {abi["dispatch_slot"]};',
        f'static constexpr uint16_t kEdgeDispatchDiversity = {abi["dispatch_diversity"]};',
        f'static constexpr uint16_t kEdgeVptrDiversity = {abi["vptr_diversity"]};',
        f'static constexpr unsigned kEdgeEventSlotGetType = {abi["event_slot_get_type"]};',
        f'static constexpr uint16_t kEdgeEventDivGetType = {abi["event_div_get_type"]};',
        f'static constexpr unsigned kEdgeEventSlotGetInt = {abi["event_slot_get_int"]};',
        f'static constexpr uint16_t kEdgeEventDivGetInt = {abi["event_div_get_int"]};',
        f'static constexpr unsigned kEdgeEventSlotSetInt = {abi["event_slot_set_int"]};',
        f'static constexpr uint16_t kEdgeEventDivSetInt = {abi["event_div_set_int"]};',
        f'static constexpr unsigned kEdgeEventSlotGetFixed = {abi["event_slot_get_fixed"]};',
        f'static constexpr uint16_t kEdgeEventDivGetFixed = {abi["event_div_get_fixed"]};',
        'static const uint16_t kEdgeSlotDiversity[kEdgeVtableSlots] = {',
        f'    {divs}',
        '};',
    ]
    out_path.write_text('\n'.join(lines) + '\n')
    return out_path


def generate_hid_device_header(out_path: Path) -> Path:
    """Emit OriginalHidDeviceABI.h matching the exact 207-slot D27 IOHIDDevice layout."""
    lines = [
        '// SPDX-License-Identifier: BSD-2-Clause-Patent',
        '#pragma once',
        '#include <IOKit/IOService.h>',
        '#include <IOKit/IOMemoryDescriptor.h>',
        '#include <IOKit/IOBufferMemoryDescriptor.h>',
        'class IOHIDElementPrivate;',
        'class IOHIDEventQueue;',
        'class OSAction;',
        'struct IOHIDCompletion;',
        'typedef UInt32 IOHIDElementCookie;',
        'typedef enum {',
        '    kIOHIDReportTypeInput = 0,',
        '    kIOHIDReportTypeOutput,',
        '    kIOHIDReportTypeFeature,',
        '    kIOHIDReportTypeCount',
        '} IOHIDReportType;',
        'class IOHIDDevice : public IOService {',
        '    OSDeclareAbstractStructors(IOHIDDevice)',
        '    unsigned char originalPrivate[0xd0 - sizeof(IOService)];',
        'protected:',
        '    void free() override;',
        '    bool handleOpen(IOService *, IOOptionBits, void *) override;',
        '    void handleClose(IOService *, IOOptionBits) override;',
        '    bool handleIsOpen(const IOService *) const override;',
        '    IOReturn newUserClient(task_t, void *, UInt32, OSDictionary *, IOUserClient **) override;',
        'public:',
        '    using IOService::setProperty;',
        '    IOReturn Dispatch(IORPC) override;',
        '    bool init(OSDictionary *properties = nullptr) override;',
        '    bool setProperty(const OSSymbol *, OSObject *) override;',
        '    bool willTerminate(IOService *, IOOptionBits) override;',
        '    bool didTerminate(IOService *, IOOptionBits, bool *) override;',
        '    IOReturn configureReport(IOReportChannelList *, IOReportConfigureAction, void *, void *) override;',
        '    IOReturn updateReport(IOReportChannelList *, IOReportUpdateAction, void *, void *) override;',
        '    bool start(IOService *) override;',
        '    void stop(IOService *) override;',
        '    bool matchPropertyTable(OSDictionary *, SInt32 *) override;',
        '    IOReturn message(UInt32, IOService *, void *) override;',
        '    /* slots 168..206 */',
        '    virtual bool handleStart(IOService *);',
        '    virtual void handleStop(IOService *);',
        '    virtual bool publishProperties(IOService *);',
        '    virtual OSString *newTransportString() const;',
        '    virtual OSString *newManufacturerString() const;',
        '    virtual OSString *newProductString() const;',
        '    virtual OSNumber *newVendorIDNumber() const;',
        '    virtual OSNumber *newProductIDNumber() const;',
        '    virtual OSNumber *newVersionNumber() const;',
        '    virtual OSNumber *newSerialNumber() const;',
        '    virtual OSNumber *newPrimaryUsageNumber() const;',
        '    virtual OSNumber *newPrimaryUsagePageNumber() const;',
        '    virtual IOReturn newReportDescriptor(IOMemoryDescriptor **) const = 0;',
        '    virtual IOReturn handleReport(IOMemoryDescriptor *, IOHIDReportType reportType = kIOHIDReportTypeInput, IOOptionBits options = 0);',
        '    virtual IOReturn getReport(IOMemoryDescriptor *, IOHIDReportType, IOOptionBits);',
        '    virtual IOReturn setReport(IOMemoryDescriptor *, IOHIDReportType, IOOptionBits = 0);',
        '    virtual IOMemoryDescriptor *getMemoryWithCurrentElementValues() const;',
        '    virtual bool registerElement(IOHIDElementPrivate *, IOHIDElementCookie *);',
        '    virtual IOReturn startEventDelivery(IOHIDEventQueue *, IOHIDElementCookie, IOOptionBits = 0);',
        '    virtual IOReturn stopEventDelivery(IOHIDEventQueue *, IOHIDElementCookie = 0);',
        '    virtual IOReturn checkEventDelivery(IOHIDEventQueue *, IOHIDElementCookie, bool *);',
        '    virtual IOReturn updateElementValues(IOHIDElementCookie *, UInt32 = 1);',
        '    virtual IOReturn postElementValues(IOHIDElementCookie *, UInt32 = 1);',
        '    virtual OSString *newSerialNumberString() const;',
        '    virtual OSNumber *newLocationIDNumber() const;',
        '    virtual IOReturn getReport(IOMemoryDescriptor *, IOHIDReportType, IOOptionBits, UInt32, IOHIDCompletion * = 0);',
        '    virtual IOReturn setReport(IOMemoryDescriptor *, IOHIDReportType, IOOptionBits, UInt32, IOHIDCompletion * = 0);',
        '    virtual OSNumber *newVendorIDSourceNumber() const;',
        '    virtual OSNumber *newCountryCodeNumber() const;',
        '    virtual IOReturn handleReportWithTime(unsigned long long, IOMemoryDescriptor *, IOHIDReportType = kIOHIDReportTypeInput, IOOptionBits = 0);',
        '    virtual OSNumber *newReportIntervalNumber() const;',
        '    virtual IOReturn handleReportWithTimeAsync(unsigned long long, IOMemoryDescriptor *, IOHIDReportType, IOOptionBits, UInt32, IOHIDCompletion *);',
        '    virtual OSArray *newDeviceUsagePairs();',
        '    virtual bool createInterface(IOOptionBits = 0);',
        '    virtual void destroyInterface(IOOptionBits = 0);',
        '    virtual bool conformsTo(UInt32, UInt32);',
        '    virtual void completeReport(OSAction *, IOReturn, uint32_t);',
        '    virtual IOReturn updateElementValues(IOHIDElementCookie *, UInt32, IOOptionBits, UInt32, IOHIDCompletion * = 0, IOBufferMemoryDescriptor * = 0);',
        '    virtual IOReturn postElementValues(IOHIDElementCookie *, UInt32, IOOptionBits, UInt32, IOHIDCompletion * = 0);',
        '};',
        'static_assert(sizeof(IOHIDDevice) == 0xd0, "D27 IOHIDDevice instance size");',
    ]
    out_path.write_text('\n'.join(lines) + '\n')
    return out_path


def generate_native_hid_input_cpp(out_path: Path) -> Path:
    """Generate NativeHidInput.cpp bridging SonyTouch.cpp SW82907 contacts to IOHIDDevice."""
    finger_desc = '''
    0x05, 0x0D,        // Usage Page (Digitizers)
    0x09, 0x22,        // Usage (Finger)
    0xA1, 0x02,        // Collection (Logical)
    0x09, 0x42,        //   Usage (Tip Switch)
    0x09, 0x47,        //   Usage (Confidence)
    0x15, 0x00,        //   Logical Minimum (0)
    0x25, 0x01,        //   Logical Maximum (1)
    0x75, 0x01,        //   Report Size (1)
    0x95, 0x02,        //   Report Count (2)
    0x81, 0x02,        //   Input (Data, Var, Abs)
    0x75, 0x06,        //   Report Size (6)
    0x95, 0x01,        //   Report Count (1)
    0x81, 0x03,        //   Input (Const, Var, Abs)
    0x09, 0x51,        //   Usage (Contact Identifier)
    0x25, 0x7F,        //   Logical Maximum (127)
    0x75, 0x08,        //   Report Size (8)
    0x95, 0x01,        //   Report Count (1)
    0x81, 0x02,        //   Input (Data, Var, Abs)
    0x05, 0x01,        //   Usage Page (Generic Desktop)
    0x09, 0x30,        //   Usage (X)
    0x09, 0x31,        //   Usage (Y)
    0x15, 0x00,        //   Logical Minimum (0)
    0x26, 0xFF, 0x7F,  //   Logical Maximum (32767)
    0x75, 0x10,        //   Report Size (16)
    0x95, 0x02,        //   Report Count (2)
    0x81, 0x02,        //   Input (Data, Var, Abs)
    0x05, 0x0D,        //   Usage Page (Digitizers)
    0xC0               /* End Collection */'''
    fingers_10 = ',\n'.join([finger_desc.strip()] * 10)
    cpp = f'''// SPDX-License-Identifier: BSD-2-Clause-Patent
#include "OriginalHidDeviceABI.h"
#include "OriginalEdgeABI.h"
#include "HidTouchReport.h"
#include "Sw82907.h"
#include <ptrauth.h>
#include <IOKit/IOBufferMemoryDescriptor.h>
#include <IOKit/IOLib.h>
#include <IOKit/IOWorkLoop.h>
#include <IOKit/IOTimerEventSource.h>
#include <IOKit/pwr_mgt/RootDomain.h>
#include <kern/thread.h>
#include <libkern/c++/OSIterator.h>
#include <libkern/c++/OSNumber.h>
#include <libkern/c++/OSString.h>

extern "C" {{
IOService *native_hid_input_allocate(void);
void native_touch_set_sink(void (*)(void *), void *);
void native_touch_published(void);
extern volatile uint32_t native_sony_touch_hid_started;
int native_hid_input_test_gesture(unsigned, unsigned, unsigned, unsigned, unsigned);
uint32_t native_hid_input_test_gesture_active(void);
void native_buttons_set_sink(void (*)(void *, uint32_t), void *) __attribute__((weak_import));
int  pdx_fp_should_suppress_pwr_sleep(uint64_t eventNs, uint32_t holdDurationMs) __attribute__((weak_import));
void pdx_fp_note_pwr_key_event(int pressed, uint64_t eventNs) __attribute__((weak_import));
void native_hid_input_observed(unsigned event, int result);
void native_hid_live_checkpoint(IOService *device);
extern volatile uint32_t native_touch_seq, native_touch_count, native_touch_hid_reports;
extern volatile uint32_t native_legacy_sleep_requests, native_legacy_display_sleeping;
volatile uint32_t native_hid_wake_requests = 0;
extern volatile int32_t native_sony_oled_stats[24] __attribute__((weak_import));
extern void native_sony_oled_on_display_wake(void) __attribute__((weak_import));
extern volatile int native_touch_xs[12], native_touch_ys[12], native_touch_ids[12];
volatile uint32_t native_touch_edge_install[3] = {{0}};
volatile uint32_t native_touch_edge_stats[4] = {{0}};
/* NM-R59 c2: [0] synthetic points [1] max point gap us [2] last point us; [3] HID reports [4] max report gap us [5] last report us.
 * The display copies + clears [0],[1],[3],[4] every frame; gaps > 100 ms (gesture starts) are ignored. */
volatile uint64_t native_r59_inj[6] = {{0}};
}}
static void r59InjNote(unsigned base) {{
    uint64_t ns = 0; absolutetime_to_nanoseconds(mach_absolute_time(), &ns); const uint64_t us = ns / 1000;
    native_r59_inj[base] = native_r59_inj[base] + 1;
    const uint64_t last = native_r59_inj[base + 2];
    if (last && us > last && us - last < 100000 && us - last > native_r59_inj[base + 1]) native_r59_inj[base + 1] = us - last;
    native_r59_inj[base + 2] = us;
}}

static const unsigned char kTouchDescriptor[] = {{
    0x05, 0x0D,        // Usage Page (Digitizers)
    0x09, 0x04,        // Usage (Touch Screen)
    0xA1, 0x01,        // Collection (Application)
    0x85, 0x03,        //   Report ID (3)
{fingers_10},
    0x05, 0x0D,        //   Usage Page (Digitizers)
    0x09, 0x54,        //   Usage (Contact Count)
    0x15, 0x00,        //   Logical Minimum (0)
    0x25, 0x7F,        //   Logical Maximum (127)
    0x75, 0x08,        //   Report Size (8)
    0x95, 0x01,        //   Report Count (1)
    0x81, 0x02,        //   Input (Data, Var, Abs)
    0xC0,              // End Collection
    0x05, 0x0C,        // Usage Page (Consumer)
    0x09, 0x01,        // Usage (Consumer Control)
    0xA1, 0x01,        // Collection (Application)
    0x85, 0x04,        //   Report ID (4)
    0x15, 0x00,        //   Logical Minimum (0)
    0x25, 0x01,        //   Logical Maximum (1)
    0x75, 0x01,        //   Report Size (1)
    0x95, 0x04,        //   Report Count (4)
    0x09, 0x40,        //   Usage (Menu)
    0x09, 0x30,        //   Usage (Power)
    0x09, 0xE9,        //   Usage (Volume Increment)
    0x09, 0xEA,        //   Usage (Volume Decrement)
    0x81, 0x02,        //   Input (Data, Var, Abs)
    0x75, 0x04,        //   Report Size (4)
    0x95, 0x01,        //   Report Count (1)
    0x81, 0x03,        //   Input (Const, Var, Abs)
    0xC0               // End Collection
}};

namespace edge {{
static constexpr uint32_t kEventTypeDigitizer = 11u;
static constexpr uint32_t kFieldDigitizerX = 0x0b0000u;
static constexpr uint32_t kFieldDigitizerY = 0x0b0001u;
static constexpr uint32_t kFieldDigitizerIndex = 0x0b0005u;
static constexpr uint32_t kFieldDigitizerMask = 0x0b0007u;
static constexpr uint32_t kFieldDigitizerTouch = 0x0b0009u;
static constexpr uint32_t kDigitizerFromEdgeTip = 0x800u;
static constexpr size_t kEventChildrenOffset = 24u;
static constexpr int32_t kEdgeX = (int32_t)(48ULL * 65536ULL / SW82907_WIDTH);
static constexpr int32_t kEdgeY = (int32_t)(48ULL * 65536ULL / SW82907_HEIGHT);
static constexpr int32_t kBottomEdgeY = (int32_t)(140ULL * 65536ULL / SW82907_HEIGHT);

struct ActiveContact {{
    bool active;
    bool fromEdge;
}};

static uint32_t gInstallState = 0; // 0=init, 1=installing, 2=done
static uintptr_t gEventVtable = 0;
static void *gOrigDispatch = nullptr;
static ActiveContact gContacts[32] = {{}};

template <typename R, typename... A>
static inline R callSlot(void *obj, uintptr_t vtable, unsigned slot, uint16_t diversity, A... args) {{
    void * const *entry = reinterpret_cast<void * const *>(vtable) + slot;
    void *fn = ptrauth_auth_and_resign(
        *entry,
        ptrauth_key_function_pointer,
        ptrauth_blend_discriminator(entry, diversity),
        ptrauth_key_function_pointer,
        0);
    return reinterpret_cast<R (*)(void *, A...)>(fn)(obj, args...);
}}

static inline bool isExpectedEvent(void *eventPtr) {{
    if (!eventPtr || !gEventVtable) return false;
    void *raw = *reinterpret_cast<void * const *>(eventPtr);
    void *expected = ptrauth_sign_unauthenticated(
        reinterpret_cast<void *>(gEventVtable),
        ptrauth_key_asda,
        ptrauth_blend_discriminator(eventPtr, kEdgeVptrDiversity));
    return raw == expected;
}}

static inline uint32_t evType(void *ev) {{
    return callSlot<uint32_t>(ev, gEventVtable, kEdgeEventSlotGetType, kEdgeEventDivGetType);
}}
static inline int32_t evGetInt(void *ev, uint32_t field) {{
    return callSlot<int32_t, uint32_t, uint32_t>(ev, gEventVtable, kEdgeEventSlotGetInt, kEdgeEventDivGetInt, field, 0);
}}
static inline void evSetInt(void *ev, uint32_t field, int32_t val) {{
    callSlot<void, uint32_t, int32_t, uint32_t>(ev, gEventVtable, kEdgeEventSlotSetInt, kEdgeEventDivSetInt, field, val, 0);
}}
static inline int32_t evGetFixed(void *ev, uint32_t field) {{
    return callSlot<int32_t, uint32_t, uint32_t>(ev, gEventVtable, kEdgeEventSlotGetFixed, kEdgeEventDivGetFixed, field, 0);
}}

static bool markDigitizer(void *ev) {{
    if (!isExpectedEvent(ev)) {{
        __atomic_fetch_add(&native_touch_edge_stats[3], 1, __ATOMIC_RELAXED);
        return false;
    }}
    if (evType(ev) != kEventTypeDigitizer) return false;
    const int32_t touch = evGetInt(ev, kFieldDigitizerTouch);
    const uint32_t idx = (uint32_t)evGetInt(ev, kFieldDigitizerIndex) & 31u;
    ActiveContact &st = gContacts[idx];
    if (!touch) {{
        st.active = false;
        st.fromEdge = false;
        return false;
    }}
    const int32_t x = evGetFixed(ev, kFieldDigitizerX);
    const int32_t y = evGetFixed(ev, kFieldDigitizerY);
    if (!st.active) {{
        st.active = true;
        __atomic_fetch_add(&native_touch_edge_stats[1], 1, __ATOMIC_RELAXED);
        st.fromEdge = (x < kEdgeX) || (x >= (65536 - kEdgeX)) || (y < kEdgeY) || (y >= (65536 - kBottomEdgeY));
        if (st.fromEdge) {{
            __atomic_fetch_add(&native_touch_edge_stats[2], 1, __ATOMIC_RELAXED);
        }}
    }}
    if (st.fromEdge) {{
        const uint32_t mask = (uint32_t)evGetInt(ev, kFieldDigitizerMask);
        if ((mask & kDigitizerFromEdgeTip) == 0) {{
            evSetInt(ev, kFieldDigitizerMask, (int32_t)(mask | kDigitizerFromEdgeTip));
        }}
        return true;
    }}
    return false;
}}

static void mark(void *eventPtr) {{
    if (!isExpectedEvent(eventPtr)) {{
        __atomic_fetch_add(&native_touch_edge_stats[3], 1, __ATOMIC_RELAXED);
        return;
    }}
    if (evType(eventPtr) != kEventTypeDigitizer) return;
    OSArray *children = *reinterpret_cast<OSArray * const *>(reinterpret_cast<const uint8_t *>(eventPtr) + kEventChildrenOffset);
    if (children && children->getCount() > 0) {{
        bool anyFromEdge = false;
        const unsigned count = children->getCount();
        for (unsigned i = 0; i < count; ++i) {{
            if (OSObject *child = children->getObject(i)) {{
                if (markDigitizer(child)) anyFromEdge = true;
            }}
        }}
        if (anyFromEdge) {{
            const uint32_t mask = (uint32_t)evGetInt(eventPtr, kFieldDigitizerMask);
            if ((mask & kDigitizerFromEdgeTip) == 0) {{
                evSetInt(eventPtr, kFieldDigitizerMask, (int32_t)(mask | kDigitizerFromEdgeTip));
            }}
        }}
        return;
    }}
    (void)markDigitizer(eventPtr);
}}

static void dispatchEventWrapper(void *self, void *event, uint32_t options) {{
    mark(event);
    void *fn = ptrauth_auth_and_resign(
        gOrigDispatch,
        ptrauth_key_function_pointer,
        ptrauth_blend_discriminator(&gOrigDispatch, kEdgeDispatchDiversity),
        ptrauth_key_function_pointer,
        0);
    reinterpret_cast<void (*)(void *, void *, uint32_t)>(fn)(self, event, options);
}}

static bool install(IORegistryEntry *driver) {{
    if (!driver) return false;
    uint32_t expectedState = 0;
    if (!__atomic_compare_exchange_n(&gInstallState, &expectedState, 1u, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {{
        return native_touch_edge_stats[0] != 0;
    }}
    const OSMetaClass *edMeta = nullptr, *usMeta = nullptr, *evMeta = nullptr;
    if (const OSSymbol *s = OSSymbol::withCString("IOHIDEventDriver")) {{
        edMeta = OSMetaClass::getMetaClassWithName(s);
        s->release();
    }}
    if (const OSSymbol *s = OSSymbol::withCString("AppleUserHIDEventService")) {{
        usMeta = OSMetaClass::getMetaClassWithName(s);
        s->release();
    }}
    if (const OSSymbol *s = OSSymbol::withCString("IOHIDEvent")) {{
        evMeta = OSMetaClass::getMetaClassWithName(s);
        s->release();
    }}
    const OSMetaClass *meta = driver->getMetaClass();
    const bool isDriver = edMeta && meta == edMeta;
    const bool isUserSvc = usMeta && meta == usMeta;
    if ((!isDriver && !isUserSvc) || !evMeta) {{
        native_touch_edge_install[0] = 2;
        __atomic_store_n(&gInstallState, 2u, __ATOMIC_RELEASE);
        return false;
    }}
    const ptrdiff_t slide = ((uintptr_t)ptrauth_strip(const_cast<OSMetaClass *>(meta), ptrauth_key_asda) -
                             (isDriver ? kEdgeDriverMeta : kEdgeUserServiceMeta));
    if ((ptrdiff_t)((uintptr_t)ptrauth_strip(const_cast<OSMetaClass *>(evMeta), ptrauth_key_asda) - kEdgeEventMeta) != slide) {{
        native_touch_edge_install[0] = 2;
        __atomic_store_n(&gInstallState, 2u, __ATOMIC_RELEASE);
        return false;
    }}
    const uintptr_t expectedVt = (isDriver ? kEdgeDriverVtable : kEdgeUserServiceVtable) + (uintptr_t)slide;
    void * const rawVptr = *reinterpret_cast<void * const *>(driver);
    void * const expectedSigned = ptrauth_sign_unauthenticated(
        reinterpret_cast<void *>(expectedVt),
        ptrauth_key_asda,
        ptrauth_blend_discriminator(driver, kEdgeVptrDiversity));
    if (rawVptr != expectedSigned) {{
        native_touch_edge_install[0] = 2;
        __atomic_store_n(&gInstallState, 2u, __ATOMIC_RELEASE);
        return false;
    }}
    void * const *origSlots = reinterpret_cast<void * const *>(expectedVt);
    for (unsigned i = 0; i < kEdgeVtableSlots; ++i) {{
        if (!origSlots[i]) {{
            native_touch_edge_install[0] = 3;
            __atomic_store_n(&gInstallState, 2u, __ATOMIC_RELEASE);
            return false;
        }}
    }}
    uintptr_t *tableBlock = reinterpret_cast<uintptr_t *>(IOMallocZero((kEdgeVtableSlots + 2) * sizeof(uintptr_t)));
    if (!tableBlock) {{
        native_touch_edge_install[0] = 3;
        __atomic_store_n(&gInstallState, 2u, __ATOMIC_RELEASE);
        return false;
    }}
    void **newSlots = reinterpret_cast<void **>(&tableBlock[2]);
    for (unsigned i = 0; i < kEdgeVtableSlots; ++i) {{
        newSlots[i] = ptrauth_auth_and_resign(
            origSlots[i],
            ptrauth_key_function_pointer,
            ptrauth_blend_discriminator(&origSlots[i], kEdgeSlotDiversity[i]),
            ptrauth_key_function_pointer,
            ptrauth_blend_discriminator(&newSlots[i], kEdgeSlotDiversity[i]));
    }}
    gOrigDispatch = ptrauth_auth_and_resign(
        origSlots[kEdgeSlotDispatch],
        ptrauth_key_function_pointer,
        ptrauth_blend_discriminator(&origSlots[kEdgeSlotDispatch], kEdgeDispatchDiversity),
        ptrauth_key_function_pointer,
        ptrauth_blend_discriminator(&gOrigDispatch, kEdgeDispatchDiversity));
    newSlots[kEdgeSlotDispatch] = ptrauth_auth_and_resign(
        reinterpret_cast<void *>(&dispatchEventWrapper),
        ptrauth_key_function_pointer,
        0,
        ptrauth_key_function_pointer,
        ptrauth_blend_discriminator(&newSlots[kEdgeSlotDispatch], kEdgeDispatchDiversity));
    gEventVtable = kEdgeEventVtable + (uintptr_t)slide;
    __asm__ volatile("dmb ishst" ::: "memory");
    *reinterpret_cast<void **>(driver) = ptrauth_sign_unauthenticated(
        reinterpret_cast<void *>(newSlots),
        ptrauth_key_asda,
        ptrauth_blend_discriminator(driver, kEdgeVptrDiversity));
    native_touch_edge_install[0] = 1;
    native_touch_edge_install[1] = isDriver ? 1u : 2u;
    native_touch_edge_install[2] = kEdgeVtableSlots;
    native_touch_edge_stats[0] = 1;
    printf("[sony-touch-edge] installed on %s (slide=%llx slots=%u)\\n",
           isDriver ? "IOHIDEventDriver" : "AppleUserHIDEventService",
           (unsigned long long)slide, kEdgeVtableSlots);
    __atomic_store_n(&gInstallState, 2u, __ATOMIC_RELEASE);
    return true;
}}
}}

class NativeHidInput : public IOHIDDevice {{
    OSDeclareDefaultStructors(NativeHidInput)
    IOWorkLoop *inputLoop = nullptr;
    IOTimerEventSource *timer = nullptr;
    SonyHidTouchState previous = {{}};
    uint32_t lastSeq = 0;
    uint32_t lastSleepReq = 0;
    uint64_t lastWakeUs = 0;
    bool running = false;
    bool reportRetry = false;
    bool cachedDriver = false;
    bool firstDelivered = false;
    bool pwrHeld = false;
    bool pwrSuppressed = false;
    uint8_t lastRawMask = 0;
    uint8_t lastSentMask = 0;
    uint64_t pwrDownNs = 0;
    uint64_t pwrDownAbs = 0;

    void sendWakePulse() {{
        static const uint8_t down[2] = {{0x04, 0x02}};
        static const uint8_t up[2]   = {{0x04, 0x00}};
        if (IOBufferMemoryDescriptor *b = IOBufferMemoryDescriptor::withBytes(down, sizeof(down), kIODirectionNone)) {{
            (void)handleReport(b, kIOHIDReportTypeInput, 0);
            b->release();
        }}
        if (IOBufferMemoryDescriptor *b = IOBufferMemoryDescriptor::withBytes(up, sizeof(up), kIODirectionNone)) {{
            (void)handleReport(b, kIOHIDReportTypeInput, 0);
            b->release();
        }}
        printf("[sony-touch-hid] consumer Power wake pulse sent (sleep_seq=%u sleeping=%u)\\n", lastSleepReq, native_legacy_display_sleeping);
    }}

    static IORegistryEntry *findEventDriver(IORegistryEntry *parent, unsigned depth, unsigned &budget) {{
        if (!depth || !budget) return nullptr;
        OSIterator *it = parent->getChildIterator(gIOServicePlane);
        if (!it) return nullptr;
        IORegistryEntry *found = nullptr;
        while (budget) {{
            OSObject *obj = it->getNextObject();
            if (!obj) break;
            --budget;
            IORegistryEntry *entry = OSDynamicCast(IORegistryEntry, obj);
            if (!entry) continue;
            if (entry->metaCast("IOHIDEventDriver") || entry->metaCast("AppleUserHIDEventService")) {{
                entry->retain();
                found = entry;
                break;
            }}
            if ((found = findEventDriver(entry, depth - 1, budget))) break;
        }}
        it->release();
        return found;
    }}


    bool hasEventDriverCached() {{
        if (cachedDriver) return true;
        unsigned budget = 32;
        if (IORegistryEntry *driver = findEventDriver(this, 4, budget)) {{
            (void)edge::install(driver);
            driver->release();
            cachedDriver = true;
            return true;
        }}
        return false;
    }}

    void touchSend() {{
        if (!running) return;
        if (!hasEventDriverCached()) {{
            reportRetry = true;
            native_hid_input_observed(3, 0);
            if (timer) timer->setTimeoutMS(100);
            return;
        }}
        native_hid_input_observed(3, 1);
        reportRetry = false;
        const uint32_t before = native_touch_seq;
        if (before & 1u) {{
            reportRetry = true;
            if (timer) timer->setTimeoutMS(8);
            return;
        }}
        if (before == lastSeq) return;
        __asm__ volatile("dmb ish" ::: "memory");
        const unsigned count = native_touch_count;
        if (count > SONY_HID_CONTACTS) return;
        SonyHidContact contacts[SONY_HID_CONTACTS] = {{}};
        for (unsigned i = 0; i < count; ++i) {{
            const int id = native_touch_ids[i];
            const int x = native_touch_xs[i];
            const int y = native_touch_ys[i];
            if (id < 0 || id >= 10 || x < 0 || x > (int)SW82907_WIDTH || y < 0 || y > (int)SW82907_HEIGHT) return;
            contacts[i] = {{
                (uint8_t)id,
                (uint16_t)((uint64_t)x * 32767u / SW82907_WIDTH),
                (uint16_t)((uint64_t)y * 32767u / SW82907_HEIGHT),
            }};
        }}
        __asm__ volatile("dmb ish" ::: "memory");
        if (native_touch_seq != before) {{
            reportRetry = true;
            if (timer) timer->setTimeoutMS(8);
            return;
        }}
        SonyHidTouchPlan plan = {{}};
        const int pr = sony_hid_touch_plan(&previous, contacts, count, &plan);
        native_hid_input_observed(5, pr);
        if (pr) return;
        native_hid_input_observed(4, (int)count);
        __asm__ volatile("dmb ish" ::: "memory");
        const uint32_t sleeping = native_legacy_display_sleeping;
        const uint32_t curSleep = native_legacy_sleep_requests;
        if (!sleeping) {{
            lastSleepReq = curSleep;
        }} else if (count > 0 && previous.count == 0) {{
            uint64_t ns = 0;
            absolutetime_to_nanoseconds(mach_absolute_time(), &ns);
            const uint64_t nowUs = ns / 1000;
            if (curSleep != lastSleepReq || !lastWakeUs || (nowUs - lastWakeUs) >= 1000000ULL) {{
                lastSleepReq = curSleep;
                lastWakeUs = nowUs;
                sendWakePulse();
            }}
        }}
        for (unsigned i = 0; i < plan.count; ++i) {{
            IOBufferMemoryDescriptor *buffer = IOBufferMemoryDescriptor::withBytes(
                plan.reports[i], SONY_HID_REPORT_BYTES, kIODirectionNone);
            const IOReturn result = buffer ? handleReport(buffer, kIOHIDReportTypeInput, 0) : kIOReturnNoMemory;
            OSSafeReleaseNULL(buffer);
            native_hid_input_observed(6, (int)result);
            if (result != kIOReturnSuccess) {{
                reportRetry = true;
                if (timer) timer->setTimeoutMS(8);
                return;
            }}
            previous = plan.after[i];
            native_touch_hid_reports = native_touch_hid_reports + 1;
            r59InjNote(3);
            if (!firstDelivered) {{
                firstDelivered = true;
                printf("[sony-touch-hid] first touch report delivered count=%u\\n", count);
            }}
        }}
        lastSeq = before;
    }}

    static IOReturn touchAction(OSObject *owner, void *, void *, void *, void *) {{
        NativeHidInput *self = OSDynamicCast(NativeHidInput, owner);
        if (!self) return kIOReturnBadArgument;
        self->touchSend();
        return kIOReturnSuccess;
    }}

    static void touchNotify(void *context) {{
        NativeHidInput *self = static_cast<NativeHidInput *>(context);
        if (!self || !self->running || !self->inputLoop) return;
        native_hid_input_observed(2, 0);
        self->inputLoop->runAction(touchAction, self);
    }}

    static IOReturn buttonAction(OSObject *owner, void *arg0, void *, void *, void *) {{
        NativeHidInput *self = OSDynamicCast(NativeHidInput, owner);
        if (!self || !self->running) return kIOReturnBadArgument;
        uint8_t mask = (uint8_t)((uintptr_t)arg0 & 0x0fu);
        self->lastRawMask = mask;
        const uint64_t nowAbs = mach_absolute_time();
        uint64_t nowNs = 0;
        absolutetime_to_nanoseconds(nowAbs, &nowNs);
        const bool blOff = (&native_sony_oled_stats && native_sony_oled_stats[0] >= 3 && native_sony_oled_stats[2] == 0);
        const bool sleepingNow = (native_legacy_display_sleeping != 0u) || blOff;
        const bool pwrNow = (mask & 0x02u) != 0u;
        if (pwrNow && !self->pwrHeld) {{
            self->pwrHeld = true;
            self->pwrDownNs = nowNs;
            self->pwrDownAbs = nowAbs;
            if (&pdx_fp_note_pwr_key_event) pdx_fp_note_pwr_key_event(1, nowNs);
            if (!sleepingNow && &pdx_fp_should_suppress_pwr_sleep &&
                pdx_fp_should_suppress_pwr_sleep(nowNs, 0u)) {{
                self->pwrSuppressed = true;
                /* P1-35: <=50 ms polling approaching exact 1000 ms threshold (zero 20 ms floor). */
                if (self->timer) self->timer->setTimeoutMS(50);
            }}
        }} else if (!pwrNow && self->pwrHeld) {{
            const uint64_t heldNs = (self->pwrDownNs && nowNs >= self->pwrDownNs) ? (nowNs - self->pwrDownNs) : 0ULL;
            const uint64_t downAbs = self->pwrDownAbs;
            self->pwrHeld = false;
            self->pwrDownNs = 0;
            self->pwrDownAbs = 0;
            if (&pdx_fp_note_pwr_key_event) pdx_fp_note_pwr_key_event(0, nowNs);
            if (self->pwrSuppressed) {{
                self->pwrSuppressed = false;
                if (heldNs >= 1000000000ULL) {{
                    /* P1-35 jitter immunity: even if timer tick was delayed 1..50 ms and release
                     * arrived at 1000..1005 ms, emit Power-Down FIRST then fall through to release! */
                    const uint32_t holdMs = (uint32_t)(heldNs / 1000000ULL);
                    if (&pdx_fp_should_suppress_pwr_sleep) (void)pdx_fp_should_suppress_pwr_sleep(nowNs, holdMs);
                    const uint8_t downMask = (uint8_t)(mask | 0x02u);
                    self->lastSentMask = downMask;
                    const uint8_t downRep[2] = {{ 0x04u, downMask }};
                    if (IOBufferMemoryDescriptor *dd = IOBufferMemoryDescriptor::withBytes(downRep, sizeof(downRep), kIODirectionNone)) {{
                        /* P1-35 (R6): stamp the deferred Down with the REAL press time so the
                         * Down/Up pair spans the true >=1000 ms hold, not a ~0 ms tap. */
                        (void)self->handleReportWithTime(downAbs ? downAbs : nowAbs, dd, kIOHIDReportTypeInput, 0);
                        dd->release();
                    }}
                }} else {{
                    /* Short press release: only skip report when no concurrent volume button changed! */
                    if (mask == self->lastSentMask) return kIOReturnSuccess;
                }}
            }}
        }} else if (self->pwrSuppressed && pwrNow) {{
            const uint64_t heldNs = (self->pwrDownNs && nowNs >= self->pwrDownNs) ? (nowNs - self->pwrDownNs) : 0ULL;
            if (heldNs >= 1000000000ULL) {{
                self->pwrSuppressed = false;
                if (&pdx_fp_should_suppress_pwr_sleep) (void)pdx_fp_should_suppress_pwr_sleep(nowNs, (uint32_t)(heldNs / 1000000ULL));
            }}
        }}
        if (self->pwrSuppressed && pwrNow) {{
            mask &= (uint8_t)~0x02u;
            if (mask == self->lastSentMask) return kIOReturnSuccess;
        }}
        if ((mask & 0x02u) && sleepingNow) {{
            if (IOPMrootDomain *pm = IOService::getPMRootDomain()) {{
                pm->wakeFromDoze();
                pm->requestUserActive(self, "PowerButton");
                pm->activityTickle(kIOPMSuperclassPolicy1, 1);
            }}
            if (&native_sony_oled_on_display_wake) native_sony_oled_on_display_wake();
            __atomic_fetch_add(&native_hid_wake_requests, 1u, __ATOMIC_RELAXED);
            printf("[sony-touch-hid] power wake requested via IOPMrootDomain (sleep_seq=%u sleeping=%u bl_off=%d)\\n",
                   native_legacy_sleep_requests, native_legacy_display_sleeping, blOff ? 1 : 0);
        }}
        self->lastSentMask = mask;
        const uint8_t report[2] = {{ 0x04u, mask }};
        IOBufferMemoryDescriptor *desc = IOBufferMemoryDescriptor::withBytes(report, sizeof(report), kIODirectionNone);
        if (!desc) return kIOReturnNoMemory;
        IOReturn st = self->handleReport(desc, kIOHIDReportTypeInput, 0);
        desc->release();
        return st;
    }}

    static void buttonNotify(void *context, uint32_t mask) {{
        NativeHidInput *self = static_cast<NativeHidInput *>(context);
        if (!self || !self->running || !self->inputLoop) return;
        self->inputLoop->runAction(buttonAction, self, reinterpret_cast<void *>((uintptr_t)(mask & 0x0fu)));
    }}

    static void tick(OSObject *owner, IOTimerEventSource *source) {{
        NativeHidInput *self = OSDynamicCast(NativeHidInput, owner);
        if (!self || !self->running) return;
        native_hid_live_checkpoint(self);
        (void)self->hasEventDriverCached();
        if (self->pwrHeld && self->pwrSuppressed) {{
            uint64_t tNs = 0;
            absolutetime_to_nanoseconds(mach_absolute_time(), &tNs);
            const uint64_t heldNs = (self->pwrDownNs && tNs >= self->pwrDownNs) ? (tNs - self->pwrDownNs) : 0ULL;
            if (heldNs >= 1000000000ULL) {{
                self->pwrSuppressed = false;
                if (&pdx_fp_should_suppress_pwr_sleep) (void)pdx_fp_should_suppress_pwr_sleep(tNs, (uint32_t)(heldNs / 1000000ULL));
                const uint8_t outMask = (uint8_t)(self->lastRawMask | 0x02u);
                self->lastSentMask = outMask;
                const uint8_t pwrRep[2] = {{ 0x04u, outMask }};
                if (IOBufferMemoryDescriptor *d = IOBufferMemoryDescriptor::withBytes(pwrRep, sizeof(pwrRep), kIODirectionNone)) {{
                    /* P1-35 (R6): deferred Down carries the real press timestamp (hold duration preserved). */
                    (void)self->handleReportWithTime(self->pwrDownAbs ? self->pwrDownAbs : mach_absolute_time(), d, kIOHIDReportTypeInput, 0);
                    d->release();
                }}
            }} else if (source) {{
                const uint64_t remNs = 1000000000ULL - heldNs;
                uint32_t remMs = (uint32_t)((remNs + 999999ULL) / 1000000ULL);
                if (remMs == 0u) remMs = 1u;
                if (remMs > 50u) remMs = 50u;
                source->setTimeoutMS(remMs);
            }}
        }}
        if (self->reportRetry || native_touch_seq != self->lastSeq) {{
            self->touchSend();
        }}
        if (!self->reportRetry && !(self->pwrHeld && self->pwrSuppressed) && source) {{
            source->setTimeoutMS(self->cachedDriver ? 1000 : 100);
        }}
    }}

public:
    IOWorkLoop *getWorkLoop() const override {{ return inputLoop; }}
    OSString *newTransportString() const override {{ return OSString::withCString("I2C"); }}
    OSString *newProductString() const override {{ return OSString::withCString("Sony SW82907 Touch"); }}
    OSNumber *newPrimaryUsageNumber() const override {{ return OSNumber::withNumber(4ULL, 32); }}
    OSNumber *newPrimaryUsagePageNumber() const override {{ return OSNumber::withNumber(13ULL, 32); }}

    IOReturn newReportDescriptor(IOMemoryDescriptor **out) const override {{
        if (!out) return kIOReturnBadArgument;
        *out = IOBufferMemoryDescriptor::withBytes(kTouchDescriptor, sizeof(kTouchDescriptor), kIODirectionNone);
        native_hid_input_observed(1, *out ? (int)sizeof(kTouchDescriptor) : kIOReturnNoMemory);
        return *out ? kIOReturnSuccess : kIOReturnNoMemory;
    }}

    bool start(IOService *provider) override {{
        if (inputLoop) return false;
        inputLoop = IOWorkLoop::workLoop();
        if (!inputLoop) {{
            native_hid_input_observed(7, kIOReturnNoMemory);
            return false;
        }}
        if (!setProperty("SonyLxsTouch", true) ||
            !setProperty("Built-In", true) ||
            !setProperty("DisplayIntegrated", true) ||
            /* NM-CAM c38: IOHIDEventDriver looks this up; without it every finger is an event of its own and iOS sees one finger only */
            !setProperty("DigitizerCollectionDispatch", true) ||
            !setProperty("PrimaryUsagePage", 13ULL, 32) ||
            !setProperty("PrimaryUsage", 4ULL, 32) ||
            !IOHIDDevice::start(provider)) {{
            native_hid_input_observed(7, kIOReturnError);
            OSSafeReleaseNULL(inputLoop);
            return false;
        }}
        timer = IOTimerEventSource::timerEventSource(this, tick);
        if (!timer || inputLoop->addEventSource(timer) != kIOReturnSuccess) {{
            native_hid_input_observed(7, kIOReturnError);
            OSSafeReleaseNULL(timer);
            IOHIDDevice::stop(provider);
            OSSafeReleaseNULL(inputLoop);
            return false;
        }}
        running = true;
        native_touch_set_sink(touchNotify, this);
        if (&native_buttons_set_sink) native_buttons_set_sink(buttonNotify, this);
        native_hid_input_observed(0, 1);
        timer->setTimeoutMS(100);
        printf("[sony-touch-hid] NativeHidInput started\\n");
        return true;
    }}

    void stop(IOService *provider) override {{
        running = false;
        pwrHeld = false;
        pwrSuppressed = false;
        pwrDownNs = 0;
        pwrDownAbs = 0;
        lastRawMask = 0;
        lastSentMask = 0;
        native_touch_set_sink(nullptr, nullptr);
        if (&native_buttons_set_sink) native_buttons_set_sink(nullptr, nullptr);
        if (timer) {{
            timer->cancelTimeout();
            if (inputLoop) inputLoop->removeEventSource(timer);
            OSSafeReleaseNULL(timer);
        }}
        IOHIDDevice::stop(provider);
    }}

    void free() override {{
        OSSafeReleaseNULL(inputLoop);
        IOHIDDevice::free();
    }}
}};

OSDefineMetaClassAndStructors(NativeHidInput, IOHIDDevice)

extern "C" {{volatile uint32_t native_hid_input_test_hold_ms = 0;}}
namespace {{
struct NativeSyntheticGesture {{ unsigned x0, y0, x1, y1, duration_ms, hold_ms; }};
volatile uint32_t gSyntheticGestureActive, gSyntheticPinch;
bool publishSyntheticPoint(unsigned x, unsigned y, bool active, uint32_t *expected) {{
    const uint32_t sequence = __atomic_load_n(&native_touch_seq, __ATOMIC_ACQUIRE);
    if ((sequence & 1u) || sequence != *expected) return false;
    __atomic_store_n(&native_touch_seq, sequence + 1u, __ATOMIC_RELEASE);
    native_touch_count = active ? 1u : 0u;
    native_touch_ids[0] = 9; native_touch_xs[0] = (int)x; native_touch_ys[0] = (int)y;
    if (gSyntheticPinch && active && x <= 1644u && y <= 3400u) {{    /* NM-CAM c38: a second finger opposite (822, 1700) */
        native_touch_ids[1] = 8; native_touch_xs[1] = 1644 - (int)x; native_touch_ys[1] = 3400 - (int)y; native_touch_count = 2u;
    }}
    __atomic_thread_fence(__ATOMIC_RELEASE);
    __atomic_store_n(&native_touch_seq, sequence + 2u, __ATOMIC_RELEASE);
    *expected = sequence + 2u; if (active) r59InjNote(0); native_touch_published(); return true;
}}
void syntheticGestureThread(void *argument, wait_result_t) {{
    NativeSyntheticGesture *gesture = static_cast<NativeSyntheticGesture *>(argument);
    uint32_t expected = __atomic_load_n(&native_touch_seq, __ATOMIC_ACQUIRE);
    const unsigned steps = gesture->duration_ms / 8u;
    const unsigned delay_ms = gesture->duration_ms / steps;
    bool completed = native_touch_count == 0;
    for (unsigned step = 0; completed && step <= steps; ++step) {{
        const int64_t dx = (int64_t)gesture->x1 - gesture->x0;
        const int64_t dy = (int64_t)gesture->y1 - gesture->y0;
        const unsigned x = (unsigned)((int64_t)gesture->x0 + dx * step / steps);
        const unsigned y = (unsigned)((int64_t)gesture->y0 + dy * step / steps);
        completed = publishSyntheticPoint(x, y, true, &expected);
        if (completed) IOSleep(delay_ms);
    }}
    /* NM-R34: optional stationary hold at the end point (app switcher needs a pause before lift). */
    for (unsigned held = 0; completed && held < gesture->hold_ms; held += 16u) {{
        completed = publishSyntheticPoint(gesture->x1, gesture->y1, true, &expected);
        if (completed) IOSleep(16);
    }}
    if (completed) completed = publishSyntheticPoint(gesture->x1, gesture->y1, false, &expected);
    if (!completed) printf("[sony-touch-hid] synthetic gesture cancelled by concurrent touch\\n");
    IOFree(gesture, sizeof(*gesture));
    __atomic_store_n(&gSyntheticGestureActive, 0u, __ATOMIC_RELEASE);
    thread_terminate(current_thread());
}}
}}
extern "C" int native_hid_input_test_gesture(unsigned x0, unsigned y0, unsigned x1, unsigned y1, unsigned duration_ms) {{
    if (x0 > SW82907_WIDTH || x1 > SW82907_WIDTH || y0 > SW82907_HEIGHT || y1 > SW82907_HEIGHT ||
        duration_ms < 80u || duration_ms > 20000u || !native_sony_touch_hid_started) return -1;
    uint32_t expected = 0;
    if (!__atomic_compare_exchange_n(&gSyntheticGestureActive, &expected, 1u, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) return -2;
    NativeSyntheticGesture *gesture = static_cast<NativeSyntheticGesture *>(IOMalloc(sizeof(*gesture)));
    if (!gesture) {{ __atomic_store_n(&gSyntheticGestureActive, 0u, __ATOMIC_RELEASE); return -3; }}
    unsigned hold_ms = __atomic_exchange_n(&native_hid_input_test_hold_ms, 0u, __ATOMIC_ACQ_REL);
    gSyntheticPinch = hold_ms >= 10000u;
    if (gSyntheticPinch) hold_ms -= 10000u;
    *gesture = {{x0, y0, x1, y1, duration_ms, hold_ms > 5000u ? 5000u : hold_ms}};
    thread_t thread = nullptr;
    if (kernel_thread_start(syntheticGestureThread, gesture, &thread) != KERN_SUCCESS) {{
        IOFree(gesture, sizeof(*gesture)); __atomic_store_n(&gSyntheticGestureActive, 0u, __ATOMIC_RELEASE); return -4;
    }}
    thread_deallocate(thread); return 0;
}}
extern "C" uint32_t native_hid_input_test_gesture_active(void) {{
    return __atomic_load_n(&gSyntheticGestureActive, __ATOMIC_ACQUIRE);
}}
// PDX_SEE_HID
extern "C" IOService *native_hid_input_allocate(void) {{
    pdx_see_register(&PdxSeeDevice::push);
    return new NativeHidInput;
}}
'''
    see = Path(__file__).resolve().parent / 'pdxpower' / 'sns'
    if cpp.count('// PDX_SEE_HID') != 1:
        raise ValueError(f"PDX_SEE_HID marker count {cpp.count('// PDX_SEE_HID')} != 1")
    cpp = cpp.replace('// PDX_SEE_HID', (see / 'HidScale.h').read_text() + (see / 'Hid.inc').read_text())
    out_path.write_text(cpp)
    return out_path


def generate_minimal_geni_firmware_c(out_path: Path) -> Path:
    """Emit minimal valid Kailua SEFW v1 / I2C proto 3 header matching GeniInit.c."""
    # GeniInit.c relies on bootloader-preloaded proto==3 SEFW and never flashes instructions,
    # validating only the SEFW header and QUP3.9+ core_version (0x30090000).
    hdr = struct.pack('<III8H', 0x57464553, 1, 0x30090000, 3, 0x103, 9, 1, 28, 1, 36, 32)
    payload = struct.pack('<IIB', 0, 0, 0)
    blob = hdr + payload  # 28 + 4 + 4 + 1 = 37 bytes (word@28:4B, value@32:4B, index@36:1B zero)
    rows = ','.join(f'0x{b:02x}' for b in blob)
    out_path.write_text(
        '// SPDX-License-Identifier: BSD-2-Clause-Patent\n'
        '#include <stdint.h>\n'
        'const uint8_t native_sony_geni_firmware[] = {\n'
        f'    {rows}\n'
        '};\n'
        'const uint32_t native_sony_geni_firmware_size = sizeof(native_sony_geni_firmware);\n'
    )
    return out_path


def verify_hid_vtable_and_build_bindings(
    hid_raw_obj: Path,
    abi: dict,
    out_dir: Path,
    display_tools_mod,
    clang_bin: Path,
    sysroot: Path,
    run_cmd,
    cwd: Path,
    log_dir: Path,
) -> tuple[Path, Path]:
    """Verify all 207 NativeHidInput vtable PAC discriminators and emit IOHIDDevice bindings."""
    slots = [(int(t, 16), int(d, 16)) for t, d in abi['slots']]
    pure_target = int(abi['pure_target'], 16)
    pure = {i for i, (t, _) in enumerate(slots) if t == pure_target}
    bindings = {n: int(v, 16) for n, v in abi['bindings'].items()}

    raw = hid_raw_obj.read_bytes()
    found = display_tools_mod._macho_object_symbols(raw)
    vtable = display_tools_mod._macho_object_vtable(raw, found, '__ZTV14NativeHidInput', len(slots))
    if not all(vtable):
        missing = [i for i, e in enumerate(vtable) if e is None]
        raise ValueError(f'Missing vtable slots in NativeHidInput.o: {missing[:10]}')

    owned, native = [], []
    for i, (name, word) in enumerate(vtable):
        is_auth = bool((word >> 63) and ((word >> 48) & 1) and (((word >> 49) & 3) == 0))
        div = (word >> 32) & 0xffff
        if not is_auth or div != slots[i][1]:
            raise ValueError(
                f'__ZTV14NativeHidInput slot {i} ({name}) PAC mismatch: '
                f'auth={is_auth} div={div:#x} expected={slots[i][1]:#x}'
            )
        if '14NativeHidInput' in name:
            owned.append(i)
        elif '11IOHIDDevice' in name:
            if i in pure:
                raise ValueError(f'Pure slot {i} resolved to original method {name}')
            if name in bindings and bindings[name] != slots[i][0]:
                raise ValueError(f'Conflicting binding for {name}: {bindings[name]:#x} != {slots[i][0]:#x}')
            bindings[name] = slots[i][0]
        else:
            if i >= 168:
                raise ValueError(f'Unexpected inherited non-HID slot {i} ({name}) >= 168')
            native.append(i)

    if not (pure <= set(owned)):
        raise ValueError(f'Pure slots not implemented by NativeHidInput: {sorted(pure - set(owned))}')
    undefined = {n for n, _, k in found if k == 1 and '11IOHIDDevice' in n}
    if not (undefined <= set(bindings)):
        raise ValueError(f'Unbound IOHIDDevice imports: {sorted(undefined - set(bindings))}')

    DATA = {'__ZN11IOHIDDevice10gMetaClassE', '__ZTV11IOHIDDevice'}
    text_s, addr_s = '.text\n.p2align 2\n', ''
    for name, va in sorted(bindings.items()):
        if name in DATA:
            addr_s += f'.globl {name}\n.set {name}, {va:#x}\n'
        else:
            addr_s += f'.globl {name}.original\n.set {name}.original, {va:#x}\n'
            text_s += f'.globl {name}\n{name}:\n bti c\n b {name}.original\n'

    bind_s = out_dir / 'hid-bindings.S'
    addr_path_s = out_dir / 'hid-addresses.S'
    bind_s.write_text(text_s)
    addr_path_s.write_text(addr_s)
    bind_o = out_dir / 'hid-bindings.o'
    addr_o = out_dir / 'hid-addresses.o'
    for src_s, dst_o, label in ((bind_s, bind_o, 'hid-bindings'), (addr_path_s, addr_o, 'hid-addresses')):
        cmd = [str(clang_bin), '--target=arm64e-apple-ios27.0', '-isysroot', str(sysroot), '-c', str(src_s), '-o', str(dst_o)]
        run_cmd(cmd, cwd, log_dir / f'asm-{label}.log')

    print(
        f'Verified NativeHidInput PAC vtable ({len(slots)} slots: {len(owned)} owned, '
        f'{len(native)} inherited, {len(bindings)} bindings)',
        flush=True,
    )
    return bind_o, addr_o



# NM-R34: real-finger swipes in the app switcher opened apps by accident. The SW82907 report omits UP events,
# so a contact that drops out for a frame or two mid-stroke (or a palm/cancel frame) was published as a lift;
# its reappearance became a fresh short touch, which iOS read as a tap on a card. A missing contact is now
# held at its last position for up to LIFT_HOLD_US; if it comes back (same id, or the only new id) the stroke
# continues, otherwise the lift is published when the hold expires.
_LIFT_HOLD_C = r"""
#include <kern/clock.h>
extern "C" {volatile uint32_t native_touch_lift_stats[4] = {0};}
static constexpr uint64_t kLiftHoldUs = 24000;
static Sw82907FrameData gLiftShown = {};
static Sw82907FrameData gLiftReal = {};
static bool gLiftPending = false;
static uint64_t gLiftDeadline = 0;
static uint64_t liftNowUs() {uint64_t ns = 0; absolutetime_to_nanoseconds(mach_absolute_time(), &ns); return ns / 1000;}
static int liftFind(const Sw82907FrameData &f, unsigned id) {
    for (unsigned i = 0; i < f.count; ++i) if (f.contacts[i].id == id) return (int)i;
    return -1;
}
static void publishHeld(const Sw82907FrameData &in) {
    Sw82907FrameData frame = in;
    unsigned missing = 0, missingIdx = 0, fresh = 0, freshIdx = 0;
    for (unsigned i = 0; i < gLiftShown.count; ++i)
        if (liftFind(frame, gLiftShown.contacts[i].id) < 0) {++missing; missingIdx = i;}
    for (unsigned i = 0; i < frame.count; ++i)
        if (liftFind(gLiftShown, frame.contacts[i].id) < 0) {++fresh; freshIdx = i;}
    if (gLiftPending && missing == 1 && fresh == 1) {
        frame.contacts[freshIdx].id = gLiftShown.contacts[missingIdx].id;
        missing = 0; native_touch_lift_stats[2] = native_touch_lift_stats[2] + 1;
    }
    if (missing) {
        const uint64_t now = liftNowUs();
        if (!gLiftPending) {gLiftPending = true; gLiftDeadline = now + kLiftHoldUs; native_touch_lift_stats[0] = native_touch_lift_stats[0] + 1;}
        gLiftReal = frame;
        if (now < gLiftDeadline) {
            Sw82907FrameData merged = frame;
            for (unsigned i = 0; i < gLiftShown.count && merged.count < SW82907_CONTACTS; ++i)
                if (liftFind(frame, gLiftShown.contacts[i].id) < 0) merged.contacts[merged.count++] = gLiftShown.contacts[i];
            gLiftShown = merged; publish(merged); return;
        }
        native_touch_lift_stats[3] = native_touch_lift_stats[3] + 1;
    } else if (gLiftPending) {
        native_touch_lift_stats[1] = native_touch_lift_stats[1] + 1;
    }
    gLiftPending = false; gLiftShown = frame; publish(frame);
}
static void liftHoldExpire() {
    if (!gLiftPending || liftNowUs() < gLiftDeadline) return;
    gLiftPending = false; native_touch_lift_stats[3] = native_touch_lift_stats[3] + 1;
    gLiftShown = gLiftReal; publish(gLiftReal);
}
"""


def _nm_r34_lift_hold(text: str) -> str:
    anchor = 'uint32_t engineRead(void *ctx,uint32_t reg){'
    if text.count(anchor) != 1:
        raise ValueError('SonyTouch.cpp lift-hold anchor (engineRead) count != 1')
    text = text.replace(anchor, _LIFT_HOLD_C + anchor, 1)
    old = 'recover.onValid();publish(frame);'
    if text.count(old) != 1:
        raise ValueError('SonyTouch.cpp lift-hold publish anchor count != 1')
    text = text.replace(old, 'recover.onValid();publishHeld(frame);', 1)
    old = 'if(native_sony_touch_last_irq){IOSleep(2);continue;}'
    if text.count(old) != 1:
        raise ValueError('SonyTouch.cpp lift-hold idle anchor count != 1')
    text = text.replace(old, 'if(native_sony_touch_last_irq){liftHoldExpire();IOSleep(2);continue;}', 1)
    old = 'void clearContacts() {publish('
    if text.count(old) != 1:
        raise ValueError('SonyTouch.cpp lift-hold clear anchor count != 1')
    text = text.replace(old, 'void clearContacts() {gLiftPending=false;gLiftShown={};gLiftReal={};publish(', 1)
    return text


def adapt_sony_touch_cpp(text: str) -> str:
    """Force FIFO mode (no cross-thread apps_smmu SMR reads), emit printf telemetry, and match kernel IOHIDEventDriver."""
    def replace_once(src: str, old: str, new: str) -> str:
        if src.count(old) != 1:
            raise ValueError(f'SonyTouch.cpp anchor count != 1: {old[:80]!r}')
        return src.replace(old, new)

    text = replace_once(
        text,
        '#include <pexpert/pexpert.h>\n',
        '#include <pexpert/pexpert.h>\n'
        '#include <IOKit/IOCatalogue.h>\n'
        '#include <libkern/c++/OSArray.h>\n'
        '#include <libkern/c++/OSDictionary.h>\n'
        '#include <libkern/c++/OSKext.h>\n'
        'static volatile uint32_t g_st_if_before, g_st_if_after, g_st_dma_before, g_st_ios, g_st_hw_tx, g_st_hw_rx, g_st_se, g_st_tx, g_st_rx;\n'
        'static volatile int g_st_prep_rc = -999;\n'
        'extern "C" volatile uint32_t native_touch_smmu_state;\n',
    )
    text = replace_once(
        text,
        '        // IRQ GPIO25, active-low. Only read its level; leave GIC/TLMM IRQ routing alone.\n'
        '        gpio.write(0x1000,gpio.read(0x1000)&~0x23cu);\n'
        '        return true;',
        '        // IRQ GPIO25, active-low. Only read its level; leave GIC/TLMM IRQ routing alone.\n'
        '        gpio.write(0x1000,gpio.read(0x1000)&~0x23cu);\n'
        '        printf("[sony-touch-clocks] pll=%08x halt=%08x/%08x/%08x/%08x clk=%08x gpio44=%08x gpio45=%08x irq25=%08x\\n",\n'
        '            native_sony_touch_pll_mode,native_sony_touch_clock_halt[0],native_sony_touch_clock_halt[1],\n'
        '            native_sony_touch_clock_halt[2],native_sony_touch_clock_halt[3],native_sony_touch_clock_halt[4],\n'
        '            native_sony_touch_gpio_config[0],native_sony_touch_gpio_config[1],gpio.read(0x1000));\n'
        '        return true;',
    )
    text = replace_once(
        text,
        '        native_sony_touch_irq_attached=irqState.registered;native_sony_touch_irq_masked=irqState.masked;\n'
        '        if(irqResult){native_sony_touch_error=-109;return false;}',
        '        native_sony_touch_irq_attached=irqState.registered;native_sony_touch_irq_masked=irqState.masked;\n'
        '        printf("[sony-touch-irq] rc=%d attach=%d mask=%d reg=%u msk=%u rb=%08x\\n",\n'
        '            irqResult,irqState.attach_result,irqState.mask_result,irqState.registered,irqState.masked,irqState.readback);\n'
        '        if(irqResult){native_sony_touch_error=-109;return false;}',
    )
    text = replace_once(
        text,
        '        native_sony_touch_fw_revision=engine.read(0x68);\n'
        '        if(init){native_sony_touch_error=init;return false;}',
        '        native_sony_touch_fw_revision=engine.read(0x68);\n'
        '        printf("[sony-touch-fw] init=%d qup=%08x fw=%08x status=%08x\\n",\n'
        '            init,native_sony_touch_qup_version,native_sony_touch_fw_revision,engine.read(0x40));\n'
        '        if(init){native_sony_touch_error=init;return false;}',
    )
    text = replace_once(
        text,
        '        // New read-only live DT also confirms wrapper0xac0000 SID0xa3 and apps\n'
        '        // SMMU0x15000000. Use the existing sheng planner, refusing conflicting banks/streams.\n'
        '        if(!smmu.open(0x15000000,0xd0000))return false;\n'
        '        SonySmmuGuard guard;if(!guard.ready())return false;\n'
        '        smmu_io registers={&smmu,engineRead,engineWrite};\n'
        '        smmu_plan plan=smmu_plan_bypass(&registers,0xa3,physical,2*kDmaPage);\n'
        '        native_sony_touch_smmu_slot=plan.slot;native_sony_touch_smmu_bank=plan.bank;\n'
        '        const char *smmuError=plan.error?plan.error:smmu_configure_bypass(&registers,&plan,0xa3);\n'
        '        if(smmuError){IOLog("[sony-touch-smmu] slot=%u bank=%u error=%s\\n",plan.slot,plan.bank,smmuError);return false;}',
        '        // NativeUfs mapped SID 0xa3 onto the shared bypass bank while UFS queue was stopped.\n'
        '        // Do not read apps-smmu@15000000 SMR from touchThread at runtime.\n'
        '        const uint32_t smmuSt=native_touch_smmu_state;\n'
        '        if((smmuSt&0x80000000u)==0){\n'
        '            printf("[sony-touch-smmu] preconfigured sid=0xa3 unavailable state=%08x\\n",smmuSt);\n'
        '            native_sony_touch_error=-110;return false;\n'
        '        }\n'
        '        native_sony_touch_smmu_slot=smmuSt&0xffffu;\n'
        '        native_sony_touch_smmu_bank=(smmuSt>>16)&0x7fffu;\n'
        '        printf("[sony-touch-smmu] reused slot=%u bank=%u state=%08x\\n",native_sony_touch_smmu_slot,native_sony_touch_smmu_bank,smmuSt);',
    )
    text = replace_once(
        text,
        '        native_sony_touch_dma_mode=engine.read(0x64)&1u;\n'
        '        IOLog("[sony-touch-engine] fw=%08x if=%08x ios=%08x clk=%08x scl=%08x hw=%08x/%08x mode=%s\\n",\n'
        '            native_sony_touch_fw_revision,engine.read(0x64),engine.read(0x50),engine.read(0x48),engine.read(0x278),\n'
        '            engine.read(0xe24),engine.read(0xe28),native_sony_touch_dma_mode?"SE-DMA":"FIFO");\n'
        '        if(native_sony_touch_dma_mode)return prepareDma(io);\n'
        '        return sony_geni_prepare(&bus,&io,SW82907_ADDRESS,native_sony_touch_qup_version)==0;',
        '        const uint32_t ifBefore=engine.read(0x64),dmaBefore=engine.read(0x258);\n'
        '        native_sony_touch_dma_mode=ifBefore&1u;\n'
        '        g_st_if_before=ifBefore;g_st_if_after=ifBefore;g_st_dma_before=dmaBefore;\n'
        '        g_st_ios=engine.read(0x50);g_st_hw_tx=engine.read(0xe24);g_st_hw_rx=engine.read(0xe28);\n'
        '        g_st_se=engine.read(0x40);g_st_tx=engine.read(0x800);g_st_rx=engine.read(0x804);\n'
        '        const bool ok=native_sony_touch_dma_mode?prepareDma(io):(sony_geni_prepare(&bus,&io,SW82907_ADDRESS,native_sony_touch_qup_version)==0);\n'
        '        g_st_if_after=engine.read(0x64);g_st_prep_rc=ok?0:-1;\n'
        '        printf("[sony-touch-engine] fw=%08x if=%08x->%08x dma=%08x->%08x ios=%08x clk=%08x scl=%08x hw=%08x/%08x prep=%d mode=%s\\n",\n'
        '            native_sony_touch_fw_revision,ifBefore,g_st_if_after,dmaBefore,engine.read(0x258),g_st_ios,engine.read(0x48),engine.read(0x278),\n'
        '            g_st_hw_tx,g_st_hw_rx,g_st_prep_rc,native_sony_touch_dma_mode?"SE-DMA":"FIFO");\n'
        '        return ok;',
    )
    text = replace_once(
        text,
        'void fail(int error) {\n'
        '    if(!native_sony_touch_error)native_sony_touch_error=error;\n'
        '    IOLog("[sony-touch] stage=%u error=%d firmware=%08x frames=%u valid=%u bad=%u\\n",\n'
        '          native_sony_touch_stage,native_sony_touch_error,native_sony_touch_fw_revision,native_sony_touch_frames,\n'
        '          native_sony_touch_valid,native_sony_touch_bad);\n'
        '}',
        'void fail(int error) {\n'
        '    if(!native_sony_touch_error)native_sony_touch_error=error;\n'
        '    printf("[sony-touch] stage=%u substep=%u error=%d firmware=%08x xfer=%d irq=%08x frames=%u valid=%u bad=%u\\n",\n'
        '          native_sony_touch_stage,native_sony_touch_substep,native_sony_touch_error,\n'
        '          native_sony_touch_fw_revision,native_sony_touch_transfer_error,native_sony_touch_transfer_irq,\n'
        '          native_sony_touch_frames,native_sony_touch_valid,native_sony_touch_bad);\n'
        '}',
    )
    text = replace_once(
        text,
        'void usageGuard(void *context,wait_result_t) {\n'
        '    IOService *device=static_cast<IOService *>(context);\n'
        '    for(unsigned ms=0;ms<180000;ms+=2){publishUsage(device);IOSleep(2);}\n'
        '    device->release();\n'
        '    thread_terminate(current_thread());\n'
        '}',
        'void logTouchChildren(IOService *device,unsigned sec) {\n'
        '    char children[192]="none";\n'
        '    size_t pos=0;\n'
        '    const OSSymbol *edSym=OSSymbol::withCString("IOHIDEventDriver");\n'
        '    const bool hasEdMeta=edSym && OSMetaClass::getMetaClassWithName(edSym)!=nullptr;\n'
        '    OSSafeReleaseNULL(edSym);\n'
        '    char ifaceCls[64]="none";\n'
        '    if(OSIterator *it=device->getChildIterator(gIOServicePlane)) {\n'
        '        while(OSObject *obj=it->getNextObject()) {\n'
        '            IORegistryEntry *c=OSDynamicCast(IORegistryEntry,obj);\n'
        '            if(!c)continue;\n'
        '            snprintf(ifaceCls,sizeof(ifaceCls),"%s",c->getMetaClass()->getClassName());\n'
        '            if(OSIterator *it2=c->getChildIterator(gIOServicePlane)) {\n'
        '                while(OSObject *obj2=it2->getNextObject()) {\n'
        '                    IORegistryEntry *gc=OSDynamicCast(IORegistryEntry,obj2);\n'
        '                    if(!gc)continue;\n'
        '                    int w=snprintf(children+pos,sizeof(children)-pos,"%s%s",pos?",":"",gc->getMetaClass()->getClassName());\n'
        '                    if(w>0 && pos+(size_t)w<sizeof(children))pos+=(size_t)w;\n'
        '                }\n'
        '                it2->release();\n'
        '            }\n'
        '        }\n'
        '        it->release();\n'
        '    }\n'
        '    IORegistryEntry *ed=findEventDriver(device,4);\n'
        '    const char *edName=ed?ed->getMetaClass()->getClassName():"none";\n'
        '    if(ed)ed->release();\n'
        '    printf("[sony-touch-stat] +%us stage=%u substep=%u error=%d smmu=%08x mode=%u chip=%08x fw=%08x xfer=%d irq_low=%u frames=%u valid=%u bad=%u prep=%d if=%08x->%08x dma=%08x dtx=%08x drx=%08x ios=%08x hw=%08x/%08x st=%08x tx=%08x rx=%08x\\n",\n'
        '        sec,native_sony_touch_stage,native_sony_touch_substep,native_sony_touch_error,\n'
        '        native_touch_smmu_state,native_sony_touch_dma_mode,\n'
        '        native_sony_touch_chip_id,native_sony_touch_fw_revision,native_sony_touch_transfer_error,\n'
        '        native_sony_touch_irq_low,native_sony_touch_frames,native_sony_touch_valid,native_sony_touch_bad,\n'
        '        g_st_prep_rc,g_st_if_before,g_st_if_after,g_st_dma_before,native_sony_touch_dma_tx,native_sony_touch_dma_rx,\n'
        '        g_st_ios,g_st_hw_tx,g_st_hw_rx,g_st_se,g_st_tx,g_st_rx);\n'
        '    printf("[sony-touch-hid-stat] +%us ed_meta=%d iface=%s children=[%s] driver=%s\\n",\n'
        '        sec,(int)hasEdMeta,ifaceCls,children,edName);\n'
        '}\n'
        'void usageGuard(void *context,wait_result_t) {\n'
        '    IOService *device=static_cast<IOService *>(context);\n'
        '    uint32_t lastStage=0xffffffffu;int lastErr=0;\n'
        '    for(unsigned ms=0,found=0;ms<180000 && found<20;ms+=100) {\n'   # NM-IDLE-G: done 2 s after the driver shows up
        '        publishUsage(device);\n'
        '        const uint32_t st=native_sony_touch_stage;const int er=native_sony_touch_error;\n'
        '        if(ms>=60000 && (ms==60000 || ms==90000 || ms==120000 || ms==150000 || ms==178000 || st!=lastStage || er!=lastErr)) {\n'
        '            lastStage=st;lastErr=er;\n'
        '            logTouchChildren(device,ms/1000);\n'
        '        }\n'
        '        if(native_sony_touch_event_driver)++found;\n'
        '        IOSleep(100);\n'
        '    }\n'
        '    device->release();\n'
        '    thread_terminate(current_thread());\n'
        '}',
    )
    text = replace_once(
        text,
        '    native_sony_touch_hid_load=OSKextLoadKextWithIdentifier("com.apple.iokit.IOHIDFamily");\n'
        '    if(native_sony_touch_hid_load){fail(-1);return;}',
        '    native_sony_touch_hid_load=OSKextLoadKextWithIdentifier("com.apple.iokit.IOHIDFamily");\n'
        '    if(native_sony_touch_hid_load){fail(-1);return;}\n'
        '    const kern_return_t edLoad=OSKext::loadKextWithIdentifier("com.apple.iokit.IOHIDEventDriver",\n'
        '        true,false,kOSKextExcludeNone,kOSKextExcludeNone,nullptr);\n'
        '    printf("[sony-touch-hid] load IOHIDFamily=%d IOHIDEventDriver=%d\\n",native_sony_touch_hid_load,(int)edLoad);\n'
        '    if(gIOCatalogue) {\n'
        '        OSDictionary *pers=OSDictionary::withCapacity(5),*match=OSDictionary::withCapacity(4);\n'
        '        OSString *bundle=OSString::withCString("com.apple.iokit.IOHIDFamily");\n'
        '        OSString *cls=OSString::withCString("IOHIDEventDriver");\n'
        '        OSString *prov=OSString::withCString("IOHIDInterface");\n'
        '        OSNumber *score=OSNumber::withNumber(60000ULL,32);\n'
        '        OSString *prod=OSString::withCString("Sony SW82907 Touch");\n'
        '        OSString *tr=OSString::withCString("I2C");\n'
        '        OSNumber *up=OSNumber::withNumber(13ULL,32),*u=OSNumber::withNumber(4ULL,32);\n'
        '        if(pers && match && bundle && cls && prov && score && prod && tr && up && u) {\n'
        '            match->setObject("Product",prod);match->setObject("Transport",tr);\n'
        '            match->setObject("PrimaryUsagePage",up);match->setObject("PrimaryUsage",u);\n'
        '            pers->setObject("CFBundleIdentifier",bundle);pers->setObject("IOClass",cls);\n'
        '            pers->setObject("IOProviderClass",prov);pers->setObject("IOProbeScore",score);\n'
        '            pers->setObject("IOPropertyMatch",match);\n'
        '            if(OSArray *arr=OSArray::withObjects((const OSObject **)&pers,1)) {\n'
        '                const bool added=gIOCatalogue->addDrivers(arr,false);\n'
        '                printf("[sony-touch-hid] catalogue add IOHIDEventDriver(60000)=%d\\n",(int)added);\n'
        '                arr->release();\n'
        '            }\n'
        '        }\n'
        '        OSSafeReleaseNULL(u);OSSafeReleaseNULL(up);OSSafeReleaseNULL(tr);OSSafeReleaseNULL(prod);\n'
        '        OSSafeReleaseNULL(score);OSSafeReleaseNULL(prov);OSSafeReleaseNULL(cls);OSSafeReleaseNULL(bundle);\n'
        '        OSSafeReleaseNULL(match);OSSafeReleaseNULL(pers);\n'
        '    }',
    )
    text = _nm_r34_lift_hold(text)
    text = text.replace('IOLog(', 'printf(')
    return text


def build_sony_touch_archive(
    *,
    sel: Path,
    pdx_public: Path,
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
    """Compile SonyTouch, SonyLxsTouch transport/protocol, NativeHidInput, and D27 IOHIDDevice bindings."""
    import stage3_display_builder

    out_dir.mkdir(parents=True, exist_ok=True)
    log_dir.mkdir(parents=True, exist_ok=True)

    abi = build_d27_iohiddevice_abi(
        kc_path=kc_path,
        prelink_dir=prelink_dir,
        display_tools_mod=stage3_display_builder,
        out_abi_path=out_dir / 'hid-device-24A446.json',
    )
    edge_abi = build_d27_edge_abi(
        kc_path=kc_path,
        prelink_dir=prelink_dir,
        display_tools_mod=stage3_display_builder,
        out_abi_path=out_dir / 'edge-24A446.json',
    )
    generate_hid_device_header(out_dir / 'OriginalHidDeviceABI.h')
    generate_edge_abi_header(edge_abi, out_dir / 'OriginalEdgeABI.h')
    hid_cpp = generate_native_hid_input_cpp(out_dir / 'NativeHidInput.cpp')
    fw_c = generate_minimal_geni_firmware_c(out_dir / 'SonyGeniFirmware.c')

    lxs_dir = pdx_public / 'drivers/SonyLxsTouch'
    radio_dir = sel / 'radio'
    sony_touch_cpp = out_dir / 'SonyTouch.cpp'
    sony_touch_cpp.write_text(adapt_sony_touch_cpp((sel / 'owners/SonyTouch.cpp').read_text()))

    inc = [
        '-I', str(out_dir),
        '-I', str(lxs_dir),
        '-I', str(radio_dir),
        '-I', f'{_PDX_CLEAN_ROOT}/src/UniXNU-sheng/package',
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
    hid_raw_obj = out_dir / 'NativeHidInput.o'
    cmd_hid = build_cmd_from_record(cpp_rec, hid_cpp, hid_raw_obj, inc, {}, warn)
    cmd_hid += ['-mgeneral-regs-only', '-fstack-usage']   # NM-MEGA: sensor HID bridge without vector state
    run_cmd(cmd_hid, cwd_cpp, log_dir / 'compile-NativeHidInput.log')
    hid_late_obj = out_dir / 'NativeHidInput.late.o'
    strip_mod_init(objcopy_bin, hid_raw_obj, hid_late_obj, 'NativeHidInput.cpp')

    clang_bin = Path(cpp_rec['arguments'][0])
    bind_o, addr_o = verify_hid_vtable_and_build_bindings(
        hid_raw_obj,
        abi,
        out_dir,
        stage3_display_builder,
        clang_bin=clang_bin,
        sysroot=tree / '.cache/fakeroot',
        run_cmd=run_cmd,
        cwd=cwd_cpp,
        log_dir=log_dir,
    )

    units = [
        (sony_touch_cpp, cpp_rec, cwd_cpp),
        (lxs_dir / 'Sw82907.c', c_rec, cwd_c),
        (lxs_dir / 'Sw82907Boot.c', c_rec, cwd_c),
        (lxs_dir / 'GeniI2c.c', c_rec, cwd_c),
        (lxs_dir / 'GeniInit.c', c_rec, cwd_c),
        (lxs_dir / 'SonyTouchIrq.c', c_rec, cwd_c),
        (lxs_dir / 'HidTouchReport.c', c_rec, cwd_c),
        (Path(f'{_PDX_CLEAN_ROOT}/src/UniXNU-sheng/package/ButtonProbe.cpp'), cpp_rec, cwd_cpp),
        (fw_c, c_rec, cwd_c),
    ]
    objs = [hid_late_obj, bind_o, addr_o]
    for src, rec, cwd in units:
        obj = out_dir / f'{src.stem}.o'
        cmd = build_cmd_from_record(rec, src, obj, inc, {}, warn)
        run_cmd(cmd, cwd, log_dir / f'compile-{src.stem}.log')
        objs.append(obj)

    archive = out_dir / 'libSonyTouch.a'
    archive.unlink(missing_ok=True)
    subprocess.run([str(ar_bin), 'rcs', str(archive), *(str(o) for o in objs)], check=True)
    print(f'Built {archive} ({archive.stat().st_size} bytes, {len(objs)} objects)', flush=True)
    return archive
