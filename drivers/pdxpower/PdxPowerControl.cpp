// SPDX-License-Identifier: BSD-2-Clause-Patent
// USB "BATT" control and the dead-man switch: after a DSP start the host must answer "BATT keep" within 90 s, else (USB lost,
// kernel half alive) the phone goes back to fastboot, where it can be reached and it charges.
#include <IOKit/IOLib.h>
#include <IOKit/IOService.h>
#include <libkern/OSKextLib.h>
#include <mach/kmod.h>
#include <kern/thread.h>
extern kmod_info_t g_kernel_kmod_info;
extern "C" void pdx_battery_static_init(void) __asm__("__GLOBAL__sub_I_PdxBattery.cpp");
extern "C" void pdx_battery_create(void);
extern "C" void pdx_audio_attach(void) __attribute__((weak_import));   // NM-R50 (pdxaudio/PdxAudioProbe.cpp)
extern "C" void pdx_fp_f15_early_alloc(void) __attribute__((weak_import)); // NM-FP-F1.5 pure-RAM contiguous pool (0 SMC/UFS/MMIO)
extern "C" void pdx_battery_poke(void);
extern "C" int pdx_adsp_start(unsigned mode);
extern "C" int pdx_adsp_readonly(unsigned what, char *out, unsigned size);
extern "C" volatile int pdx_adsp_limit;
extern "C" volatile int pdx_adsp_sub;
extern "C" volatile bool pdx_adsp_trace;
extern "C" int boot_reset_bootloader(char *, unsigned) __attribute__((weak_import));
extern "C" int (*PE_halt_restart)(unsigned int);
extern "C" {
extern volatile int32_t native_adsp_stats[16], native_battery_stats[16], pdx_battery_values[], pdx_battery_valid;
extern volatile uint32_t pdx_battery_sdp_ma, pdx_battery_log_n;
extern volatile int32_t pdx_battery_fake, pdx_battery_log[48][7];
extern char native_adsp_text[96];
}
namespace {
volatile uint32_t gKeep, gArmed, gAuto;
// NM-R42: the dead-man judges by itself. It disarms when the DSP's channels are up (stage 13) or when the start failed cleanly
// (negative stage: the DSP was shut down). The 90 s count starts only once the firmware is opened (stage 3): waiting for the
// firmware volume touches nothing. A host "BATT keep" still disarms it at once.
void deadMan(void *, wait_result_t) {
    for (unsigned waited = 0;;) {
        IOSleep(1000);
        const int st = native_adsp_stats[0];
        if (gKeep || st < 0 || st >= 13) {gKeep = 1; return;}
        if (st >= 3 && ++waited >= 90) break;
    }
    char result[96] = {};
    if (boot_reset_bootloader) boot_reset_bootloader(result, sizeof result);
    if (PE_halt_restart) (*PE_halt_restart)(1);
}
int startAll() {
    if (__atomic_exchange_n(&gArmed, 1u, __ATOMIC_ACQ_REL)) return 0;
    thread_t thread = nullptr;
    if (kernel_thread_start(deadMan, nullptr, &thread) != KERN_SUCCESS) return -12;
    thread_deallocate(thread);
    const int rc = pdx_adsp_start(2);
    void *handle = rc ? nullptr : OSMetaClass::preModLoad(g_kernel_kmod_info.name);
    if (handle) {
        pdx_battery_static_init();
        if (!OSMetaClass::postModLoad(handle)) pdx_battery_create();
    }
    if (!rc && pdx_audio_attach) pdx_audio_attach();   // NM-R50: register "adsp_apps" before the DSP opens it
    return rc;
}
extern "C" void pdx_cell_boot(void);
extern "C" int pdx_vpu_publish(void) __attribute__((weak_import));
extern "C" int pdx_cam_live_publish(void) __attribute__((weak_import));

// Boot owns a single publisher, independent of USB configuration and enumeration.
// No SCM, power or registry lock spans either call or the retry sleep.
static unsigned mediaStarted;
static void mediaWorker(void *, wait_result_t) {
    bool video = !pdx_vpu_publish, camera = !pdx_cam_live_publish;
    unsigned delay = 100;
    while (!video || !camera) {
        if (IOService::getResourceService()) {
            if (!video) video = pdx_vpu_publish() == 0;
            if (!camera) camera = pdx_cam_live_publish() == 0;
        }
        if (!video || !camera) {
            IOSleep(delay);
            if (delay < 3200) delay *= 2;
        }
    }
    thread_terminate(current_thread());
}
static void startMedia() {
    if (__atomic_exchange_n(&mediaStarted, 1U, __ATOMIC_ACQ_REL)) return;
    thread_t worker = nullptr;
    if (kernel_thread_start(mediaWorker, nullptr, &worker) == KERN_SUCCESS)
        thread_deallocate(worker);
    else
        __atomic_store_n(&mediaStarted, 0U, __ATOMIC_RELEASE);
}
void autoStart(void *, wait_result_t) {
    IOSleep(15000);
    startMedia(); // retry if early thread creation failed
    if (!gArmed) {
        pdx_adsp_limit = 99;
        gAuto = 1;
        startAll();
    }
    pdx_cell_boot();
}
}
// NM-R42: called once at boot (from bsd_autoconf before USB): starts the DSP and the battery.
extern "C" void pdx_power_autostart(void) {
    if (pdx_fp_f15_early_alloc) pdx_fp_f15_early_alloc();
    startMedia();
    thread_t thread = nullptr;
    if (kernel_thread_start(autoStart, nullptr, &thread) == KERN_SUCCESS) thread_deallocate(thread);
}
// command: 0 report, 1 survey (writes nothing), 2 start DSP and battery, 3 keep (disarms the dead-man).
extern "C" unsigned pdx_battery_ctl(unsigned command, char *out, unsigned size) {
    int rc = 0;
    // NM-R38: 4 = PAS query, 210..213 = one page read (see pdx_adsp_readonly); both before or without any start.
    if (command == 4 || command == 5 || (command >= 210 && command <= 213)) {
        const int n = pdx_adsp_readonly(command == 4 ? 1 : command == 5 ? 2 : command - 200, out, size);
        return n < 0 ? 0 : (unsigned)n < size ? (unsigned)n : size - 1;
    }
    if (command == 7) {  // NM-R44: BATT log
        const uint32_t total = pdx_battery_log_n;
        int n = snprintf(out, size, "BLOG n=%u (s online type adapter status limit_mA usb_mA vbus_mV pct batt_mA)\n", total);
        for (uint32_t i = total > 48 ? total - 48 : 0; i < total && n > 0 && (unsigned)n < size; ++i) {
            const volatile int32_t *e = pdx_battery_log[i % 48];
            n += snprintf(out + n, size - n, "%d %d %d %d %d %d %d %d %d %d\n", e[0], e[1] & 0xff, (e[1] >> 8) & 0xff, (e[1] >> 16) & 0xff,
                (e[1] >> 24) & 0xff, e[2], e[3], e[4], e[5], e[6]);
        }
        return n < 0 ? 0 : (unsigned)n < size ? (unsigned)n : size - 1;
    }
    if (command >= 5000 && command <= 8000) {  // NM-R44: BATT fake <0|1|2> <pct> | BATT fake off
        pdx_battery_fake = command == 8000 ? -1 : (int32_t)(((command - 5000) / 1000) << 8 | (command % 1000));
        pdx_battery_poke();
    }
    if (command == 1) rc = pdx_adsp_start(1);
    if (command == 3) gKeep = 1;
    if (command >= 100 && command < 200) pdx_adsp_limit = (int)command - 100;
    if (command >= 300 && command <= 309) pdx_adsp_sub = (int)command - 300;
    if (command == 6) pdx_adsp_trace = true;  // NM-R40: BATT trace
    if (command == 2) rc = startAll();
    if (command >= 1000 && command <= 4000) pdx_battery_sdp_ma = command - 1000;  // NM-R43: BATT ilim <mA>
    const volatile int32_t *a = native_adsp_stats, *b = native_battery_stats, *v = pdx_battery_values;
    int n = snprintf(out, size, "BATT rc=%d armed=%u keep=%u auto=%u\nadsp st=%d err=%d irq=%d slave=%x items=%x qmp=%x rsc=%x fw=%dK rdy=%dms rx=%d tx=%d ch=%x unk=%d scm=%d/%x votes=%x %.95s\n"
        "batt st=%d pct=%d mv=%d ma=%d temp=%d fl=%x cyc=%d ans=%d to_err=%x ntf=%d\nvalid=%x values=",
        rc, gArmed, gKeep, gAuto, a[0], a[1], a[2], a[3], a[4], a[5], a[6], a[7], a[8], a[9], a[10], a[11], a[12], a[13], a[14], a[15], native_adsp_text,
        b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7], b[8], b[9], pdx_battery_valid);
    for (unsigned i = 0; i < 32 && n > 0 && (unsigned)n < size; ++i) n += snprintf(out + n, size - n, "%d,", v[i]);
    if (n > 0 && (unsigned)n < size)
        n += snprintf(out + n, size - n, "%cilim want=%dmA sets=%d res=%d port=%d tries=%d pub=%d gated=%d", 10, b[13], b[10], b[11], b[12] & 0xff, b[12] >> 8, b[14], b[15]);
    if (n > 0 && (unsigned)n < size) n += snprintf(out + n, size - n, "\n");
    return n < 0 ? 0 : (unsigned)n < size ? (unsigned)n : size - 1;
}
