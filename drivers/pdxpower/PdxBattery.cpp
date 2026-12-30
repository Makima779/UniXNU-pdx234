// SPDX-License-Identifier: BSD-2-Clause-Patent
// PDX234 battery as an IOPMPowerSource, values from the ADSP battery manager over PMIC GLINK. Reduced from ShengBattery.cpp:
// read requests and the notification enable only. Charging stays entirely with Sony's DSP firmware.
#include <IOKit/IOLib.h>
#include <IOKit/IOMemoryDescriptor.h>
#include <kern/clock.h>
#include <IOKit/IOWorkLoop.h>
#include <IOKit/IOTimerEventSource.h>
#include <IOKit/IOInterruptEventSource.h>
#include <IOKit/IOPlatformExpert.h>
#include <IOKit/pwr_mgt/IOPM.h>
#include <IOKit/pwr_mgt/IOPMPowerSource.h>
#include <libkern/c++/OSBoolean.h>
#include <libkern/c++/OSNumber.h>
#include <libkern/c++/OSSymbol.h>
extern "C" {
#include "ShengAdsp.h"
#include "ShengBattmgr.h"
}
// [0] stage (1 class up, 2 channel registered, 3 channel up, 4 published), [1] percent, [2] mV, [3] mA, [4] temperature (0.01 C),
// [5] present|external<<1|charging<<2|full<<3|notify<<4, [6] cycles done, [7] answers, [8] timeouts|errors<<16, [9] notifications
extern "C" {volatile int32_t native_battery_stats[16]; volatile int32_t pdx_battery_values[BmFields]; volatile uint32_t pdx_battery_valid;
volatile uint32_t pdx_battery_sdp_ma = 500;  // NM-R43: SDP input current limit the host asks for (BATT ilim)
// NM-R44: test override of what the system sees (mode << 8 | percent, -1 off; mode 0 unplugged, 1 charging at +1000 mA, 2 plugged but discharging), and a ring of the charger state's changes, so a
// session on a wall charger (no host to ask) can be read afterwards: [0] uptime s, [1] online | type << 8 | adapter << 16 | status << 24,
// [2] limit mA, [3] USB mA, [4] VBUS mV, [5] percent, [6] battery mA (positive: discharge).
volatile int32_t pdx_battery_fake = -1;
volatile int32_t pdx_battery_log[48][7];
volatile uint32_t pdx_battery_log_n;}

// One atomic publication from an actual, completed ADSP refresh. No UI overrides.
static uint64_t camBattery;
static unsigned camLink;
extern "C" uint64_t pdx_cam_battery(void);
extern "C" uint64_t pdx_cam_battery(void){
    return __atomic_load_n(&camBattery,__ATOMIC_ACQUIRE);
}
namespace {constexpr uint32_t kRequestMs = 2000, kRefreshMs = 30000, kRing = 16, kMessage = 560;
IOTimerEventSource *volatile gRefresh;}

class PdxBattery : public IOPMPowerSource {
    OSDeclareDefaultStructors(PdxBattery)
    IOWorkLoop *loop = nullptr;
    IOTimerEventSource *request = nullptr, *refresh = nullptr;
    IOInterruptEventSource *inbox = nullptr;
    IOSimpleLock *ringLock = nullptr;
    struct {uint32_t length; uint8_t data[kMessage];} ring[kRing];
    uint32_t ringHead = 0, ringCount = 0, refreshes = 0;
    volatile uint32_t channelUp = 0;
    bool wasUp = false, published = false;
    ShengBattmgr bm;
    ShengBatteryStatusKey statusKey = {};
    ShengAdspChannel *channel = nullptr;

    static void dspState(void *context, int up) {
        PdxBattery *self = static_cast<PdxBattery *>(context);
        __atomic_add_fetch(&camLink,1u,__ATOMIC_ACQ_REL);
        __atomic_store_n(&camBattery,0,__ATOMIC_RELEASE);
        __atomic_store_n(&self->channelUp, up ? 1u : 0u, __ATOMIC_RELEASE);
        self->inbox->interruptOccurred(nullptr, nullptr, 0);
    }
    static void dspReceive(void *context, const uint8_t *data, uint32_t length) {
        PdxBattery *self = static_cast<PdxBattery *>(context);
        IOSimpleLockLock(self->ringLock);
        if (self->ringCount < kRing && length <= kMessage) {
            auto &slot = self->ring[(self->ringHead + self->ringCount++) % kRing];
            memcpy(slot.data, data, length);
            slot.length = length;
        }
        IOSimpleLockUnlock(self->ringLock);
        self->inbox->interruptOccurred(nullptr, nullptr, 0);
    }
    void pump() {
        if (!wasUp || bm.in_flight) return;
        uint8_t out[SHENG_BATTMGR_REQUEST_BYTES];
        const uint32_t n = sheng_battmgr_next(&bm, out);
        if (!n) return;
        sheng_adsp_send(channel, out, n);  // NM-R43: next() marks what is in flight (a field or a limit set)
        request->setTimeoutMS(kRequestMs);
    }
    void record(int percent) {
        const int32_t *v = bm.value;
        const int32_t key = (v[BmUsbOnline] & 0xff) | (v[BmUsbType] & 0xff) << 8 | (v[BmUsbAdapter] & 0xff) << 16 | (v[BmStatus] & 0xff) << 24;
        const int32_t limit = v[BmUsbLimit] / 1000, input = v[BmUsbCurrent] / 1000, mode = percent;
        const uint32_t n = pdx_battery_log_n;
        if (n) {
            const volatile int32_t *last = pdx_battery_log[(n - 1) % 48];
            if (last[1] == key && last[2] == limit && last[5] == mode && input - last[3] < 150 && last[3] - input < 150) return;
        }
        volatile int32_t *e = pdx_battery_log[n % 48];
        clock_sec_t secs = 0; clock_usec_t usecs = 0; clock_get_system_microtime(&secs, &usecs);
        e[0] = (int32_t)secs; e[1] = key; e[2] = limit; e[3] = input; e[4] = v[BmUsbVoltage] / 1000; e[5] = mode; e[6] = -(v[BmCurrent] / 1000);
        pdx_battery_log_n = n + 1;
    }
    void number(const char *key, int64_t value) {
        const OSSymbol *symbol = OSSymbol::withCString(key);
        OSNumber *n = OSNumber::withNumber((unsigned long long)value, 32);
        if (symbol && n) setPSProperty(symbol, n);
        OSSafeReleaseNULL(n); OSSafeReleaseNULL(symbol);
    }
    void publish() {
        unsigned generation=__atomic_load_n(&camLink,__ATOMIC_ACQUIRE);
        ShengBatterySnapshot s;
        sheng_battmgr_snapshot(&bm, &s);
        for (unsigned i = 0; i < BmFields; ++i) pdx_battery_values[i] = bm.value[i];
        pdx_battery_valid = bm.valid;
        constexpr unsigned required=(1u<<BmVoltage)|(1u<<BmTemperature)|(1u<<BmPresent);
        uint64_t packed=0,ticks=0,ns=0;
        if((bm.valid&required)==required&&s.present&&s.temperature_valid&&s.voltage_mv>0&&
           s.voltage_mv<65536&&bm.enabled&&__atomic_load_n(&channelUp,__ATOMIC_ACQUIRE)){
            clock_get_uptime(&ticks);absolutetime_to_nanoseconds(ticks,&ns);
            packed=((ns/1000000)<<32)|((uint64_t)(uint16_t)s.temperature<<16)|(uint16_t)s.voltage_mv;
        }
        __atomic_store_n(&camBattery,packed,__ATOMIC_RELEASE);
        if(generation!=__atomic_load_n(&camLink,__ATOMIC_ACQUIRE))__atomic_store_n(&camBattery,0,__ATOMIC_RELEASE);
        record(s.percent);
        const int32_t fake = pdx_battery_fake;
        if (fake >= 0) {const int mode = fake >> 8; s.external = mode != 0; s.external_known = s.status_known = 1; s.status = mode == 1 ? 1 : 2; s.charging = mode == 1; s.current_ma = mode == 1 ? 1000 : -500; s.fully_charged = 0; s.percent = fake & 0xff;}
        native_battery_stats[1] = s.percent; native_battery_stats[2] = s.voltage_mv; native_battery_stats[3] = s.current_ma;
        native_battery_stats[4] = s.temperature;
        native_battery_stats[5] = s.present | s.external << 1 | s.charging << 2 | s.fully_charged << 3 | bm.enabled << 4;
        // An implausible reading is never shown to the system: powerd could act on a false empty battery.
        if (!s.charge_known || s.percent < 3 || s.voltage_mv < 3000 || s.voltage_mv > 4700) {native_battery_stats[15]++; return;}
        // Keep camera, diagnostics, fake mode and invalid-sample guards above this gate.
        // No heartbeat: UpdateTime and the registry advance only on a real publication.
        if (!sheng_battmgr_should_notify_status(&statusKey, &s)) return;
        native_battery_stats[14]++;  // NM-R43: publishes that reached the registry
        setBatteryInstalled(s.present);
        if (s.external_known) {
            setExternalConnected(s.external); setExternalChargeCapable(s.external);
            // NM-R44: powerd's "physically plugged in" is this key, not ExternalConnected: without it the shown percent only ever falls.
            const OSSymbol *raw = OSSymbol::withCString("AppleRawExternalConnected");
            if (raw) setPSProperty(raw, s.external ? kOSBooleanTrue : kOSBooleanFalse);
            OSSafeReleaseNULL(raw);
        }
        if (s.external_known && s.status_known) setIsCharging(s.charging);
        setAtCriticalLevel(false);
        setCurrentCapacity((unsigned)s.percent);
        setMaxCapacity(100);
        setVoltage((unsigned)s.voltage_mv);
        setAmperage(s.current_ma);
        if (s.cycles > 0) setCycleCount((unsigned)s.cycles);
        setTimeRemaining(0xffff);
        number("InstantAmperage", s.current_ma);
        if (s.temperature_valid) number("Temperature", s.temperature);
        if (s.full_mah > 0) {number("AppleRawMaxCapacity", s.full_mah); number("NominalChargeCapacity", s.full_mah);}
        if (s.design_mah > 0) number("DesignCapacity", s.design_mah);
        // NM-R43: what AppleSmartBattery also refreshes on every update; powerd may judge freshness by UpdateTime.
        if (s.raw_mah > 0) number("AppleRawCurrentCapacity", s.raw_mah);
        number("AppleRawBatteryVoltage", s.voltage_mv);
        {clock_sec_t secs = 0; clock_usec_t usecs = 0; clock_get_calendar_microtime(&secs, &usecs); number("UpdateTime", (int64_t)secs);}
        if (!published) {published = true; registerService(); native_battery_stats[0] = 4;}
        // Two firmware states can share IsCharging and the same UpdateTime second.
        // Only real transitions reached here. Retry if IOPM could not publish.
        settingsChangedSinceUpdate = true;
        updateStatus();
        if (settingsChangedSinceUpdate) statusKey.valid = 0;
    }
    void handle(int result) {
        const uint32_t want = pdx_battery_sdp_ma * 1000u;
        if (bm.sdp_limit_ua != want) {bm.sdp_limit_ua = want; bm.limit_tries = 0; bm.limit_port = -1; sheng_battmgr_refresh(&bm, 0);}
        if (result == BmCycleDone) publish();
        pump();
        native_battery_stats[6] = (int32_t)bm.cycles_done;
        native_battery_stats[7] = (int32_t)bm.responses;
        native_battery_stats[8] = (int32_t)(bm.timeouts | bm.errors << 16);
        native_battery_stats[10] = (int32_t)bm.limit_sets; native_battery_stats[11] = bm.limit_result;
        native_battery_stats[12] = (int32_t)((uint32_t)bm.limit_port & 0xff) | (int32_t)(bm.limit_tries << 8); native_battery_stats[13] = (int32_t)(bm.sdp_limit_ua / 1000u);
        native_battery_stats[9] = (int32_t)bm.notifications;
    }
    static void inboxAction(OSObject *owner, IOInterruptEventSource *, int) {
        PdxBattery *self = OSDynamicCast(PdxBattery, owner);
        if (!self || !self->channel) return;
        const bool up = __atomic_load_n(&self->channelUp, __ATOMIC_ACQUIRE) != 0;
        if (up != self->wasUp) {
            self->wasUp = up;
            self->statusKey.valid = 0;
            self->request->cancelTimeout();
            sheng_battmgr_init(&self->bm);
            if (up) {
                if (!self->published) native_battery_stats[0] = 3;
                uint8_t enable[SHENG_BATTMGR_ENABLE_BYTES];
                sheng_adsp_send(self->channel, enable, sheng_battmgr_enable_request(enable));
                sheng_battmgr_refresh(&self->bm, 1);
                self->pump();
                self->refresh->setTimeoutMS(kRefreshMs);
            }
        }
        for (;;) {
            uint8_t data[kMessage];
            uint32_t length = 0;
            IOSimpleLockLock(self->ringLock);
            if (self->ringCount) {
                auto &slot = self->ring[self->ringHead];
                length = slot.length;
                // Validate again under the ring lock before the bounded stack copy.
                if (length <= sizeof(data)) memcpy(data, slot.data, length);
                else length = 0;
                self->ringHead = (self->ringHead + 1) % kRing;
                self->ringCount--;
            }
            IOSimpleLockUnlock(self->ringLock);
            if (!length) break;
            const int result = sheng_battmgr_receive(&self->bm, data, length);
            if (result == BmAnswer || result == BmCycleDone) self->request->cancelTimeout();
            self->handle(result);
        }
    }
    static void requestAction(OSObject *owner, IOTimerEventSource *) {
        PdxBattery *self = OSDynamicCast(PdxBattery, owner);
        if (!self || !self->wasUp) return;
        const uint32_t before = self->bm.cycles_done;
        sheng_battmgr_timeout(&self->bm);
        self->handle(self->bm.cycles_done != before ? BmCycleDone : BmAnswer);
    }
    static void refreshAction(OSObject *owner, IOTimerEventSource *sender) {
        PdxBattery *self = OSDynamicCast(PdxBattery, owner);
        if (!self || !self->wasUp) return;
        self->bm.limit_tries = 0;  // NM-R44: the firmware may ignore a set (seen early in boot): try again each period
        sheng_battmgr_refresh(&self->bm, ++self->refreshes % 10 == 0);
        self->handle(BmAnswer);
        sender->setTimeoutMS(kRefreshMs);
    }
public:
    bool startBattery() {
        sheng_battmgr_init(&bm);
        loop = IOWorkLoop::workLoop();
        ringLock = IOSimpleLockAlloc();
        inbox = IOInterruptEventSource::interruptEventSource(this, &PdxBattery::inboxAction);
        request = IOTimerEventSource::timerEventSource(this, &PdxBattery::requestAction);
        refresh = IOTimerEventSource::timerEventSource(this, &PdxBattery::refreshAction);
        if (!loop || !ringLock || !inbox || !request || !refresh || loop->addEventSource(inbox) != kIOReturnSuccess ||
            loop->addEventSource(request) != kIOReturnSuccess || loop->addEventSource(refresh) != kIOReturnSuccess) return false;
        native_battery_stats[0] = 1;
        const ShengAdspClient client = {&PdxBattery::dspState, &PdxBattery::dspReceive};
        channel = sheng_adsp_channel("PMIC_RTR_ADSP_APPS", 1024, 4, 0, &client, this);
        if (!channel) return false;
        native_battery_stats[0] = 2;
        gRefresh = refresh;
        return true;
    }
};
OSDefineMetaClassAndStructors(PdxBattery, IOPMPowerSource)

// NM-R44: run a refresh now (after a test override changed).
extern "C" void pdx_battery_poke(void) {if (gRefresh) gRefresh->setTimeoutMS(10);}

extern "C" void pdx_battery_create(void) {
    PdxBattery *battery = OSTypeAlloc(PdxBattery);
    if (!battery || !battery->init() || !battery->attach(IOService::getPlatform())) {native_battery_stats[0] = -1; return;}
    if (!battery->startBattery()) {native_battery_stats[0] = -2; return;}
    battery->release();
}
