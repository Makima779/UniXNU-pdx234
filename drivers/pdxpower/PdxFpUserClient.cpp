// SPDX-License-Identifier: BSD-2-Clause-Patent
// PDX234 NM-FP-F3a: Kernel-side PdxFpService (IOService) + PdxFpUserClient (IOUserClient)
// + pdx-fp-worker state-machine thread + 800 ms power-key anti-conflict exports.
//
// Build mode: stage3 late=True unit (strip_mod_init -> __GLOBAL__sub_I_PdxFpUserClient.cpp),
// matching NativeKeyStoreEvents.cpp / ShengAudioService.cpp / PdxBattery.cpp.
// Zero ADT modifications: registers dynamically via IOService::registerService().
//
// Security & Reliability Invariants (ABI v2):
//   - Whitelist in initWithTask(): ONLY biometrickitd, SpringBoard, or uid == 0.
//   - Single active write-capable client guard; SpringBoard strictly read-only.
//   - Strict IOExternalMethodDispatch length & abiVer==2 checks on selectors 0..8; 9 read-only cooldown query.
//   - Lock hierarchy strictly enforced: opLock -> gFpLock -> lock (leaf lock).
//   - Independent WaitLift phase (0x0011(2)/0x0021(2)): capture img=0 NEVER triggers FingerOff.
//   - Atomic first-arm WOT IRQ dispatch (zero race between arming and first touch).
//   - Worker failure propagates to pdx_fp_service_start() (never exposes zombie service).
//   - Async Mach notify failure resets notifyPending_; 32-poll boundary auto re-notifies.
//   - Early events queued before registerNotificationPort() trigger immediate initial notify.
//   - Mach notify seq strictly equals ring FpEvent.seq; opGen & bkdmActive snapshotted at push.
//   - NEVER exposes RPMB write, GK_NEW_ENROLL, raw image, template, HAT, or handle reads.
//   - Zero PII in logs; all functions keep stack frames <= 1,536 B (-Wframe-larger-than=3072).

#include <IOKit/IOLib.h>
#include <IOKit/IOPlatformExpert.h>
#include <IOKit/IOService.h>
#include <IOKit/IOUserClient.h>
#include <IOKit/pwr_mgt/RootDomain.h>
#include <kern/clock.h>
#include <kern/sched_prim.h>
#include <kern/thread.h>
#include <libkern/libkern.h>
#include <pexpert/pexpert.h>
#include <stdint.h>
#include <string.h>

#include "PdxFpBridgeCore.h"

extern "C" void pdx_trace6(uint32_t,uint32_t,uint32_t,uint32_t,uint32_t,uint32_t,uint32_t,uint32_t,uint32_t);
using namespace pdx_fp_bridge;
#include "PdxFpLockout.h"

extern "C" {
void proc_selfname(char *buf, int size);
uint32_t kauth_getuid(void);
void thread_set_thread_name(thread_t th, const char *name);

// Weak display wake hooks (zero modifications to Display069.c / oled/)
extern volatile uint32_t native_legacy_display_sleeping __attribute__((weak_import));
void native_sony_oled_on_display_wake(void) __attribute__((weak_import));

// Bridge backend hooks implemented in PdxFpF1Probe.cpp (sharing gFpLock + gF2)
int pdx_fp_bridge_get_state(FpStateOut *out) __attribute__((weak_import));
int pdx_fp_bridge_list_templates(FpListOut *out) __attribute__((weak_import));
int pdx_fp_bridge_start_match(uint32_t flags, uint32_t mode,
                              uint32_t *outListenState) __attribute__((weak_import));
int pdx_fp_bridge_stop(void) __attribute__((weak_import));
int pdx_fp_bridge_enroll_start(uint32_t userId, uint32_t slotHint,
                               uint32_t *outListenState) __attribute__((weak_import));
int pdx_fp_bridge_delete(uint32_t fid, uint32_t deleteAll,
                         uint32_t *outDeleted, uint32_t *outRemain) __attribute__((weak_import));
int pdx_fp_bridge_handle_wot_work(uint64_t isrTsNs, uint32_t fromImmediate,
                                  uint32_t matchFlags, FpEvent *outEvents,
                                  uint32_t maxEvents, uint32_t *outCount,
                                  uint32_t *outWcDelta, uint32_t *outNextAction) __attribute__((weak_import));
int pdx_fp_bridge_poll_finger_lift(uint32_t *outImgStatus, uint32_t *outGpio40Lvl,
                                   uint32_t *outLifted) __attribute__((weak_import));
int pdx_fp_bridge_rearm_wot(uint32_t *outListenState) __attribute__((weak_import));
int pdx_fp_bridge_finish_verify_after_lift(void) __attribute__((weak_import));

// Diagnostic counters (zero PII)
volatile uint32_t native_fp_service_stats[16] = {};
// [0]=stage(1=published,-neg=err), [1]=opens, [2]=refused_opens, [3]=closes,
// [4]=calls, [5]=wot_irqs, [6]=events_pushed, [7]=events_popped,
// [8]=notify_sent, [9]=pwr_suppressed, [10]=long_press_bypass, [11]=wc_delta_rejects,
// [12]=notify_send_errs, [13]=wait_lift_polls, [14]=wait_lift_timeouts, [15]=auto_rearms

// Forward declarations of exported C symbols
int  pdx_fp_service_start(void);
void pdx_fp_bridge_wot_isr_notify(uint64_t tsNs);
int  pdx_fp_should_suppress_pwr_sleep(uint64_t eventNs, uint32_t holdDurationMs);
void pdx_fp_note_pwr_key_event(int pressed, uint64_t eventNs);
void pdx_fp_note_display_state(int sleeping, int locked);
}

class PdxFpUserClient;
class PdxFpService;

namespace {

static constexpr uint32_t kMaxClients          = 8U;
static constexpr uint32_t kMaxWorkerEvents     = 4U;
static constexpr uint32_t kMaxConsecRearmFails = PDX_FP_REARM_FLAP_MAX; // N-C (R6): time-windowed flaps

struct PdxFpBridgeHub {
    IOLock            *lock                 = nullptr;
    IOLock            *opLock               = nullptr;
    FpEventRing        ring                 = {};
    FpPowerArbitrator  arb                  = {};
    PdxFpUserClient   *activeWriteClient    = nullptr;
    PdxFpUserClient   *clients[kMaxClients] = {};
    uint32_t           bkdmClientCount      = 0U;
    uint32_t           activeMatchMode      = kFpMatchModeLockscreen;
    uint32_t           activeMatchFlags     = 0U;
    uint32_t           activeOpGen          = 0U; // Current foreground/active opGen (0 if idle)
    uint32_t           liftOpGen            = 0U; // opGen owning post-match/wait-lift cycle
    uint32_t           hwListenState        = kFpListenIdle;
    volatile uint32_t  workerAction         = kFpWorkNone; // Atomic for lock-free assert_wait recheck
    uint32_t           sessionEpoch         = 0U;
    uint32_t           rearmFailCount       = 0U;
    uint64_t           lastRearmWaitLiftNs  = 0ULL; // N-C (R6): timestamp of previous rearm WaitLift reply
    uint64_t           waitLiftStartNs      = 0ULL;
    bool               hwSleepingPrev       = false;
    uint64_t           bootEpochSeed        = 0ULL;
    uint8_t            dbUuid[16]           = {};
    volatile uint32_t  wotSeq               = 0U; // Incremented by ISR
    volatile uint32_t  wotConsumedSeq       = 0U; // Persistent worker cursor (P0-22: zero first-IRQ loss)
    volatile uint64_t  wotLastTsNs          = 0ULL;
    volatile uint32_t  workerState          = 0U; // 0=stopped, 1=starting, 2=running (P1-16)
    volatile uint32_t  workerStop           = 0U;
    int                workerWaitChannel    = 0;
};

static PdxFpBridgeHub gHub;
static FpLockout gLockout = {}; // survives STOP, client death and writer changes
static bool gVerifying = false; // active generation is a real match, not enroll/presence
static bool gFreshCapture = false; // guarded by gHub.lock
static uint32_t gCancelGen = 0U; // matching STOP may arrive while worker holds opLock
extern "C" bool pdx_fp_capture_cancelled() {
    return __atomic_load_n(&gHub.workerStop, __ATOMIC_ACQUIRE) != 0U ||
           __atomic_load_n(&gCancelGen, __ATOMIC_ACQUIRE) != 0U;
}
static volatile uint32_t gHubInitState = 0U; // 0=uninit, 1=initing, 2=ready
static PdxFpService  *gFpServiceInstance = nullptr;

static inline uint64_t fpNowNs() {
    uint64_t ns = 0ULL;
    absolutetime_to_nanoseconds(mach_absolute_time(), &ns);
    return ns;
}

static bool fpUiBootArgEnabled() {
    uint32_t v = 1U;
    if (PE_parse_boot_argn("pdx-fp-ui", &v, sizeof(v))) {
        return v != 0U;
    }
    return true;
}

static inline void fpWakeWorker() {
    thread_wakeup(reinterpret_cast<event_t>(&gHub.workerWaitChannel));
}

// Race-free one-shot hub initialization: gHubInitState transitions 0 -> 1 -> 2
// only AFTER all locks, ring, arbitrator, and session dbUUID are fully populated.
static bool fpHubEnsureInit() {
    for (;;) {
        const uint32_t st = __atomic_load_n(&gHubInitState, __ATOMIC_ACQUIRE);
        if (st == 2U) return true;
        if (st == 0U) {
            uint32_t expected = 0U;
            if (__atomic_compare_exchange_n(&gHubInitState, &expected, 1U, false,
                                            __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
                IOLock *lck = IOLockAlloc();
                IOLock *opLck = IOLockAlloc();
                if (!lck || !opLck) {
                    if (lck) IOLockFree(lck);
                    if (opLck) IOLockFree(opLck);
                    __atomic_store_n(&gHubInitState, 0U, __ATOMIC_RELEASE);
                    return false;
                }
                gHub.ring.reset();
                const bool sleeping = (&native_legacy_display_sleeping != nullptr)
                                          ? (native_legacy_display_sleeping != 0U)
                                          : false;
                gHub.hwSleepingPrev = sleeping;
                gHub.arb.reset(sleeping, /*locked=*/true);
                gHub.bootEpochSeed = mach_absolute_time() ^ 0x5044583233344633ULL;
                fpDeriveDbUuid(gHub.bootEpochSeed, 501U, gHub.dbUuid);
                gHub.bkdmClientCount  = 0U;
                gHub.activeMatchMode  = kFpMatchModeLockscreen;
                gHub.activeMatchFlags = 0U;
                gHub.activeOpGen      = 0U;
                gHub.liftOpGen        = 0U;
                gHub.hwListenState    = kFpListenIdle;
                __atomic_store_n(&gHub.workerAction, kFpWorkNone, __ATOMIC_RELEASE);
                gHub.sessionEpoch     = 0U;
                gHub.rearmFailCount   = 0U;
                gHub.lastRearmWaitLiftNs = 0ULL;
                gHub.waitLiftStartNs  = 0ULL;
                __atomic_store_n(&gHub.wotSeq, 0U, __ATOMIC_RELEASE);
                __atomic_store_n(&gHub.wotConsumedSeq, 0U, __ATOMIC_RELEASE);
                __atomic_store_n(&gHub.workerState, 0U, __ATOMIC_RELEASE);
                __atomic_store_n(&gHub.workerStop, 0U, __ATOMIC_RELEASE);
                gHub.lock = lck;
                gHub.opLock = opLck;
                __atomic_store_n(&gHubInitState, 2U, __ATOMIC_RELEASE);
                return true;
            }
        }
        IOSleep(1);
    }
}

static void fpSyncHwSleepEdgeLocked(uint64_t nowNs) {
    if (&native_legacy_display_sleeping == nullptr) return;
    const bool curSleep = (native_legacy_display_sleeping != 0U);
    if (curSleep != gHub.hwSleepingPrev) {
        gHub.hwSleepingPrev = curSleep;
        if (curSleep) {
            gHub.arb.onDisplayStateChanged(true, true, nowNs);
        } else {
            gHub.arb.displaySleeping = false;
        }
    }
}

extern "C" bool sheng_buttons_press(uint32_t mask, uint32_t holdMs) __attribute__((weak_import));
static void fpWakeDisplayForUnlock(bool withinPwrWake) {
    if (&sheng_buttons_press && fpNeedsPowerPulse(
            &native_legacy_display_sleeping != nullptr && native_legacy_display_sleeping != 0U,
            withinPwrWake)) {
        const bool ok=sheng_buttons_press(2u, 50u);
        pdx_trace6(7,1,ok,withinPwrWake,0,0,0,0,0);
    } else {
        pdx_trace6(7,0,0,withinPwrWake,0,0,0,0,0);
    }
    if (IOPMrootDomain *pm = IOService::getPMRootDomain()) {
        IOService *who = gFpServiceInstance ? reinterpret_cast<IOService *>(gFpServiceInstance)
                                            : reinterpret_cast<IOService *>(pm);
        pm->wakeFromDoze();
        pm->requestUserActive(who, "PdxFpTouchIDUnlock");
        pm->activityTickle(kIOPMSuperclassPolicy1, 1);
    }
    if (&native_sony_oled_on_display_wake) {
        native_sony_oled_on_display_wake();
    }
}

static void fpNotifyAllClients(const FpEvent &evt);
static void fpPushAndNotifyEvent(FpEvent evt);
static void fpWorkerThread(void *, wait_result_t);

// P1-16: Strictly propagate worker thread creation status (3-state atomic).
// Callers NEVER proceed to expose PdxFpService or accept clients if worker failed to spawn.
static bool fpEnsureWorkerStarted() {
    for (;;) {
        const uint32_t st = __atomic_load_n(&gHub.workerState, __ATOMIC_ACQUIRE);
        if (st == 2U) return true;
        if (st == 0U) {
            uint32_t expected = 0U;
            if (__atomic_compare_exchange_n(&gHub.workerState, &expected, 1U, false,
                                            __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
                __atomic_store_n(&gHub.workerStop, 0U, __ATOMIC_RELEASE);
                thread_t th = nullptr;
                const kern_return_t kr = kernel_thread_start(fpWorkerThread, nullptr, &th);
                if (kr == KERN_SUCCESS && th) {
                    thread_deallocate(th);
                    __atomic_store_n(&gHub.workerState, 2U, __ATOMIC_RELEASE);
                    return true;
                }
                __atomic_store_n(&gHub.workerState, 0U, __ATOMIC_RELEASE);
                return false;
            }
        }
        IOSleep(1);
    }
}

static inline void fpSetWorkerAction(uint32_t act) {
    __atomic_store_n(&gHub.workerAction, act, __ATOMIC_RELEASE);
}

static inline uint32_t fpGetWorkerAction() {
    return __atomic_load_n(&gHub.workerAction, __ATOMIC_ACQUIRE);
}

// Helper: map backend listenState to worker follow-up action under gHub.lock.
static void fpApplyListenStateLocked(uint32_t listenState, uint32_t opGen, uint64_t nowNs) {
    gFreshCapture = false;
    gHub.hwListenState = listenState;
    if (listenState == kFpListenWotArmed) {
        gHub.arb.wotArmed   = true;
        fpSetWorkerAction(kFpWorkNone);
        gHub.rearmFailCount = 0U;
        gHub.lastRearmWaitLiftNs = 0ULL;
    } else if (listenState == kFpListenWaitLift) {
        gHub.arb.wotArmed   = false;
        fpSetWorkerAction(kFpWorkWaitLiftThenRearm);
        gHub.liftOpGen      = opGen;
        gHub.waitLiftStartNs = nowNs;
    } else if (listenState == kFpListenImmediateSample) {
        gHub.arb.wotArmed   = false;
        fpSetWorkerAction(kFpWorkProcessImmediate);
        gHub.liftOpGen      = opGen;
    } else {
        gHub.arb.wotArmed   = false;
        fpSetWorkerAction(kFpWorkNone);
    }
}

} // anonymous namespace

// ============================================================================
// PdxFpUserClient: Strict IOUserClient with IOExternalMethodDispatch (sel 0..8)
// ============================================================================

class PdxFpUserClient final : public IOUserClient {
    OSDeclareDefaultStructors(PdxFpUserClient)

private:
    task_t             ownerTask_        = nullptr;
    PdxFpService      *provider_         = nullptr;
    mach_port_t        notifyPort_       = MACH_PORT_NULL;
    OSAsyncReference64 notifyRef_        = {};
    uint32_t           notifyInFlight_   = 0U;
    uint32_t           pollsSinceNotify_ = 0U;
    bool               notifyValid_      = false;
    bool               notifyPending_    = false;
    bool               registered_       = false;
    bool               hasWriteSlot_     = false;
    bool               isWriterCapable_  = false;
    bool               isSB6_            = false;
    bool               isBkdm_           = false;
    uint64_t           nextEventSeq_     = 1ULL;

    static IOReturn sGetState(OSObject *target, void *, IOExternalMethodArguments *args);
    static IOReturn sListTemplates(OSObject *target, void *, IOExternalMethodArguments *args);
    static IOReturn sStartMatch(OSObject *target, void *, IOExternalMethodArguments *args);
    static IOReturn sStop(OSObject *target, void *, IOExternalMethodArguments *args);
    static IOReturn sEnrollStart(OSObject *target, void *, IOExternalMethodArguments *args);
    static IOReturn sDelete(OSObject *target, void *, IOExternalMethodArguments *args);
    static IOReturn sPollEvent(OSObject *target, void *, IOExternalMethodArguments *args);
    static IOReturn sUiTrace6(OSObject *target, void *, IOExternalMethodArguments *args) {
        PdxFpUserClient *self=OSDynamicCast(PdxFpUserClient,target);
        if (!self || (!self->isSB6_ && !self->isBkdm_)) return kIOReturnNotPermitted;
        if (!args || !args->structureInput || args->structureInputSize!=sizeof(FpUiTrace6))
            return kIOReturnBadArgument;
        FpUiTrace6 d={};
        memcpy(&d,args->structureInput,sizeof(d));
        if (d.code>15 || d.state>255 || d.detail>255) return kIOReturnBadArgument;
        pdx_trace6(self->isSB6_ ? 11 : 12,d.code,d.seq,d.state,d.detail,0,0,0,0);
        return kIOReturnSuccess;
    }
    static IOReturn sQueryPwrGuard(OSObject *target, void *, IOExternalMethodArguments *args);

    static const IOExternalMethodDispatch sMethods[kFpSelCount];

    // Must be called with gHub.lock held. Detaches port and waits for any in-flight
    // async send to finish before returning oldPort for lock-free release.
    mach_port_t detachNotificationPortAndWaitLocked() {
        notifyValid_      = false;
        notifyPending_    = false;
        pollsSinceNotify_ = 0U;
        mach_port_t oldPort = notifyPort_;
        notifyPort_ = MACH_PORT_NULL;
        memset(notifyRef_, 0, sizeof(notifyRef_));
        while (notifyInFlight_ != 0U) {
            IOLockSleep(gHub.lock, &notifyInFlight_, THREAD_UNINT);
        }
        return oldPort;
    }

    bool ensureWriteOwnershipLocked() {
        if (!isWriterCapable_) return false;
        if (hasWriteSlot_) return true;
        if (gHub.activeWriteClient == nullptr) {
            gHub.activeWriteClient = this;
            hasWriteSlot_ = true;
            return true;
        }
        return false;
    }

    void unregisterLocked(bool *outWasWriter) {
        if (outWasWriter) *outWasWriter = false;
        if (registered_) {
            registered_ = false;
            for (uint32_t i = 0; i < kMaxClients; ++i) {
                if (gHub.clients[i] == this) {
                    gHub.clients[i] = nullptr;
                }
            }
            if (isBkdm_ && gHub.bkdmClientCount > 0U) {
                --gHub.bkdmClientCount;
            }
        }
        if (gHub.activeWriteClient == this) {
            gHub.activeWriteClient = nullptr;
            hasWriteSlot_ = false;
            if (outWasWriter) *outWasWriter = true;
        }
    }

public:
    bool prepareNotifySendLocked(OSAsyncReference64 outRef) {
        if (!notifyValid_ || notifyPort_ == MACH_PORT_NULL || notifyPending_) {
            return false;
        }
        notifyPending_    = true;
        pollsSinceNotify_ = 0U;
        ++notifyInFlight_;
        memcpy(outRef, notifyRef_, sizeof(OSAsyncReference64));
        retain();
        return true;
    }

    // P1-06: If sendAsyncDrop fails, immediately clear notifyPending_ so future notifications never wedge!
    void finishNotifySend(bool sendSucceeded) {
        IOLockLock(gHub.lock);
        if (!sendSucceeded) {
            notifyPending_    = false;
            pollsSinceNotify_ = 0U;
            __atomic_fetch_add(&native_fp_service_stats[12], 1U, __ATOMIC_RELAXED);
        }
        if (notifyInFlight_ > 0U) {
            --notifyInFlight_;
            if (notifyInFlight_ == 0U) {
                IOLockWakeup(gHub.lock, &notifyInFlight_, false);
            }
        }
        IOLockUnlock(gHub.lock);
        release();
    }

    void resetNotifyPendingLocked() {
        notifyPending_    = false;
        pollsSinceNotify_ = 0U;
    }

    uint32_t notePollWithMoreLocked() {
        return ++pollsSinceNotify_;
    }

    uint64_t *eventCursorPtr() {
        return &nextEventSeq_;
    }

    uint64_t eventCursor() const {
        return nextEventSeq_;
    }

    static IOReturn sendAsyncDrop(OSAsyncReference64 ref, IOReturn result,
                                  io_user_reference_t args[], UInt32 numArgs) {
        return IOUserClient::sendAsyncResult64WithOptions(
            ref, result, args, numArgs, kIOUserNotifyOptionCanDrop);
    }

    bool initWithTask(task_t owningTask, void *securityToken, UInt32 type,
                      OSDictionary *properties) override {
        if (!owningTask) {
            __atomic_fetch_add(&native_fp_service_stats[2], 1U, __ATOMIC_RELAXED);
            return false;
        }
        char procName[32] = {};
        proc_selfname(procName, static_cast<int>(sizeof(procName)));
        const uint32_t uid = kauth_getuid();
        if (!fpClientProcessAllowed(procName, uid)) {
            __atomic_fetch_add(&native_fp_service_stats[2], 1U, __ATOMIC_RELAXED);
            return false;
        }
        if (!IOUserClient::initWithTask(owningTask, securityToken, type, properties)) {
            return false;
        }
        ownerTask_       = owningTask;
        isSB6_ = fpStrEqExact(procName, "SpringBoard");
        isBkdm_          = fpStrEqExact(procName, "biometrickitd");
        isWriterCapable_ = fpClientCanWrite(procName, uid);
        return true;
    }

    bool start(IOService *provider) override {
        if (!provider || !IOUserClient::start(provider)) return false;
        if (!fpHubEnsureInit()) return false;
        // P1-16: Refuse client start if worker thread could not be started!
        if (!fpEnsureWorkerStarted()) {
            __atomic_fetch_add(&native_fp_service_stats[2], 1U, __ATOMIC_RELAXED);
            return false;
        }
        provider_ = reinterpret_cast<PdxFpService *>(provider);

        IOLockLock(gHub.lock);
        bool registered = false;
        for (uint32_t i = 0; i < kMaxClients; ++i) {
            if (gHub.clients[i] == nullptr) {
                gHub.clients[i] = this;
                registered = true;
                break;
            }
        }
        if (registered) {
            registered_   = true;
            nextEventSeq_ = gHub.ring.nextSeq; // Only deliver fresh events from open onwards
            if (isBkdm_) {
                ++gHub.bkdmClientCount;
            }
            if (isWriterCapable_ && gHub.activeWriteClient == nullptr) {
                gHub.activeWriteClient = this;
                hasWriteSlot_ = true;
            }
        }
        IOLockUnlock(gHub.lock);

        if (!registered) {
            __atomic_fetch_add(&native_fp_service_stats[2], 1U, __ATOMIC_RELAXED);
            return false;
        }
        __atomic_fetch_add(&native_fp_service_stats[1], 1U, __ATOMIC_RELAXED);
        return true;
    }

    IOReturn registerNotificationPort(mach_port_t port, UInt32 type,
                                      io_user_reference_t refCon) override {
        if (type != 0U) return kIOReturnBadArgument;
        if (!fpHubEnsureInit()) return kIOReturnNoResources;

        OSAsyncReference64 initialRef = {};
        FpEvent initialEvt = {};
        bool sendInitial = false;

        IOLockLock(gHub.lock);
        mach_port_t oldPort = detachNotificationPortAndWaitLocked();
        if (port != MACH_PORT_NULL) {
            notifyPort_ = port;
            if (ownerTask_) {
                IOUserClient::setAsyncReference64(notifyRef_, port, 0ULL, refCon, ownerTask_);
            } else {
                IOUserClient::setAsyncReference64(notifyRef_, port, 0ULL, refCon);
            }
            notifyValid_      = true;
            notifyPending_    = false;
            pollsSinceNotify_ = 0U;
            // P1-34 + P2-20: If unread events were ALREADY queued between start() and
            // registerNotificationPort(), immediately dispatch an initial Mach notification
            // carrying the exact seq of the next unread event so early events never stall!
            if (gHub.ring.peekForCursor(nextEventSeq_, &initialEvt) &&
                prepareNotifySendLocked(initialRef)) {
                sendInitial = true;
            }
        }
        IOLockUnlock(gHub.lock);

        if (oldPort != MACH_PORT_NULL) {
            IOUserClient::releaseNotificationPort(oldPort);
        }
        if (sendInitial) {
            io_user_reference_t asyncArgs[4] = {
                initialEvt.seq,
                static_cast<io_user_reference_t>(initialEvt.type),
                static_cast<io_user_reference_t>(initialEvt.fid),
                static_cast<io_user_reference_t>(initialEvt.code)
            };
            const IOReturn kr = sendAsyncDrop(initialRef, kIOReturnSuccess, asyncArgs, 4U);
            if (kr == kIOReturnSuccess) {
                __atomic_fetch_add(&native_fp_service_stats[8], 1U, __ATOMIC_RELAXED);
            }
            finishNotifySend(kr == kIOReturnSuccess);
        }
        return kIOReturnSuccess;
    }

    IOReturn clientClose() override {
        mach_port_t oldPort = MACH_PORT_NULL;
        if (__atomic_load_n(&gHubInitState, __ATOMIC_ACQUIRE) == 2U) {
            IOLockLock(gHub.opLock);
            IOLockLock(gHub.lock);
            bool wasWriter = false;
            unregisterLocked(&wasWriter);
            oldPort = detachNotificationPortAndWaitLocked();
            if (wasWriter) {
                gHub.arb.wotArmed   = false;
                gHub.activeOpGen    = 0U;
                gHub.liftOpGen      = 0U;
                fpSetWorkerAction(kFpWorkNone);
                gHub.hwListenState  = kFpListenIdle;
                ++gHub.sessionEpoch;
            }
            IOLockUnlock(gHub.lock);
            if (wasWriter) {
                fpWakeWorker();
                if (&pdx_fp_bridge_stop) {
                    (void)pdx_fp_bridge_stop();
                }
            }
            IOLockUnlock(gHub.opLock);
        }
        if (oldPort != MACH_PORT_NULL) {
            IOUserClient::releaseNotificationPort(oldPort);
        }
        __atomic_fetch_add(&native_fp_service_stats[3], 1U, __ATOMIC_RELAXED);
        terminate();
        return kIOReturnSuccess;
    }

    void stop(IOService *provider) override {
        mach_port_t oldPort = MACH_PORT_NULL;
        if (__atomic_load_n(&gHubInitState, __ATOMIC_ACQUIRE) == 2U) {
            IOLockLock(gHub.opLock);
            IOLockLock(gHub.lock);
            bool wasWriter = false;
            unregisterLocked(&wasWriter);
            oldPort = detachNotificationPortAndWaitLocked();
            if (wasWriter) {
                gHub.arb.wotArmed   = false;
                gHub.activeOpGen    = 0U;
                gHub.liftOpGen      = 0U;
                fpSetWorkerAction(kFpWorkNone);
                gHub.hwListenState  = kFpListenIdle;
                ++gHub.sessionEpoch;
            }
            IOLockUnlock(gHub.lock);
            if (wasWriter) {
                fpWakeWorker();
                if (&pdx_fp_bridge_stop) {
                    (void)pdx_fp_bridge_stop();
                }
            }
            IOLockUnlock(gHub.opLock);
        }
        if (oldPort != MACH_PORT_NULL) {
            IOUserClient::releaseNotificationPort(oldPort);
        }
        IOUserClient::stop(provider);
    }

    IOReturn externalMethod(uint32_t selector, IOExternalMethodArguments *args,
                            IOExternalMethodDispatch *dispatch, OSObject *target,
                            void *reference) override {
        (void)dispatch;
        (void)target;
        (void)reference;
        if (!args) return kIOReturnBadArgument;
        if (selector == kFpQueryLockout) {
            if (args->scalarInputCount || args->scalarOutputCount || args->structureInputSize ||
                args->structureInputDescriptor || args->structureOutputDescriptor ||
                !args->structureOutput || args->structureOutputSize != sizeof(FpLockoutInfo))
                return kIOReturnBadArgument;
            if (!fpHubEnsureInit()) return kIOReturnNoResources;
            IOLockLock(gHub.lock);
            const uint32_t seconds = gLockout.remaining(fpNowNs());
            const FpLockoutInfo out = { seconds, gLockout.failures };
            IOLockUnlock(gHub.lock);
            memcpy(args->structureOutput, &out, sizeof(out));
            return kIOReturnSuccess;
        }
        if (selector == kFpSelStartMatch && args->structureOutputSize == sizeof(FpTimedMatchRsp)) {
            static const IOExternalMethodDispatch timed = {
                &PdxFpUserClient::sStartMatch, 0U, sizeof(FpMatchStartReq), 0U, sizeof(FpTimedMatchRsp)
            };
            if (args->structureInputDescriptor || args->structureOutputDescriptor ||
                !fpValidateExternalMethod(selector, args->scalarInputCount, args->structureInputSize,
                                          args->scalarOutputCount, sizeof(FpRcRsp)))
                return kIOReturnBadArgument;
            return IOUserClient::externalMethod(selector, args,
                const_cast<IOExternalMethodDispatch *>(&timed), this, nullptr);
        }
        if (selector >= kFpSelCount) return kIOReturnUnsupported;
        if (!fpValidateExternalMethod(selector,
                                      args->scalarInputCount,
                                      args->structureInputSize,
                                      args->scalarOutputCount,
                                      args->structureOutputSize)) {
            return kIOReturnBadArgument;
        }
        __atomic_fetch_add(&native_fp_service_stats[4], 1U, __ATOMIC_RELAXED);
        return IOUserClient::externalMethod(
            selector, args,
            const_cast<IOExternalMethodDispatch *>(&sMethods[selector]),
            this, nullptr);
    }
};

const IOExternalMethodDispatch PdxFpUserClient::sMethods[kFpSelCount] = {
    /* 0 kFpSelGetState      */ { &PdxFpUserClient::sGetState,      0U, 0U,                              0U, static_cast<uint32_t>(sizeof(FpStateOut))    },
    /* 1 kFpSelListTemplates */ { &PdxFpUserClient::sListTemplates, 0U, 0U,                              0U, static_cast<uint32_t>(sizeof(FpListOut))     },
    /* 2 kFpSelStartMatch    */ { &PdxFpUserClient::sStartMatch,    0U, static_cast<uint32_t>(sizeof(FpMatchStartReq)),  0U, static_cast<uint32_t>(sizeof(FpRcRsp))       },
    /* 3 kFpSelStop          */ { &PdxFpUserClient::sStop,          0U, static_cast<uint32_t>(sizeof(FpStopReq)),        0U, static_cast<uint32_t>(sizeof(FpRcRsp))       },
    /* 4 kFpSelEnrollStart   */ { &PdxFpUserClient::sEnrollStart,   0U, static_cast<uint32_t>(sizeof(FpEnrollStartReq)), 0U, static_cast<uint32_t>(sizeof(FpRcRsp))       },
    /* 5 kFpSelDelete        */ { &PdxFpUserClient::sDelete,        0U, static_cast<uint32_t>(sizeof(FpDeleteReq)),      0U, static_cast<uint32_t>(sizeof(FpDeleteRsp))   },
    /* 6 kFpSelPollEvent     */ { &PdxFpUserClient::sPollEvent,     0U, 0U,                              0U, static_cast<uint32_t>(sizeof(FpEvent))       },
    /* 7 kFpSelQueryPwrGuard */ { &PdxFpUserClient::sQueryPwrGuard, 0U, static_cast<uint32_t>(sizeof(FpPwrGuardReq)),    0U, static_cast<uint32_t>(sizeof(FpPwrGuardRsp)) },
    /* 8 kFpSelUiTrace */ { &PdxFpUserClient::sUiTrace6,0U,static_cast<uint32_t>(sizeof(FpUiTrace6)),0U,0U },
};

__attribute__((noinline))
IOReturn PdxFpUserClient::sGetState(OSObject *target, void *, IOExternalMethodArguments *args) {
    (void)target;
    if (!args || !args->structureOutput || args->structureOutputSize != sizeof(FpStateOut)) {
        return kIOReturnBadArgument;
    }
    FpStateOut out = {};
    out.magic = PDX_FP_BRIDGE_MAGIC;
    out.ver   = PDX_FP_BRIDGE_ABI_VERSION;
    if (&pdx_fp_bridge_get_state) {
        (void)pdx_fp_bridge_get_state(&out);
    }
    if (__atomic_load_n(&gHubInitState, __ATOMIC_ACQUIRE) == 2U) {
        IOLockLock(gHub.lock);
        fpSyncHwSleepEdgeLocked(fpNowNs());
        out.lockedScreen    = gHub.arb.screenLocked ? 1U : 0U;
        out.displaySleeping = gHub.arb.displaySleeping ? 1U : 0U;
        out.activeOpGen     = gHub.activeOpGen;
        out.hwListenState   = gHub.hwListenState;
        IOLockUnlock(gHub.lock);
    }
    memcpy(args->structureOutput, &out, sizeof(out));
    return kIOReturnSuccess;
}

__attribute__((noinline))
IOReturn PdxFpUserClient::sListTemplates(OSObject *target, void *, IOExternalMethodArguments *args) {
    (void)target;
    if (!args || !args->structureOutput || args->structureOutputSize != sizeof(FpListOut)) {
        return kIOReturnBadArgument;
    }
    FpListOut out = {};
    out.rc = -19; // P1-18: explicit ENODEV unless backend confirms success
    if (&pdx_fp_bridge_list_templates) {
        out.rc = pdx_fp_bridge_list_templates(&out);
    }
    if (out.rc != 0) {
        // P1-18: NEVER expose stale cached template data on backend failure!
        out.count = 0U;
        out.valid = 0U;
        memset(out.fids, 0, sizeof(out.fids));
        memset(out.flags, 0, sizeof(out.flags));
    }
    if (__atomic_load_n(&gHubInitState, __ATOMIC_ACQUIRE) == 2U) {
        IOLockLock(gHub.lock);
        memcpy(out.dbUuid, gHub.dbUuid, sizeof(out.dbUuid));
        IOLockUnlock(gHub.lock);
    }
    memcpy(args->structureOutput, &out, sizeof(out));
    return kIOReturnSuccess;
}

__attribute__((noinline))
IOReturn PdxFpUserClient::sStartMatch(OSObject *target, void *, IOExternalMethodArguments *args) {
    PdxFpUserClient *self = OSDynamicCast(PdxFpUserClient, target);
    if (!self || !args || !args->structureInput || !args->structureOutput ||
        args->structureInputSize != sizeof(FpMatchStartReq) ||
        (args->structureOutputSize != sizeof(FpRcRsp) &&
         args->structureOutputSize != sizeof(FpTimedMatchRsp))) {
        return kIOReturnBadArgument;
    }
    auto *timed = args->structureOutputSize == sizeof(FpTimedMatchRsp)
        ? static_cast<FpTimedMatchRsp *>(args->structureOutput) : nullptr;
    if (timed) timed->seconds = 0;
    FpMatchStartReq req = {};
    memcpy(&req, args->structureInput, sizeof(req));
    if (!fpValidateMatchStartReq(req)) {
        return kIOReturnBadArgument;
    }
    if (!fpHubEnsureInit() || !fpEnsureWorkerStarted()) return kIOReturnNoResources;

    IOLockLock(gHub.opLock);
    IOLockLock(gHub.lock);
    if (!self->isWriterCapable_) {
        IOLockUnlock(gHub.lock);
        IOLockUnlock(gHub.opLock);
        return kIOReturnNotPermitted;
    }
    if (!self->ensureWriteOwnershipLocked()) {
        IOLockUnlock(gHub.lock);
        IOLockUnlock(gHub.opLock);
        return kIOReturnExclusiveAccess;
    }
    const uint64_t now = fpNowNs();
    fpSyncHwSleepEdgeLocked(now);
    const bool presenceOnly = ((req.flags & PDX_FP_MATCH_FLAG_PRESENCE_ONLY) != 0U);
    const uint32_t remaining = presenceOnly ? 0U : gLockout.remaining(now);
    if (remaining) {
        // Preserve the 12-byte v2 reply. No session or worker state changed.
        IOLockUnlock(gHub.lock);
        IOLockUnlock(gHub.opLock);
        // Keep these scalar stores separate: Clang 24 folds the constant pair into D0.
        volatile FpRcRsp *reply = static_cast<FpRcRsp *>(args->structureOutput);
        reply->rc = kFpCooldown;
        reply->listenState = kFpListenFailed;
        reply->opGen = req.opGen;
        if (timed) timed->seconds = remaining;
        return kIOReturnSuccess;
    }
    bool waitLiftFirst = false;
    if (!presenceOnly && req.mode == kFpMatchModeLockscreen && !gHub.arb.canRearmLockscreenWot()) {
        if (gHub.arb.awaitFingerOff && (gHub.arb.displaySleeping || gHub.arb.screenLocked)) {
            // P0-30 recovery: open verify session without arming WOT so worker polls 0x0021(2) first
            // and automatically re-arms WOT the instant real finger lift is confirmed!
            waitLiftFirst = true;
        } else {
            // R6: snapshot under gHub.lock (was read after unlock).
            FpRcRsp rsp = { -16, kFpListenIdle, gHub.activeOpGen };
            IOLockUnlock(gHub.lock);
            IOLockUnlock(gHub.opLock);
            memcpy(args->structureOutput, &rsp, sizeof(rsp));
            return kIOReturnSuccess;
        }
    }
    gHub.activeMatchMode  = req.mode;
    gVerifying = !presenceOnly;
    gHub.activeMatchFlags = req.flags;
    gHub.activeOpGen      = req.opGen;
    gHub.liftOpGen        = req.opGen;
    fpSetWorkerAction(kFpWorkNone);
    gHub.hwListenState    = kFpListenIdle;
    gHub.rearmFailCount   = 0U;
    gHub.lastRearmWaitLiftNs = 0ULL;
    ++gHub.sessionEpoch;
    // P0-22: Synchronize wotConsumedSeq to pre-arm baseline BEFORE hardware WOT IRQ is armed!
    // Any IRQ firing during pdx_fp_bridge_start_match increments wotSeq > wotConsumedSeq and is NEVER lost!
    const uint32_t preArmSeq = __atomic_load_n(&gHub.wotSeq, __ATOMIC_ACQUIRE);
    __atomic_store_n(&gHub.wotConsumedSeq, preArmSeq, __ATOMIC_RELEASE);
    IOLockUnlock(gHub.lock);

    uint32_t listenState = kFpListenFailed;
    FpRcRsp rsp = { -19, kFpListenFailed, 0U };
    if (&pdx_fp_bridge_start_match) {
        const uint32_t hwFlags = req.flags | (waitLiftFirst ? 0x80000000U : 0U);
        rsp.rc = pdx_fp_bridge_start_match(hwFlags, req.mode, &listenState);
    }

    // P0-23: Strict consistency between rc and actual hardware listen state.
    if (rsp.rc == 0 && listenState == kFpListenFailed) {
        rsp.rc = -5; // EIO: backend returned 0 without entering any valid listen/transition state
    }

    bool needDisarm = false;
    bool needWakeWorker = false;
    IOLockLock(gHub.lock);
    if (rsp.rc == 0) {
        if (!presenceOnly && req.mode == kFpMatchModeLockscreen &&
            !waitLiftFirst && !gHub.arb.canRearmLockscreenWot()) {
            needDisarm         = true;
            rsp.rc             = -16;
            listenState        = gHub.arb.awaitFingerOff ? kFpListenWaitLift : kFpListenFailed;
            rsp.listenState    = listenState;
            rsp.opGen          = 0U;
            gHub.activeOpGen   = 0U;
            gHub.hwListenState = kFpListenIdle;
            fpSetWorkerAction(kFpWorkNone);
            gHub.arb.wotArmed  = false;
        } else {
            fpApplyListenStateLocked(listenState, req.opGen, fpNowNs());
            rsp.listenState = listenState;
            rsp.opGen       = req.opGen;
            if (fpGetWorkerAction() != kFpWorkNone ||
                __atomic_load_n(&gHub.wotSeq, __ATOMIC_ACQUIRE) != __atomic_load_n(&gHub.wotConsumedSeq, __ATOMIC_ACQUIRE)) {
                needWakeWorker = true;
            }
        }
    } else {
        needDisarm         = true;
        rsp.listenState    = kFpListenFailed;
        rsp.opGen          = 0U;
        gHub.activeOpGen   = 0U;
        gHub.hwListenState = kFpListenIdle;
        fpSetWorkerAction(kFpWorkNone);
        gHub.arb.wotArmed  = false;
    }
    IOLockUnlock(gHub.lock);

    if (needDisarm && &pdx_fp_bridge_stop) {
        (void)pdx_fp_bridge_stop();
    }
    if (needWakeWorker) {
        fpWakeWorker();
    }
    IOLockUnlock(gHub.opLock);
    memcpy(args->structureOutput, &rsp, sizeof(rsp));
    return kIOReturnSuccess;
}

__attribute__((noinline))
IOReturn PdxFpUserClient::sStop(OSObject *target, void *, IOExternalMethodArguments *args) {
    PdxFpUserClient *self = OSDynamicCast(PdxFpUserClient, target);
    if (!self || !args || !args->structureInput || !args->structureOutput ||
        args->structureInputSize != sizeof(FpStopReq) ||
        args->structureOutputSize != sizeof(FpRcRsp)) {
        return kIOReturnBadArgument;
    }
    FpStopReq req = {};
    memcpy(&req, args->structureInput, sizeof(req));
    if (!fpValidateStopReq(req)) {
        return kIOReturnBadArgument;
    }
    if (!fpHubEnsureInit()) return kIOReturnNoResources;

    IOLockLock(gHub.lock);
    if (self->isWriterCapable_ && gHub.activeWriteClient == self && gHub.activeOpGen &&
        (!req.expectedOpGen || req.expectedOpGen == gHub.activeOpGen)) {
        __atomic_store_n(&gCancelGen, gHub.activeOpGen, __ATOMIC_RELEASE);
    }
    IOLockUnlock(gHub.lock);
    IOLockLock(gHub.opLock);
    __atomic_store_n(&gCancelGen, 0U, __ATOMIC_RELEASE);
    IOLockLock(gHub.lock);
    if (!self->isWriterCapable_) {
        IOLockUnlock(gHub.lock);
        IOLockUnlock(gHub.opLock);
        return kIOReturnNotPermitted;
    }
    if (!self->ensureWriteOwnershipLocked()) {
        IOLockUnlock(gHub.lock);
        IOLockUnlock(gHub.opLock);
        return kIOReturnExclusiveAccess;
    }
    // P0-31: Stale cancel carrying an older expectedOpGen NEVER kills a newer active operation!
    if (req.expectedOpGen != 0U && gHub.activeOpGen != req.expectedOpGen) {
        FpRcRsp rsp = { 0, gHub.hwListenState, gHub.activeOpGen };
        IOLockUnlock(gHub.lock);
        IOLockUnlock(gHub.opLock);
        memcpy(args->structureOutput, &rsp, sizeof(rsp));
        return kIOReturnSuccess;
    }
    // P1-17 (R6): quiesce worker/WOT re-arm first, but only publish "idle" AFTER the backend
    // confirms the stop. opLock stays held across the backend call, so neither the worker nor
    // fpProcessWotTrigger can observe the intermediate state.
    gHub.arb.wotArmed   = false;
    fpSetWorkerAction(kFpWorkNone);
    IOLockUnlock(gHub.lock);
    fpWakeWorker();

    int brc = 0;
    if (&pdx_fp_bridge_stop) {
        brc = pdx_fp_bridge_stop();
    }

    IOLockLock(gHub.lock);
    gHub.activeOpGen    = 0U;
    gHub.liftOpGen      = 0U;
    gHub.rearmFailCount = 0U;
    gHub.lastRearmWaitLiftNs = 0ULL;
    // Backend failure => report Failed (never Idle) so userspace cannot mistake it for success.
    gHub.hwListenState  = (brc == 0) ? kFpListenIdle : kFpListenFailed;
    ++gHub.sessionEpoch;
    FpRcRsp rsp = { brc, gHub.hwListenState, 0U };
    IOLockUnlock(gHub.lock);
    IOLockUnlock(gHub.opLock);
    memcpy(args->structureOutput, &rsp, sizeof(rsp));
    return kIOReturnSuccess;
}

__attribute__((noinline))
IOReturn PdxFpUserClient::sEnrollStart(OSObject *target, void *, IOExternalMethodArguments *args) {
    PdxFpUserClient *self = OSDynamicCast(PdxFpUserClient, target);
    if (!self || !args || !args->structureInput || !args->structureOutput ||
        args->structureInputSize != sizeof(FpEnrollStartReq) ||
        args->structureOutputSize != sizeof(FpRcRsp)) {
        return kIOReturnBadArgument;
    }
    FpEnrollStartReq req = {};
    memcpy(&req, args->structureInput, sizeof(req));
    if (!fpValidateEnrollStartReq(req)) {
        return kIOReturnBadArgument;
    }
    if (!fpHubEnsureInit() || !fpEnsureWorkerStarted()) return kIOReturnNoResources;

    IOLockLock(gHub.opLock);
    IOLockLock(gHub.lock);
    if (!self->isWriterCapable_) {
        IOLockUnlock(gHub.lock);
        IOLockUnlock(gHub.opLock);
        return kIOReturnNotPermitted;
    }
    if (!self->ensureWriteOwnershipLocked()) {
        IOLockUnlock(gHub.lock);
        IOLockUnlock(gHub.opLock);
        return kIOReturnExclusiveAccess;
    }
    gHub.arb.wotArmed     = false;
    gVerifying = false;
    gHub.activeMatchFlags = 0U;
    gHub.activeOpGen      = req.opGen;
    gHub.liftOpGen        = req.opGen;
    fpSetWorkerAction(kFpWorkNone);
    gHub.hwListenState    = kFpListenIdle;
    gHub.rearmFailCount   = 0U;
    gHub.lastRearmWaitLiftNs = 0ULL;
    ++gHub.sessionEpoch;
    // P0-22: Align wotConsumedSeq BEFORE hardware WOT IRQ is armed!
    const uint32_t preArmSeq = __atomic_load_n(&gHub.wotSeq, __ATOMIC_ACQUIRE);
    __atomic_store_n(&gHub.wotConsumedSeq, preArmSeq, __ATOMIC_RELEASE);
    IOLockUnlock(gHub.lock);

    uint32_t listenState = kFpListenFailed;
    FpRcRsp rsp = { -19, kFpListenFailed, 0U };
    if (&pdx_fp_bridge_enroll_start) {
        rsp.rc = pdx_fp_bridge_enroll_start(req.userId, req.slotHint, &listenState);
    }
    if (rsp.rc == 0 && listenState == kFpListenFailed) {
        rsp.rc = -5;
    }

    bool needDisarm = false;
    bool needWakeWorker = false;
    IOLockLock(gHub.lock);
    if (rsp.rc == 0) {
        fpApplyListenStateLocked(listenState, req.opGen, fpNowNs());
        rsp.listenState = listenState;
        rsp.opGen       = req.opGen;
        if (fpGetWorkerAction() != kFpWorkNone ||
            __atomic_load_n(&gHub.wotSeq, __ATOMIC_ACQUIRE) != __atomic_load_n(&gHub.wotConsumedSeq, __ATOMIC_ACQUIRE)) {
            needWakeWorker = true;
        }
    } else {
        needDisarm         = true;
        rsp.listenState    = kFpListenFailed;
        rsp.opGen          = 0U;
        gHub.activeOpGen   = 0U;
        gHub.hwListenState = kFpListenIdle;
        fpSetWorkerAction(kFpWorkNone);
        gHub.arb.wotArmed  = false;
    }
    IOLockUnlock(gHub.lock);

    if (needDisarm && &pdx_fp_bridge_stop) {
        (void)pdx_fp_bridge_stop();
    }
    if (needWakeWorker) {
        fpWakeWorker();
    }
    IOLockUnlock(gHub.opLock);
    memcpy(args->structureOutput, &rsp, sizeof(rsp));
    return kIOReturnSuccess;
}

__attribute__((noinline))
IOReturn PdxFpUserClient::sDelete(OSObject *target, void *, IOExternalMethodArguments *args) {
    PdxFpUserClient *self = OSDynamicCast(PdxFpUserClient, target);
    if (!self || !args || !args->structureInput || !args->structureOutput ||
        args->structureInputSize != sizeof(FpDeleteReq) ||
        args->structureOutputSize != sizeof(FpDeleteRsp)) {
        return kIOReturnBadArgument;
    }
    FpDeleteReq req = {};
    memcpy(&req, args->structureInput, sizeof(req));
    if (!fpValidateDeleteReq(req)) {
        return kIOReturnBadArgument;
    }
    if (!fpHubEnsureInit()) return kIOReturnNoResources;

    IOLockLock(gHub.opLock);
    IOLockLock(gHub.lock);
    if (!self->isWriterCapable_) {
        IOLockUnlock(gHub.lock);
        IOLockUnlock(gHub.opLock);
        return kIOReturnNotPermitted;
    }
    if (!self->ensureWriteOwnershipLocked()) {
        IOLockUnlock(gHub.lock);
        IOLockUnlock(gHub.opLock);
        return kIOReturnExclusiveAccess;
    }
    gHub.arb.wotArmed  = false;
    gHub.activeOpGen   = 0U;
    gHub.liftOpGen     = 0U;
    fpSetWorkerAction(kFpWorkNone);
    gHub.hwListenState = kFpListenIdle;
    ++gHub.sessionEpoch;
    IOLockUnlock(gHub.lock);

    FpDeleteRsp rsp = { -19, 0U, 0U };
    if (&pdx_fp_bridge_delete) {
        rsp.rc = pdx_fp_bridge_delete(req.fid, req.deleteAll, &rsp.deleted, &rsp.remain);
    }
    IOLockUnlock(gHub.opLock);
    memcpy(args->structureOutput, &rsp, sizeof(rsp));
    return kIOReturnSuccess;
}

__attribute__((noinline))
IOReturn PdxFpUserClient::sPollEvent(OSObject *target, void *, IOExternalMethodArguments *args) {
    PdxFpUserClient *self = OSDynamicCast(PdxFpUserClient, target);
    if (!self || !args || !args->structureOutput || args->structureOutputSize != sizeof(FpEvent)) {
        return kIOReturnBadArgument;
    }
    FpEvent evt = {};
    OSAsyncReference64 reNotifyRef = {};
    FpEvent nextPendingEvt = {};
    bool sendReNotify = false;

    if (fpHubEnsureInit()) {
        IOLockLock(gHub.lock);
        bool hasMore = false;
        if (gHub.ring.popForCursor(self->eventCursorPtr(), &evt, &hasMore)) {
            if (self->isSB6_ || self->isBkdm_)
                pdx_trace6(8,self->isSB6_?1:2,evt.type,evt.evtFlags,static_cast<uint32_t>(evt.seq),
                           evt.opGen,evt.wcDelta,0,0);
            // P1-33: Preserve generation-time opGen & PDX_FP_EVT_FLAG_BKDM_ACTIVE (DO NOT mutate here!).
            __atomic_fetch_add(&native_fp_service_stats[7], 1U, __ATOMIC_RELAXED);
            if (!hasMore) {
                self->resetNotifyPendingLocked();
            } else if (self->notePollWithMoreLocked() >= PDX_FP_EVENT_RING_SIZE) {
                // P1-24 + P2-20: If consumer hit a 32-item batch cap while more events remain,
                // reset pending and immediately re-dispatch a Mach notification for the next unread
                // event so continuous event streams NEVER permanently stall notifications!
                self->resetNotifyPendingLocked();
                if (gHub.ring.peekForCursor(self->eventCursor(), &nextPendingEvt) &&
                    self->prepareNotifySendLocked(reNotifyRef)) {
                    sendReNotify = true;
                }
            }
        } else {
            self->resetNotifyPendingLocked();
        }
        IOLockUnlock(gHub.lock);
    }

    if (sendReNotify) {
        io_user_reference_t asyncArgs[4] = {
            nextPendingEvt.seq,
            static_cast<io_user_reference_t>(nextPendingEvt.type),
            static_cast<io_user_reference_t>(nextPendingEvt.fid),
            static_cast<io_user_reference_t>(nextPendingEvt.code)
        };
        const IOReturn kr = sendAsyncDrop(reNotifyRef, kIOReturnSuccess, asyncArgs, 4U);
        if (kr == kIOReturnSuccess) {
            __atomic_fetch_add(&native_fp_service_stats[8], 1U, __ATOMIC_RELAXED);
        }
        self->finishNotifySend(kr == kIOReturnSuccess);
    }

    memcpy(args->structureOutput, &evt, sizeof(evt));
    return kIOReturnSuccess;
}

__attribute__((noinline))
IOReturn PdxFpUserClient::sQueryPwrGuard(OSObject *target, void *, IOExternalMethodArguments *args) {
    (void)target;
    if (!args || !args->structureInput || !args->structureOutput ||
        args->structureInputSize != sizeof(FpPwrGuardReq) ||
        args->structureOutputSize != sizeof(FpPwrGuardRsp)) {
        return kIOReturnBadArgument;
    }
    FpPwrGuardReq req = {};
    memcpy(&req, args->structureInput, sizeof(req));
    if (!fpValidatePwrGuardReq(req)) {
        return kIOReturnBadArgument;
    }
    FpPwrGuardRsp rsp = { 0U };
    if (req.holdDurationMs >= PDX_FP_PWR_LONG_PRESS_MS) {
        __atomic_fetch_add(&native_fp_service_stats[10], 1U, __ATOMIC_RELAXED);
        rsp.suppressSleep = 0U;
    } else if (fpHubEnsureInit()) {
        IOLockLock(gHub.lock);
        rsp.suppressSleep = gHub.arb.shouldSuppressPowerSleep(req.eventNs, req.holdDurationMs) ? 1U : 0U;
        native_fp_service_stats[9] = gHub.arb.suppressCount;
        IOLockUnlock(gHub.lock);
    }
    memcpy(args->structureOutput, &rsp, sizeof(rsp));
    return kIOReturnSuccess;
}

OSDefineMetaClassAndStructors(PdxFpUserClient, IOUserClient)

// ============================================================================
// PdxFpService: Dynamic Runtime IOService (Zero ADT Modification)
// ============================================================================

class PdxFpService final : public IOService {
    OSDeclareDefaultStructors(PdxFpService)

    IOReturn openClient(task_t task, void *security, UInt32 type,
                        OSDictionary *properties, IOUserClient **out) {
        if (out) *out = nullptr;
        if (!out) return kIOReturnBadArgument;
        PdxFpUserClient *client = OSTypeAlloc(PdxFpUserClient);
        if (!client) return kIOReturnNoMemory;
        if (!client->initWithTask(task, security, type, properties) ||
            !client->attach(this)) {
            client->release();
            return kIOReturnNotPermitted;
        }
        if (!client->start(this)) {
            client->detach(this);
            client->release();
            return kIOReturnError;
        }
        *out = client;
        return kIOReturnSuccess;
    }

public:
    bool start(IOService *provider) override {
        if (!IOService::start(provider)) return false;
        setName(PDX_FP_SERVICE_NAME);
        setProperty("NativeSandboxGrantProcess", "biometrickitd,SpringBoard");
        setProperty("IOUserClientClass", PDX_FP_USERCLIENT_NAME);
        setProperty("PdxFpBridgeVersion", static_cast<uint64_t>(PDX_FP_BRIDGE_ABI_VERSION), 32);
        registerService();
        return true;
    }

    IOReturn newUserClient(task_t t, void *s, UInt32 type,
                           OSDictionary *p, IOUserClient **out) override {
        return openClient(t, s, type, p, out);
    }

    IOReturn newUserClient(task_t t, void *s, UInt32 type,
                           IOUserClient **out) override {
        return openClient(t, s, type, nullptr, out);
    }
};

OSDefineMetaClassAndStructors(PdxFpService, IOService)

// ============================================================================
// Worker Thread (pdx-fp-worker) & Full Sensor Lifecycle State Machine
// ============================================================================

namespace {

static void fpNotifyAllClients(const FpEvent &evt) {
    struct Target {
        PdxFpUserClient    *client;
        OSAsyncReference64  ref;
    };
    Target targets[kMaxClients] = {};
    uint32_t count = 0U;

    IOLockLock(gHub.lock);
    for (uint32_t i = 0; i < kMaxClients; ++i) {
        PdxFpUserClient *c = gHub.clients[i];
        if (c && c->prepareNotifySendLocked(targets[count].ref)) {
            targets[count].client = c;
            ++count;
        }
    }
    IOLockUnlock(gHub.lock);

    // P2-20: evt.seq is ALWAYS the exact sequence number returned by gHub.ring.push().
    io_user_reference_t asyncArgs[4] = {
        evt.seq,
        static_cast<io_user_reference_t>(evt.type),
        static_cast<io_user_reference_t>(evt.fid),
        static_cast<io_user_reference_t>(evt.code)
    };
    for (uint32_t i = 0; i < count; ++i) {
        const IOReturn kr = PdxFpUserClient::sendAsyncDrop(
            targets[i].ref, kIOReturnSuccess, asyncArgs, 4U);
        if (kr == kIOReturnSuccess) {
            __atomic_fetch_add(&native_fp_service_stats[8], 1U, __ATOMIC_RELAXED);
        }
        // P1-06: Reset notifyPending_ on send failure so notifications recover immediately!
        targets[i].client->finishNotifySend(kr == kIOReturnSuccess);
    }
}

static void fpPushAndNotifyEvent(FpEvent evt) {
    if (__atomic_load_n(&gHubInitState, __ATOMIC_ACQUIRE) != 2U) return;
    if (evt.timestampNs == 0ULL) evt.timestampNs = fpNowNs();
    IOLockLock(gHub.lock);
    // P1-33: Snapshot bkdmClientCount at event push time (not poll time).
    if (gHub.bkdmClientCount > 0U) {
        evt.evtFlags |= PDX_FP_EVT_FLAG_BKDM_ACTIVE;
    } else {
        evt.evtFlags &= ~PDX_FP_EVT_FLAG_BKDM_ACTIVE;
    }
    // P2-20: Capture exact ring sequence number into evt.seq BEFORE notifying clients!
    evt.seq = gHub.ring.push(evt);
    __atomic_fetch_add(&native_fp_service_stats[6], 1U, __ATOMIC_RELAXED);
    IOLockUnlock(gHub.lock);
    fpNotifyAllClients(evt);
}

__attribute__((noinline))
static void fpWorkerRearmStepLocked(uint32_t expectedEpoch, uint32_t curOpGen, bool liftBudget = false) {
    if (!&pdx_fp_bridge_rearm_wot) return;
    // Align wotConsumedSeq BEFORE re-arming hardware WOT IRQ (P0-22)!
    const uint32_t preArmSeq = __atomic_load_n(&gHub.wotSeq, __ATOMIC_ACQUIRE);
    __atomic_store_n(&gHub.wotConsumedSeq, preArmSeq, __ATOMIC_RELEASE);

    uint32_t listenState = kFpListenFailed;
    int rc = pdx_fp_bridge_rearm_wot(&listenState);
    // Backend returns -EBUSY only for a confirmed high GPIO40 here.
    pdx_trace6(9,rc,listenState,liftBudget,curOpGen,0,0,0,0);
    const bool fresh = fpConsumeLiftBudget(liftBudget, rc, listenState == kFpListenWaitLift);
    if (rc == -16 && listenState == kFpListenWaitLift) {
        if (fresh) listenState = kFpListenImmediateSample;
        rc = 0;
    }
    __atomic_fetch_add(&native_fp_service_stats[15], 1U, __ATOMIC_RELAXED);

    bool emitErr = false;
    int errCode = rc;
    IOLockLock(gHub.lock);
    if (gHub.sessionEpoch != expectedEpoch || gHub.activeOpGen != curOpGen) {
        IOLockUnlock(gHub.lock);
        return;
    }
    if (rc == 0 && listenState == kFpListenWotArmed) {
        fpApplyListenStateLocked(listenState, curOpGen, fpNowNs());
    } else if (rc == 0 && listenState == kFpListenImmediateSample) {
        fpApplyListenStateLocked(listenState, curOpGen, fpNowNs());
        gFreshCapture = fresh;
    } else if (rc == 0 && listenState == kFpListenWaitLift) {
        const uint64_t nowFlap = fpNowNs();
        gHub.rearmFailCount = pdx_fp_next_rearm_flap_count(gHub.rearmFailCount, gHub.lastRearmWaitLiftNs, nowFlap);
        gHub.lastRearmWaitLiftNs = nowFlap;
        if (gHub.rearmFailCount > kMaxConsecRearmFails) {
            emitErr            = true;
            errCode            = -16;
            gHub.activeOpGen   = 0U;
            gHub.hwListenState = kFpListenIdle;
            fpSetWorkerAction(kFpWorkNone);
            gHub.arb.wotArmed  = false;
        } else {
            fpApplyListenStateLocked(kFpListenWaitLift, curOpGen, fpNowNs());
        }
    } else {
        emitErr            = true;
        errCode            = (rc != 0) ? rc : -5;
        gHub.activeOpGen   = 0U;
        gHub.hwListenState = kFpListenIdle;
        fpSetWorkerAction(kFpWorkNone);
        gHub.arb.wotArmed  = false;
    }
    IOLockUnlock(gHub.lock);

    if (emitErr) {
        if (&pdx_fp_bridge_stop) (void)pdx_fp_bridge_stop();
        FpEvent errEv = {};
        errEv.timestampNs = fpNowNs();
        errEv.type        = kFpEvtError;
        errEv.code        = static_cast<uint32_t>(errCode);
        errEv.opGen       = curOpGen;
        errEv.phase       = kFpPhaseArm;
        fpPushAndNotifyEvent(errEv);
    }
}

__attribute__((noinline))
static void fpProcessWotTrigger(uint64_t isrTsNs, bool fromImmediate) {
    if (!&pdx_fp_bridge_handle_wot_work) return;

    IOLockLock(gHub.opLock);
    IOLockLock(gHub.lock);
    const uint32_t curOpGen    = gHub.activeOpGen;
    const uint32_t matchMode   = gHub.activeMatchMode;
    const uint32_t matchFlags  = gHub.activeMatchFlags;
    const uint32_t curEpoch    = gHub.sessionEpoch;
    // A pending IRQ must not turn post-verification lift polling into a sixth attempt.
    if (curOpGen == 0U || (gVerifying && gLockout.remaining(fpNowNs()))) {
        IOLockUnlock(gHub.lock);
        IOLockUnlock(gHub.opLock);
        return;
    }
    const bool latched = fromImmediate && !gFreshCapture;
    gFreshCapture = false;
    if (fromImmediate) {
        fpSetWorkerAction(kFpWorkNone);
    }
    IOLockUnlock(gHub.lock);

    // 1. Execute ET603 capture + verify/enroll under PdxFpF1Probe gFpLock
    FpEvent batch[kMaxWorkerEvents] = {};
    uint32_t batchCount = 0U;
    uint32_t wcDelta = 0U;
    uint32_t nextAction = kFpWorkNone;
    const int workRc = pdx_fp_bridge_handle_wot_work(
        isrTsNs, latched ? 1U : 0U, matchFlags,
        batch, kMaxWorkerEvents, &batchCount, &wcDelta, &nextAction);

    if (pdx_fp_capture_cancelled()) {
        IOLockUnlock(gHub.opLock);
        return;
    }
    if (workRc == -19 /* ENODEV: idle or uninitialized */ && batchCount == 0U && nextAction == kFpWorkNone) {
        IOLockUnlock(gHub.opLock);
        return;
    }

    // Handle THL recalibration (batchCount == 0, nextAction == kFpWorkNone): WOT already re-armed!
    if (batchCount == 0U && nextAction == kFpWorkNone) {
        IOLockLock(gHub.lock);
        if (gHub.sessionEpoch == curEpoch && gHub.activeOpGen == curOpGen) {
            gHub.hwListenState = kFpListenWotArmed;
            gHub.arb.wotArmed  = true;
            fpSetWorkerAction(kFpWorkNone);
        }
        IOLockUnlock(gHub.lock);
        IOLockUnlock(gHub.opLock);
        return;
    }

    // Handle non-effective frame or busy re-arm with 0 events emitted (e.g. b13 line 34 img=22)
    if (batchCount == 0U && nextAction != kFpWorkNone) {
        IOLockLock(gHub.lock);
        if (gHub.sessionEpoch == curEpoch && gHub.activeOpGen == curOpGen) {
            gHub.arb.wotArmed   = false;
            fpSetWorkerAction(nextAction);
            gHub.hwListenState  = (nextAction == kFpWorkWaitLiftThenRearm) ? kFpListenWaitLift : kFpListenIdle;
            gHub.liftOpGen      = curOpGen;
            gHub.waitLiftStartNs = fpNowNs();
        }
        IOLockUnlock(gHub.lock);
        IOLockUnlock(gHub.opLock);
        return;
    }

    if (batchCount > kMaxWorkerEvents) batchCount = kMaxWorkerEvents;

    // 2. Push WOT touch event into ring (unless batch already starts with kFpEvtWotTouch e.g. presence-only)
    const bool presenceOnly = ((matchFlags & PDX_FP_MATCH_FLAG_PRESENCE_ONLY) != 0U);
    if (batch[0].type != kFpEvtWotTouch) {
        FpEvent touchEvt = {};
        touchEvt.timestampNs = isrTsNs ? isrTsNs : fpNowNs();
        touchEvt.type        = kFpEvtWotTouch;
        touchEvt.opGen       = curOpGen;
        touchEvt.phase       = kFpPhaseCapture;
        if (presenceOnly) touchEvt.evtFlags |= PDX_FP_EVT_FLAG_PRESENCE_ONLY;
        fpPushAndNotifyEvent(touchEvt);
    }

    // 3. Arbitrate power-key suppression & decide display wake BEFORE publishing match event!
    FpEvent readyBatch[kMaxWorkerEvents] = {};
    uint32_t readyCount = 0U;
    bool shouldWake = false;
    bool withinPwrWake = false;
    bool sessionEnded = false;

    IOLockLock(gHub.lock);
    fpSyncHwSleepEdgeLocked(fpNowNs());

    for (uint32_t i = 0; i < batchCount; ++i) {
        FpEvent evt = batch[i];
        if (evt.timestampNs == 0ULL) evt.timestampNs = fpNowNs();
        evt.wcDelta = wcDelta;
        evt.opGen   = curOpGen; // P1-33: generation-time opGen snapshot
        if (presenceOnly) evt.evtFlags |= PDX_FP_EVT_FLAG_PRESENCE_ONLY;

        if (evt.type == kFpEvtMatch) {
            if (matchMode==kFpMatchModeLockscreen) evt.evtFlags |= PDX_FP_EVT_FLAG_LOCK_REQUEST;
            const FpMatchDecision d = gHub.arb.onWotMatch(matchMode, wcDelta, evt.timestampNs);
            pdx_trace6(6,matchMode,wcDelta,d.unlockAllowed,d.wakeDisplay,d.samePressWakeUnlock,
                       gHub.arb.displaySleeping,d.rejectWcDelta,curOpGen);
            if (d.rejectWcDelta) {
                native_fp_service_stats[11] = gHub.arb.wcDeltaRejectCount;
                evt.type = kFpEvtError;
                evt.code = static_cast<uint32_t>(-1); // EPERM: non-zero wc_delta rejected
                nextAction = kFpWorkNone;
                sessionEnded = true;
            } else {
                evt.pwrSuppressed = d.suppressPwrSleep ? 1U : 0U;
                if (d.unlockAllowed) evt.evtFlags |= PDX_FP_EVT_FLAG_UNLOCK_ALLOWED;
                if (d.wakeDisplay) {
                    evt.evtFlags |= PDX_FP_EVT_FLAG_WAKE_DISPLAY;
                    shouldWake = true;
                    // A physical key can arrive during the capture burst, after the ISR.
                    const uint64_t key = gHub.arb.lastPwrWakeNs;
                    const uint64_t now = fpNowNs();
                    withinPwrWake = d.samePressWakeUnlock ||
                        (key && now >= key && now - key <= PDX_FP_PWR_SUPPRESS_WINDOW_NS);
                }
            }
        } else if (evt.type == kFpEvtNoMatch) {
            gHub.arb.onWotNoMatch(evt.timestampNs);
        } else if (evt.type == kFpEvtEnrollComplete || evt.type == kFpEvtError) {
            sessionEnded = true;
        }
        // Count one confirmed backend verdict, never individual burst frames.
        if (gVerifying && gHub.sessionEpoch == curEpoch && gHub.activeOpGen == curOpGen &&
            gLockout.record(fpNowNs(), evt, presenceOnly, pdx_fp_capture_cancelled(), workRc)) {
            evt.code = static_cast<uint32_t>(kFpCooldown);
            nextAction = kFpWorkWaitLiftThenEndVer; // no auto-rearm on miss five
        }
        readyBatch[readyCount++] = evt;
    }

    // Update worker follow-up state atomically under gHub.lock
    if (gHub.sessionEpoch == curEpoch && gHub.activeOpGen == curOpGen) {
        gHub.arb.wotArmed = false;
        if (sessionEnded || nextAction == kFpWorkNone) {
            gHub.activeOpGen    = 0U;
            gHub.liftOpGen      = 0U;
            fpSetWorkerAction(kFpWorkNone);
            gHub.hwListenState  = kFpListenIdle;
        } else if (nextAction == kFpWorkWaitLiftThenEndVer) {
            // Post-MATCH or one-shot presence: keep verify session open for independent 0x0021(2) lift poll!
            fpSetWorkerAction(kFpWorkWaitLiftThenEndVer);
            gHub.hwListenState   = kFpListenWaitLift;
            gHub.liftOpGen       = curOpGen;
            gHub.waitLiftStartNs = fpNowNs();
        } else if (nextAction == kFpWorkWaitLiftThenRearm) {
            fpSetWorkerAction(kFpWorkWaitLiftThenRearm);
            gHub.hwListenState   = kFpListenWaitLift;
            gHub.liftOpGen       = curOpGen;
            gHub.waitLiftStartNs = fpNowNs();
            gHub.rearmFailCount  = 0U;
            gHub.lastRearmWaitLiftNs = 0ULL;
        } else if (nextAction == kFpWorkRearmNow) {
            fpSetWorkerAction(kFpWorkRearmNow);
            gHub.hwListenState   = kFpListenIdle;
            gHub.liftOpGen       = curOpGen;
        }
    }
    IOLockUnlock(gHub.lock);

    if (sessionEnded && nextAction == kFpWorkNone && &pdx_fp_bridge_finish_verify_after_lift) {
        // Ensure rejected wc_delta match closes verify session cleanly
        (void)pdx_fp_bridge_finish_verify_after_lift();
    }

    // Publish the authenticated event before the display transition can cancel the BK owner.
    IOLockUnlock(gHub.opLock);
    for (uint32_t i = 0; i < readyCount; ++i) {
        fpPushAndNotifyEvent(readyBatch[i]);
    }
    if (shouldWake) fpWakeDisplayForUnlock(withinPwrWake);
}

__attribute__((noinline))
static void fpWorkerPollWaitLiftStep() {
    if (!&pdx_fp_bridge_poll_finger_lift) return;

    IOLockLock(gHub.opLock);
    IOLockLock(gHub.lock);
    const uint32_t action = fpGetWorkerAction();
    if (action != kFpWorkWaitLiftThenRearm && action != kFpWorkWaitLiftThenEndVer) {
        IOLockUnlock(gHub.lock);
        IOLockUnlock(gHub.opLock);
        return;
    }
    const uint32_t curEpoch     = gHub.sessionEpoch;
    const uint32_t liftOpGen    = gHub.liftOpGen;
    const uint32_t matchFlags   = gHub.activeMatchFlags;
    const uint64_t startNs      = gHub.waitLiftStartNs;
    const uint64_t now          = fpNowNs();
    const bool timedOut         = (startNs != 0ULL && now >= startNs &&
                                   (now - startNs) >= PDX_FP_WAIT_LIFT_TIMEOUT_NS);
    IOLockUnlock(gHub.lock);

    if (timedOut) {
        __atomic_fetch_add(&native_fp_service_stats[14], 1U, __ATOMIC_RELAXED);
        if (action == kFpWorkWaitLiftThenEndVer) {
            if (&pdx_fp_bridge_finish_verify_after_lift) {
                (void)pdx_fp_bridge_finish_verify_after_lift();
            }
            IOLockLock(gHub.lock);
            if (gHub.sessionEpoch == curEpoch) {
                fpSetWorkerAction(kFpWorkNone);
                gHub.hwListenState = kFpListenIdle;
                if (gHub.activeOpGen == liftOpGen) gHub.activeOpGen = 0U;
                gHub.liftOpGen = 0U;
                // Fail-closed: keep arb.awaitFingerOff intact until a real lift occurs!
            }
            IOLockUnlock(gHub.lock);
            IOLockUnlock(gHub.opLock);
            return;
        }
        // WaitLiftThenRearm timed out -> stop session cleanly & emit ETIMEDOUT error
        if (&pdx_fp_bridge_stop) (void)pdx_fp_bridge_stop();
        IOLockLock(gHub.lock);
        if (gHub.sessionEpoch == curEpoch) {
            fpSetWorkerAction(kFpWorkNone);
            gHub.hwListenState = kFpListenIdle;
            gHub.activeOpGen   = 0U;
            gHub.liftOpGen     = 0U;
            gHub.arb.wotArmed  = false;
        }
        IOLockUnlock(gHub.lock);
        IOLockUnlock(gHub.opLock);

        FpEvent errEv = {};
        errEv.timestampNs = now;
        errEv.type        = kFpEvtError;
        errEv.code        = static_cast<uint32_t>(-60); // ETIMEDOUT
        errEv.opGen       = liftOpGen;
        errEv.phase       = kFpPhaseWaitLift;
        fpPushAndNotifyEvent(errEv);
        return;
    }

    uint32_t img = 0U, g40 = 1U, lifted = 0U;
    const int rc = pdx_fp_bridge_poll_finger_lift(&img, &g40, &lifted);
    __atomic_fetch_add(&native_fp_service_stats[13], 1U, __ATOMIC_RELAXED);

    if (rc != 0) {
        // Backend session closed or errored out while polling lift
        if (action == kFpWorkWaitLiftThenEndVer) {
            if (&pdx_fp_bridge_finish_verify_after_lift) (void)pdx_fp_bridge_finish_verify_after_lift();
            IOLockLock(gHub.lock);
            if (gHub.sessionEpoch == curEpoch) {
                fpSetWorkerAction(kFpWorkNone);
                gHub.hwListenState = kFpListenIdle;
                if (gHub.activeOpGen == liftOpGen) gHub.activeOpGen = 0U;
                gHub.liftOpGen = 0U;
            }
            IOLockUnlock(gHub.lock);
            IOLockUnlock(gHub.opLock);
            return;
        }
        if (&pdx_fp_bridge_stop) (void)pdx_fp_bridge_stop();
        IOLockLock(gHub.lock);
        if (gHub.sessionEpoch == curEpoch) {
            fpSetWorkerAction(kFpWorkNone);
            gHub.hwListenState = kFpListenIdle;
            gHub.activeOpGen   = 0U;
            gHub.liftOpGen     = 0U;
            gHub.arb.wotArmed  = false;
        }
        IOLockUnlock(gHub.lock);
        IOLockUnlock(gHub.opLock);

        FpEvent errEv = {};
        errEv.timestampNs = fpNowNs();
        errEv.type        = kFpEvtError;
        errEv.code        = static_cast<uint32_t>(rc);
        errEv.opGen       = liftOpGen;
        errEv.phase       = kFpPhaseWaitLift;
        fpPushAndNotifyEvent(errEv);
        return;
    }

    if (lifted == 0U || !fpIsIndependentFingerLiftConfirmed(kFpPhaseWaitLift, rc, img, g40)) {
        // Finger still on sensor (e.g. b13 img=16): release opLock and sleep 50 ms before next poll!
        IOLockUnlock(gHub.opLock);
        return;
    }

    // Confirmed independent finger lift!
    const uint64_t liftTs = fpNowNs();
    IOLockLock(gHub.lock);
    (void)gHub.arb.onFingerOffSample(kFpPhaseWaitLift, img, g40, liftTs);
    const bool presenceOnly = ((matchFlags & PDX_FP_MATCH_FLAG_PRESENCE_ONLY) != 0U);
    if (action == kFpWorkWaitLiftThenEndVer && gHub.sessionEpoch == curEpoch) {
        fpSetWorkerAction(kFpWorkNone);
        gHub.hwListenState = kFpListenIdle;
        if (gHub.activeOpGen == liftOpGen) gHub.activeOpGen = 0U;
        gHub.liftOpGen = 0U;
    }
    IOLockUnlock(gHub.lock);

    FpEvent offEv = {};
    offEv.timestampNs = liftTs;
    offEv.type        = kFpEvtFingerOff;
    offEv.imgStatus   = img;
    offEv.opGen       = liftOpGen;
    offEv.phase       = kFpPhaseWaitLift;
    if (presenceOnly) offEv.evtFlags |= PDX_FP_EVT_FLAG_PRESENCE_ONLY;

    if (action == kFpWorkWaitLiftThenEndVer) {
        if (&pdx_fp_bridge_finish_verify_after_lift) {
            (void)pdx_fp_bridge_finish_verify_after_lift();
        }
        IOLockUnlock(gHub.opLock);
        fpPushAndNotifyEvent(offEv);
        return;
    }

    // action == kFpWorkWaitLiftThenRearm: emit FingerOff then immediately re-arm WOT!
    fpPushAndNotifyEvent(offEv);
    fpWorkerRearmStepLocked(curEpoch, liftOpGen, true);
    IOLockUnlock(gHub.opLock);
}

static void fpWorkerThread(void *, wait_result_t) {
    thread_set_thread_name(current_thread(), "pdx-fp-worker");

    while (__atomic_load_n(&gHub.workerStop, __ATOMIC_ACQUIRE) == 0U) {
        // 1. Check pending WOT IRQ first (P0-22: uses persistent wotConsumedSeq, zero first-IRQ drop!)
        const uint32_t curSeq  = __atomic_load_n(&gHub.wotSeq, __ATOMIC_ACQUIRE);
        const uint32_t seenSeq = __atomic_load_n(&gHub.wotConsumedSeq, __ATOMIC_ACQUIRE);
        if (curSeq != seenSeq) {
            __atomic_store_n(&gHub.wotConsumedSeq, curSeq, __ATOMIC_RELEASE);
            const uint64_t tsNs = __atomic_load_n(&gHub.wotLastTsNs, __ATOMIC_ACQUIRE);
            fpProcessWotTrigger(tsNs, /*fromImmediate=*/false);
            continue;
        }

        // 2. Check active worker state-machine action (ImmediateSample / RearmNow / WaitLift)
        uint32_t action = __atomic_load_n(&gHub.workerAction, __ATOMIC_ACQUIRE);
        uint32_t curEpoch = 0U;
        uint32_t curOpGen = 0U;
        if (action == kFpWorkRearmNow) {
            IOLockLock(gHub.lock);
            curEpoch = gHub.sessionEpoch;
            curOpGen = gHub.activeOpGen;
            IOLockUnlock(gHub.lock);
        }

        if (action == kFpWorkProcessImmediate) {
            fpProcessWotTrigger(fpNowNs(), /*fromImmediate=*/true);
            continue;
        }
        if (action == kFpWorkRearmNow) {
            IOLockLock(gHub.opLock);
            fpWorkerRearmStepLocked(curEpoch, curOpGen);
            IOLockUnlock(gHub.opLock);
            continue;
        }
        if (action == kFpWorkWaitLiftThenRearm || action == kFpWorkWaitLiftThenEndVer) {
            fpWorkerPollWaitLiftStep();
            // Sleep 50 ms interruptibly on workerWaitChannel so sStop / new op wakes immediately!
            const uint32_t nextAct = __atomic_load_n(&gHub.workerAction, __ATOMIC_ACQUIRE);
            if (nextAct == kFpWorkWaitLiftThenRearm || nextAct == kFpWorkWaitLiftThenEndVer) {
                assert_wait_timeout(reinterpret_cast<event_t>(&gHub.workerWaitChannel),
                                    THREAD_UNINT, PDX_FP_WAIT_LIFT_POLL_MS, 1000U * NSEC_PER_USEC);
                const uint32_t reAct = __atomic_load_n(&gHub.workerAction, __ATOMIC_ACQUIRE);
                if (__atomic_load_n(&gHub.wotSeq, __ATOMIC_ACQUIRE) !=
                        __atomic_load_n(&gHub.wotConsumedSeq, __ATOMIC_ACQUIRE) ||
                    (reAct != kFpWorkWaitLiftThenRearm && reAct != kFpWorkWaitLiftThenEndVer) ||
                    __atomic_load_n(&gHub.workerStop, __ATOMIC_ACQUIRE) != 0U) {
                    clear_wait(current_thread(), THREAD_AWAKENED);
                } else {
                    thread_block(THREAD_CONTINUE_NULL);
                }
            }
            continue;
        }

        // 3. Idle or WOT-armed: sleep until ISR or control command wakes us (strictly lock-free recheck!)
        assert_wait(reinterpret_cast<event_t>(&gHub.workerWaitChannel), THREAD_UNINT);
        const uint32_t recheckAct = __atomic_load_n(&gHub.workerAction, __ATOMIC_ACQUIRE);
        if (__atomic_load_n(&gHub.wotSeq, __ATOMIC_ACQUIRE) !=
                __atomic_load_n(&gHub.wotConsumedSeq, __ATOMIC_ACQUIRE) ||
            recheckAct != kFpWorkNone ||
            __atomic_load_n(&gHub.workerStop, __ATOMIC_ACQUIRE) != 0U) {
            clear_wait(current_thread(), THREAD_AWAKENED);
        } else {
            thread_block(THREAD_CONTINUE_NULL);
        }
    }
    __atomic_store_n(&gHub.workerState, 0U, __ATOMIC_RELEASE);
}

} // anonymous namespace

// ============================================================================
// Exported C Hooks (ISR Wakeup, Power-Key Arbitration, Service Publishing)
// ============================================================================

// Called from fpGpio40Isr: strictly non-blocking, zero SPI/SmcInvoke!
extern "C" void pdx_fp_bridge_wot_isr_notify(uint64_t tsNs) {
    __atomic_store_n(&gHub.wotLastTsNs, tsNs, __ATOMIC_RELEASE);
    __atomic_fetch_add(&gHub.wotSeq, 1U, __ATOMIC_ACQ_REL);
    __atomic_fetch_add(&native_fp_service_stats[5], 1U, __ATOMIC_RELAXED);
    thread_wakeup(reinterpret_cast<event_t>(&gHub.workerWaitChannel));
}

// Queried by NativeButtons before dispatching short-press Power sleep/lock.
// Long press >= 1000 ms ALWAYS returns 0 (never suppressed!).
extern "C" int pdx_fp_should_suppress_pwr_sleep(uint64_t eventNs, uint32_t holdDurationMs) {
    if (holdDurationMs >= PDX_FP_PWR_LONG_PRESS_MS) {
        __atomic_fetch_add(&native_fp_service_stats[10], 1U, __ATOMIC_RELAXED);
        return 0;
    }
    if (__atomic_load_n(&gHubInitState, __ATOMIC_ACQUIRE) != 2U) return 0;
    IOLockLock(gHub.lock);
    const bool sup = gHub.arb.shouldSuppressPowerSleep(eventNs, holdDurationMs);
    native_fp_service_stats[9] = gHub.arb.suppressCount;
    IOLockUnlock(gHub.lock);
    return sup ? 1 : 0;
}

extern "C" void pdx_fp_note_pwr_key_event(int pressed, uint64_t eventNs) {
    if (__atomic_load_n(&gHubInitState, __ATOMIC_ACQUIRE) != 2U) return;
    IOLockLock(gHub.lock);
    fpSyncHwSleepEdgeLocked(eventNs);
    if (pressed) {
        gHub.arb.onPowerKeyPress(eventNs);
    } else {
        (void)gHub.arb.onPowerKeyRelease(eventNs);
    }
    IOLockUnlock(gHub.lock);
}

extern "C" void pdx_fp_note_display_state(int sleeping, int locked) {
    if (__atomic_load_n(&gHubInitState, __ATOMIC_ACQUIRE) != 2U) return;
    IOLockLock(gHub.lock);
    gHub.hwSleepingPrev = (sleeping != 0);
    pdx_trace6(10,sleeping,locked,0,0,0,0,0,0);
    gHub.arb.onDisplayStateChanged(sleeping != 0, locked != 0, fpNowNs());
    IOLockUnlock(gHub.lock);
}

// P1-08 + P1-16: Returns 0 on verified publish (worker live + IOService registered), negative errno on error!
extern "C" int pdx_fp_service_start(void) {
    if (!fpUiBootArgEnabled()) {
        native_fp_service_stats[0] = 0U;
        return 0;
    }
    if (gFpServiceInstance != nullptr) return 0;
    if (!fpHubEnsureInit()) {
        native_fp_service_stats[0] = static_cast<uint32_t>(-1);
        return -12; // ENOMEM
    }
    // P1-16: Worker MUST be running BEFORE publishing PdxFpService to IORegistry!
    if (!fpEnsureWorkerStarted()) {
        native_fp_service_stats[0] = static_cast<uint32_t>(-5);
        return -12; // ENOMEM: refuse to publish zombie service without worker
    }
    IOService *provider = IOService::getResourceService();
    if (!provider) provider = IOService::getPlatform();
    if (!provider) {
        native_fp_service_stats[0] = static_cast<uint32_t>(-2);
        return -19; // ENODEV: provider not ready yet (retryable!)
    }
    PdxFpService *svc = OSTypeAlloc(PdxFpService);
    if (!svc || !svc->init() || !svc->attach(provider)) {
        if (svc) svc->release();
        native_fp_service_stats[0] = static_cast<uint32_t>(-3);
        return -12;
    }
    if (!svc->start(provider)) {
        svc->detach(provider);
        svc->release();
        native_fp_service_stats[0] = static_cast<uint32_t>(-4);
        return -5;
    }
    gFpServiceInstance = svc;
    native_fp_service_stats[0] = 1U;
    svc->release(); // Retained by provider attachment
    return 0;
}
