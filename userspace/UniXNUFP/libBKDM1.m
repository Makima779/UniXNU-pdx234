/*
 * libBKDM1.dylib — PDX234 NM-FP-F3a-2 Standard Touch ID (BKDeviceType=1) XPC Server
 * Loaded by /usr/libexec/biometrickitd -module 1 via dlopen("/usr/lib/libBKDM1.dylib", RTLD_LAZY).
 *
 * Exports:
 *   int  BKDMInitialize(void)  — starts NSXPCListener("com.apple.biometrickitd"), bridges PdxFpUserClient.
 *   void BKDMTerminate(void)   — tears down listener, Mach notification port, and kernel connection.
 *
 * Protocol conformance:
 *   ALL 72 BiometricKitXpcProtocol methods and ALL 11 BiometricKitDelegateXpcProtocol methods
 *   verified 1:1 against iOS 27.0.1 (24A446) DSC extendedMethodTypes (0x26f705868 & 0x1e6452240).
 *
 * Hard security & concurrency invariants (ABI v2):
 *   - data_persist = 0 (RAM VFS only; dbUUID refreshes per boot)
 *   - Daily match strictly requires wc_delta == 0
 *   - Serial _opQueue + monotonic opGen token prevents cross-client cancel/start races (P0-31/P1-25)
 *   - Cancel propagates true kernel stop status (P1-17); list propagates true error codes (P1-18)
 *   - Events routed strictly by generation-time evt.opGen (P1-33); ring overflow triggers resync (P2-28)
 *   - Monotonic enrollment progress guard (P1-32); slot-reuse safe fid/alias reconciliation (P1-13/14)
 *   - Presence & background fdet honestly drive hardware WOT presence mode (P1-26)
 *   - Bounded exponential-backoff observer registration retry (P1-27) + structured os_log (P2-21)
 *   - ALL debug / raw image / template / calibration / topology RPCs strictly rejected (ENOTSUP / nil)
 *   - Zero plaintext PII, HATs, handles, or biometric bytes in logs or XPC payloads
 */

#import <Foundation/Foundation.h>
#import <CoreFoundation/CoreFoundation.h>
#import <IOKit/IOKitLib.h>
#import <CommonCrypto/CommonDigest.h>
#import <objc/runtime.h>
#import <objc/message.h>
#import <mach/mach.h>
#import <mach/mach_time.h>
#import <notify.h>
#import <os/lock.h>
#import <os/log.h>
#import <sys/sysctl.h>
#import <dlfcn.h>
#import <errno.h>
#import <fcntl.h>
#import <stdio.h>
#import <stdlib.h>
#import <string.h>
#import <unistd.h>

#include "PdxFpBridgeCore.h"

/* ---- Structured zero-PII diagnostic logger (P2-21) ---- */
static os_log_t bkdm_log(void) {
    static os_log_t logObj = NULL;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        logObj = os_log_create("org.unixnu.bkdm1", "xpc");
    });
    return logObj;
}

#define BKDM_LOG_INFO(fmt, ...) do { \
    _Pragma("clang diagnostic push") \
    _Pragma("clang diagnostic ignored \"-Wunknown-attributes\"") \
    os_log_info(bkdm_log(), fmt, ##__VA_ARGS__); \
    _Pragma("clang diagnostic pop") \
} while (0)

#define BKDM_LOG_ERROR(fmt, ...) do { \
    _Pragma("clang diagnostic push") \
    _Pragma("clang diagnostic ignored \"-Wunknown-attributes\"") \
    os_log_error(bkdm_log(), fmt, ##__VA_ARGS__); \
    _Pragma("clang diagnostic pop") \
} while (0)

/* ---- Private iOS Foundation NSXPC SPI declarations ---- */
@interface NSXPCListener (PdxPrivateSPI)
- (instancetype)initWithMachServiceName:(NSString *)name;
- (void)_setQueue:(dispatch_queue_t)queue;
@end

@interface NSXPCConnection (PdxPrivateSPI)
- (id)valueForEntitlement:(NSString *)entitlement;
@end

/* ---- Verified BiometricKit statusMessage constants (BiometricKit @ 0x1cff10d90) ---- */
enum {
    kBKStatusFingerOn        = 0x3fU, /* 63 -> presenceStateChanged:YES */
    kBKStatusFingerOff       = 0x40U, /* 64 -> presenceStateChanged:NO  */
    kBKStatusOpCompleted     = 0x41U, /* 65 -> operationEndsWithReason:1 */
    kBKStatusOpCanceled      = 0x42U, /* 66 -> operationEndsWithReason:2 */
    kBKStatusOpFailed        = 0x43U, /* 67 -> operationEndsWithReason:3 */
    kBKStatusOpTimeout       = 0x44U, /* 68 -> operationEndsWithReason:4 */
};

enum {
    kBKOpNone     = 0U,
    kBKOpMatch    = 1U,
    kBKOpEnroll   = 2U,
    kBKOpPresence = 3U,
};

/* Verified BKDevice deviceLockoutState bitmask: bit 3 (0x08) + bit 9 (0x200)
 * Maps to BKLockoutStateUnlocked (1) and BKExtendedLockoutStateNone (0). */
static const long long kBKDeviceLockoutUnlocked = 0x208LL;

/* Verified BKDevice biometryAvailability deviceInfo values */
static const long long kBKDeviceAvailReady       = 1LL;
static const long long kBKDeviceAvailUnavailable = 2LL;

/* ---- 100% DSC-Verified BiometricKitDelegateXpcProtocol (11 methods @ 0x1e6452240) ---- */
@protocol BiometricKitDelegateXpcProtocol <NSObject>
- (void)statusMessage:(unsigned int)message details:(NSDictionary *)details client:(unsigned long long)client;
- (BOOL)isDelegate;
- (void)statusMessage:(unsigned int)message client:(unsigned long long)client;
- (void)enrollUpdate:(NSData *)update client:(unsigned long long)client;
- (void)touchIDButtonPressed:(BOOL)pressed client:(unsigned long long)client;
- (void)homeButtonPressed:(unsigned long long)client;
- (void)enrollResult:(id)identity details:(NSDictionary *)details client:(unsigned long long)client;
- (void)taskResumeStatus:(int)status client:(unsigned long long)client;
- (void)enrollFeedback:(NSData *)feedback client:(unsigned long long)client;
- (void)matchResult:(id)identity details:(NSDictionary *)details client:(unsigned long long)client;
- (void)templateUpdate:(id)identity details:(NSDictionary *)details client:(unsigned long long)client;
@end

/* ---- 100% DSC-Verified BiometricKitXpcProtocol (72 methods @ 0x26f705868) ---- */
@protocol BiometricKitXpcProtocol <NSObject>
- (void)getFreeIdentityCountForUser:(unsigned int)user accessoryGroup:(id)group client:(unsigned long long)client replyBlock:(void (^)(int, long long))reply;
- (void)startNewMatchAttempt:(unsigned long long)client replyBlock:(void (^)(int))reply;
- (void)prewarmCamera:(unsigned long long)camera client:(unsigned long long)client replyBlock:(void (^)(int))reply;
- (void)setUserDSID:(unsigned long long)dsid options:(NSDictionary *)options client:(unsigned long long)client replyBlock:(void (^)(int))reply;
- (void)notifyAppIsInactive:(BOOL)inactive client:(unsigned long long)client;
- (void)getPeriocularMatchState:(unsigned int)user client:(unsigned long long)client replyBlock:(void (^)(int, long long))reply;
- (void)getLastMatchEvent:(unsigned long long)client replyBlock:(void (^)(int, NSDictionary *))reply;
- (void)forceBioLockoutForUser:(unsigned int)user options:(NSDictionary *)options client:(unsigned long long)client replyBlock:(void (^)(int))reply;
- (void)isXARTAvailable:(unsigned long long)client replyBlock:(void (^)(BOOL))reply;
- (void)registerDSID:(unsigned long long)dsid options:(NSDictionary *)options client:(unsigned long long)client replyBlock:(void (^)(int))reply;
- (void)notifyAppIsBackground:(BOOL)background client:(unsigned long long)client;
- (void)resetAppleConnectCounter:(unsigned long long)client replyBlock:(void (^)(int))reply;
- (void)enableBackgroundFdet:(BOOL)fdet client:(unsigned long long)client replyBlock:(void (^)(int))reply;
- (void)fileRadarWithLogs:(NSArray *)logs description:(NSString *)description client:(unsigned long long)client replyBlock:(void (^)(BOOL))reply;
- (void)cancel:(unsigned long long)client replyBlock:(void (^)(int))reply;
- (void)getNodeTopologyForIdentity:(id)identity client:(unsigned long long)client replyBlock:(void (^)(NSData *))reply;
- (void)queryIdentityMigrationFailureForUser:(unsigned int)user clear:(BOOL)clear client:(unsigned long long)client replyBlock:(void (^)(int, BOOL))reply;
- (void)isAriadneSignpostsEnabled:(unsigned long long)client replyBlock:(void (^)(BOOL))reply;
- (void)getFreeIdentityCount:(int)type user:(unsigned int)user client:(unsigned long long)client replyBlock:(void (^)(long long))reply;
- (void)enroll:(int)type user:(unsigned int)user options:(NSDictionary *)options async:(BOOL)async client:(unsigned long long)client replyBlock:(void (^)(int))reply;
- (void)getCountersignedStoreToken:(unsigned long long)client replyBlock:(void (^)(int, NSData *))reply;
- (void)identities:(NSDictionary *)group client:(unsigned long long)client replyBlock:(void (^)(NSArray *))reply;
- (void)getIdentitiesDatabaseUUIDForUser:(unsigned int)user client:(unsigned long long)client replyBlock:(void (^)(NSUUID *))reply;
- (void)setPreferencesValue:(NSObject *)value forKey:(NSString *)key client:(unsigned long long)client replyBlock:(void (^)(int))reply;
- (void)getDeviceState:(unsigned long long)client replyBlock:(void (^)(long long))reply;
- (void)pauseFaceDetectTimer:(BOOL)pause client:(unsigned long long)client replyBlock:(void (^)(int))reply;
- (void)updateIdentity:(id)identity options:(NSDictionary *)options async:(BOOL)async client:(unsigned long long)client replyBlock:(void (^)(int))reply;
- (void)detectPresenceWithOptions:(NSDictionary *)options async:(BOOL)async client:(unsigned long long)client replyBlock:(void (^)(int))reply;
- (void)suspendEnrollment:(BOOL)suspend client:(unsigned long long)client replyBlock:(void (^)(int))reply;
- (void)timestampEvent:(unsigned long long)event absoluteTime:(unsigned long long)time client:(unsigned long long)client replyBlock:(void (^)(int))reply;
- (void)connect:(NSDictionary *)info client:(unsigned long long)client replyBlock:(void (^)(int))reply;
- (void)removeIdentity:(id)identity options:(NSDictionary *)options async:(BOOL)async client:(unsigned long long)client replyBlock:(void (^)(int))reply;
- (void)listAccessories:(unsigned long long)client replyBlock:(void (^)(int, NSArray *))reply;
- (void)getSensorCalibrationStatus:(unsigned long long)client replyBlock:(void (^)(long long))reply;
- (void)pullMatchPolicyInfoData:(unsigned long long)client replyBlock:(void (^)(NSData *))reply;
- (void)getPreferencesValueForKey:(NSString *)key client:(unsigned long long)client replyBlock:(void (^)(int, NSObject *))reply;
- (void)isFingerOn:(unsigned long long)client replyBlock:(void (^)(BOOL))reply;
- (void)getBiometryAvailabilityForUser:(unsigned int)user client:(unsigned long long)client replyBlock:(void (^)(int, long long))reply;
- (void)getLogs:(BOOL)raw client:(unsigned long long)client replyBlock:(void (^)(NSArray *, NSDictionary *))reply;
- (void)removeAllIdentitiesForUser:(unsigned int)user options:(NSDictionary *)options async:(BOOL)async client:(unsigned long long)client replyBlock:(void (^)(int))reply;
- (void)setDebugImages:(BOOL)enable client:(unsigned long long)client replyBlock:(void (^)(int))reply;
- (void)disconnect:(unsigned long long)client replyBlock:(void (^)(int))reply;
- (void)setTemplate:(NSData *)tmpl forIdentity:(id)identity client:(unsigned long long)client replyBlock:(void (^)(int))reply;
- (void)getIdentityFromUUID:(NSUUID *)uuid client:(unsigned long long)client replyBlock:(void (^)(id))reply;
- (void)removeAllPreferencesWithClient:(unsigned long long)client replyBlock:(void (^)(int))reply;
- (void)registerStoreToken:(NSData *)token client:(unsigned long long)client replyBlock:(void (^)(int))reply;
- (void)pullAlignmentData:(unsigned long long)client replyBlock:(void (^)(NSData *))reply;
- (void)enrollContinue:(unsigned long long)client replyBlock:(void (^)(int))reply;
- (void)completeEnrollment:(unsigned long long)client replyBlock:(void (^)(int))reply;
- (void)getProvisioningState:(unsigned long long)client replyBlock:(void (^)(long long))reply;
- (void)getProtectedConfigurationForUser:(unsigned int)user client:(unsigned long long)client replyBlock:(void (^)(NSDictionary *))reply;
- (void)removePeriocularTemplatesWithOptions:(NSDictionary *)options async:(BOOL)async client:(unsigned long long)client replyBlock:(void (^)(int))reply;
- (void)logEventOrCode:(unsigned long long)code;
- (void)getExpressModeStateForUser:(unsigned int)user client:(unsigned long long)client replyBlock:(void (^)(int, long long))reply;
- (void)getBioLockoutStateForUser:(unsigned int)user client:(unsigned long long)client replyBlock:(void (^)(int, long long))reply;
- (void)match:(NSDictionary *)filter options:(NSDictionary *)options async:(BOOL)async client:(unsigned long long)client replyBlock:(void (^)(int))reply;
- (void)getIdentitiesDatabaseHashForUser:(unsigned int)user client:(unsigned long long)client replyBlock:(void (^)(NSData *))reply;
- (void)getSystemProtectedConfiguration:(unsigned long long)client replyBlock:(void (^)(NSDictionary *))reply;
- (void)isPeriocularEnrollmentSupported:(unsigned long long)client replyBlock:(void (^)(int, BOOL))reply;
- (void)pullCalibrationData:(unsigned long long)client replyBlock:(void (^)(NSData *))reply;
- (void)setSystemProtectedConfiguration:(NSDictionary *)cfg options:(NSDictionary *)options async:(BOOL)async client:(unsigned long long)client replyBlock:(void (^)(int))reply;
- (void)enableMatchAutoRetry:(BOOL)retry client:(unsigned long long)client replyBlock:(void (^)(int))reply;
- (void)pullCaptureBuffer:(unsigned long long)client replyBlock:(void (^)(NSData *))reply;
- (void)getDeviceHardwareState:(unsigned long long)client replyBlock:(void (^)(int, unsigned int))reply;
- (void)dropUnlockToken:(unsigned long long)client replyBlock:(void (^)(int))reply;
- (void)setProtectedConfiguration:(NSDictionary *)cfg user:(unsigned int)user options:(NSDictionary *)options async:(BOOL)async client:(unsigned long long)client replyBlock:(void (^)(int))reply;
- (void)getCalibrationDataInfo:(unsigned long long)client replyBlock:(void (^)(NSData *))reply;
- (void)getMaxIdentityCount:(int)type client:(unsigned long long)client replyBlock:(void (^)(long long))reply;
- (void)getSensorInfo:(unsigned long long)client replyBlock:(void (^)(NSData *))reply;
- (void)registerDelegate:(BOOL)reg client:(unsigned long long)client replyBlock:(void (^)(int))reply;
- (void)diagnostics:(int)diag options:(NSDictionary *)options client:(unsigned long long)client replyBlock:(void (^)(int, BOOL, NSDictionary *))reply;
- (void)pullDebugImageData:(BOOL)raw rotated:(BOOL)rotated client:(unsigned long long)client replyBlock:(void (^)(NSData *, unsigned int, unsigned int))reply;
@end

/* ---- Helpers ---- */
static inline int bkdm_posix_err_from_rc(int32_t rc) {
    if (rc == 0) return 0;
    return (rc < 0) ? (int)(-rc) : (int)rc;
}

static bool bkdm_disabled_by_rollback(void) {
    char buf[1024];
    size_t len = sizeof(buf) - 1;
    memset(buf, 0, sizeof(buf));
    if (sysctlbyname("kern.bootargs", buf, &len, NULL, 0) == 0) {
        buf[sizeof(buf) - 1] = '\0';
        const char *needle = "pdx-fp-ui=0";
        const size_t nlen = strlen(needle);
        const char *p = buf;
        while ((p = strstr(p, needle)) != NULL) {
            const bool leftOk  = (p == buf) || (p[-1] == ' ') || (p[-1] == '\t');
            const char rc      = p[nlen];
            const bool rightOk = (rc == '\0') || (rc == ' ') || (rc == '\t');
            if (leftOk && rightOk) return true;
            p += nlen;
        }
    }
    int fd = open("/var/tmp/pdx_fp_ui_state", O_RDONLY);
    if (fd >= 0) {
        char c = '1';
        ssize_t n = read(fd, &c, 1);
        close(fd);
        if (n > 0 && c == '0') return true;
    }
    return false;
}

/* ---- Deterministic UUID & DB-Hash helpers (bit-exact with PdxFpBridgeCore.h) ---- */
static NSUUID *bkdm_identity_uuid(const uint8_t dbUuid[16], uint32_t fid) {
    static const uint8_t kDomain[] = "PDX234-FP-ID-UUID-V1";
    CC_SHA256_CTX ctx;
    CC_SHA256_Init(&ctx);
    CC_SHA256_Update(&ctx, kDomain, (CC_LONG)(sizeof(kDomain) - 1U));
    CC_SHA256_Update(&ctx, dbUuid, 16);
    uint8_t le[4] = {
        (uint8_t)(fid & 0xFFU),
        (uint8_t)((fid >> 8) & 0xFFU),
        (uint8_t)((fid >> 16) & 0xFFU),
        (uint8_t)((fid >> 24) & 0xFFU),
    };
    CC_SHA256_Update(&ctx, le, 4);
    uint8_t digest[CC_SHA256_DIGEST_LENGTH];
    CC_SHA256_Final(digest, &ctx);
    digest[6] = (uint8_t)((digest[6] & 0x0FU) | 0x40U);
    digest[8] = (uint8_t)((digest[8] & 0x3FU) | 0x80U);
    return [[NSUUID alloc] initWithUUIDBytes:digest];
}

static NSData *bkdm_db_hash(const uint8_t dbUuid[16], const uint32_t fids[PDX_FP_MAX_TEMPLATES]) {
    uint32_t sorted[PDX_FP_MAX_TEMPLATES];
    memset(sorted, 0, sizeof(sorted));
    uint32_t n = 0;
    for (uint32_t i = 0; i < PDX_FP_MAX_TEMPLATES; i++) {
        if (fids[i] != 0U) sorted[n++] = fids[i];
    }
    for (uint32_t i = 1; i < n; i++) {
        uint32_t key = sorted[i];
        uint32_t j = i;
        while (j > 0 && sorted[j - 1] > key) {
            sorted[j] = sorted[j - 1];
            j--;
        }
        sorted[j] = key;
    }
    static const uint8_t kDomain[] = "PDX234-FP-DB-HASH-V1";
    CC_SHA256_CTX ctx;
    CC_SHA256_Init(&ctx);
    CC_SHA256_Update(&ctx, kDomain, (CC_LONG)(sizeof(kDomain) - 1U));
    CC_SHA256_Update(&ctx, dbUuid, 16);
    uint8_t cntLe[4] = {
        (uint8_t)(n & 0xFFU),
        (uint8_t)((n >> 8) & 0xFFU),
        (uint8_t)((n >> 16) & 0xFFU),
        (uint8_t)((n >> 24) & 0xFFU),
    };
    CC_SHA256_Update(&ctx, cntLe, 4);
    for (uint32_t i = 0; i < n; i++) {
        uint8_t fidLe[4] = {
            (uint8_t)(sorted[i] & 0xFFU),
            (uint8_t)((sorted[i] >> 8) & 0xFFU),
            (uint8_t)((sorted[i] >> 16) & 0xFFU),
            (uint8_t)((sorted[i] >> 24) & 0xFFU),
        };
        CC_SHA256_Update(&ctx, fidLe, 4);
    }
    uint8_t digest[CC_SHA256_DIGEST_LENGTH];
    CC_SHA256_Final(digest, &ctx);
    return [NSData dataWithBytes:digest length:CC_SHA256_DIGEST_LENGTH];
}

/* ---- Build real BiometricKitIdentity dynamically from BiometricKit.framework ---- */
static void bkdm_ensure_bk_framework_loaded(void) {
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        void *h = dlopen("/System/Library/PrivateFrameworks/BiometricKit.framework/BiometricKit", RTLD_LAZY);
        if (!h) {
            BKDM_LOG_ERROR("dlopen BiometricKit.framework failed");
        }
    });
}

static id bkdm_make_identity(uint32_t fid, uint32_t userId, const uint8_t dbUuid[16], NSString *alias) {
    bkdm_ensure_bk_framework_loaded();
    Class idCls = objc_getClass("BiometricKitIdentity");
    if (!idCls) return nil;
    id obj = ((id (*)(id, SEL))objc_msgSend)((id)idCls, sel_registerName("biometricKitIdentity"));
    if (!obj) {
        obj = [[idCls alloc] init];
    }
    if (!obj) return nil;
    NSUUID *uuid = bkdm_identity_uuid(dbUuid, fid);
    NSString *name = alias.length ? alias : [NSString stringWithFormat:@"Finger %u", fid];
    ((void (*)(id, SEL, unsigned int))objc_msgSend)(obj, sel_registerName("setUserID:"), userId ? userId : 501U);
    ((void (*)(id, SEL, int))objc_msgSend)(obj, sel_registerName("setType:"), 1); /* 1 = TouchID */
    ((void (*)(id, SEL, int))objc_msgSend)(obj, sel_registerName("setAttribute:"), 0);
    ((void (*)(id, SEL, int))objc_msgSend)(obj, sel_registerName("setEntity:"), (int)fid);
    ((void (*)(id, SEL, unsigned int))objc_msgSend)(obj, sel_registerName("setFlags:"), 0U);
    ((void (*)(id, SEL, id))objc_msgSend)(obj, sel_registerName("setUuid:"), uuid);
    ((void (*)(id, SEL, id))objc_msgSend)(obj, sel_registerName("setName:"), name);
    ((void (*)(id, SEL, id))objc_msgSend)(obj, sel_registerName("setCreationTime:"), [NSDate date]);
    return obj;
}

static uint32_t bkdm_identity_fid(id identity) {
    if (!identity) return 0;
    SEL sel = sel_registerName("entity");
    if ([identity respondsToSelector:sel]) {
        int e = ((int (*)(id, SEL))objc_msgSend)(identity, sel);
        return (e > 0) ? (uint32_t)e : 0U;
    }
    return 0;
}

/* ---- Per-client session record ---- */
@interface PdxBKClientRecord : NSObject
@property (nonatomic, weak) NSXPCConnection *connection;
@property (nonatomic, assign) unsigned long long clientId;
@property (nonatomic, assign) BOOL delegateRegistered;
@property (nonatomic, assign) BOOL matchingActive;
@property (nonatomic, assign) BOOL enrollingActive;
@property (nonatomic, assign) BOOL presenceActive;
@property (nonatomic, assign) unsigned int userId;
@property (nonatomic, assign) uint32_t ownedOpGen;
@end

@implementation PdxBKClientRecord
@end

static NSString *bkdm_conn_client_key(NSXPCConnection *conn, unsigned long long client) {
    return [NSString stringWithFormat:@"%p:%llu", (__bridge void *)conn, client];
}

static void bkdm_service_matched_cb(void *refCon, io_iterator_t iterator);

/* ---- Main Touch ID XPC Server ---- */
@interface PdxBKDM1Server : NSObject <NSXPCListenerDelegate, BiometricKitXpcProtocol> {
    os_unfair_lock                                       _lock;
    NSMutableDictionary<NSString *, PdxBKClientRecord *> *_clients;
    NSMutableDictionary<NSNumber *, NSString *>         *_aliases;
    NSMutableSet<NSNumber *>                            *_knownFids;
    NSMutableDictionary<NSString *, id>                 *_prefs;
    BOOL                                                 _bgFdetEnabled;
    BOOL                                                 _unlockEnabled;
    BOOL                                                 _identEnabled;
    io_connect_t                                         _fpConn;
    mach_port_t                                          _notifyPort;
    dispatch_queue_t                                     _kernelQueue;
    dispatch_queue_t                                     _opQueue;
    dispatch_source_t                                    _machSource;
    IONotificationPortRef                                _matchPortRef;
    io_iterator_t                                        _matchIter;
    BOOL                                                 _openRetryQueued;
    uint32_t                                             _openRetryAttempt; /* P1-27 (R6) */
    BOOL                                                 _bridgeStopped;
    uint32_t                                             _nextOpGen;
    uint32_t                                             _activeOpGen;
    uint32_t                                             _activeOpType;
    BOOL                                                 _activeOpIsBgFdet;
    BOOL                                                 _activeMatchContinuous;
    BOOL                                                 _activeMatchForUnlock;
    uint32_t                                             _activeMatchFilterFid;
    NSString                                            *_activeOwnerKey;
    NSString                                            *_rearmMatchOwnerKey;
    BOOL                                                 _rearmMatchForUnlock;
    uint32_t                                             _rearmMatchFilterFid;
    uint32_t                                             _lastMatchCompletedGen;
    NSString                                            *_lastMatchCompletedKey;
    uint32_t                                             _activeEnrollMaxPct;
    uint8_t                                              _fallbackDbUuid[16];
    uint8_t                                              _cachedDbUuid[16];
    BOOL                                                 _hasCachedDbUuid;
    NSDictionary                                        *_lastMatchEvent;
}
- (void)startKernelBridge;
- (void)stopKernelBridge;
@end

/* N-B (R6): marks _kernelQueue so stopKernelOpOnOpQueue never dispatch_syncs onto itself. */
static char kBKDMKernelQueueKey;

@implementation PdxBKDM1Server

- (instancetype)init {
    self = [super init];
    if (self) {
        _lock                   = OS_UNFAIR_LOCK_INIT;
        _clients                = [[NSMutableDictionary alloc] init];
        _aliases                = [[NSMutableDictionary alloc] init];
        _knownFids              = [[NSMutableSet alloc] init];
        _prefs                  = [[NSMutableDictionary alloc] init];
        _bgFdetEnabled          = NO;
        _unlockEnabled          = YES;
        _identEnabled           = YES;
        _fpConn                 = IO_OBJECT_NULL;
        _notifyPort             = MACH_PORT_NULL;
        _matchPortRef           = NULL;
        _matchIter              = IO_OBJECT_NULL;
        _openRetryQueued        = NO;
        _openRetryAttempt       = 0U;
        _bridgeStopped          = NO;
        _nextOpGen              = 1U;
        _activeOpGen            = 0U;
        _activeOpType           = kBKOpNone;
        _activeOpIsBgFdet       = NO;
        _activeMatchContinuous  = NO;
        _activeMatchForUnlock   = NO;
        _activeMatchFilterFid   = 0U;
        _activeOwnerKey         = nil;
        _rearmMatchOwnerKey     = nil;
        _rearmMatchForUnlock    = NO;
        _rearmMatchFilterFid    = 0U;
        _lastMatchCompletedGen  = 0U;
        _lastMatchCompletedKey  = nil;
        _activeEnrollMaxPct     = 0U;
        _kernelQueue            = dispatch_queue_create("com.apple.biometrickitd.pdxfp", DISPATCH_QUEUE_SERIAL);
        _opQueue                = dispatch_queue_create("com.apple.biometrickitd.pdxfp.op", DISPATCH_QUEUE_SERIAL);
        dispatch_queue_set_specific(_kernelQueue, &kBKDMKernelQueueKey, (void *)&kBKDMKernelQueueKey, NULL);
        [[NSUUID UUID] getUUIDBytes:_fallbackDbUuid];
        memcpy(_cachedDbUuid, _fallbackDbUuid, 16);
        _hasCachedDbUuid = NO;
        bkdm_ensure_bk_framework_loaded();
    }
    return self;
}

- (void)dealloc {
    [self stopKernelBridge];
}

/* ---- Operation generation allocator (must be called under _lock) ---- */
- (uint32_t)allocOpGenLocked {
    uint32_t g = _nextOpGen++;
    if (_nextOpGen == 0U) _nextOpGen = 1U;
    if (g == 0U) g = _nextOpGen++;
    return g;
}

- (void)clearActiveOpLocked {
    if (_activeOwnerKey) {
        PdxBKClientRecord *oldRec = _clients[_activeOwnerKey];
        if (oldRec && oldRec.ownedOpGen == _activeOpGen) {
            oldRec.matchingActive  = NO;
            oldRec.enrollingActive = NO;
            oldRec.presenceActive  = NO;
            oldRec.ownedOpGen      = 0U;
        }
    }
    _activeOpGen           = 0U;
    _activeOpType          = kBKOpNone;
    _activeOpIsBgFdet      = NO;
    _activeMatchContinuous = NO;
    _activeMatchForUnlock  = NO;
    _activeMatchFilterFid  = 0U;
    _activeOwnerKey        = nil;
    _activeEnrollMaxPct    = 0U;
}

- (void)clearRearmMatchLocked {
    if (_rearmMatchOwnerKey) {
        PdxBKClientRecord *r = _clients[_rearmMatchOwnerKey];
        if (r && r.ownedOpGen == 0U) {
            r.matchingActive = NO;
        }
    }
    _rearmMatchOwnerKey  = nil;
    _rearmMatchForUnlock = NO;
    _rearmMatchFilterFid = 0U;
}

/* ---- Kernel PdxFpUserClient helpers (auto-attach + bounded retry + race-free cancel cleanup) ---- */
/* kBKDMKernelQueueKey: declared at file scope above @implementation (N-B, R6). */

- (BOOL)openKernelServiceLocked:(io_service_t)svc {
    if (_fpConn != IO_OBJECT_NULL) return YES;
    if (svc == IO_OBJECT_NULL || _bridgeStopped) return NO;
    io_connect_t conn = IO_OBJECT_NULL;
    kern_return_t kr = IOServiceOpen(svc, mach_task_self(), 0, &conn);
    if (kr != KERN_SUCCESS || conn == IO_OBJECT_NULL) {
        BKDM_LOG_ERROR("IOServiceOpen PdxFpService failed kr=0x%x", (unsigned)kr);
        /* P1-27 (R6): bounded shared 1..30 s schedule (was fixed 5 s, unbounded). On-demand
         * ensureKernelOpenLocked from every op and a fresh service match still reopen afterwards. */
        const uint32_t retryMs = pdx_fp_retry_delay_ms(_openRetryAttempt);
        if (retryMs != 0U && !_openRetryQueued && _kernelQueue && !_bridgeStopped) {
            _openRetryQueued = YES;
            ++_openRetryAttempt;
            __weak PdxBKDM1Server *weakSelf = self;
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)retryMs * (int64_t)NSEC_PER_MSEC), _kernelQueue, ^{
                PdxBKDM1Server *s = weakSelf;
                if (!s) return;
                os_unfair_lock_lock(&s->_lock);
                s->_openRetryQueued = NO;
                if (!s->_bridgeStopped) {
                    (void)[s ensureKernelOpenLocked];
                }
                os_unfair_lock_unlock(&s->_lock);
            });
        }
        return NO;
    }

    mach_port_t port = MACH_PORT_NULL;
    dispatch_source_t src = nil;
    if (mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &port) == KERN_SUCCESS) {
        if (IOConnectSetNotificationPort(conn, 0, port, 0) == KERN_SUCCESS) {
            src = dispatch_source_create(DISPATCH_SOURCE_TYPE_MACH_RECV, (uintptr_t)port, 0, _kernelQueue);
            if (src) {
                __weak PdxBKDM1Server *weakSelf = self;
                dispatch_source_set_event_handler(src, ^{
                    [weakSelf drainKernelEvents];
                });
                dispatch_source_set_cancel_handler(src, ^{
                    mach_port_mod_refs(mach_task_self(), port, MACH_PORT_RIGHT_RECEIVE, -1);
                    IOServiceClose(conn);
                });
                dispatch_resume(src);
                _notifyPort = port;
                _machSource = src;
            } else {
                BKDM_LOG_ERROR("dispatch_source_create MACH_RECV failed");
                mach_port_mod_refs(mach_task_self(), port, MACH_PORT_RIGHT_RECEIVE, -1);
                IOServiceClose(conn);
                return NO;
            }
        } else {
            BKDM_LOG_ERROR("IOConnectSetNotificationPort failed");
            mach_port_mod_refs(mach_task_self(), port, MACH_PORT_RIGHT_RECEIVE, -1);
            IOServiceClose(conn);
            return NO;
        }
    } else {
        BKDM_LOG_ERROR("mach_port_allocate receive right failed");
        IOServiceClose(conn);
        return NO;
    }
    _fpConn = conn;
    _openRetryAttempt = 0U;
    BKDM_LOG_INFO("Connected to PdxFpService (ABI v%u)", (unsigned)PDX_FP_BRIDGE_ABI_VERSION);
    return YES;
}

- (BOOL)ensureKernelOpenLocked {
    if (_fpConn != IO_OBJECT_NULL) return YES;
    if (_bridgeStopped) return NO;
    CFMutableDictionaryRef match = IOServiceMatching(PDX_FP_SERVICE_NAME);
    if (!match) return NO;
    io_service_t svc = IOServiceGetMatchingService(kIOMainPortDefault, match);
    if (svc == IO_OBJECT_NULL) return NO;
    BOOL ok = [self openKernelServiceLocked:svc];
    IOObjectRelease(svc);
    return ok;
}

- (void)handleMatchedIterator:(io_iterator_t)iterator {
    io_service_t svc;
    while ((svc = IOIteratorNext(iterator)) != IO_OBJECT_NULL) {
        os_unfair_lock_lock(&_lock);
        if (_fpConn == IO_OBJECT_NULL && !_bridgeStopped) {
            _openRetryAttempt = 0U; /* fresh publish => fresh retry budget */
            (void)[self openKernelServiceLocked:svc];
        }
        os_unfair_lock_unlock(&_lock);
        IOObjectRelease(svc);
    }
}

static void bkdm_service_matched_cb(void *refCon, io_iterator_t iterator) {
    PdxBKDM1Server *server = (__bridge PdxBKDM1Server *)refCon;
    if (server) {
        [server handleMatchedIterator:iterator];
    }
}

/* P1-27: Bounded exponential-backoff retry if initial IOKit observer registration fails on cold boot! */
- (void)registerServiceObserverAttempt:(uint32_t)attempt {
    os_unfair_lock_lock(&_lock);
    if (_bridgeStopped || _matchPortRef != NULL) {
        os_unfair_lock_unlock(&_lock);
        return;
    }
    (void)[self ensureKernelOpenLocked];

    IONotificationPortRef portRef = IONotificationPortCreate(kIOMainPortDefault);
    io_iterator_t iter = IO_OBJECT_NULL;
    kern_return_t kr = KERN_FAILURE;
    if (portRef) {
        IONotificationPortSetDispatchQueue(portRef, _kernelQueue);
        CFMutableDictionaryRef match = IOServiceMatching(PDX_FP_SERVICE_NAME);
        if (match) {
            kr = IOServiceAddMatchingNotification(
                portRef, kIOMatchedNotification, match,
                bkdm_service_matched_cb, (__bridge void *)self, &iter);
        }
    }
    if (portRef && kr == KERN_SUCCESS && iter != IO_OBJECT_NULL) {
        _matchPortRef = portRef;
        _matchIter    = iter;
        os_unfair_lock_unlock(&_lock);
        [self handleMatchedIterator:iter];
        return;
    }
    os_unfair_lock_unlock(&_lock);

    if (iter != IO_OBJECT_NULL) IOObjectRelease(iter);
    if (portRef != NULL) IONotificationPortDestroy(portRef);

    BKDM_LOG_ERROR("IOServiceAddMatchingNotification failed attempt=%u kr=0x%x",
                 (unsigned)attempt, (unsigned)kr);
    const uint32_t delayMs = pdx_fp_retry_delay_ms(attempt); /* P1-27 (R6): shared, unit-tested schedule */
    if (delayMs != 0U) {
        __weak PdxBKDM1Server *weakSelf = self;
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)delayMs * (int64_t)NSEC_PER_MSEC),
                       _kernelQueue, ^{
            [weakSelf registerServiceObserverAttempt:(attempt + 1U)];
        });
    }
}

- (void)startKernelBridge {
    dispatch_async(_kernelQueue, ^{
        [self registerServiceObserverAttempt:0U];
    });
}

- (void)stopKernelBridge {
    os_unfair_lock_lock(&_lock);
    _bridgeStopped = YES;
    IONotificationPortRef matchPort = _matchPortRef;
    io_iterator_t matchIter = _matchIter;
    _matchPortRef = NULL;
    _matchIter    = IO_OBJECT_NULL;

    dispatch_source_t src = _machSource;
    io_connect_t conn     = _fpConn;
    _machSource = nil;
    _notifyPort = MACH_PORT_NULL;
    _fpConn     = IO_OBJECT_NULL;
    [self clearActiveOpLocked];
    [self clearRearmMatchLocked];
    _lastMatchCompletedGen = 0U;
    _lastMatchCompletedKey = nil;
    os_unfair_lock_unlock(&_lock);

    if (matchIter != IO_OBJECT_NULL) {
        IOObjectRelease(matchIter);
    }
    if (matchPort != NULL) {
        IONotificationPortDestroy(matchPort);
    }
    if (src) {
        dispatch_source_cancel(src);
    } else if (conn != IO_OBJECT_NULL) {
        IOServiceClose(conn);
    }
}

- (BOOL)queryKernelState:(FpStateOut *)outState {
    memset(outState, 0, sizeof(*outState));
    os_unfair_lock_lock(&_lock);
    BOOL ok = [self ensureKernelOpenLocked];
    io_connect_t conn = _fpConn;
    os_unfair_lock_unlock(&_lock);
    if (!ok || conn == IO_OBJECT_NULL) return NO;
    size_t sz = sizeof(*outState);
    kern_return_t kr = IOConnectCallStructMethod(conn, kFpSelGetState, NULL, 0, outState, &sz);
    if (kr != KERN_SUCCESS || sz != sizeof(*outState) || outState->magic != PDX_FP_BRIDGE_MAGIC) {
        return NO;
    }
    /* P2-29: Strict ABI version enforcement (reject stale v1 mismatch). */
    if (outState->ver != PDX_FP_BRIDGE_ABI_VERSION) {
        BKDM_LOG_ERROR("ABI version mismatch kernel=%u expected=%u",
                     (unsigned)outState->ver, (unsigned)PDX_FP_BRIDGE_ABI_VERSION);
        return NO;
    }
    return YES;
}

/* P1-18: Strictly propagate backend list error vs genuine 0 templates! */
- (BOOL)queryKernelList:(FpListOut *)outList error:(int *)outErr {
    memset(outList, 0, sizeof(*outList));
    if (outErr) *outErr = 0;
    os_unfair_lock_lock(&_lock);
    BOOL ok = [self ensureKernelOpenLocked];
    io_connect_t conn = _fpConn;
    memcpy(outList->dbUuid, _hasCachedDbUuid ? _cachedDbUuid : _fallbackDbUuid, 16);
    os_unfair_lock_unlock(&_lock);
    if (!ok || conn == IO_OBJECT_NULL) {
        if (outErr) *outErr = ENODEV;
        return NO;
    }
    size_t sz = sizeof(*outList);
    kern_return_t kr = IOConnectCallStructMethod(conn, kFpSelListTemplates, NULL, 0, outList, &sz);
    if (kr != KERN_SUCCESS || sz != sizeof(*outList)) {
        BKDM_LOG_ERROR("kFpSelListTemplates transport error kr=0x%x sz=%zu", (unsigned)kr, sz);
        if (outErr) *outErr = EIO;
        return NO;
    }
    if (outList->rc != 0) {
        int perr = bkdm_posix_err_from_rc(outList->rc);
        BKDM_LOG_ERROR("kFpSelListTemplates backend error rc=%d", (int)outList->rc);
        if (outErr) *outErr = perr ? perr : EIO;
        return NO;
    }
    uint8_t orAcc = 0;
    for (int i = 0; i < 16; i++) orAcc |= outList->dbUuid[i];
    if (orAcc == 0) {
        os_unfair_lock_lock(&_lock);
        memcpy(outList->dbUuid, _fallbackDbUuid, 16);
        os_unfair_lock_unlock(&_lock);
    } else {
        os_unfair_lock_lock(&_lock);
        memcpy(_cachedDbUuid, outList->dbUuid, 16);
        _hasCachedDbUuid = YES;
        os_unfair_lock_unlock(&_lock);
    }
    return YES;
}

/* P1-13 / P1-14: Reconcile in-memory alias & known-fid cache against live 0x01022005 regTable. */
- (BOOL)reconcileAliasesWithList:(const FpListOut *)lst freshEnrolledFid:(uint32_t)freshFid {
    NSMutableSet<NSNumber *> *liveSet = [NSMutableSet set];
    for (uint32_t i = 0; i < PDX_FP_MAX_TEMPLATES; i++) {
        if (lst->fids[i] != 0U) {
            [liveSet addObject:@(lst->fids[i])];
        }
    }
    BOOL changed = NO;
    os_unfair_lock_lock(&_lock);
    if (![liveSet isEqualToSet:_knownFids]) {
        changed = YES;
    }
    /* Remove any alias whose fid no longer exists in VFS/TA regTable */
    NSMutableArray<NSNumber *> *deadAliases = [NSMutableArray array];
    for (NSNumber *fidNum in _aliases) {
        if (![liveSet containsObject:fidNum]) {
            [deadAliases addObject:fidNum];
        }
    }
    if (deadAliases.count > 0) {
        [_aliases removeObjectsForKeys:deadAliases];
    }
    /* If a newly enrolled fid reused a slot or recycled fid ID not previously live, clear stale alias */
    if (freshFid != 0U && ![_knownFids containsObject:@(freshFid)]) {
        [_aliases removeObjectForKey:@(freshFid)];
    }
    [_knownFids setSet:liveSet];
    os_unfair_lock_unlock(&_lock);
    return changed;
}

/* ---- Serial _opQueue hardware stop & handoff helpers (P0-31 / P1-17 / P1-25) ---- */

- (int)stopKernelOpOnOpQueue:(uint32_t)expectedOpGen
             notifyOwnerKey:(NSString *)notifyOwnerKey {
    /* N-B (R6): first deliver every kernel event already queued for this op (e.g. a Match that the
     * SpringBoard observer may already have acted on). If the op completed meanwhile, it is reported
     * as completed and we must NOT also tell its owner OpCanceled. The kernel stop below is still
     * issued (stale-gen safe) to end any post-match lift cycle before the next op starts. */
    if (expectedOpGen != 0U && _kernelQueue != nil &&
        dispatch_get_specific(&kBKDMKernelQueueKey) == NULL) {
        dispatch_sync(_kernelQueue, ^{
            [self drainKernelEvents];
        });
        os_unfair_lock_lock(&_lock);
        const BOOL stillActive = (_activeOpGen == expectedOpGen);
        BOOL transitionedToRearm = NO;
        if (!stillActive && notifyOwnerKey != nil &&
            _rearmMatchOwnerKey && [_rearmMatchOwnerKey isEqualToString:notifyOwnerKey]) {
            transitionedToRearm = YES;
            [self clearRearmMatchLocked];
            if (_lastMatchCompletedGen == expectedOpGen) {
                _lastMatchCompletedGen = 0U;
                _lastMatchCompletedKey = nil;
            }
        }
        os_unfair_lock_unlock(&_lock);
        if (!stillActive && !transitionedToRearm) {
            notifyOwnerKey = nil;
        }
    }
    os_unfair_lock_lock(&_lock);
    io_connect_t conn = _fpConn;
    NSXPCConnection *notifyXpc = nil;
    unsigned long long notifyCid = 0ULL;
    if (notifyOwnerKey) {
        PdxBKClientRecord *r = _clients[notifyOwnerKey];
        if (r && r.delegateRegistered && r.connection) {
            notifyXpc = r.connection;
            notifyCid = r.clientId;
        }
    }
    os_unfair_lock_unlock(&_lock);

    if (conn == IO_OBJECT_NULL) {
        os_unfair_lock_lock(&_lock);
        if (expectedOpGen == 0U || _activeOpGen == expectedOpGen) {
            [self clearActiveOpLocked];
        }
        os_unfair_lock_unlock(&_lock);
        return ENODEV;
    }

    FpStopReq req = { PDX_FP_BRIDGE_ABI_VERSION, expectedOpGen };
    FpRcRsp rsp = { -1, kFpListenFailed, 0U };
    size_t sz = sizeof(rsp);
    kern_return_t kr = IOConnectCallStructMethod(conn, kFpSelStop, &req, sizeof(req), &rsp, &sz);
    int err = 0;
    if (kr != KERN_SUCCESS || sz != sizeof(rsp)) {
        BKDM_LOG_ERROR("kFpSelStop transport failed kr=0x%x gen=%u", (unsigned)kr, (unsigned)expectedOpGen);
        err = EIO;
    } else if (rsp.rc != 0) {
        err = bkdm_posix_err_from_rc(rsp.rc);
        BKDM_LOG_ERROR("kFpSelStop backend failed rc=%d gen=%u", (int)rsp.rc, (unsigned)expectedOpGen);
    }

    /* P1-17: If conditional stop failed, verify kernel state and attempt one unconditional recovery stop. */
    if (err != 0) {
        FpStateOut st;
        if ([self queryKernelState:&st] && st.activeOpGen == 0U && st.hwListenState == kFpListenIdle) {
            /* Hardware is already idle -> reconcile local state cleanly. */
            err = 0;
        } else if (expectedOpGen != 0U) {
            FpStopReq forceReq = { PDX_FP_BRIDGE_ABI_VERSION, 0U };
            FpRcRsp forceRsp = { -1, kFpListenFailed, 0U };
            size_t fsz = sizeof(forceRsp);
            kern_return_t fkr = IOConnectCallStructMethod(conn, kFpSelStop, &forceReq, sizeof(forceReq), &forceRsp, &fsz);
            if (fkr == KERN_SUCCESS && fsz == sizeof(forceRsp) && forceRsp.rc == 0) {
                BKDM_LOG_INFO("kFpSelStop force recovery succeeded");
                err = 0;
            }
        }
    }

    if (err == 0) {
        os_unfair_lock_lock(&_lock);
        if (expectedOpGen == 0U || _activeOpGen == expectedOpGen) {
            [self clearActiveOpLocked];
        }
        os_unfair_lock_unlock(&_lock);
        if (notifyXpc) {
            id<BiometricKitDelegateXpcProtocol> proxy = [notifyXpc remoteObjectProxy];
            if (proxy) {
                [proxy statusMessage:kBKStatusOpCanceled details:@{} client:notifyCid];
            }
        }
    }
    return err;
}

/* Preempt any continuous-match client awaiting post-match finger lift (c4).
 * Must run on _opQueue. Notifies displaced owner with OpCanceled if notifyOldOwner == YES. */
- (void)preemptPendingRearmOnOpQueueExcluding:(NSString *)excludeKey
                               notifyOldOwner:(BOOL)notifyOldOwner {
    NSString *oldRearmKey = nil;
    uint32_t liftGen = 0U;
    NSXPCConnection *notifyXpc = nil;
    unsigned long long notifyCid = 0ULL;

    os_unfair_lock_lock(&_lock);
    if (_rearmMatchOwnerKey != nil) {
        oldRearmKey = [_rearmMatchOwnerKey copy];
        const BOOL shouldNotify = notifyOldOwner && (!excludeKey || ![oldRearmKey isEqualToString:excludeKey]);
        if (shouldNotify) {
            PdxBKClientRecord *r = _clients[oldRearmKey];
            if (r && r.delegateRegistered && r.connection) {
                notifyXpc = r.connection;
                notifyCid = r.clientId;
            }
        }
        [self clearRearmMatchLocked];
        if (_lastMatchCompletedGen != 0U && _lastMatchCompletedKey &&
            [_lastMatchCompletedKey isEqualToString:oldRearmKey]) {
            liftGen = _lastMatchCompletedGen;
            _lastMatchCompletedGen = 0U;
            _lastMatchCompletedKey = nil;
        }
    }
    os_unfair_lock_unlock(&_lock);

    if (liftGen != 0U) {
        (void)[self stopKernelOpOnOpQueue:liftGen notifyOwnerKey:nil];
    }
    if (notifyXpc) {
        id<BiometricKitDelegateXpcProtocol> proxy = [notifyXpc remoteObjectProxy];
        if (proxy) {
            [proxy statusMessage:kBKStatusOpCanceled details:@{} client:notifyCid];
        }
    }
}

/* Re-arm continuous match (e.g. BKExtendEnrollTouchIDOperation Phase 2) after post-match finger lift;
 * falls back to background finger detection if no continuous match is pending (c4). */
- (void)maybeRearmContinuousMatchOnOpQueue {
    NSString *ownerKey = nil;
    BOOL forUnlock = NO;
    uint32_t filterFid = 0U;
    uint32_t newGen = 0U;
    io_connect_t conn = IO_OBJECT_NULL;
    NSXPCConnection *failXpc = nil;
    unsigned long long failCid = 0ULL;

    os_unfair_lock_lock(&_lock);
    if (_bridgeStopped || _activeOpGen != 0U || _lastMatchCompletedGen != 0U) {
        os_unfair_lock_unlock(&_lock);
        return;
    }
    if (!_rearmMatchOwnerKey) {
        os_unfair_lock_unlock(&_lock);
        (void)[self maybeArmBackgroundFdetOnOpQueue];
        return;
    }
    ownerKey  = [_rearmMatchOwnerKey copy];
    forUnlock = _rearmMatchForUnlock;
    filterFid = _rearmMatchFilterFid;
    [self clearRearmMatchLocked];

    PdxBKClientRecord *rec = _clients[ownerKey];
    if (!rec || !rec.connection) {
        os_unfair_lock_unlock(&_lock);
        (void)[self maybeArmBackgroundFdetOnOpQueue];
        return;
    }
    BOOL ok = [self ensureKernelOpenLocked];
    conn = _fpConn;
    if (!ok || conn == IO_OBJECT_NULL) {
        if (rec.delegateRegistered && rec.connection) {
            failXpc = rec.connection;
            failCid = rec.clientId;
        }
        os_unfair_lock_unlock(&_lock);
        if (failXpc) {
            id<BiometricKitDelegateXpcProtocol> proxy = [failXpc remoteObjectProxy];
            if (proxy) [proxy statusMessage:kBKStatusOpFailed details:@{} client:failCid];
        }
        return;
    }
    newGen = [self allocOpGenLocked];
    _activeOpGen           = newGen;
    _activeOpType          = kBKOpMatch;
    _activeOpIsBgFdet      = NO;
    _activeMatchContinuous = YES;
    _activeMatchForUnlock  = forUnlock;
    _activeMatchFilterFid  = filterFid;
    _activeOwnerKey        = ownerKey;
    rec.matchingActive     = YES;
    rec.enrollingActive    = NO;
    rec.presenceActive     = NO;
    rec.ownedOpGen         = newGen;
    os_unfair_lock_unlock(&_lock);

    FpMatchStartReq req = {
        PDX_FP_BRIDGE_ABI_VERSION,
        PDX_FP_MATCH_FLAG_AUTO_REARM,
        forUnlock ? (uint32_t)kFpMatchModeLockscreen : (uint32_t)kFpMatchModeApp,
        newGen
    };
    FpRcRsp rsp = { -1, kFpListenFailed, 0U };
    size_t outSz = sizeof(rsp);
    kern_return_t kr = IOConnectCallStructMethod(conn, kFpSelStartMatch, &req, sizeof(req), &rsp, &outSz);
    int err = 0;
    if (kr != KERN_SUCCESS || outSz != sizeof(rsp)) {
        err = EIO;
    } else if (rsp.rc != 0 || rsp.listenState == kFpListenFailed) {
        err = rsp.rc ? bkdm_posix_err_from_rc(rsp.rc) : EIO;
    }

    os_unfair_lock_lock(&_lock);
    PdxBKClientRecord *r2 = _clients[ownerKey];
    if (err == 0 && r2 && r2.connection != nil) {
        /* Re-armed successfully (N-E pre-published). */
    } else {
        if (err == 0) err = ECANCELED;
        if (_activeOpGen == newGen) [self clearActiveOpLocked];
        if (r2) {
            r2.matchingActive = NO;
            r2.ownedOpGen     = 0U;
            if (err != ECANCELED && r2.delegateRegistered && r2.connection) {
                failXpc = r2.connection;
                failCid = r2.clientId;
            }
        }
    }
    os_unfair_lock_unlock(&_lock);

    if (err == ECANCELED) {
        (void)[self stopKernelOpOnOpQueue:newGen notifyOwnerKey:nil];
    } else if (err != 0) {
        if (failXpc) {
            id<BiometricKitDelegateXpcProtocol> proxy = [failXpc remoteObjectProxy];
            if (proxy) [proxy statusMessage:kBKStatusOpFailed details:@{} client:failCid];
        }
        (void)[self maybeArmBackgroundFdetOnOpQueue];
    }
}

/* Arm background finger detection WOT if enabled and no foreground op owns the sensor (P1-26). */
- (int)maybeArmBackgroundFdetOnOpQueue {
    os_unfair_lock_lock(&_lock);
    if (!_bgFdetEnabled || _activeOpGen != 0U || _rearmMatchOwnerKey != nil) {
        os_unfair_lock_unlock(&_lock);
        return 0;
    }
    if (_lastMatchCompletedGen != 0U) {
        /* N-A (R6): the kernel still owns the post-match WaitLiftThenEndVer cycle for that gen.
         * Starting a presence session now would preempt it (verifyStart ends the verify session
         * with the finger still resting) and drop its FingerOff. Arm after that FingerOff, or
         * after the bounded lift-timeout fallback scheduled on Match. */
        os_unfair_lock_unlock(&_lock);
        return 0;
    }
    BOOL ok = [self ensureKernelOpenLocked];
    io_connect_t conn = _fpConn;
    if (!ok || conn == IO_OBJECT_NULL) {
        os_unfair_lock_unlock(&_lock);
        return ENODEV;
    }
    uint32_t newGen = [self allocOpGenLocked];
    /* N-E (R6): publish before the kernel call so an immediate FingerOn is routed. */
    _activeOpGen      = newGen;
    _activeOpType     = kBKOpPresence;
    _activeOpIsBgFdet = YES;
    _activeOwnerKey   = nil;
    os_unfair_lock_unlock(&_lock);

    FpMatchStartReq req = {
        PDX_FP_BRIDGE_ABI_VERSION,
        PDX_FP_MATCH_FLAG_PRESENCE_ONLY | PDX_FP_MATCH_FLAG_AUTO_REARM,
        kFpMatchModeApp,
        newGen
    };
    FpRcRsp rsp = { -1, kFpListenFailed, 0U };
    size_t outSz = sizeof(rsp);
    kern_return_t kr = IOConnectCallStructMethod(conn, kFpSelStartMatch, &req, sizeof(req), &rsp, &outSz);
    int bgErr = 0;
    if (kr != KERN_SUCCESS || outSz != sizeof(rsp)) {
        bgErr = EIO;
    } else if (rsp.rc != 0 || rsp.listenState == kFpListenFailed) {
        bgErr = rsp.rc ? bkdm_posix_err_from_rc(rsp.rc) : EIO;
    }
    if (bgErr != 0) {
        os_unfair_lock_lock(&_lock);
        if (_activeOpGen == newGen) [self clearActiveOpLocked];
        os_unfair_lock_unlock(&_lock);
    }
    return bgErr;
}

/* P2-28: Ring overflow state resynchronization (GetState + ListTemplates + reconcile activeOpGen/aliases). */
- (void)handleRingOverflowResync {
    dispatch_async(_opQueue, ^{
        BKDM_LOG_ERROR("Event ring overflow detected: executing GetState + ListTemplates resync");
        FpStateOut st;
        if ([self queryKernelState:&st]) {
            NSXPCConnection *canceledXpc = nil;
            unsigned long long canceledCid = 0ULL;
            os_unfair_lock_lock(&self->_lock);
            if (self->_activeOpGen != 0U && st.activeOpGen != self->_activeOpGen) {
                if (self->_activeOwnerKey) {
                    PdxBKClientRecord *r = self->_clients[self->_activeOwnerKey];
                    if (r && r.delegateRegistered && r.connection) {
                        canceledXpc = r.connection;
                        canceledCid = r.clientId;
                    }
                }
                [self clearActiveOpLocked];
            } else if (self->_rearmMatchOwnerKey != nil && st.activeOpGen == 0U) {
                PdxBKClientRecord *r = self->_clients[self->_rearmMatchOwnerKey];
                if (r && r.delegateRegistered && r.connection) {
                    canceledXpc = r.connection;
                    canceledCid = r.clientId;
                }
                [self clearRearmMatchLocked];
                self->_lastMatchCompletedGen = 0U;
                self->_lastMatchCompletedKey = nil;
            }
            os_unfair_lock_unlock(&self->_lock);
            if (canceledXpc) {
                id<BiometricKitDelegateXpcProtocol> proxy = [canceledXpc remoteObjectProxy];
                if (proxy) {
                    [proxy statusMessage:kBKStatusOpFailed details:@{} client:canceledCid];
                }
            }
        }
        FpListOut lst;
        int lerr = 0;
        if ([self queryKernelList:&lst error:&lerr]) {
            if ([self reconcileAliasesWithList:&lst freshEnrolledFid:0U]) {
                (void)notify_post("com.apple.BiometricKit.enrollmentChanged");
            }
        }
    });
}

/* P1-24: Drain until empty (or yield at 128 items and re-queue if MORE_PENDING is still set!). */
- (void)drainKernelEvents {
    os_unfair_lock_lock(&_lock);
    io_connect_t conn = _fpConn;
    mach_port_t port  = _notifyPort;
    os_unfair_lock_unlock(&_lock);
    if (conn == IO_OBJECT_NULL) return;

    if (port != MACH_PORT_NULL) {
        struct {
            mach_msg_header_t  hdr;
            uint8_t            body[128];
            mach_msg_trailer_t trailer;
        } msg;
        while (mach_msg(&msg.hdr, MACH_RCV_MSG | MACH_RCV_TIMEOUT, 0,
                        (mach_msg_size_t)sizeof(msg), port, 0, MACH_PORT_NULL) == KERN_SUCCESS) {
        }
    }

    BOOL sawOverflow = NO;
    BOOL morePending = NO;
    for (int i = 0; i < 128; i++) {
        FpEvent evt;
        memset(&evt, 0, sizeof(evt));
        size_t sz = sizeof(evt);
        kern_return_t kr = IOConnectCallStructMethod(conn, kFpSelPollEvent, NULL, 0, &evt, &sz);
        if (kr != KERN_SUCCESS || sz != sizeof(evt) || evt.type == kFpEvtNone) {
            morePending = NO;
            break;
        }
        if ((evt.evtFlags & PDX_FP_EVT_FLAG_RING_DROPPED) != 0U) {
            sawOverflow = YES;
        }
        morePending = ((evt.evtFlags & PDX_FP_EVT_FLAG_MORE_PENDING) != 0U);
        [self fanoutKernelEvent:&evt];
    }

    if (sawOverflow) {
        [self handleRingOverflowResync];
    }
    if (morePending) {
        __weak PdxBKDM1Server *weakSelf = self;
        dispatch_async(_kernelQueue, ^{
            [weakSelf drainKernelEvents];
        });
    }
}

/* P1-33 / P1-13 / P1-14 / P1-32: Strictly route by evt->opGen snapshot; never misdeliver across ops! */
- (void)fanoutKernelEvent:(const FpEvent *)evt {
    uint8_t dbUuid[16];
    BOOL listRefreshed = NO;
    FpListOut lst;
    memset(&lst, 0, sizeof(lst));
    int listErr = 0;

    if (evt->type == kFpEvtMatch || evt->type == kFpEvtEnrollComplete || evt->type == kFpEvtError) {
        if ([self queryKernelList:&lst error:&listErr]) {
            listRefreshed = YES;
            memcpy(dbUuid, lst.dbUuid, 16);
        } else {
            os_unfair_lock_lock(&_lock);
            memcpy(dbUuid, _hasCachedDbUuid ? _cachedDbUuid : _fallbackDbUuid, 16);
            os_unfair_lock_unlock(&_lock);
        }
    } else {
        os_unfair_lock_lock(&_lock);
        memcpy(dbUuid, _hasCachedDbUuid ? _cachedDbUuid : _fallbackDbUuid, 16);
        os_unfair_lock_unlock(&_lock);
    }

    if (evt->type == kFpEvtEnrollComplete) {
        if (listRefreshed) {
            (void)[self reconcileAliasesWithList:&lst freshEnrolledFid:evt->fid];
        }
        (void)notify_post("com.apple.BiometricKit.enrollmentChanged");
    } else if (evt->type == kFpEvtError && listRefreshed) {
        /* P1-14: Reconcile alias/known-fid cache against actual VFS on commit/enroll error! */
        if ([self reconcileAliasesWithList:&lst freshEnrolledFid:0U]) {
            (void)notify_post("com.apple.BiometricKit.enrollmentChanged");
        }
    }

    NSMutableArray<NSDictionary *> *targets = [NSMutableArray array];
    NSString *alias = nil;
    uint32_t clampedPct = 0U;
    BOOL opCompletedNow = NO;
    BOOL presenceCompletedNow = NO;
    BOOL matchCompletedNow = NO;      /* N-A (R6) */
    BOOL matchContinuousNow = NO;     /* c4: BKExtendEnrollTouchIDOperation / stopOnSuccess==NO */
    BOOL matchFilterMismatch = NO;    /* c4: BKFilterIdentity mismatch -> report NoMatch */
    BOOL postMatchLiftNow = NO;       /* N-A (R6) */

    os_unfair_lock_lock(&_lock);
    if (evt->fid != 0U) {
        alias = [_aliases[@(evt->fid)] copy];
    }

    const io_connect_t diag6 = _fpConn;
    const uint32_t evGen = evt->opGen;
    const BOOL matchesActive = (evGen != 0U && _activeOpGen != 0U && evGen == _activeOpGen);
    const BOOL matchesPostMatchLift =
        (evt->type == kFpEvtFingerOff && evGen != 0U &&
         _lastMatchCompletedGen != 0U && evGen == _lastMatchCompletedGen);

    if (!matchesActive && !matchesPostMatchLift) {
        /* P1-33: Stale event from superseded/cancelled operation -> strictly drop! */
        os_unfair_lock_unlock(&_lock);
        if (diag6 && evt->type==kFpEvtMatch) {
            FpUiTrace6 d={1,(uint32_t)evt->seq,evt->type,0};
            (void)IOConnectCallStructMethod(diag6,kFpSelUiTrace,&d,sizeof(d),NULL,NULL);
        }
        return;
    }

    if (evt->type == kFpEvtMatch && evt->wcDelta == 0U && matchesActive) {
        _lastMatchEvent = nil;
    } else if (evt->type == kFpEvtNoMatch && matchesActive) {
        _lastMatchEvent = @{
            @"BKMatchEventTimeStamp" : @(mach_absolute_time()),
            @"BKMatchEventResult"    : @(NO),
        };
    }

    if (evt->type == kFpEvtEnrollProgress && matchesActive) {
        /* P1-32 defense-in-depth monotonic clamp */
        uint32_t p = (evt->pct <= 100U) ? evt->pct : 100U;
        if (p > _activeEnrollMaxPct) {
            _activeEnrollMaxPct = p;
        }
        clampedPct = _activeEnrollMaxPct;
    }

    NSString *ownerKey = matchesActive ? _activeOwnerKey : _lastMatchCompletedKey;
    const BOOL isBgFdet = matchesActive ? _activeOpIsBgFdet : NO;
    const uint32_t opType = matchesActive ? _activeOpType : kBKOpMatch;

    if (isBgFdet) {
        /* Background finger detection fans FingerOn/FingerOff to all registered delegates */
        if (evt->type == kFpEvtWotTouch || evt->type == kFpEvtFingerOff) {
            NSMutableArray<NSString *> *staleKeys = [NSMutableArray array];
            for (NSString *k in _clients) {
                PdxBKClientRecord *rec = _clients[k];
                NSXPCConnection *xpc = rec.connection;
                if (!xpc) { [staleKeys addObject:k]; continue; }
                if (!rec.delegateRegistered) continue;
                [targets addObject:@{
                    @"xpc"      : xpc,
                    @"clientId" : @(rec.clientId),
                    @"userId"   : @(rec.userId),
                }];
            }
            if (staleKeys.count > 0) [_clients removeObjectsForKeys:staleKeys];
        } else if (evt->type == kFpEvtError) {
            [self clearActiveOpLocked];
        }
    } else if (ownerKey != nil) {
        PdxBKClientRecord *rec = _clients[ownerKey];
        NSXPCConnection *xpc = rec ? rec.connection : nil;
        if (rec && xpc && rec.delegateRegistered) {
            [targets addObject:@{
                @"xpc"      : xpc,
                @"clientId" : @(rec.clientId),
                @"userId"   : @(rec.userId),
            }];
        }
        if (matchesActive) {
            if (evt->type == kFpEvtMatch) {
                const BOOL isCont = _activeMatchContinuous;
                const BOOL forUnl = _activeMatchForUnlock;
                const uint32_t filterFid = _activeMatchFilterFid;
                matchFilterMismatch = (filterFid != 0U && evt->fid != filterFid);
                matchContinuousNow  = isCont && (evt->wcDelta == 0U);
                _lastMatchCompletedGen = evGen;
                _lastMatchCompletedKey = [ownerKey copy];
                [self clearActiveOpLocked];
                if (matchContinuousNow) {
                    _rearmMatchOwnerKey  = [ownerKey copy];
                    _rearmMatchForUnlock = forUnl;
                    _rearmMatchFilterFid = filterFid;
                    if (rec) rec.matchingActive = YES;
                } else {
                    opCompletedNow = YES;
                }
                matchCompletedNow = YES;
            } else if (evt->type == kFpEvtEnrollComplete || evt->type == kFpEvtError) {
                [self clearActiveOpLocked];
                opCompletedNow = YES;
            } else if (evt->type == kFpEvtFingerOff && opType == kBKOpPresence) {
                [self clearActiveOpLocked];
                presenceCompletedNow = YES;
                opCompletedNow = YES;
            }
        } else if (matchesPostMatchLift) {
            _lastMatchCompletedGen = 0U;
            _lastMatchCompletedKey = nil;
            postMatchLiftNow = YES;
        }
    } else if (matchesPostMatchLift) {
        /* Owner went away before the lift: still close the post-match window (N-A). */
        _lastMatchCompletedGen = 0U;
        _lastMatchCompletedKey = nil;
        postMatchLiftNow = YES;
    }
    os_unfair_lock_unlock(&_lock);

    if (diag6 && (evt->type==kFpEvtMatch || evt->type==kFpEvtNoMatch)) {
        FpUiTrace6 d={2,(uint32_t)evt->seq,evt->type,(targets.count?1U:0U)|(matchFilterMismatch?2U:0U)};
        (void)IOConnectCallStructMethod(diag6,kFpSelUiTrace,&d,sizeof(d),NULL,NULL);
    }
    for (NSDictionary *t in targets) {
        NSXPCConnection *xpc = t[@"xpc"];
        unsigned long long cid = [t[@"clientId"] unsignedLongLongValue];
        unsigned int uid = [t[@"userId"] unsignedIntValue];
        id<BiometricKitDelegateXpcProtocol> proxy = [xpc remoteObjectProxy];
        if (!proxy) continue;

        switch (evt->type) {
            case kFpEvtWotTouch:
                [proxy statusMessage:kBKStatusFingerOn details:@{} client:cid];
                break;
            case kFpEvtFingerOff:
                [proxy statusMessage:kBKStatusFingerOff details:@{} client:cid];
                if (presenceCompletedNow) {
                    [proxy statusMessage:kBKStatusOpCompleted details:@{} client:cid];
                }
                break;
            case kFpEvtMatch: {
                if (evt->wcDelta != 0U) {
                    [proxy statusMessage:kBKStatusOpFailed details:@{} client:cid];
                    break;
                }
                if (matchFilterMismatch) {
                    NSDictionary *noMatchDetails = @{
                        @"BKMatchDetailLockoutState"    : @(kBKDeviceLockoutUnlocked),
                        @"BKMatchDetailUnlocked"        : @(NO),
                        @"BKMatchDetailCredentialAdded" : @(NO),
                        @"BKMatchDetailResultIgnored"   : @(NO),
                    };
                    [proxy matchResult:nil details:noMatchDetails client:cid];
                    if (!matchContinuousNow) {
                        [proxy statusMessage:kBKStatusOpCompleted details:@{} client:cid];
                    }
                    break;
                }
                id ident = bkdm_make_identity(evt->fid, uid, dbUuid, alias);
                NSDictionary *details = @{
                    @"BKMatchDetailLockoutState"    : @(kBKDeviceLockoutUnlocked),
                    @"BKMatchDetailUnlocked"        : @(YES),
                    @"BKMatchDetailCredentialAdded" : @(NO),
                    @"BKMatchDetailResultIgnored"   : @(NO),
                };
                NSMutableDictionary *mev = [NSMutableDictionary dictionaryWithObjectsAndKeys:
                    @(mach_absolute_time()), @"BKMatchEventTimeStamp",
                    @(YES), @"BKMatchEventResult",
                    nil];
                if (ident) {
                    mev[@"BKMatchEventMatchedIdentity"] = ident;
                }
                os_unfair_lock_lock(&_lock);
                _lastMatchEvent = [mev copy];
                os_unfair_lock_unlock(&_lock);
                [proxy matchResult:ident details:details client:cid];
                if (!matchContinuousNow) {
                    [proxy statusMessage:kBKStatusOpCompleted details:@{} client:cid];
                }
                break;
            }
            case kFpEvtNoMatch: {
                NSDictionary *details = @{
                    @"BKMatchDetailLockoutState"    : @(kBKDeviceLockoutUnlocked),
                    @"BKMatchDetailUnlocked"        : @(NO),
                    @"BKMatchDetailCredentialAdded" : @(NO),
                    @"BKMatchDetailResultIgnored"   : @(NO),
                };
                [proxy matchResult:nil details:details client:cid];
                break;
            }
            case kFpEvtEnrollProgress: {
                unsigned int scaled = 100U + (clampedPct * 255U) / 100U;
                [proxy statusMessage:scaled details:@{} client:cid];
                break;
            }
            case kFpEvtEnrollComplete: {
                id ident = bkdm_make_identity(evt->fid, uid, dbUuid, alias);
                [proxy enrollResult:ident details:@{} client:cid];
                [proxy statusMessage:kBKStatusOpCompleted details:@{} client:cid];
                break;
            }
            case kFpEvtError:
                [proxy statusMessage:kBKStatusOpFailed details:@{} client:cid];
                break;
            default:
                break;
        }
    }

    if (matchCompletedNow) {
        /* N-A (R6): defer bgFdet until the post-match FingerOff. The kernel emits no event when the
         * WaitLiftThenEndVer cycle times out (15 s), so close the window ourselves just after it. */
        __weak PdxBKDM1Server *weakSelf = self;
        const uint32_t deferredGen = evGen;
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW,
                                     (int64_t)(PDX_FP_WAIT_LIFT_TIMEOUT_NS + 1000000000ULL)),
                       _opQueue, ^{
            PdxBKDM1Server *srv = weakSelf;
            if (!srv) return;
            os_unfair_lock_lock(&srv->_lock);
            if (srv->_lastMatchCompletedGen == deferredGen) {
                srv->_lastMatchCompletedGen = 0U;
                srv->_lastMatchCompletedKey = nil;
            }
            os_unfair_lock_unlock(&srv->_lock);
            [srv maybeRearmContinuousMatchOnOpQueue];
        });
    } else if (postMatchLiftNow) {
        __weak PdxBKDM1Server *weakSelf = self;
        dispatch_async(_opQueue, ^{
            [weakSelf maybeRearmContinuousMatchOnOpQueue];
        });
    } else if (opCompletedNow) {
        __weak PdxBKDM1Server *weakSelf = self;
        dispatch_async(_opQueue, ^{
            (void)[weakSelf maybeArmBackgroundFdetOnOpQueue];
        });
    }
}

/* ---- NSXPCListenerDelegate & NSXPCInterface configuration ---- */
- (BOOL)connectionHasEntitlement:(NSXPCConnection *)conn {
    if (conn.effectiveUserIdentifier == 0) return YES;
    if (![conn respondsToSelector:@selector(valueForEntitlement:)]) return NO;
    static NSArray<NSString *> *kAllowedEnts = nil;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        kAllowedEnts = @[
            @"com.apple.private.biometrickit.allow-default",
            @"com.apple.private.biometrickit.allow-connect",
            @"com.apple.private.biometrickit.allow-match",
            @"com.apple.private.biometrickit.allow-enroll",
            @"com.apple.private.biometrickit.allow-id-mgmt",
            @"com.apple.private.biometrickit.allow-config",
            @"com.apple.private.biometrickit.allow-internal",
            @"com.apple.private.bmk.allow",
        ];
    });
    for (NSString *key in kAllowedEnts) {
        id val = [conn valueForEntitlement:key];
        if ([val isKindOfClass:[NSNumber class]] && [(NSNumber *)val boolValue]) {
            return YES;
        }
    }
    return NO;
}

- (NSSet<Class> *)allowedXpcClasses {
    bkdm_ensure_bk_framework_loaded();
    NSMutableSet<Class> *set = [NSMutableSet setWithObjects:
        [NSArray class], [NSDictionary class], [NSSet class],
        [NSString class], [NSData class], [NSUUID class],
        [NSNumber class], [NSDate class], nil];
    const char *bkNames[] = {
        "BiometricKitIdentity",
        "BiometricKitAccessory",
        "BiometricKitAccessoryGroup",
    };
    for (size_t i = 0; i < sizeof(bkNames) / sizeof(bkNames[0]); i++) {
        Class c = objc_getClass(bkNames[i]);
        if (c) [set addObject:c];
    }
    return set;
}

- (BOOL)listener:(NSXPCListener *)listener shouldAcceptNewConnection:(NSXPCConnection *)newConnection {
    (void)listener;
    if (![self connectionHasEntitlement:newConnection]) {
        BKDM_LOG_ERROR("Rejected unentitled XPC connection pid=%d", (int)newConnection.processIdentifier);
        return NO;
    }

    NSSet<Class> *allowed = [self allowedXpcClasses];
    NSXPCInterface *srvIface = [NSXPCInterface interfaceWithProtocol:@protocol(BiometricKitXpcProtocol)];
    NSXPCInterface *cliIface = [NSXPCInterface interfaceWithProtocol:@protocol(BiometricKitDelegateXpcProtocol)];

    [srvIface setClasses:allowed forSelector:@selector(identities:client:replyBlock:) argumentIndex:0 ofReply:NO];
    [srvIface setClasses:allowed forSelector:@selector(identities:client:replyBlock:) argumentIndex:0 ofReply:YES];
    [srvIface setClasses:allowed forSelector:@selector(getIdentityFromUUID:client:replyBlock:) argumentIndex:0 ofReply:YES];
    [srvIface setClasses:allowed forSelector:@selector(getLastMatchEvent:replyBlock:) argumentIndex:1 ofReply:YES];
    [srvIface setClasses:allowed forSelector:@selector(removeIdentity:options:async:client:replyBlock:) argumentIndex:0 ofReply:NO];
    [srvIface setClasses:allowed forSelector:@selector(removeIdentity:options:async:client:replyBlock:) argumentIndex:1 ofReply:NO];
    [srvIface setClasses:allowed forSelector:@selector(updateIdentity:options:async:client:replyBlock:) argumentIndex:0 ofReply:NO];
    [srvIface setClasses:allowed forSelector:@selector(updateIdentity:options:async:client:replyBlock:) argumentIndex:1 ofReply:NO];
    [srvIface setClasses:allowed forSelector:@selector(match:options:async:client:replyBlock:) argumentIndex:0 ofReply:NO];
    [srvIface setClasses:allowed forSelector:@selector(match:options:async:client:replyBlock:) argumentIndex:1 ofReply:NO];
    [srvIface setClasses:allowed forSelector:@selector(enroll:user:options:async:client:replyBlock:) argumentIndex:2 ofReply:NO];
    [srvIface setClasses:allowed forSelector:@selector(getFreeIdentityCountForUser:accessoryGroup:client:replyBlock:) argumentIndex:1 ofReply:NO];
    [srvIface setClasses:allowed forSelector:@selector(listAccessories:replyBlock:) argumentIndex:1 ofReply:YES];
    [srvIface setClasses:allowed forSelector:@selector(getProtectedConfigurationForUser:client:replyBlock:) argumentIndex:0 ofReply:YES];
    [srvIface setClasses:allowed forSelector:@selector(getSystemProtectedConfiguration:replyBlock:) argumentIndex:0 ofReply:YES];
    [srvIface setClasses:allowed forSelector:@selector(getPreferencesValueForKey:client:replyBlock:) argumentIndex:1 ofReply:YES];
    [srvIface setClasses:allowed forSelector:@selector(setPreferencesValue:forKey:client:replyBlock:) argumentIndex:0 ofReply:NO];

    [cliIface setClasses:allowed forSelector:@selector(matchResult:details:client:) argumentIndex:0 ofReply:NO];
    [cliIface setClasses:allowed forSelector:@selector(matchResult:details:client:) argumentIndex:1 ofReply:NO];
    [cliIface setClasses:allowed forSelector:@selector(enrollResult:details:client:) argumentIndex:0 ofReply:NO];
    [cliIface setClasses:allowed forSelector:@selector(enrollResult:details:client:) argumentIndex:1 ofReply:NO];
    [cliIface setClasses:allowed forSelector:@selector(templateUpdate:details:client:) argumentIndex:0 ofReply:NO];
    [cliIface setClasses:allowed forSelector:@selector(templateUpdate:details:client:) argumentIndex:1 ofReply:NO];
    [cliIface setClasses:allowed forSelector:@selector(statusMessage:details:client:) argumentIndex:1 ofReply:NO];

    newConnection.exportedInterface     = srvIface;
    newConnection.exportedObject        = self;
    newConnection.remoteObjectInterface = cliIface;

    __weak PdxBKDM1Server *weakSelf = self;
    __weak NSXPCConnection *weakConn = newConnection;
    newConnection.invalidationHandler = ^{
        [weakSelf handleConnectionClosed:weakConn];
    };
    newConnection.interruptionHandler = ^{
        [weakSelf handleConnectionClosed:weakConn];
    };

    [newConnection resume];
    return YES;
}

/* P0-31: Serialized on _opQueue; ONLY stops hardware if dead connection actually owns _activeOpGen! */
- (void)handleConnectionClosed:(NSXPCConnection *)conn {
    if (!conn) return;
    dispatch_async(_opQueue, ^{
        uint32_t stopGen = 0U;
        os_unfair_lock_lock(&self->_lock);
        NSMutableArray<NSString *> *dead = [NSMutableArray array];
        for (NSString *ck in self->_clients) {
            PdxBKClientRecord *rec = self->_clients[ck];
            if (rec.connection == nil || rec.connection == conn) {
                if (self->_activeOpGen != 0U &&
                    rec.ownedOpGen == self->_activeOpGen &&
                    self->_activeOwnerKey && [self->_activeOwnerKey isEqualToString:ck]) {
                    stopGen = self->_activeOpGen;
                }
                if (self->_rearmMatchOwnerKey && [self->_rearmMatchOwnerKey isEqualToString:ck]) {
                    if (stopGen == 0U && self->_lastMatchCompletedGen != 0U &&
                        self->_lastMatchCompletedKey && [self->_lastMatchCompletedKey isEqualToString:ck]) {
                        stopGen = self->_lastMatchCompletedGen;
                    }
                    [self clearRearmMatchLocked];
                }
                if (self->_lastMatchCompletedKey && [self->_lastMatchCompletedKey isEqualToString:ck]) {
                    self->_lastMatchCompletedGen = 0U;
                    self->_lastMatchCompletedKey = nil;
                }
                rec.matchingActive  = NO;
                rec.enrollingActive = NO;
                rec.presenceActive  = NO;
                rec.ownedOpGen      = 0U;
                [dead addObject:ck];
            }
        }
        [self->_clients removeObjectsForKeys:dead];
        os_unfair_lock_unlock(&self->_lock);

        if (stopGen != 0U) {
            (void)[self stopKernelOpOnOpQueue:stopGen notifyOwnerKey:nil];
            (void)[self maybeArmBackgroundFdetOnOpQueue];
        }
    });
}

/* ============================================================================
 * BiometricKitXpcProtocol Implementation (Core Closed-Loop + Full 72-Selector Coverage)
 * ============================================================================ */

- (void)connect:(NSDictionary *)info client:(unsigned long long)client replyBlock:(void (^)(int))reply {
    (void)info;
    NSXPCConnection *cur = [NSXPCConnection currentConnection];
    NSString *ck = bkdm_conn_client_key(cur, client);
    unsigned int uid = (cur && cur.effectiveUserIdentifier != 0) ? cur.effectiveUserIdentifier : 501U;
    os_unfair_lock_lock(&_lock);
    PdxBKClientRecord *rec = _clients[ck];
    if (!rec) {
        rec = [[PdxBKClientRecord alloc] init];
        rec.clientId = client;
        rec.userId   = uid;
        _clients[ck] = rec;
    }
    rec.connection = cur;
    os_unfair_lock_unlock(&_lock);
    if (reply) reply(0);
}

/* P0-31: Serialized on _opQueue; ONLY stops hardware if disconnecting client owns _activeOpGen! */
- (void)disconnect:(unsigned long long)client replyBlock:(void (^)(int))reply {
    NSXPCConnection *cur = [NSXPCConnection currentConnection];
    NSString *ck = bkdm_conn_client_key(cur, client);
    dispatch_async(_opQueue, ^{
        uint32_t stopGen = 0U;
        os_unfair_lock_lock(&self->_lock);
        PdxBKClientRecord *rec = self->_clients[ck];
        if (rec) {
            if (self->_activeOpGen != 0U &&
                rec.ownedOpGen == self->_activeOpGen &&
                self->_activeOwnerKey && [self->_activeOwnerKey isEqualToString:ck]) {
                stopGen = self->_activeOpGen;
            }
            if (self->_rearmMatchOwnerKey && [self->_rearmMatchOwnerKey isEqualToString:ck]) {
                if (stopGen == 0U && self->_lastMatchCompletedGen != 0U &&
                    self->_lastMatchCompletedKey && [self->_lastMatchCompletedKey isEqualToString:ck]) {
                    stopGen = self->_lastMatchCompletedGen;
                }
                [self clearRearmMatchLocked];
            }
            if (self->_lastMatchCompletedKey && [self->_lastMatchCompletedKey isEqualToString:ck]) {
                self->_lastMatchCompletedGen = 0U;
                self->_lastMatchCompletedKey = nil;
            }
            rec.matchingActive  = NO;
            rec.enrollingActive = NO;
            rec.presenceActive  = NO;
            rec.ownedOpGen      = 0U;
            [self->_clients removeObjectForKey:ck];
        }
        os_unfair_lock_unlock(&self->_lock);

        int rc = 0;
        if (stopGen != 0U) {
            rc = [self stopKernelOpOnOpQueue:stopGen notifyOwnerKey:nil];
            (void)[self maybeArmBackgroundFdetOnOpQueue];
        }
        if (reply) reply(rc);
    });
}

- (void)registerDelegate:(BOOL)reg client:(unsigned long long)client replyBlock:(void (^)(int))reply {
    NSXPCConnection *cur = [NSXPCConnection currentConnection];
    NSString *ck = bkdm_conn_client_key(cur, client);
    os_unfair_lock_lock(&_lock);
    PdxBKClientRecord *rec = _clients[ck];
    if (rec) rec.delegateRegistered = reg;
    os_unfair_lock_unlock(&_lock);
    if (reply) reply(0);
}

/* P0-31 + P1-17: Owner-scoped serial cancel with true kernel stop result propagation! */
- (void)cancel:(unsigned long long)client replyBlock:(void (^)(int))reply {
    NSXPCConnection *cur = [NSXPCConnection currentConnection];
    NSString *ck = bkdm_conn_client_key(cur, client);
    dispatch_async(_opQueue, ^{
        uint32_t stopGen = 0U;
        uint32_t rearmStopGen = 0U;
        BOOL canceledRearm = NO;
        NSXPCConnection *rearmCancelXpc = nil;
        unsigned long long rearmCancelCid = 0ULL;
        os_unfair_lock_lock(&self->_lock);
        PdxBKClientRecord *rec = self->_clients[ck];
        if (rec) {
            if (self->_activeOpGen != 0U &&
                rec.ownedOpGen == self->_activeOpGen &&
                self->_activeOwnerKey && [self->_activeOwnerKey isEqualToString:ck]) {
                stopGen = self->_activeOpGen;
            } else if (self->_rearmMatchOwnerKey && [self->_rearmMatchOwnerKey isEqualToString:ck]) {
                /* Continuous match owner canceled while waiting for post-match finger lift (e.g. Phase 2 100%). */
                canceledRearm = YES;
                if (rec.delegateRegistered && rec.connection) {
                    rearmCancelXpc = rec.connection;
                    rearmCancelCid = rec.clientId;
                }
                [self clearRearmMatchLocked];
                if (self->_lastMatchCompletedGen != 0U && self->_lastMatchCompletedKey &&
                    [self->_lastMatchCompletedKey isEqualToString:ck]) {
                    rearmStopGen = self->_lastMatchCompletedGen;
                    self->_lastMatchCompletedGen = 0U;
                    self->_lastMatchCompletedKey = nil;
                }
            } else {
                /* Stale/non-owner cancel: clear local flags ONLY, NEVER touch another client's op! */
                rec.matchingActive  = NO;
                rec.enrollingActive = NO;
                rec.presenceActive  = NO;
                rec.ownedOpGen      = 0U;
            }
        }
        os_unfair_lock_unlock(&self->_lock);

        int rc = 0;
        if (stopGen != 0U) {
            rc = [self stopKernelOpOnOpQueue:stopGen notifyOwnerKey:ck];
            if (rc == 0) {
                (void)[self maybeArmBackgroundFdetOnOpQueue];
            }
        } else if (canceledRearm) {
            if (rearmStopGen != 0U) {
                rc = [self stopKernelOpOnOpQueue:rearmStopGen notifyOwnerKey:nil];
            }
            if (rearmCancelXpc) {
                id<BiometricKitDelegateXpcProtocol> proxy = [rearmCancelXpc remoteObjectProxy];
                if (proxy) [proxy statusMessage:kBKStatusOpCanceled details:@{} client:rearmCancelCid];
            }
            if (rc == 0) {
                (void)[self maybeArmBackgroundFdetOnOpQueue];
            }
        }
        if (reply) reply(rc);
    });
}

- (void)getDeviceState:(unsigned long long)client replyBlock:(void (^)(long long))reply {
    (void)client;
    FpStateOut st;
    BOOL ok = [self queryKernelState:&st];
    if (reply) reply((ok && st.init) ? 1LL : 0LL);
}

- (void)getDeviceHardwareState:(unsigned long long)client replyBlock:(void (^)(int, unsigned int))reply {
    (void)client;
    FpStateOut st;
    BOOL ok = [self queryKernelState:&st];
    if (reply) reply(0, (ok && st.init) ? 1U : 2U);
}

- (void)getBiometryAvailabilityForUser:(unsigned int)user client:(unsigned long long)client replyBlock:(void (^)(int, long long))reply {
    (void)user; (void)client;
    FpStateOut st;
    BOOL ok = [self queryKernelState:&st];
    if (reply) reply(0, (ok && st.init) ? kBKDeviceAvailReady : kBKDeviceAvailUnavailable);
}

- (void)getBioLockoutStateForUser:(unsigned int)user client:(unsigned long long)client replyBlock:(void (^)(int, long long))reply {
    (void)user; (void)client;
    if (reply) reply(0, kBKDeviceLockoutUnlocked);
}

- (void)getSensorInfo:(unsigned long long)client replyBlock:(void (^)(NSData *))reply {
    (void)client;
    static const uint8_t kMeta[16] = { 'E','T','6','0','3',0, 1, 0, 0,0,0,0, 0,0,0,0 };
    if (reply) reply([NSData dataWithBytes:kMeta length:sizeof(kMeta)]);
}

- (void)isFingerOn:(unsigned long long)client replyBlock:(void (^)(BOOL))reply {
    (void)client;
    FpStateOut st;
    BOOL ok = [self queryKernelState:&st];
    if (reply) reply(ok && st.fingerOn != 0U);
}

- (void)identities:(NSDictionary *)group client:(unsigned long long)client replyBlock:(void (^)(NSArray *))reply {
    (void)group;
    NSXPCConnection *cur = [NSXPCConnection currentConnection];
    NSString *ck = bkdm_conn_client_key(cur, client);
    os_unfair_lock_lock(&_lock);
    PdxBKClientRecord *rec = _clients[ck];
    unsigned int uid = rec ? rec.userId : 501U;
    os_unfair_lock_unlock(&_lock);
    FpListOut lst;
    int lerr = 0;
    if (![self queryKernelList:&lst error:&lerr]) {
        /* P1-18: Do not fabricate stale list on backend failure; return nil for error visibility. */
        if (reply) reply(nil);
        return;
    }
    NSMutableArray *arr = [NSMutableArray array];
    (void)[self reconcileAliasesWithList:&lst freshEnrolledFid:0U];
    os_unfair_lock_lock(&_lock);
    NSDictionary<NSNumber *, NSString *> *aliasSnap = [_aliases copy];
    os_unfair_lock_unlock(&_lock);
    for (uint32_t i = 0; i < PDX_FP_MAX_TEMPLATES; i++) {
        if (lst.fids[i] == 0U) continue;
        id ident = bkdm_make_identity(lst.fids[i], uid, lst.dbUuid, aliasSnap[@(lst.fids[i])]);
        if (ident) [arr addObject:ident];
    }
    if (reply) reply(arr);
}

- (void)getIdentityFromUUID:(NSUUID *)uuid client:(unsigned long long)client replyBlock:(void (^)(id))reply {
    NSXPCConnection *cur = [NSXPCConnection currentConnection];
    NSString *ck = bkdm_conn_client_key(cur, client);
    os_unfair_lock_lock(&_lock);
    PdxBKClientRecord *rec = _clients[ck];
    unsigned int uid = rec ? rec.userId : 501U;
    os_unfair_lock_unlock(&_lock);
    id found = nil;
    if (uuid) {
        FpListOut lst;
        int lerr = 0;
        if ([self queryKernelList:&lst error:&lerr]) {
            os_unfair_lock_lock(&_lock);
            NSDictionary<NSNumber *, NSString *> *aliasSnap = [_aliases copy];
            os_unfair_lock_unlock(&_lock);
            for (uint32_t i = 0; i < PDX_FP_MAX_TEMPLATES; i++) {
                if (lst.fids[i] == 0U) continue;
                NSUUID *cand = bkdm_identity_uuid(lst.dbUuid, lst.fids[i]);
                if ([cand isEqual:uuid]) {
                    found = bkdm_make_identity(lst.fids[i], uid, lst.dbUuid, aliasSnap[@(lst.fids[i])]);
                    break;
                }
            }
        }
    }
    if (reply) reply(found);
}

- (void)getMaxIdentityCount:(int)type client:(unsigned long long)client replyBlock:(void (^)(long long))reply {
    (void)type; (void)client;
    if (reply) reply((long long)PDX_FP_MAX_TEMPLATES);
}

- (void)getFreeIdentityCount:(int)type user:(unsigned int)user client:(unsigned long long)client replyBlock:(void (^)(long long))reply {
    (void)type; (void)user; (void)client;
    FpListOut lst;
    int lerr = 0;
    if (![self queryKernelList:&lst error:&lerr]) {
        if (reply) reply(0LL);
        return;
    }
    uint32_t used = lst.count;
    if (used > PDX_FP_MAX_TEMPLATES) used = PDX_FP_MAX_TEMPLATES;
    if (reply) reply((long long)(PDX_FP_MAX_TEMPLATES - used));
}

/* P1-18: Propagate real error code instead of falsely reporting (0, 10) on failure! */
- (void)getFreeIdentityCountForUser:(unsigned int)user accessoryGroup:(id)group client:(unsigned long long)client replyBlock:(void (^)(int, long long))reply {
    (void)user; (void)group; (void)client;
    FpListOut lst;
    int lerr = 0;
    if (![self queryKernelList:&lst error:&lerr]) {
        if (reply) reply(lerr ? lerr : EIO, 0LL);
        return;
    }
    uint32_t used = lst.count;
    if (used > PDX_FP_MAX_TEMPLATES) used = PDX_FP_MAX_TEMPLATES;
    if (reply) reply(0, (long long)(PDX_FP_MAX_TEMPLATES - used));
}

- (void)getIdentitiesDatabaseUUIDForUser:(unsigned int)user client:(unsigned long long)client replyBlock:(void (^)(NSUUID *))reply {
    (void)user; (void)client;
    FpListOut lst;
    int lerr = 0;
    if (![self queryKernelList:&lst error:&lerr]) {
        /* P1-18 (R6): never derive the DB UUID from a failed query. Serve the last kernel-confirmed
         * UUID if we have one, otherwise nil (error visibility, no fabricated identity DB). */
        os_unfair_lock_lock(&_lock);
        BOOL have = _hasCachedDbUuid;
        uint8_t cached[16];
        memcpy(cached, _cachedDbUuid, sizeof(cached));
        os_unfair_lock_unlock(&_lock);
        if (reply) reply(have ? [[NSUUID alloc] initWithUUIDBytes:cached] : nil);
        return;
    }
    if (reply) reply([[NSUUID alloc] initWithUUIDBytes:lst.dbUuid]);
}

- (void)getIdentitiesDatabaseHashForUser:(unsigned int)user client:(unsigned long long)client replyBlock:(void (^)(NSData *))reply {
    (void)user; (void)client;
    FpListOut lst;
    int lerr = 0;
    if (![self queryKernelList:&lst error:&lerr]) {
        if (reply) reply(nil);
        return;
    }
    if (reply) reply(bkdm_db_hash(lst.dbUuid, lst.fids));
}

- (void)removeIdentity:(id)identity options:(NSDictionary *)options async:(BOOL)async client:(unsigned long long)client replyBlock:(void (^)(int))reply {
    (void)options; (void)async; (void)client;
    uint32_t fid = bkdm_identity_fid(identity);
    if (fid == 0U) {
        if (reply) reply(EINVAL);
        return;
    }
    dispatch_async(_opQueue, ^{
        [self preemptPendingRearmOnOpQueueExcluding:nil notifyOldOwner:YES];
        /* Cancel any active op atomically before deleting template */
        os_unfair_lock_lock(&self->_lock);
        uint32_t oldGen = self->_activeOpGen;
        NSString *oldOwner = self->_activeOpIsBgFdet ? nil : [self->_activeOwnerKey copy];
        os_unfair_lock_unlock(&self->_lock);
        if (oldGen != 0U) {
            int serr = [self stopKernelOpOnOpQueue:oldGen notifyOwnerKey:oldOwner];
            if (serr != 0) {
                if (reply) reply(serr);
                return;
            }
        }
        os_unfair_lock_lock(&self->_lock);
        BOOL ok = [self ensureKernelOpenLocked];
        io_connect_t conn = self->_fpConn;
        os_unfair_lock_unlock(&self->_lock);
        if (!ok || conn == IO_OBJECT_NULL) {
            if (reply) reply(ENODEV);
            return;
        }
        FpDeleteReq req = { PDX_FP_BRIDGE_ABI_VERSION, fid, 0U };
        FpDeleteRsp rsp = { -1, 0U, 0U };
        size_t outSz = sizeof(rsp);
        kern_return_t kr = IOConnectCallStructMethod(conn, kFpSelDelete, &req, sizeof(req), &rsp, &outSz);
        int err = (kr == KERN_SUCCESS && outSz == sizeof(rsp)) ? bkdm_posix_err_from_rc(rsp.rc) : EIO;
        if (err == 0) {
            os_unfair_lock_lock(&self->_lock);
            [self->_aliases removeObjectForKey:@(fid)];
            [self->_knownFids removeObject:@(fid)];
            os_unfair_lock_unlock(&self->_lock);
            (void)notify_post("com.apple.BiometricKit.enrollmentChanged");
            (void)[self maybeArmBackgroundFdetOnOpQueue];
        }
        if (reply) reply(err);
    });
}

- (void)removeAllIdentitiesForUser:(unsigned int)user options:(NSDictionary *)options async:(BOOL)async client:(unsigned long long)client replyBlock:(void (^)(int))reply {
    (void)user; (void)options; (void)async; (void)client;
    dispatch_async(_opQueue, ^{
        [self preemptPendingRearmOnOpQueueExcluding:nil notifyOldOwner:YES];
        os_unfair_lock_lock(&self->_lock);
        uint32_t oldGen = self->_activeOpGen;
        NSString *oldOwner = self->_activeOpIsBgFdet ? nil : [self->_activeOwnerKey copy];
        os_unfair_lock_unlock(&self->_lock);
        if (oldGen != 0U) {
            int serr = [self stopKernelOpOnOpQueue:oldGen notifyOwnerKey:oldOwner];
            if (serr != 0) {
                if (reply) reply(serr);
                return;
            }
        }
        os_unfair_lock_lock(&self->_lock);
        BOOL ok = [self ensureKernelOpenLocked];
        io_connect_t conn = self->_fpConn;
        os_unfair_lock_unlock(&self->_lock);
        if (!ok || conn == IO_OBJECT_NULL) {
            if (reply) reply(ENODEV);
            return;
        }
        FpDeleteReq req = { PDX_FP_BRIDGE_ABI_VERSION, 0U, 1U };
        FpDeleteRsp rsp = { -1, 0U, 0U };
        size_t outSz = sizeof(rsp);
        kern_return_t kr = IOConnectCallStructMethod(conn, kFpSelDelete, &req, sizeof(req), &rsp, &outSz);
        int err = (kr == KERN_SUCCESS && outSz == sizeof(rsp)) ? bkdm_posix_err_from_rc(rsp.rc) : EIO;
        if (err == 0) {
            os_unfair_lock_lock(&self->_lock);
            [self->_aliases removeAllObjects];
            [self->_knownFids removeAllObjects];
            os_unfair_lock_unlock(&self->_lock);
            (void)notify_post("com.apple.BiometricKit.enrollmentChanged");
            (void)[self maybeArmBackgroundFdetOnOpQueue];
        }
        if (reply) reply(err);
    });
}

- (void)updateIdentity:(id)identity options:(NSDictionary *)options async:(BOOL)async client:(unsigned long long)client replyBlock:(void (^)(int))reply {
    (void)options; (void)async; (void)client;
    uint32_t fid = bkdm_identity_fid(identity);
    if (fid == 0U) {
        if (reply) reply(EINVAL);
        return;
    }
    NSString *newName = nil;
    if ([identity respondsToSelector:sel_registerName("name")]) {
        id n = ((id (*)(id, SEL))objc_msgSend)(identity, sel_registerName("name"));
        if ([n isKindOfClass:[NSString class]]) newName = (NSString *)n;
    }
    if (newName.length > 0) {
        os_unfair_lock_lock(&_lock);
        _aliases[@(fid)] = [newName copy];
        [_knownFids addObject:@(fid)];
        os_unfair_lock_unlock(&_lock);
    }
    if (reply) reply(0);
}

/* P0-31 + P1-25 + P0-23: Serial atomic handoff for enrollment */
- (void)enroll:(int)type user:(unsigned int)user options:(NSDictionary *)options async:(BOOL)async client:(unsigned long long)client replyBlock:(void (^)(int))reply {
    (void)type; (void)options; (void)async;
    NSXPCConnection *cur = [NSXPCConnection currentConnection];
    NSString *ck = bkdm_conn_client_key(cur, client);
    dispatch_async(_opQueue, ^{
        [self preemptPendingRearmOnOpQueueExcluding:ck notifyOldOwner:YES];
        /* 1. Atomically stop any previous active operation first */
        os_unfair_lock_lock(&self->_lock);
        uint32_t oldGen = self->_activeOpGen;
        NSString *oldOwner = nil;
        if (oldGen != 0U && !self->_activeOpIsBgFdet &&
            self->_activeOwnerKey && ![self->_activeOwnerKey isEqualToString:ck]) {
            oldOwner = [self->_activeOwnerKey copy];
        }
        os_unfair_lock_unlock(&self->_lock);
        if (oldGen != 0U) {
            int serr = [self stopKernelOpOnOpQueue:oldGen notifyOwnerKey:oldOwner];
            if (serr != 0) {
                if (reply) reply(serr);
                return;
            }
        }

        /* 2. Snapshot current live templates before enrollment for P1-13 slot-reuse diff */
        FpListOut preLst;
        int preErr = 0;
        if ([self queryKernelList:&preLst error:&preErr]) {
            (void)[self reconcileAliasesWithList:&preLst freshEnrolledFid:0U];
        }

        os_unfair_lock_lock(&self->_lock);
        BOOL ok = [self ensureKernelOpenLocked];
        io_connect_t conn = self->_fpConn;
        PdxBKClientRecord *rec = self->_clients[ck];
        if (!ok || conn == IO_OBJECT_NULL) {
            os_unfair_lock_unlock(&self->_lock);
            if (reply) reply(ENODEV);
            return;
        }
        if (!rec) {
            os_unfair_lock_unlock(&self->_lock);
            if (reply) reply(EINVAL);
            return;
        }
        uint32_t newGen = [self allocOpGenLocked];
        rec.userId = user ? user : rec.userId;
        /* N-E (R6): publish before the kernel call (see match:). */
        self->_activeOpGen        = newGen;
        self->_activeOpType       = kBKOpEnroll;
        self->_activeOpIsBgFdet   = NO;
        self->_activeOwnerKey     = [ck copy];
        self->_activeEnrollMaxPct = 0U;
        rec.enrollingActive       = YES;
        rec.matchingActive        = NO;
        rec.presenceActive        = NO;
        rec.ownedOpGen            = newGen;
        os_unfair_lock_unlock(&self->_lock);

        FpEnrollStartReq req = { PDX_FP_BRIDGE_ABI_VERSION, user ? user : 501U, 0U, newGen };
        FpRcRsp rsp = { -1, kFpListenFailed, 0U };
        size_t outSz = sizeof(rsp);
        kern_return_t kr = IOConnectCallStructMethod(conn, kFpSelEnrollStart, &req, sizeof(req), &rsp, &outSz);
        int err = 0;
        if (kr != KERN_SUCCESS || outSz != sizeof(rsp)) {
            err = EIO;
        } else if (rsp.rc != 0 || rsp.listenState == kFpListenFailed) {
            err = rsp.rc ? bkdm_posix_err_from_rc(rsp.rc) : EIO;
        }

        os_unfair_lock_lock(&self->_lock);
        PdxBKClientRecord *r2 = self->_clients[ck];
        if (err == 0 && r2 && r2.connection != nil) {
            /* Already published pre-call (N-E). */
        } else {
            if (self->_activeOpGen == newGen) [self clearActiveOpLocked];
            if (err == 0) {
                /* Client disconnected while start was in flight -> stop kernel immediately! */
                err = ECANCELED;
            }
            if (r2) {
                r2.enrollingActive = NO;
                r2.ownedOpGen      = 0U;
            }
        }
        os_unfair_lock_unlock(&self->_lock);

        if (err == ECANCELED) {
            (void)[self stopKernelOpOnOpQueue:newGen notifyOwnerKey:nil];
        } else if (err != 0) {
            (void)[self maybeArmBackgroundFdetOnOpQueue];
        }
        if (reply) reply(err);
    });
}

- (void)enrollContinue:(unsigned long long)client replyBlock:(void (^)(int))reply {
    (void)client;
    if (reply) reply(0);
}

- (void)completeEnrollment:(unsigned long long)client replyBlock:(void (^)(int))reply {
    NSXPCConnection *cur = [NSXPCConnection currentConnection];
    NSString *ck = bkdm_conn_client_key(cur, client);
    dispatch_async(_opQueue, ^{
        uint32_t stopGen = 0U;
        os_unfair_lock_lock(&self->_lock);
        PdxBKClientRecord *rec = self->_clients[ck];
        if (rec) {
            if (self->_activeOpGen != 0U && self->_activeOpType == kBKOpEnroll &&
                rec.ownedOpGen == self->_activeOpGen &&
                self->_activeOwnerKey && [self->_activeOwnerKey isEqualToString:ck]) {
                stopGen = self->_activeOpGen;
            }
            rec.enrollingActive = NO;
        }
        os_unfair_lock_unlock(&self->_lock);
        int rc = 0;
        if (stopGen != 0U) {
            rc = [self stopKernelOpOnOpQueue:stopGen notifyOwnerKey:nil];
        }
        if (reply) reply(rc);
    });
}

/* P0-31 + P1-25 + P0-23: Serial atomic handoff for match */
- (void)match:(NSDictionary *)filter options:(NSDictionary *)options async:(BOOL)async client:(unsigned long long)client replyBlock:(void (^)(int))reply {
    (void)async;
    NSXPCConnection *cur = [NSXPCConnection currentConnection];
    NSString *ck = bkdm_conn_client_key(cur, client);
    BOOL forUnlock = NO;
    BOOL isExtendEnroll = NO;
    BOOL hasStopOnSuccess = NO;
    BOOL stopOnSuccess = YES;
    if ([options isKindOfClass:[NSDictionary class]]) {
        id u = options[@"BKOptionMatchForUnlock"];
        if ([u isKindOfClass:[NSNumber class]]) forUnlock = [(NSNumber *)u boolValue];
        id ext = options[@"BKOptionMatchForExtendEnrollment"];
        if ([ext isKindOfClass:[NSNumber class]]) isExtendEnroll = [(NSNumber *)ext boolValue];
        id sos = options[@"BKOptionMatchStopOnSuccess"];
        if ([sos isKindOfClass:[NSNumber class]]) {
            stopOnSuccess = [(NSNumber *)sos boolValue];
            hasStopOnSuccess = YES;
        }
    }
    const BOOL continuous = isExtendEnroll || (!forUnlock && hasStopOnSuccess && !stopOnSuccess);
    unsigned int filterUid = 0U;
    uint32_t filterFid = 0U;
    if ([filter isKindOfClass:[NSDictionary class]]) {
        id fu = filter[@"BKFilterUserID"];
        if ([fu isKindOfClass:[NSNumber class]]) filterUid = [(NSNumber *)fu unsignedIntValue];
        id fi = filter[@"BKFilterIdentity"];
        if (fi) filterFid = bkdm_identity_fid(fi);
    }

    dispatch_async(_opQueue, ^{
        [self preemptPendingRearmOnOpQueueExcluding:ck notifyOldOwner:YES];
        os_unfair_lock_lock(&self->_lock);
        uint32_t oldGen = self->_activeOpGen;
        NSString *oldOwner = nil;
        if (oldGen != 0U && !self->_activeOpIsBgFdet &&
            self->_activeOwnerKey && ![self->_activeOwnerKey isEqualToString:ck]) {
            oldOwner = [self->_activeOwnerKey copy];
        }
        os_unfair_lock_unlock(&self->_lock);
        if (oldGen != 0U) {
            int serr = [self stopKernelOpOnOpQueue:oldGen notifyOwnerKey:oldOwner];
            if (serr != 0) {
                if (reply) reply(serr);
                return;
            }
        }

        os_unfair_lock_lock(&self->_lock);
        BOOL ok = [self ensureKernelOpenLocked];
        io_connect_t conn = self->_fpConn;
        PdxBKClientRecord *rec = self->_clients[ck];
        if (!ok || conn == IO_OBJECT_NULL) {
            os_unfair_lock_unlock(&self->_lock);
            if (reply) reply(ENODEV);
            return;
        }
        if (!rec) {
            os_unfair_lock_unlock(&self->_lock);
            if (reply) reply(EINVAL);
            return;
        }
        if (filterUid != 0U) rec.userId = filterUid;
        uint32_t newGen = [self allocOpGenLocked];
        /* N-E (R6): publish the new gen BEFORE the kernel call so events emitted while the call is
         * still in flight (ImmediateSample capture -> Match/NoMatch) are routed, not dropped. */
        self->_activeOpGen           = newGen;
        self->_activeOpType          = kBKOpMatch;
        self->_activeOpIsBgFdet      = NO;
        self->_activeMatchContinuous = continuous;
        self->_activeMatchForUnlock  = forUnlock;
        self->_activeMatchFilterFid  = filterFid;
        self->_activeOwnerKey        = [ck copy];
        rec.matchingActive      = YES;
        rec.enrollingActive     = NO;
        rec.presenceActive      = NO;
        rec.ownedOpGen          = newGen;
        os_unfair_lock_unlock(&self->_lock);

        FpMatchStartReq req = {
            PDX_FP_BRIDGE_ABI_VERSION,
            PDX_FP_MATCH_FLAG_AUTO_REARM,
            forUnlock ? (uint32_t)kFpMatchModeLockscreen : (uint32_t)kFpMatchModeApp,
            newGen
        };
        FpRcRsp rsp = { -1, kFpListenFailed, 0U };
        size_t outSz = sizeof(rsp);
        kern_return_t kr = IOConnectCallStructMethod(conn, kFpSelStartMatch, &req, sizeof(req), &rsp, &outSz);
        int err = 0;
        if (kr != KERN_SUCCESS || outSz != sizeof(rsp)) {
            err = EIO;
        } else if (rsp.rc != 0 || rsp.listenState == kFpListenFailed) {
            err = rsp.rc ? bkdm_posix_err_from_rc(rsp.rc) : EIO;
        }

        os_unfair_lock_lock(&self->_lock);
        PdxBKClientRecord *r2 = self->_clients[ck];
        if (err == 0 && r2 && r2.connection != nil) {
            /* Already published pre-call (N-E); an event may even have completed it meanwhile. */
        } else {
            if (err == 0) err = ECANCELED;
            if (self->_activeOpGen == newGen) [self clearActiveOpLocked];
            if (r2) {
                r2.matchingActive = NO;
                r2.ownedOpGen     = 0U;
            }
        }
        os_unfair_lock_unlock(&self->_lock);

        if (err == ECANCELED) {
            (void)[self stopKernelOpOnOpQueue:newGen notifyOwnerKey:nil];
        } else if (err != 0) {
            (void)[self maybeArmBackgroundFdetOnOpQueue];
        }
        if (reply) reply(err);
    });
}

/* P1-26: Honestly arms hardware WOT in PDX_FP_MATCH_FLAG_PRESENCE_ONLY mode (zero silent fake success!) */
- (void)detectPresenceWithOptions:(NSDictionary *)options async:(BOOL)async client:(unsigned long long)client replyBlock:(void (^)(int))reply {
    (void)options; (void)async;
    NSXPCConnection *cur = [NSXPCConnection currentConnection];
    NSString *ck = bkdm_conn_client_key(cur, client);
    dispatch_async(_opQueue, ^{
        [self preemptPendingRearmOnOpQueueExcluding:ck notifyOldOwner:YES];
        os_unfair_lock_lock(&self->_lock);
        uint32_t oldGen = self->_activeOpGen;
        NSString *oldOwner = nil;
        if (oldGen != 0U && !self->_activeOpIsBgFdet &&
            self->_activeOwnerKey && ![self->_activeOwnerKey isEqualToString:ck]) {
            oldOwner = [self->_activeOwnerKey copy];
        }
        os_unfair_lock_unlock(&self->_lock);
        if (oldGen != 0U) {
            int serr = [self stopKernelOpOnOpQueue:oldGen notifyOwnerKey:oldOwner];
            if (serr != 0) {
                if (reply) reply(serr);
                return;
            }
        }

        os_unfair_lock_lock(&self->_lock);
        BOOL ok = [self ensureKernelOpenLocked];
        io_connect_t conn = self->_fpConn;
        PdxBKClientRecord *rec = self->_clients[ck];
        if (!ok || conn == IO_OBJECT_NULL) {
            os_unfair_lock_unlock(&self->_lock);
            if (reply) reply(ENODEV);
            return;
        }
        if (!rec) {
            os_unfair_lock_unlock(&self->_lock);
            if (reply) reply(EINVAL);
            return;
        }
        uint32_t newGen = [self allocOpGenLocked];
        /* N-E (R6): publish before the kernel call (see match:). */
        self->_activeOpGen      = newGen;
        self->_activeOpType     = kBKOpPresence;
        self->_activeOpIsBgFdet = NO;
        self->_activeOwnerKey   = [ck copy];
        rec.presenceActive      = YES;
        rec.matchingActive      = NO;
        rec.enrollingActive     = NO;
        rec.ownedOpGen          = newGen;
        os_unfair_lock_unlock(&self->_lock);

        FpMatchStartReq req = {
            PDX_FP_BRIDGE_ABI_VERSION,
            PDX_FP_MATCH_FLAG_PRESENCE_ONLY,
            kFpMatchModeApp,
            newGen
        };
        FpRcRsp rsp = { -1, kFpListenFailed, 0U };
        size_t outSz = sizeof(rsp);
        kern_return_t kr = IOConnectCallStructMethod(conn, kFpSelStartMatch, &req, sizeof(req), &rsp, &outSz);
        int err = 0;
        if (kr != KERN_SUCCESS || outSz != sizeof(rsp)) {
            err = EIO;
        } else if (rsp.rc != 0 || rsp.listenState == kFpListenFailed) {
            err = rsp.rc ? bkdm_posix_err_from_rc(rsp.rc) : EIO;
        }

        os_unfair_lock_lock(&self->_lock);
        PdxBKClientRecord *r2 = self->_clients[ck];
        if (err == 0 && r2 && r2.connection != nil) {
            /* Already published pre-call (N-E). */
        } else {
            if (err == 0) err = ECANCELED;
            if (self->_activeOpGen == newGen) [self clearActiveOpLocked];
            if (r2) {
                r2.presenceActive = NO;
                r2.ownedOpGen     = 0U;
            }
        }
        os_unfair_lock_unlock(&self->_lock);

        if (err == ECANCELED) {
            (void)[self stopKernelOpOnOpQueue:newGen notifyOwnerKey:nil];
        }
        if (reply) reply(err);
    });
}

/* P1-26: Honestly arms/disarms background WOT presence detection when idle; returns ENODEV/error if hardware unavailable! */
- (void)enableBackgroundFdet:(BOOL)fdet client:(unsigned long long)client replyBlock:(void (^)(int))reply {
    (void)client;
    dispatch_async(_opQueue, ^{
        if (!fdet) {
            os_unfair_lock_lock(&self->_lock);
            self->_bgFdetEnabled = NO;
            uint32_t bgGen = self->_activeOpIsBgFdet ? self->_activeOpGen : 0U;
            os_unfair_lock_unlock(&self->_lock);
            int rc = 0;
            if (bgGen != 0U) {
                rc = [self stopKernelOpOnOpQueue:bgGen notifyOwnerKey:nil];
            }
            if (reply) reply(rc);
            return;
        }

        FpStateOut st;
        if (![self queryKernelState:&st] || st.init == 0U) {
            if (reply) reply(ENODEV);
            return;
        }

        os_unfair_lock_lock(&self->_lock);
        self->_bgFdetEnabled = YES;
        const BOOL hasActive = (self->_activeOpGen != 0U);
        os_unfair_lock_unlock(&self->_lock);

        int rc = 0;
        if (!hasActive) {
            rc = [self maybeArmBackgroundFdetOnOpQueue];
            if (rc != 0) {
                os_unfair_lock_lock(&self->_lock);
                self->_bgFdetEnabled = NO;
                os_unfair_lock_unlock(&self->_lock);
            }
        }
        if (reply) reply(rc);
    });
}

- (void)getProtectedConfigurationForUser:(unsigned int)user client:(unsigned long long)client replyBlock:(void (^)(NSDictionary *))reply {
    (void)user; (void)client;
    os_unfair_lock_lock(&_lock);
    BOOL u = _unlockEnabled;
    BOOL idEn = _identEnabled;
    os_unfair_lock_unlock(&_lock);
    NSDictionary *cfg = @{
        @"BKUserCfgTouchIDUnlockEnabled"                  : @(u),
        @"BKUserCfgTouchIDIdentificationEnabled"          : @(idEn),
        @"BKUserCfgTouchIDLoginEnabled"                   : @(NO),
        @"BKUserCfgTouchIDApplePayEnabled"                : @(NO),
        @"BKUserCfgEffectiveTouchIDUnlockEnabled"         : @(u),
        @"BKUserCfgEffectiveTouchIDIdentificationEnabled" : @(idEn),
        @"BKUserCfgEffectiveTouchIDLoginEnabled"          : @(NO),
        @"BKUserCfgEffectiveTouchIDApplePayEnabled"       : @(NO),
    };
    if (reply) reply(cfg);
}

- (void)getSystemProtectedConfiguration:(unsigned long long)client replyBlock:(void (^)(NSDictionary *))reply {
    (void)client;
    os_unfair_lock_lock(&_lock);
    BOOL u = _unlockEnabled;
    BOOL idEn = _identEnabled;
    os_unfair_lock_unlock(&_lock);
    NSDictionary *cfg = @{
        @"BKSysCfgTouchIDEnabled"                   : @(YES),
        @"BKSysCfgTouchIDUnlockEnabled"             : @(u),
        @"BKSysCfgTouchIDIdentificationEnabled"     : @(idEn),
        @"BKSysCfgTouchIDLoginEnabled"              : @(NO),
        @"BKSysCfgTouchIDUnlockTokenMaxLifetime"    : @(172800),
    };
    if (reply) reply(cfg);
}

- (void)setProtectedConfiguration:(NSDictionary *)cfg user:(unsigned int)user options:(NSDictionary *)options async:(BOOL)async client:(unsigned long long)client replyBlock:(void (^)(int))reply {
    (void)user; (void)options; (void)async; (void)client;
    if ([cfg isKindOfClass:[NSDictionary class]]) {
        os_unfair_lock_lock(&_lock);
        id u = cfg[@"BKUserCfgTouchIDUnlockEnabled"];
        if ([u isKindOfClass:[NSNumber class]]) _unlockEnabled = [(NSNumber *)u boolValue];
        id idEn = cfg[@"BKUserCfgTouchIDIdentificationEnabled"];
        if ([idEn isKindOfClass:[NSNumber class]]) _identEnabled = [(NSNumber *)idEn boolValue];
        os_unfair_lock_unlock(&_lock);
    }
    if (reply) reply(0);
}

- (void)setSystemProtectedConfiguration:(NSDictionary *)cfg options:(NSDictionary *)options async:(BOOL)async client:(unsigned long long)client replyBlock:(void (^)(int))reply {
    (void)options; (void)async; (void)client;
    if ([cfg isKindOfClass:[NSDictionary class]]) {
        os_unfair_lock_lock(&_lock);
        id u = cfg[@"BKSysCfgTouchIDUnlockEnabled"];
        if ([u isKindOfClass:[NSNumber class]]) _unlockEnabled = [(NSNumber *)u boolValue];
        id idEn = cfg[@"BKSysCfgTouchIDIdentificationEnabled"];
        if ([idEn isKindOfClass:[NSNumber class]]) _identEnabled = [(NSNumber *)idEn boolValue];
        os_unfair_lock_unlock(&_lock);
    }
    if (reply) reply(0);
}

/* ---- Benign state / lifecycle stubs ---- */
- (void)startNewMatchAttempt:(unsigned long long)client replyBlock:(void (^)(int))reply { (void)client; if (reply) reply(0); }
- (void)notifyAppIsInactive:(BOOL)inactive client:(unsigned long long)client { (void)inactive; (void)client; }
- (void)notifyAppIsBackground:(BOOL)background client:(unsigned long long)client { (void)background; (void)client; }
- (void)logEventOrCode:(unsigned long long)code { (void)code; }
- (void)timestampEvent:(unsigned long long)event absoluteTime:(unsigned long long)time client:(unsigned long long)client replyBlock:(void (^)(int))reply { (void)event; (void)time; (void)client; if (reply) reply(0); }
- (void)suspendEnrollment:(BOOL)suspend client:(unsigned long long)client replyBlock:(void (^)(int))reply { (void)suspend; (void)client; if (reply) reply(0); }
- (void)dropUnlockToken:(unsigned long long)client replyBlock:(void (^)(int))reply { (void)client; if (reply) reply(0); }
- (void)forceBioLockoutForUser:(unsigned int)user options:(NSDictionary *)options client:(unsigned long long)client replyBlock:(void (^)(int))reply { (void)user; (void)options; (void)client; if (reply) reply(0); }
- (void)listAccessories:(unsigned long long)client replyBlock:(void (^)(int, NSArray *))reply { (void)client; if (reply) reply(0, @[]); }
- (void)isXARTAvailable:(unsigned long long)client replyBlock:(void (^)(BOOL))reply { (void)client; if (reply) reply(NO); }
- (void)isAriadneSignpostsEnabled:(unsigned long long)client replyBlock:(void (^)(BOOL))reply { (void)client; if (reply) reply(NO); }
- (void)getProvisioningState:(unsigned long long)client replyBlock:(void (^)(long long))reply { (void)client; if (reply) reply(1LL); }
- (void)getSensorCalibrationStatus:(unsigned long long)client replyBlock:(void (^)(long long))reply { (void)client; if (reply) reply(1LL); }
- (void)getExpressModeStateForUser:(unsigned int)user client:(unsigned long long)client replyBlock:(void (^)(int, long long))reply { (void)user; (void)client; if (reply) reply(0, 0LL); }
- (void)getPeriocularMatchState:(unsigned int)user client:(unsigned long long)client replyBlock:(void (^)(int, long long))reply { (void)user; (void)client; if (reply) reply(ENOTSUP, 0LL); }
- (void)isPeriocularEnrollmentSupported:(unsigned long long)client replyBlock:(void (^)(int, BOOL))reply { (void)client; if (reply) reply(0, NO); }
- (void)queryIdentityMigrationFailureForUser:(unsigned int)user clear:(BOOL)clear client:(unsigned long long)client replyBlock:(void (^)(int, BOOL))reply { (void)user; (void)clear; (void)client; if (reply) reply(0, NO); }
- (void)getLastMatchEvent:(unsigned long long)client replyBlock:(void (^)(int, NSDictionary *))reply {
    (void)client;
    os_unfair_lock_lock(&_lock);
    NSDictionary *ev = _lastMatchEvent;
    os_unfair_lock_unlock(&_lock);
    if (reply) reply(0, ev ?: @{});
}
- (void)setPreferencesValue:(NSObject *)value forKey:(NSString *)key client:(unsigned long long)client replyBlock:(void (^)(int))reply {
    (void)client;
    if (key.length > 0) {
        os_unfair_lock_lock(&_lock);
        if (value) _prefs[key] = value; else [_prefs removeObjectForKey:key];
        os_unfair_lock_unlock(&_lock);
    }
    if (reply) reply(0);
}
- (void)getPreferencesValueForKey:(NSString *)key client:(unsigned long long)client replyBlock:(void (^)(int, NSObject *))reply {
    (void)client;
    NSObject *v = nil;
    if (key.length > 0) {
        os_unfair_lock_lock(&_lock);
        v = _prefs[key];
        os_unfair_lock_unlock(&_lock);
    }
    if (reply) reply(0, v);
}
- (void)removeAllPreferencesWithClient:(unsigned long long)client replyBlock:(void (^)(int))reply {
    (void)client;
    os_unfair_lock_lock(&_lock);
    [_prefs removeAllObjects];
    os_unfair_lock_unlock(&_lock);
    if (reply) reply(0);
}
- (void)setUserDSID:(unsigned long long)dsid options:(NSDictionary *)options client:(unsigned long long)client replyBlock:(void (^)(int))reply { (void)dsid; (void)options; (void)client; if (reply) reply(ENOTSUP); }
- (void)registerDSID:(unsigned long long)dsid options:(NSDictionary *)options client:(unsigned long long)client replyBlock:(void (^)(int))reply { (void)dsid; (void)options; (void)client; if (reply) reply(ENOTSUP); }
- (void)resetAppleConnectCounter:(unsigned long long)client replyBlock:(void (^)(int))reply { (void)client; if (reply) reply(ENOTSUP); }
- (void)registerStoreToken:(NSData *)token client:(unsigned long long)client replyBlock:(void (^)(int))reply { (void)token; (void)client; if (reply) reply(ENOTSUP); }
- (void)getCountersignedStoreToken:(unsigned long long)client replyBlock:(void (^)(int, NSData *))reply { (void)client; if (reply) reply(ENOTSUP, nil); }
- (void)enableMatchAutoRetry:(BOOL)retry client:(unsigned long long)client replyBlock:(void (^)(int))reply { (void)retry; (void)client; if (reply) reply(ENOTSUP); }
- (void)pauseFaceDetectTimer:(BOOL)pause client:(unsigned long long)client replyBlock:(void (^)(int))reply { (void)pause; (void)client; if (reply) reply(ENOTSUP); }

/* ---- STRICT SECURITY REJECTION: ZERO raw image / template / debug / calibration export ---- */
- (void)prewarmCamera:(unsigned long long)camera client:(unsigned long long)client replyBlock:(void (^)(int))reply { (void)camera; (void)client; if (reply) reply(ENOTSUP); }
- (void)pullCalibrationData:(unsigned long long)client replyBlock:(void (^)(NSData *))reply { (void)client; if (reply) reply(nil); }
- (void)pullCaptureBuffer:(unsigned long long)client replyBlock:(void (^)(NSData *))reply { (void)client; if (reply) reply(nil); }
- (void)pullDebugImageData:(BOOL)raw rotated:(BOOL)rotated client:(unsigned long long)client replyBlock:(void (^)(NSData *, unsigned int, unsigned int))reply { (void)raw; (void)rotated; (void)client; if (reply) reply(nil, 0U, 0U); }
- (void)pullAlignmentData:(unsigned long long)client replyBlock:(void (^)(NSData *))reply { (void)client; if (reply) reply(nil); }
- (void)pullMatchPolicyInfoData:(unsigned long long)client replyBlock:(void (^)(NSData *))reply { (void)client; if (reply) reply(nil); }
- (void)getCalibrationDataInfo:(unsigned long long)client replyBlock:(void (^)(NSData *))reply { (void)client; if (reply) reply(nil); }
- (void)getNodeTopologyForIdentity:(id)identity client:(unsigned long long)client replyBlock:(void (^)(NSData *))reply { (void)identity; (void)client; if (reply) reply(nil); }
- (void)setTemplate:(NSData *)tmpl forIdentity:(id)identity client:(unsigned long long)client replyBlock:(void (^)(int))reply { (void)tmpl; (void)identity; (void)client; if (reply) reply(ENOTSUP); }
- (void)setDebugImages:(BOOL)enable client:(unsigned long long)client replyBlock:(void (^)(int))reply { (void)enable; (void)client; if (reply) reply(ENOTSUP); }
- (void)removePeriocularTemplatesWithOptions:(NSDictionary *)options async:(BOOL)async client:(unsigned long long)client replyBlock:(void (^)(int))reply { (void)options; (void)async; (void)client; if (reply) reply(ENOTSUP); }
- (void)getLogs:(BOOL)raw client:(unsigned long long)client replyBlock:(void (^)(NSArray *, NSDictionary *))reply { (void)raw; (void)client; if (reply) reply(nil, nil); }
- (void)fileRadarWithLogs:(NSArray *)logs description:(NSString *)description client:(unsigned long long)client replyBlock:(void (^)(BOOL))reply { (void)logs; (void)description; (void)client; if (reply) reply(NO); }
- (void)diagnostics:(int)diag options:(NSDictionary *)options client:(unsigned long long)client replyBlock:(void (^)(int, BOOL, NSDictionary *))reply { (void)diag; (void)options; (void)client; if (reply) reply(ENOTSUP, NO, nil); }

@end

/* ============================================================================
 * Exported Plugin Entry Points (matching biometrickitd @ 0x1000009e8 & libBKDM2)
 * ============================================================================ */

static NSXPCListener   *gBkdmListener = nil;
static PdxBKDM1Server  *gBkdmServer   = nil;
static dispatch_queue_t gBkdmQueue    = nil;

__attribute__((visibility("default")))
int BKDMInitialize(void) {
    @autoreleasepool {
        if (bkdm_disabled_by_rollback()) {
            BKDM_LOG_INFO("BKDMInitialize skipped: rollback switch active");
            return ENODEV; /* 0x13: biometrickitd cleanly dlcloses & skips module */
        }
        if (gBkdmListener != nil) {
            return 0;
        }
        NSXPCListener *listener = ((id (*)(id, SEL, NSString *))objc_msgSend)(
            [NSXPCListener alloc], sel_registerName("initWithMachServiceName:"), @"com.apple.biometrickitd");
        if (!listener) {
            BKDM_LOG_ERROR("BKDMInitialize failed: initWithMachServiceName returned nil");
            return EINVAL; /* 0x16 */
        }
        PdxBKDM1Server *server = [[PdxBKDM1Server alloc] init];
        if (!server) {
            BKDM_LOG_ERROR("BKDMInitialize failed: PdxBKDM1Server alloc failed");
            return EINVAL;
        }
        dispatch_queue_t q = dispatch_queue_create("com.apple.biometrickitd.xpcListenerQueue", DISPATCH_QUEUE_SERIAL);
        if (!q) {
            BKDM_LOG_ERROR("BKDMInitialize failed: dispatch_queue_create failed");
            return EINVAL;
        }

        listener.delegate = server;
        if ([listener respondsToSelector:@selector(_setQueue:)]) {
            [listener _setQueue:q];
        }
        gBkdmQueue    = q;
        gBkdmServer   = server;
        gBkdmListener = listener;

        [server startKernelBridge];
        [listener resume];
        BKDM_LOG_INFO("BKDMInitialize succeeded (ABI v%u)", (unsigned)PDX_FP_BRIDGE_ABI_VERSION);
        return 0;
    }
}

__attribute__((visibility("default")))
void BKDMTerminate(void) {
    @autoreleasepool {
        if (gBkdmListener) {
            [gBkdmListener invalidate];
            gBkdmListener = nil;
        }
        if (gBkdmServer) {
            [gBkdmServer stopKernelBridge];
            gBkdmServer = nil;
        }
        gBkdmQueue = nil;
    }
}
