// SPDX-License-Identifier: BSD-2-Clause-Patent
// The sheng built-in audio device for the iOS audio server (NM-R72 c131 Pack C-3):
//   - "Speaker"    (kDevice=2,   output 2ch stereo, volume kVolume=5 element 0, default output)
//   - "DigitalMic" (kMicDevice=6, input 1ch mono, data source kMicSrc=7 'mc01' "Bottom", default input)
//   - "Receiver"   (kReceiver=8, output 2ch mono-to-amp0 earpiece, volume kRcvVolume=10 element 3, call-route only)
// All three share one non-zero clock domain ('shng'), 'pvpr'=1, and one host timeline (out_anchor_host).
// Low-latency voice mode (<= 60 ms RTT) activates automatically for Receiver or full-duplex Mic+Speaker calls,
// and Receiver<->Speaker transitions hot-switch CS35L45 digital attenuation/mute without restarting PLLs.
#include <CoreAudio/AudioServerPlugIn.h>
#include <TargetConditionals.h>
#include <CoreFoundation/CoreFoundation.h>
#include <dlfcn.h>
#if __has_feature(ptrauth_calls)
#include <ptrauth.h>
#endif
#include <IOKit/IOKitLib.h>
#include <mach/mach_time.h>
#include <mach/mach.h>
#include <mach/thread_policy.h>
#include <math.h>
#include <stddef.h>
#include <pthread.h>
#include <stdatomic.h>
#include <string.h>
#include <os/log.h>
#include "ShengAudioAbi.h"

enum {
    kPlugIn = kAudioObjectPlugInObject,
    kDevice = 2,
    kOutStream = 3,
    kInStream = 4,
    kVolume = 5,
    kMicDevice = 6,
    kMicSrc = 7,         // NM-R71 c6: DigitalMic's data source selector control ('mc01' "Bottom")
    kReceiver = 8,       // NM-R72 c131: VirtualAudio DeviceFactory UID "Receiver" -> Device_Receiver_Aspen -> Built-In Receiver
    kRcvOutStream = 9,   // Receiver output stream (2ch Float32; kernel routes mono to amp0 slot 0, zeroes amp1 slot 1)
    kRcvVolume = 10,     // Receiver output volume control (element 3 = Built-In Receiver in VirtualAudio Device_Receiver_Aspen)
    kMaxObject = kRcvVolume
};
// The iOS SDK leaves out the data source selectors (macOS AudioHardware.h values).
#define kAudioDevicePropertyDataSource 0x73737263u                  // 'ssrc'
#define kAudioDevicePropertyDataSources 0x73736323u                 // 'ssc#'
#define kAudioDevicePropertyDataSourceNameForIDCFString 0x6c73636eu // 'lscn'
#define kAudioDevicePropertyVoiceProcessingSupported 0x70767072u    // 'pvpr'
#define kClockDomain 0x73686e67u // 'shng': shared non-zero clock domain for Speaker + DigitalMic + Receiver
#define kMicSource 0x6d633031u   // 'mc01': the only input data source of the DigitalMic device (bottom mic, DMIC1)
#define kReceiverVolumeElement 3u // VirtualAudio Device_Receiver_Aspen Built-In Receiver ('prec') output volume element
#define kPlugInBundleID "org.unixnu.sheng.audio"
#define kDeviceUID "Speaker"     // NM-R50 c35: VirtualAudio DeviceFactory UID -> Device_Speaker_Aspen -> Built-In Speaker
#define kMicUID "DigitalMic"     // NM-R71 c1:  VirtualAudio DeviceFactory UID -> Device_DigitalMic_Aspen -> Built-In Mic
#define kReceiverUID "Receiver"  // NM-R72 c131: VirtualAudio DeviceFactory UID -> Device_Receiver_Aspen -> Built-In Receiver
#define kModelUID "ShengAudioModel"
static const Float64 kRate = SHENG_AUDIO_RATE;
static const UInt32 kZeroPeriod = SHENG_AUDIO_RING_FRAMES;
static uint64_t gZeroOrigin, gZeroSeed;

static AudioServerPlugInHostRef gHost;
static pthread_mutex_t gLock = PTHREAD_MUTEX_INITIALIZER;
static atomic_uint gRefs = 1;
static io_connect_t gConnect;
static ShengAudioControl *gControl;
static int16_t *gOut, *gIn;
static UInt32 gIoUsers, gSpeakerUsers, gRcvUsers, gMicUsers;
static AudioObjectID gLastOutDevice = kDevice;
static atomic_uint gActiveRoute = ShengAudioRouteSpeaker;
static atomic_uint gVoiceMode = 0;
static Float32 gVolume = 1.0f;    // Speaker volume control scalar (0..1)
static Float32 gRcvVolume = 1.0f; // Receiver volume control scalar (0..1, layered on top of -14 dB amp0 hardware trim)
static Float64 gHostTicksPerFrame;
static void setHostClock(void);

// ---- Kernel service ------------------------------------------------------------------------------------------------------------
static int mapType(uint32_t type, void **out) {
    mach_vm_address_t address = 0;
    mach_vm_size_t size = 0;
    if (IOConnectMapMemory64(gConnect, type, mach_task_self(), &address, &size, kIOMapAnywhere) != kIOReturnSuccess) return -1;
    *out = (void *)(uintptr_t)address;
    return 0;
}
static int connectService(void) {
    if (gControl) return 0;
    io_service_t service = IOServiceGetMatchingService(kIOMainPortDefault, IOServiceMatching(SHENG_AUDIO_CLASS));
    if (!service) return -1;
    kern_return_t kr = IOServiceOpen(service, mach_task_self(), 0, &gConnect);
    IOObjectRelease(service);
    if (kr != KERN_SUCCESS) return -1;
    void *control = NULL, *out = NULL, *in = NULL;
    if (mapType(ShengAudioMemoryControl, &control) || mapType(ShengAudioMemoryOutput, &out) || mapType(ShengAudioMemoryInput, &in)) {
        IOServiceClose(gConnect); gConnect = 0; return -1;
    }
    ShengAudioControl *c = control;
    if (c->magic != SHENG_AUDIO_MAGIC || c->version != SHENG_AUDIO_VERSION) {IOServiceClose(gConnect); gConnect = 0; return -1;}
    gOut = out; gIn = in; gControl = c;
    gHostTicksPerFrame = (Float64)c->ticks_per_frame_q32 / 4294967296.0;
    setHostClock();
    return 0;
}
static kern_return_t call(uint32_t selector) {return gConnect ? IOConnectCallScalarMethod(gConnect, selector, NULL, 0, NULL, NULL) : KERN_FAILURE;}
static kern_return_t callScalar(uint32_t selector, uint64_t value) {
    return gConnect ? IOConnectCallScalarMethod(gConnect, selector, &value, 1, NULL, NULL) : KERN_FAILURE;
}

static void setHostClock(void) {
    ShengAudioDiag *diag = (ShengAudioDiag *)((uint8_t *)gControl + SHENG_AUDIO_DIAG_OFFSET);
#if TARGET_OS_OSX
    diag->host_clock_result = -2;
    return;
#endif
    void *const signed_symbol = dlsym(RTLD_DEFAULT, "AudioGetHostClockFrequency");
#if __has_feature(ptrauth_calls)
    const uintptr_t symbol = (uintptr_t)ptrauth_strip(signed_symbol, ptrauth_key_function_pointer);
    Float64 (*frequency)(void) = (Float64 (*)(void))signed_symbol;
#else
    const uintptr_t symbol = (uintptr_t)signed_symbol & (((uintptr_t)1 << 47) - 1);
    Float64 (*frequency)(void) = (Float64 (*)(void))symbol;
#endif
    if (!symbol) {diag->host_clock_result = -1; return;}
    const uint32_t *code = (const uint32_t *)symbol, adrp = code[0], ldr = code[1];
    if ((adrp & 0x9f000000u) != 0x90000000u || (ldr & 0xffc00000u) != 0xfd400000u || ((ldr >> 5) & 31) != (adrp & 31)) {
        diag->host_clock_result = -1;
        return;
    }
    int64_t page = (int64_t)(((adrp >> 5) & 0x7ffffu) << 2 | ((adrp >> 29) & 3u));
    if (page & (1 << 20)) page -= 1 << 21;
    const uint64_t address = ((uintptr_t)code & ~(uintptr_t)0xfff) + (uint64_t)(page << 12) + ((ldr >> 10) & 0xfffu) * 8;
    const kern_return_t r = IOConnectCallScalarMethod(gConnect, ShengAudioSetHostClock, &address, 1, NULL, NULL);
    diag->host_clock_result = r;
    diag->host_clock = (uint32_t)frequency();
}

// ---- Helpers ---------------------------------------------------------------------------------------------------------------------
static AudioStreamBasicDescription format(UInt32 channels) {
    AudioStreamBasicDescription f = {0};
    f.mSampleRate = kRate;
    f.mFormatID = kAudioFormatLinearPCM;
    f.mFormatFlags = kAudioFormatFlagIsFloat | kAudioFormatFlagsNativeEndian | kAudioFormatFlagIsPacked;
    f.mBytesPerPacket = 4 * channels; f.mFramesPerPacket = 1; f.mBytesPerFrame = 4 * channels;
    f.mChannelsPerFrame = channels; f.mBitsPerChannel = 32;
    return f;
}
#define REPLY(type, value) do { if (inDataSize < sizeof(type)) return kAudioHardwareBadPropertySizeError; *(type *)outData = (value); *outDataSize = sizeof(type); return 0; } while (0)
#define REPLY_STR(text) REPLY(CFStringRef, CFSTR(text))

static UInt32 voiceLeadFrames(void) {
    UInt32 lf = gControl ? gControl->voice_lead_frames : SHENG_AUDIO_VOICE_LEAD_DEF_FRAMES;
    if (lf < SHENG_AUDIO_VOICE_LEAD_MIN_FRAMES) lf = SHENG_AUDIO_VOICE_LEAD_MIN_FRAMES;
    if (lf > SHENG_AUDIO_VOICE_LEAD_MAX_FRAMES) lf = SHENG_AUDIO_VOICE_LEAD_MAX_FRAMES;
    return lf;
}
static UInt32 normalLeadFrames(void) {
    return gControl && gControl->lead_frames ? gControl->lead_frames : SHENG_AUDIO_OUT_LEAD_NORMAL;
}
static UInt32 deviceLatencyFrames(AudioObjectID o) {
    if (o == kMicDevice || o == kReceiver) return SHENG_AUDIO_VOICE_DEV_LATENCY;
    if (atomic_load(&gVoiceMode) != 0) return SHENG_AUDIO_VOICE_DEV_LATENCY;
    return normalLeadFrames();
}
static UInt32 deviceSafetyOffsetFrames(AudioObjectID o) {
    if (o == kMicDevice) return SHENG_AUDIO_IN_SAFETY_VOICE;
    if (o == kReceiver || atomic_load(&gVoiceMode) != 0) return voiceLeadFrames();
    return normalLeadFrames() + 2 * SHENG_AUDIO_PERIOD_FRAMES;
}

// ---- IUnknown --------------------------------------------------------------------------------------------------------------------
static HRESULT QueryInterface(void *self, REFIID uuid, LPVOID *out);
static ULONG AddRef(void *self) {(void)self; return atomic_fetch_add(&gRefs, 1) + 1;}
static ULONG Release(void *self) {(void)self; UInt32 r = atomic_load(&gRefs); if (r) r = atomic_fetch_sub(&gRefs, 1) - 1; return r;}

#include <mach-o/dyld.h>
#include <mach-o/loader.h>
#include <sys/mman.h>
static void keepImageResident(void) {
    Dl_info info;
    if (!dladdr((const void *)&keepImageResident, &info) || !info.dli_fbase) return;
    const struct mach_header_64 *header = info.dli_fbase;
    if (header->magic != MH_MAGIC_64) return;
    intptr_t slide = 0;
    const struct load_command *command = (const struct load_command *)(header + 1);
    const struct load_command *first = command;
    for (uint32_t i = 0; i < header->ncmds; ++i, command = (const struct load_command *)((const uint8_t *)command + command->cmdsize)) {
        const struct segment_command_64 *segment = (const struct segment_command_64 *)command;
        if (command->cmd == LC_SEGMENT_64 && !strcmp(segment->segname, "__TEXT")) slide = (intptr_t)header - (intptr_t)segment->vmaddr;
    }
    command = first;
    for (uint32_t i = 0; i < header->ncmds; ++i, command = (const struct load_command *)((const uint8_t *)command + command->cmdsize)) {
        const struct segment_command_64 *segment = (const struct segment_command_64 *)command;
        if (command->cmd != LC_SEGMENT_64 || !segment->vmsize || !strcmp(segment->segname, "__LINKEDIT")) continue;
        (void)mlock((const void *)(uintptr_t)(segment->vmaddr + (uint64_t)slide), (size_t)segment->vmsize);
    }
}
static OSStatus Initialize(AudioServerPlugInDriverRef d, AudioServerPlugInHostRef host) {
    keepImageResident();
    (void)d;
    gHost = host;
    pthread_mutex_lock(&gLock);
    const int connected = connectService();
    pthread_mutex_unlock(&gLock);
    os_log_error(OS_LOG_DEFAULT, "ShengAudio: loaded (c131 spk+rcv+mic), service %{public}s", connected ? "not connected" : "connected");
    if (gControl) {
        ShengAudioDiag *diag = (ShengAudioDiag *)((uint8_t *)gControl + SHENG_AUDIO_DIAG_OFFSET);
        diag->loads += 1;
        diag->volume_milli = (UInt32)(gVolume * 1000.0f);
        diag->rcv_volume_milli = (UInt32)(gRcvVolume * 1000.0f);
    }
    return 0;
}
static OSStatus CreateDevice(AudioServerPlugInDriverRef d, CFDictionaryRef desc, const AudioServerPlugInClientInfo *c, AudioObjectID *o) {(void)d; (void)desc; (void)c; (void)o; return kAudioHardwareUnsupportedOperationError;}
static OSStatus DestroyDevice(AudioServerPlugInDriverRef d, AudioObjectID o) {(void)d; (void)o; return kAudioHardwareUnsupportedOperationError;}
static OSStatus AddDeviceClient(AudioServerPlugInDriverRef d, AudioObjectID o, const AudioServerPlugInClientInfo *c) {(void)d; (void)o; (void)c; return 0;}
static OSStatus RemoveDeviceClient(AudioServerPlugInDriverRef d, AudioObjectID o, const AudioServerPlugInClientInfo *c) {(void)d; (void)o; (void)c; return 0;}
static OSStatus PerformDeviceConfigurationChange(AudioServerPlugInDriverRef d, AudioObjectID o, UInt64 a, void *i) {(void)d; (void)o; (void)a; (void)i; return 0;}
static OSStatus AbortDeviceConfigurationChange(AudioServerPlugInDriverRef d, AudioObjectID o, UInt64 a, void *i) {(void)d; (void)o; (void)a; (void)i; return 0;}

// ---- Properties ------------------------------------------------------------------------------------------------------------------
static Boolean HasProperty(AudioServerPlugInDriverRef d, AudioObjectID o, pid_t pid, const AudioObjectPropertyAddress *a);
static OSStatus GetPropertyDataSize(AudioServerPlugInDriverRef d, AudioObjectID o, pid_t pid, const AudioObjectPropertyAddress *a,
                                    UInt32 qs, const void *q, UInt32 *size);
static OSStatus GetPropertyData(AudioServerPlugInDriverRef d, AudioObjectID o, pid_t pid, const AudioObjectPropertyAddress *a, UInt32 qs,
                                const void *q, UInt32 inDataSize, UInt32 *outDataSize, void *outData);

static void trace(AudioObjectID o, const AudioObjectPropertyAddress *a, UInt32 kind, OSStatus r) {
    if (!gControl) return;
    ShengAudioTrace *tr = (ShengAudioTrace *)((uint8_t *)gControl + SHENG_AUDIO_TRACE_OFFSET);
    const UInt32 info = (UInt32)o << 24 | (a->mScope >> 24) << 16 | kind | (r ? 2u : 0u);
    const UInt32 n = tr->count < SHENG_AUDIO_TRACE_SLOTS ? tr->count : SHENG_AUDIO_TRACE_SLOTS;
    for (UInt32 i = 0; i < n; ++i) if (tr->entry[i][0] == a->mSelector && tr->entry[i][1] == info) return;
    if (n < SHENG_AUDIO_TRACE_SLOTS) {tr->entry[n][0] = a->mSelector; tr->entry[n][1] = info; tr->count = n + 1;}
}

static OSStatus IsPropertySettable(AudioServerPlugInDriverRef d, AudioObjectID o, pid_t pid, const AudioObjectPropertyAddress *a, Boolean *out) {
    (void)d; (void)pid;
    *out = ((o == kVolume || o == kRcvVolume) &&
            (a->mSelector == kAudioLevelControlPropertyScalarValue || a->mSelector == kAudioLevelControlPropertyDecibelValue)) ||
           ((o == kOutStream || o == kRcvOutStream || o == kInStream) &&
            (a->mSelector == kAudioStreamPropertyVirtualFormat || a->mSelector == kAudioStreamPropertyPhysicalFormat ||
             a->mSelector == kAudioStreamPropertyIsActive)) ||
           ((o == kDevice || o == kReceiver || o == kMicDevice) && a->mSelector == kAudioDevicePropertyNominalSampleRate) ||
           (o == kMicDevice && a->mSelector == kAudioDevicePropertyDataSource) ||
           (o == kMicSrc && a->mSelector == kAudioSelectorControlPropertyCurrentItem);
    return HasProperty(d, o, pid, a) ? 0 : kAudioHardwareUnknownPropertyError;
}

static const Float32 kMinDb = -36.0f;
static Float32 toDb(Float32 scalar) {const Float32 r = 1.0f - (scalar < 0 ? 0 : scalar > 1 ? 1 : scalar); return kMinDb * r * r;}
static Float32 toScalar(Float32 db) {return db <= kMinDb ? 0.0f : db >= 0 ? 1.0f : 1.0f - sqrtf(db / kMinDb);}
static Float32 gainFor(Float32 scalar) {return scalar <= 0.0f ? 0.0f : powf(10.0f, toDb(scalar) / 20.0f);}

// VirtualAudio compares the entire selected-ID array. Both views share gLock.
// The sole physical input stays mc01. Bound selection by GetPropertyDataSize's scratch buffer.
enum { kPropertyScratchBytes = 1024 };
static UInt32 gMicSelection[kPropertyScratchBytes / sizeof(UInt32)] = {kMicSource};
static UInt32 gMicSelectionBytes = sizeof(UInt32);

static OSStatus readMicSelection(UInt32 capacity, UInt32 *size, void *data) {
    pthread_mutex_lock(&gLock);
    const UInt32 bytes = gMicSelectionBytes;
    const Boolean fits = capacity >= bytes && (bytes == 0 || data != NULL);
    if (fits && bytes) memcpy(data, gMicSelection, bytes);
    pthread_mutex_unlock(&gLock);
    if (!fits) return kAudioHardwareBadPropertySizeError;
    *size = bytes;
    return 0;
}

static OSStatus setProperty(AudioObjectID o, const AudioObjectPropertyAddress *a, UInt32 size, const void *data) {
    if ((o == kVolume || o == kRcvVolume) && size >= sizeof(Float32)) {
        Float32 v = *(const Float32 *)data;
        if (a->mSelector == kAudioLevelControlPropertyDecibelValue) v = toScalar(v);
        else if (a->mSelector != kAudioLevelControlPropertyScalarValue) return kAudioHardwareUnknownPropertyError;
        v = v < 0 ? 0 : v > 1 ? 1 : v;
        if (o == kRcvVolume) gRcvVolume = v;
        else gVolume = v;
        if (gControl) {
            ShengAudioDiag *diag = (ShengAudioDiag *)((uint8_t *)gControl + SHENG_AUDIO_DIAG_OFFSET);
            if (o == kRcvVolume) {
                diag->rcv_volume_milli = (UInt32)(v * 1000.0f);
                diag->rcv_volume_sets += 1;
            } else {
                diag->volume_milli = (UInt32)(v * 1000.0f);
                diag->volume_sets += 1;
            }
        }
        AudioObjectPropertyAddress changed[2] = {{kAudioLevelControlPropertyScalarValue, kAudioObjectPropertyScopeGlobal, kAudioObjectPropertyElementMain},
                                                 {kAudioLevelControlPropertyDecibelValue, kAudioObjectPropertyScopeGlobal, kAudioObjectPropertyElementMain}};
        if (gHost) gHost->PropertiesChanged(gHost, o, 2, changed);
        return 0;
    }
    if ((o == kOutStream || o == kRcvOutStream || o == kInStream) &&
        (a->mSelector == kAudioStreamPropertyVirtualFormat || a->mSelector == kAudioStreamPropertyPhysicalFormat)) {
        const AudioStreamBasicDescription expected = format(o == kInStream ? 1u : 2u);
        if (!data || size < sizeof expected || memcmp(data, &expected, sizeof expected))
            return kAudioDeviceUnsupportedFormatError;
        // The stream is fixed. Acknowledge even an idempotent SET so a
        // synchronizer can re-enter the matching GET without holding gLock.
        AudioObjectPropertyAddress changed = {a->mSelector, kAudioObjectPropertyScopeGlobal, kAudioObjectPropertyElementMain};
        if (gHost) gHost->PropertiesChanged(gHost, o, 1, &changed);
        return 0;
    }
    if ((o == kDevice || o == kReceiver || o == kMicDevice) && a->mSelector == kAudioDevicePropertyNominalSampleRate)
        return size >= sizeof(Float64) && *(const Float64 *)data == kRate ? 0 : kAudioDeviceUnsupportedFormatError;
    if ((o == kMicDevice && a->mSelector == kAudioDevicePropertyDataSource && a->mScope != kAudioObjectPropertyScopeOutput) ||
        (o == kMicSrc && a->mSelector == kAudioSelectorControlPropertyCurrentItem)) {
        if (size > sizeof(gMicSelection) || size % sizeof(UInt32) || (size && !data))
            return kAudioHardwareBadPropertySizeError;
        pthread_mutex_lock(&gLock);
        const Boolean changed = size != gMicSelectionBytes || (size && memcmp(gMicSelection, data, size) != 0);
        if (changed) {
            if (size) memcpy(gMicSelection, data, size);
            gMicSelectionBytes = size;
        }
        pthread_mutex_unlock(&gLock);
        // The host may synchronously read either view during notification.
        if (changed && gHost) {
            const AudioObjectPropertyAddress item = {kAudioSelectorControlPropertyCurrentItem,
                kAudioObjectPropertyScopeGlobal, kAudioObjectPropertyElementMain};
            const AudioObjectPropertyAddress source = {kAudioDevicePropertyDataSource,
                kAudioObjectPropertyScopeInput, kAudioObjectPropertyElementMain};
            gHost->PropertiesChanged(gHost, kMicSrc, 1, &item);
            gHost->PropertiesChanged(gHost, kMicDevice, 1, &source);
        }
        return 0;
    }
    if ((o == kOutStream || o == kRcvOutStream || o == kInStream) && a->mSelector == kAudioStreamPropertyIsActive)
        return size >= sizeof(UInt32) ? 0 : kAudioHardwareBadPropertySizeError;
    return kAudioHardwareUnknownPropertyError;
}

static OSStatus SetPropertyData(AudioServerPlugInDriverRef d, AudioObjectID o, pid_t pid, const AudioObjectPropertyAddress *a, UInt32 qs,
                                const void *q, UInt32 size, const void *data) {
    (void)d; (void)pid; (void)qs; (void)q;
    const OSStatus r = setProperty(o, a, size, data);
    trace(o, a, 1, r);
    return r;
}

static Boolean HasProperty(AudioServerPlugInDriverRef d, AudioObjectID o, pid_t pid, const AudioObjectPropertyAddress *a) {
    UInt32 size = 0;
    return GetPropertyDataSize(d, o, pid, a, 0, NULL, &size) == 0;
}

static OSStatus GetPropertyDataSize(AudioServerPlugInDriverRef d, AudioObjectID o, pid_t pid, const AudioObjectPropertyAddress *a,
                                    UInt32 qs, const void *q, UInt32 *size) {
    UInt8 scratch[kPropertyScratchBytes];
    UInt32 written = 0;
    OSStatus r = GetPropertyData(d, o, pid, a, qs, q, sizeof scratch, &written, scratch);
    if (r == 0) *size = written;
    return r;
}

static UInt32 objects(AudioObjectID o, AudioObjectPropertyScope scope, AudioObjectID *list) {
    UInt32 n = 0;
    if (o == kPlugIn) {list[n++] = kDevice; list[n++] = kMicDevice; list[n++] = kReceiver;}
    else if (o == kDevice) {
        if (scope != kAudioObjectPropertyScopeInput) {list[n++] = kOutStream; list[n++] = kVolume;}
    } else if (o == kReceiver) {
        if (scope != kAudioObjectPropertyScopeInput) {list[n++] = kRcvOutStream; list[n++] = kRcvVolume;}
    } else if (o == kMicDevice) {
        if (scope != kAudioObjectPropertyScopeOutput) {list[n++] = kInStream; list[n++] = kMicSrc;}
    }
    return n;
}

static OSStatus propertyData(AudioObjectID o, const AudioObjectPropertyAddress *a, UInt32 qs, const void *q, UInt32 inDataSize,
                             UInt32 *outDataSize, void *outData) {
    const AudioObjectPropertySelector s = a->mSelector;
    if (o <= kMaxObject && (s == kAudioObjectPropertyCustomPropertyInfoList || ((s == kAudioPlugInPropertyBoxList ||
        s == kAudioPlugInPropertyClockDeviceList) && o == kPlugIn) ||
        ((s == 'taps') && (o == kOutStream || o == kRcvOutStream || o == kInStream)))) {
        *outDataSize = 0;
        return 0;
    }
    switch (o) {
    case kPlugIn:
        switch (s) {
        case kAudioObjectPropertyBaseClass: REPLY(AudioClassID, kAudioObjectClassID);
        case kAudioObjectPropertyClass: REPLY(AudioClassID, kAudioPlugInClassID);
        case kAudioObjectPropertyOwner: REPLY(AudioObjectID, kAudioObjectUnknown);
        case kAudioObjectPropertyManufacturer: REPLY_STR("UniXNU");
        case kAudioObjectPropertyOwnedObjects:
        case kAudioPlugInPropertyDeviceList: {
            AudioObjectID list[4];
            const UInt32 n = objects(kPlugIn, kAudioObjectPropertyScopeGlobal, list);
            UInt32 out = 0;
            for (; out < n && (out + 1) * sizeof(AudioObjectID) <= inDataSize; ++out) ((AudioObjectID *)outData)[out] = list[out];
            *outDataSize = out * (UInt32)sizeof(AudioObjectID); return 0;
        }
        case kAudioPlugInPropertyTranslateUIDToDevice: {
            CFStringRef uid = qs >= sizeof(CFStringRef) ? *(const CFStringRef *)q : NULL;
            AudioObjectID match = kAudioObjectUnknown;
            if (uid) {
                if (CFStringCompare(uid, CFSTR(kDeviceUID), 0) == kCFCompareEqualTo) match = kDevice;
                else if (CFStringCompare(uid, CFSTR(kMicUID), 0) == kCFCompareEqualTo) match = kMicDevice;
                else if (CFStringCompare(uid, CFSTR(kReceiverUID), 0) == kCFCompareEqualTo) match = kReceiver;
            }
            REPLY(AudioObjectID, match);
        }
        case kAudioPlugInPropertyResourceBundle: REPLY_STR("");
        default: return kAudioHardwareUnknownPropertyError;
        }
    case kDevice:
    case kMicDevice:
    case kReceiver:
        switch (s) {
        case kAudioObjectPropertyBaseClass: REPLY(AudioClassID, kAudioObjectClassID);
        case kAudioObjectPropertyClass: REPLY(AudioClassID, kAudioDeviceClassID);
        case kAudioObjectPropertyOwner: REPLY(AudioObjectID, kPlugIn);
        case kAudioObjectPropertyName:
            if (o == kMicDevice) REPLY_STR("Digital Mic");
            if (o == kReceiver) REPLY_STR("Receiver");
            REPLY_STR("Speaker");
        case kAudioObjectPropertyManufacturer: REPLY_STR("UniXNU");
        case kAudioDevicePropertyDeviceUID:
            if (o == kMicDevice) REPLY_STR(kMicUID);
            if (o == kReceiver) REPLY_STR(kReceiverUID);
            REPLY_STR(kDeviceUID);
        case kAudioDevicePropertyModelUID: REPLY_STR(kModelUID);
        case kAudioObjectPropertyModelName:
            if (o == kMicDevice) REPLY_STR("Digital Mic");
            if (o == kReceiver) REPLY_STR("Receiver");
            REPLY_STR("Speaker");
        case kAudioObjectPropertySerialNumber: REPLY_STR("0001");
        case kAudioObjectPropertyFirmwareVersion: REPLY_STR("1.0");
        case kAudioObjectPropertyIdentify: REPLY(UInt32, 0);
        case 'accs': REPLY(UInt32, 0);
        case 'auto': REPLY(UInt32, 0);
        case kAudioObjectPropertyElementName: REPLY_STR("");
        case kAudioDevicePropertyConfigurationApplication: REPLY_STR("com.apple.Preferences");
        case kAudioDevicePropertyTransportType: REPLY(UInt32, kAudioDeviceTransportTypeBuiltIn);
        case kAudioDevicePropertyRelatedDevices: REPLY(AudioObjectID, o);
        case kAudioDevicePropertyClockDomain: REPLY(UInt32, kClockDomain);
        case kAudioDevicePropertyVoiceProcessingSupported: REPLY(UInt32, 1);
        case kAudioDevicePropertyDeviceIsAlive: REPLY(UInt32, 1);
        case kAudioDevicePropertyDeviceIsRunning:
            REPLY(UInt32, (o == kMicDevice ? gMicUsers : o == kReceiver ? gRcvUsers : gSpeakerUsers) > 0);
        // Only Speaker (output) and DigitalMic (input) may be default media/system devices; Receiver is call-route only.
        case kAudioDevicePropertyDeviceCanBeDefaultDevice: REPLY(UInt32, o != kReceiver);
        case kAudioDevicePropertyDeviceCanBeDefaultSystemDevice: REPLY(UInt32, o != kReceiver);
        case kAudioDevicePropertyLatency: REPLY(UInt32, deviceLatencyFrames(o));
        case kAudioDevicePropertySafetyOffset: REPLY(UInt32, deviceSafetyOffsetFrames(o));
        case kAudioDevicePropertyNominalSampleRate: REPLY(Float64, kRate);
        case kAudioDevicePropertyAvailableNominalSampleRates: REPLY(AudioValueRange, ((AudioValueRange){kRate, kRate}));
        case kAudioDevicePropertyIsHidden: REPLY(UInt32, 0);
        case kAudioDevicePropertyZeroTimeStampPeriod: REPLY(UInt32, kZeroPeriod);
        case kAudioDevicePropertyClockIsStable: REPLY(UInt32, 1);
        case kAudioDevicePropertyClockAlgorithm: REPLY(UInt32, kAudioDeviceClockAlgorithmRaw);
        case kAudioDevicePropertyPreferredChannelsForStereo: {
            if (inDataSize < 2 * sizeof(UInt32)) return kAudioHardwareBadPropertySizeError;
            ((UInt32 *)outData)[0] = 1; ((UInt32 *)outData)[1] = (o == kMicDevice || a->mScope == kAudioObjectPropertyScopeInput) ? 1 : 2;
            *outDataSize = 2 * sizeof(UInt32); return 0;
        }
        case kAudioDevicePropertyPreferredChannelLayout: {
            const UInt32 channels = (o == kMicDevice || a->mScope == kAudioObjectPropertyScopeInput) ? 1 : 2;
            const UInt32 bytes = (UInt32)(offsetof(AudioChannelLayout, mChannelDescriptions) + channels * sizeof(AudioChannelDescription));
            if (inDataSize < bytes) return kAudioHardwareBadPropertySizeError;
            AudioChannelLayout *l = outData;
            memset(l, 0, bytes);
            l->mChannelLayoutTag = kAudioChannelLayoutTag_UseChannelDescriptions;
            l->mNumberChannelDescriptions = channels;
            l->mChannelDescriptions[0].mChannelLabel = channels == 1 ? kAudioChannelLabel_Mono : kAudioChannelLabel_Left;
            if (channels == 2) l->mChannelDescriptions[1].mChannelLabel = kAudioChannelLabel_Right;
            *outDataSize = bytes; return 0;
        }
        case kAudioDevicePropertyDataSource:
            if (o != kMicDevice || a->mScope == kAudioObjectPropertyScopeOutput) return kAudioHardwareUnknownPropertyError;
            return readMicSelection(inDataSize, outDataSize, outData);
        case kAudioDevicePropertyDataSources:
            if (o != kMicDevice || a->mScope == kAudioObjectPropertyScopeOutput) return kAudioHardwareUnknownPropertyError;
            REPLY(UInt32, kMicSource);
        case kAudioDevicePropertyDataSourceNameForIDCFString:
            if (o != kMicDevice || a->mScope == kAudioObjectPropertyScopeOutput) return kAudioHardwareUnknownPropertyError;
            if (qs >= sizeof(UInt32)) {
                if (*(const UInt32 *)q != kMicSource) return kAudioHardwareIllegalOperationError;
                REPLY_STR("Bottom");
            }
            if (inDataSize == sizeof(AudioValueTranslation)) {
                AudioValueTranslation *t = outData;
                if (!t->mInputData || t->mInputDataSize != sizeof(UInt32) || !t->mOutputData || t->mOutputDataSize != sizeof(CFStringRef))
                    return kAudioHardwareBadPropertySizeError;
                if (*(const UInt32 *)t->mInputData != kMicSource) return kAudioHardwareIllegalOperationError;
                *(CFStringRef *)t->mOutputData = CFSTR("Bottom");
            }
            *outDataSize = sizeof(AudioValueTranslation); return 0;
        case kAudioObjectPropertyOwnedObjects:
        case kAudioDevicePropertyStreams:
        case kAudioObjectPropertyControlList: {
            AudioObjectID list[4];
            UInt32 n = objects(o, a->mScope, list), out = 0;
            for (UInt32 i = 0; i < n; ++i) {
                const Boolean control = list[i] == kVolume || list[i] == kRcvVolume || list[i] == kMicSrc;
                if (s == kAudioDevicePropertyStreams && control) continue;
                if (s == kAudioObjectPropertyControlList && !control) continue;
                if ((out + 1) * sizeof(AudioObjectID) > inDataSize) break;
                ((AudioObjectID *)outData)[out++] = list[i];
            }
            *outDataSize = out * (UInt32)sizeof(AudioObjectID); return 0;
        }
        default: return kAudioHardwareUnknownPropertyError;
        }
    case kOutStream:
    case kRcvOutStream:
    case kInStream: {
        const UInt32 channels = o == kInStream ? 1 : 2;
        switch (s) {
        case kAudioObjectPropertyBaseClass: REPLY(AudioClassID, kAudioObjectClassID);
        case kAudioObjectPropertyClass: REPLY(AudioClassID, kAudioStreamClassID);
        case kAudioObjectPropertyName:
            if (o == kOutStream) REPLY_STR("Speaker");
            if (o == kRcvOutStream) REPLY_STR("Receiver");
            REPLY_STR("Microphone");
        case kAudioObjectPropertyOwner:
            REPLY(AudioObjectID, o == kInStream ? kMicDevice : o == kRcvOutStream ? kReceiver : kDevice);
        case kAudioObjectPropertyOwnedObjects: *outDataSize = 0; return 0;
        case kAudioStreamPropertyIsActive: REPLY(UInt32, 1);
        case kAudioStreamPropertyDirection: REPLY(UInt32, o == kInStream);
        case kAudioStreamPropertyTerminalType:
            REPLY(UInt32, o == kInStream ? kAudioStreamTerminalTypeMicrophone : kAudioStreamTerminalTypeSpeaker);
        case kAudioStreamPropertyStartingChannel: REPLY(UInt32, 1);
        case kAudioStreamPropertyLatency: REPLY(UInt32, 0);
        case kAudioStreamPropertyVirtualFormat:
        case kAudioStreamPropertyPhysicalFormat: REPLY(AudioStreamBasicDescription, format(channels));
        case kAudioStreamPropertyAvailableVirtualFormats:
        case kAudioStreamPropertyAvailablePhysicalFormats: {
            AudioStreamRangedDescription r = {format(channels), {kRate, kRate}};
            REPLY(AudioStreamRangedDescription, r);
        }
        default: return kAudioHardwareUnknownPropertyError;
        }
    }
    case kVolume:
    case kRcvVolume: {
        const Float32 vol = o == kRcvVolume ? gRcvVolume : gVolume;
        switch (s) {
        case kAudioObjectPropertyBaseClass: REPLY(AudioClassID, kAudioLevelControlClassID);
        case kAudioObjectPropertyClass: REPLY(AudioClassID, kAudioVolumeControlClassID);
        case kAudioObjectPropertyOwner: REPLY(AudioObjectID, o == kRcvVolume ? kReceiver : kDevice);
        case kAudioObjectPropertyOwnedObjects: *outDataSize = 0; return 0;
        case kAudioControlPropertyScope: REPLY(AudioObjectPropertyScope, kAudioObjectPropertyScopeOutput);
        case kAudioControlPropertyElement:
            REPLY(AudioObjectPropertyElement, o == kRcvVolume ? kReceiverVolumeElement : kAudioObjectPropertyElementMain);
        case kAudioLevelControlPropertyScalarValue: REPLY(Float32, vol);
        case kAudioLevelControlPropertyDecibelValue: REPLY(Float32, toDb(vol));
        case kAudioLevelControlPropertyDecibelRange: REPLY(AudioValueRange, ((AudioValueRange){kMinDb, 0.0}));
        case kAudioLevelControlPropertyConvertScalarToDecibels:
            if (inDataSize < sizeof(Float32)) return kAudioHardwareBadPropertySizeError;
            *(Float32 *)outData = toDb(*(Float32 *)outData); *outDataSize = sizeof(Float32); return 0;
        case kAudioLevelControlPropertyConvertDecibelsToScalar:
            if (inDataSize < sizeof(Float32)) return kAudioHardwareBadPropertySizeError;
            *(Float32 *)outData = toScalar(*(Float32 *)outData); *outDataSize = sizeof(Float32); return 0;
        default: return kAudioHardwareUnknownPropertyError;
        }
    }
    case kMicSrc:
        switch (s) {
        case kAudioObjectPropertyBaseClass: REPLY(AudioClassID, kAudioSelectorControlClassID);
        case kAudioObjectPropertyClass: REPLY(AudioClassID, kAudioDataSourceControlClassID);
        case kAudioObjectPropertyOwner: REPLY(AudioObjectID, kMicDevice);
        case kAudioObjectPropertyOwnedObjects: *outDataSize = 0; return 0;
        case kAudioObjectPropertyName: REPLY_STR("Data Source");
        case kAudioControlPropertyScope: REPLY(AudioObjectPropertyScope, kAudioObjectPropertyScopeInput);
        case kAudioControlPropertyElement: REPLY(AudioObjectPropertyElement, kAudioObjectPropertyElementMain);
        case kAudioSelectorControlPropertyCurrentItem:
            return readMicSelection(inDataSize, outDataSize, outData);
        case kAudioSelectorControlPropertyAvailableItems: REPLY(UInt32, kMicSource);
        case kAudioSelectorControlPropertyItemKind: REPLY(UInt32, 0);
        case kAudioSelectorControlPropertyItemName:
            if (qs >= sizeof(UInt32)) {
                if (*(const UInt32 *)q != kMicSource) return kAudioHardwareIllegalOperationError;
                REPLY_STR("Bottom");
            }
            if (inDataSize == sizeof(AudioValueTranslation)) {
                AudioValueTranslation *t = outData;
                if (!t->mInputData || t->mInputDataSize != sizeof(UInt32) || !t->mOutputData || t->mOutputDataSize != sizeof(CFStringRef))
                    return kAudioHardwareBadPropertySizeError;
                if (*(const UInt32 *)t->mInputData != kMicSource) return kAudioHardwareIllegalOperationError;
                *(CFStringRef *)t->mOutputData = CFSTR("Bottom");
            }
            *outDataSize = sizeof(AudioValueTranslation); return 0;
        default: return kAudioHardwareUnknownPropertyError;
        }
    default:
        return kAudioHardwareBadObjectError;
    }
}

static OSStatus GetPropertyData(AudioServerPlugInDriverRef d, AudioObjectID o, pid_t pid, const AudioObjectPropertyAddress *a, UInt32 qs,
                                const void *q, UInt32 inDataSize, UInt32 *outDataSize, void *outData) {
    (void)d;
    const OSStatus r = propertyData(o, a, qs, q, inDataSize, outDataSize, outData);
    trace(o, a, 0, r);
    if (r == kAudioHardwareUnknownPropertyError) {
        static UInt64 seen[128];
        static atomic_uint count;
        const UInt64 key = (UInt64)o << 56 ^ (UInt64)a->mSelector << 24 ^ a->mScope;
        unsigned n = atomic_load(&count);
        for (unsigned i = 0; i < n && i < 128; ++i) if (seen[i] == key) return r;
        n = atomic_fetch_add(&count, 1);
        if (n < 128) seen[n] = key;
        const UInt32 v = a->mSelector, sc = a->mScope;
        if (gControl && n < SHENG_AUDIO_DIAG_SLOTS) {
            ShengAudioDiag *diag = (ShengAudioDiag *)((uint8_t *)gControl + SHENG_AUDIO_DIAG_OFFSET);
            diag->selector[n] = v;
            diag->where[n] = (UInt32)o << 24 | (sc >> 24);
            diag->count = n + 1;
        }
        os_log_error(OS_LOG_DEFAULT, "ShengAudio: unknown property object %u selector '%c%c%c%c' scope '%c%c%c%c' element %u pid %d", o,
               (char)(v >> 24), (char)(v >> 16), (char)(v >> 8), (char)v, (char)(sc >> 24), (char)(sc >> 16), (char)(sc >> 8), (char)sc,
               a->mElement, pid);
    }
    return r;
}

// ---- IO ----------------------------------------------------------------------------------------------------------------------------
static uint32_t resolveRouteLocked(void) {
    if (gRcvUsers > 0 && gSpeakerUsers == 0) return ShengAudioRouteReceiver;
    if (gSpeakerUsers > 0 && gRcvUsers == 0) return ShengAudioRouteSpeaker;
    if (gRcvUsers > 0 && gSpeakerUsers > 0) return gLastOutDevice == kReceiver ? ShengAudioRouteReceiver : ShengAudioRouteSpeaker;
    if (gMicUsers > 0) return atomic_load(&gActiveRoute); // hold route across brief StopIO->StartIO during live call hot-switch
    return ShengAudioRouteSpeaker;
}
static uint32_t resolveVoiceModeLocked(void) {
    return (gRcvUsers > 0 || gMicUsers > 0) ? 1u : 0u;
}

static OSStatus StartIO(AudioServerPlugInDriverRef d, AudioObjectID o, UInt32 client) {
    (void)d; (void)client;
    if (o != kDevice && o != kReceiver && o != kMicDevice) return kAudioHardwareBadObjectError;
    pthread_mutex_lock(&gLock);
    OSStatus r = 0;
    const UInt32 prevOut = gSpeakerUsers + gRcvUsers;
    const UInt32 prevMic = gMicUsers;
    const UInt32 prevAll = gIoUsers;
    const uint32_t prevVoice = atomic_load(&gVoiceMode);
    if (prevAll == 0) {
        if (connectService() || !gControl) r = kAudioHardwareNotRunningError;
        else setHostClock();
    }
    if (!r) {
        if (o == kMicDevice) gMicUsers++;
        else if (o == kReceiver) {gRcvUsers++; gLastOutDevice = kReceiver;}
        else {gSpeakerUsers++; gLastOutDevice = kDevice;}
        gIoUsers = gSpeakerUsers + gRcvUsers + gMicUsers;

        const uint32_t newVoice = resolveVoiceModeLocked();
        const uint32_t newRoute = resolveRouteLocked();
        if (newVoice != prevVoice) {
            atomic_store(&gVoiceMode, newVoice);
            (void)callScalar(ShengAudioSetVoiceMode, newVoice);
        }
        if (newRoute != atomic_load(&gActiveRoute)) {
            atomic_store(&gActiveRoute, newRoute);
            (void)callScalar(ShengAudioSetRoute, newRoute);
        }

        const UInt32 newOut = gSpeakerUsers + gRcvUsers;
        if ((o == kDevice || o == kReceiver) && prevOut == 0 && newOut > 0) {
            if (call(ShengAudioStartOutput) != KERN_SUCCESS) r = kAudioHardwareNotRunningError;
        }
        if (!r && o == kMicDevice && prevMic == 0 && gMicUsers > 0) {
            if (call(ShengAudioStartInput) != KERN_SUCCESS) r = kAudioHardwareNotRunningError;
        }
        if (!r && prevAll == 0 && gControl) {
            const uint64_t host = mach_absolute_time(), anchor = gControl->out_anchor_host;
            gZeroOrigin = host > anchor ? (uint64_t)((Float64)(host - anchor) / gHostTicksPerFrame) : 0;
            gZeroSeed++;
        }
        if (r) {
            // Roll back counters on kernel start failure.
            if (o == kMicDevice) gMicUsers--;
            else if (o == kReceiver) gRcvUsers--;
            else gSpeakerUsers--;
            gIoUsers = gSpeakerUsers + gRcvUsers + gMicUsers;
            const uint32_t rbVoice = resolveVoiceModeLocked();
            const uint32_t rbRoute = resolveRouteLocked();
            atomic_store(&gVoiceMode, rbVoice);
            atomic_store(&gActiveRoute, rbRoute);
            (void)callScalar(ShengAudioSetVoiceMode, rbVoice);
            (void)callScalar(ShengAudioSetRoute, rbRoute);
        }
    }
    const UInt32 iu = gIoUsers, su = gSpeakerUsers, ru = gRcvUsers, mu = gMicUsers;
    const uint32_t curRoute = atomic_load(&gActiveRoute), curVoice = atomic_load(&gVoiceMode);
    const Boolean notifySpeakerLatency = (!r && curVoice != prevVoice);
    pthread_mutex_unlock(&gLock);
    // Always notify outside gLock to avoid any re-entrant CoreAudio/audiomxd deadlock.
    if (notifySpeakerLatency && gHost) {
        AudioObjectPropertyAddress changed[2] = {
            {kAudioDevicePropertyLatency, kAudioObjectPropertyScopeOutput, kAudioObjectPropertyElementMain},
            {kAudioDevicePropertySafetyOffset, kAudioObjectPropertyScopeOutput, kAudioObjectPropertyElementMain}
        };
        gHost->PropertiesChanged(gHost, kDevice, 2, changed);
    }
    os_log_error(OS_LOG_DEFAULT, "ShengAudio: StartIO obj=%u r=%d users=%u(spk=%u,rcv=%u,mic=%u) route=%u vmode=%u",
                 (unsigned)o, (int)r, (unsigned)iu, (unsigned)su, (unsigned)ru, (unsigned)mu, (unsigned)curRoute, (unsigned)curVoice);
    return r;
}

static OSStatus StopIO(AudioServerPlugInDriverRef d, AudioObjectID o, UInt32 client) {
    (void)d; (void)client;
    if (o != kDevice && o != kReceiver && o != kMicDevice) return kAudioHardwareBadObjectError;
    pthread_mutex_lock(&gLock);
    const UInt32 prevOut = gSpeakerUsers + gRcvUsers;
    const UInt32 prevMic = gMicUsers;
    const uint32_t prevVoice = atomic_load(&gVoiceMode);
    if (o == kMicDevice) { if (gMicUsers) gMicUsers--; }
    else if (o == kReceiver) { if (gRcvUsers) gRcvUsers--; }
    else { if (gSpeakerUsers) gSpeakerUsers--; }
    const UInt32 newOut = gSpeakerUsers + gRcvUsers;
    gIoUsers = newOut + gMicUsers;

    if (prevOut > 0 && newOut == 0) (void)call(ShengAudioStopOutput);
    if (prevMic > 0 && gMicUsers == 0) (void)call(ShengAudioStopInput);

    const uint32_t newVoice = resolveVoiceModeLocked();
    const uint32_t newRoute = resolveRouteLocked();
    if (newRoute != atomic_load(&gActiveRoute)) {
        atomic_store(&gActiveRoute, newRoute);
        (void)callScalar(ShengAudioSetRoute, newRoute);
    }
    if (newVoice != prevVoice) {
        atomic_store(&gVoiceMode, newVoice);
        (void)callScalar(ShengAudioSetVoiceMode, newVoice);
    }
    const UInt32 iu = gIoUsers, su = gSpeakerUsers, ru = gRcvUsers, mu = gMicUsers;
    const Boolean notifySpeakerLatency = (newVoice != prevVoice);
    pthread_mutex_unlock(&gLock);
    if (notifySpeakerLatency && gHost) {
        AudioObjectPropertyAddress changed[2] = {
            {kAudioDevicePropertyLatency, kAudioObjectPropertyScopeOutput, kAudioObjectPropertyElementMain},
            {kAudioDevicePropertySafetyOffset, kAudioObjectPropertyScopeOutput, kAudioObjectPropertyElementMain}
        };
        gHost->PropertiesChanged(gHost, kDevice, 2, changed);
    }
    os_log_error(OS_LOG_DEFAULT, "ShengAudio: StopIO obj=%u users=%u(spk=%u,rcv=%u,mic=%u) route=%u vmode=%u",
                 (unsigned)o, (unsigned)iu, (unsigned)su, (unsigned)ru, (unsigned)mu, (unsigned)newRoute, (unsigned)newVoice);
    return 0;
}

static OSStatus GetZeroTimeStamp(AudioServerPlugInDriverRef d, AudioObjectID o, UInt32 client, Float64 *sampleTime, UInt64 *hostTime, UInt64 *seed) {
    (void)d; (void)o; (void)client;
    if (!gControl) return kAudioHardwareNotRunningError;
    uint32_t seq;
    uint64_t anchor;
    do {seq = gControl->out_seq; anchor = gControl->out_anchor_host;} while ((seq & 1) || seq != gControl->out_seq);
    const uint64_t now = mach_absolute_time();
    const Float64 period = gHostTicksPerFrame * kZeroPeriod;
    const uint64_t origin = anchor + (uint64_t)((Float64)gZeroOrigin * gHostTicksPerFrame);
    const uint64_t wraps = now > origin ? (uint64_t)((Float64)(now - origin) / period) : 0;
    *sampleTime = (Float64)(gZeroOrigin + wraps * kZeroPeriod);
    *hostTime = origin + (uint64_t)((Float64)wraps * period);
    *seed = 1 + seq / 2 + gZeroSeed;
    return 0;
}
static OSStatus WillDoIOOperation(AudioServerPlugInDriverRef d, AudioObjectID o, UInt32 client, UInt32 op, Boolean *will, Boolean *inPlace) {
    (void)d; (void)client;
    *will = ((o == kDevice || o == kReceiver) && op == kAudioServerPlugInIOOperationWriteMix) ||
            (o == kMicDevice && op == kAudioServerPlugInIOOperationReadInput);
    *inPlace = true;
    return 0;
}
static OSStatus BeginIOOperation(AudioServerPlugInDriverRef d, AudioObjectID o, UInt32 client, UInt32 op, UInt32 frames, const AudioServerPlugInIOCycleInfo *info) {
    (void)d; (void)o; (void)client; (void)op; (void)frames; (void)info; return 0;
}
static void noteThread(ShengAudioDiag *diag) {
    const thread_act_t self = mach_thread_self();
    thread_extended_info_data_t info;
    mach_msg_type_number_t count = THREAD_EXTENDED_INFO_COUNT;
    if (thread_info(self, THREAD_EXTENDED_INFO, (thread_info_t)&info, &count) == KERN_SUCCESS) {
        diag->io_pri = info.pth_curpri;
        diag->io_base = info.pth_priority;
        diag->io_policy = info.pth_policy;
        if (!diag->io_pri_min || info.pth_curpri < diag->io_pri_min) diag->io_pri_min = info.pth_curpri;
    }
    thread_time_constraint_policy_data_t tc;
    count = THREAD_TIME_CONSTRAINT_POLICY_COUNT;
    boolean_t def = false;
    if (thread_policy_get(self, THREAD_TIME_CONSTRAINT_POLICY, (thread_policy_t)&tc, &count, &def) == KERN_SUCCESS) {
        diag->io_tc = def ? 0 : 1;
        diag->io_period = tc.period;
        diag->io_computation = tc.computation;
        diag->io_constraint = tc.constraint;
    } else diag->io_tc = -1;
    mach_port_deallocate(mach_task_self(), self);
}
static inline int16_t toS16(Float32 v) {v *= 32767.0f; return (int16_t)(v > 32767.0f ? 32767 : v < -32768.0f ? -32768 : v);}
static OSStatus DoIOOperation(AudioServerPlugInDriverRef d, AudioObjectID o, AudioObjectID stream, UInt32 client, UInt32 op, UInt32 frames,
                              const AudioServerPlugInIOCycleInfo *info, void *main, void *secondary) {
    (void)d; (void)o; (void)client; (void)secondary;
    if (!gControl) return 0;
    const uint64_t host = mach_absolute_time(), anchor = gControl->out_anchor_host;
    const int64_t nowFrames = host > anchor ? (int64_t)((Float64)(host - anchor) / gHostTicksPerFrame) : 0;
    ShengAudioDiag *diag = (ShengAudioDiag *)((uint8_t *)gControl + SHENG_AUDIO_DIAG_OFFSET);
    if (op == kAudioServerPlugInIOOperationWriteMix && (stream == kOutStream || stream == kRcvOutStream)) {
        const uint32_t route = atomic_load(&gActiveRoute);
        // Mutual exclusion during Speaker<->Receiver overlap: only the currently active output route writes to the shared ring.
        if (stream == kOutStream && route == ShengAudioRouteReceiver) return 0;
        if (stream == kRcvOutStream && route == ShengAudioRouteSpeaker) return 0;

        const int32_t ahead = (int32_t)((int64_t)info->mOutputTime.mSampleTime - nowFrames);
        const int32_t skew = (int32_t)((int64_t)info->mCurrentTime.mSampleTime - nowFrames);
        if (!diag->writes || skew < diag->skew_min) diag->skew_min = skew;
        if (!diag->writes || skew > diag->skew_max) diag->skew_max = skew;
        if (!diag->writes || ahead < diag->ahead_min) diag->ahead_min = ahead;
        if (!diag->writes || ahead > diag->ahead_max) diag->ahead_max = ahead;
        diag->io_frames = frames;
        if (diag->writes % 256 == 0) noteThread(diag);
        diag->writes += 1;
        if (stream == kRcvOutStream) diag->rcv_writes += 1;
        else diag->spk_writes += 1;

        const Float32 *src = main;
        uint64_t t = (uint64_t)info->mOutputTime.mSampleTime;
        const Float32 g = gainFor(stream == kRcvOutStream ? gRcvVolume : gVolume);
        Float32 peakL = 0, peakR = 0;
        for (UInt32 i = 0; i < frames; ++i) {
            const Float32 vl = fabsf(src[2 * i]), vr = fabsf(src[2 * i + 1]);
            if (vl > peakL) peakL = vl;
            if (vr > peakR) peakR = vr;
        }
        const Float32 peak = peakL > peakR ? peakL : peakR;
        const UInt32 p = (UInt32)(fminf(peak, 1.0f) * 32767.0f);
        if (p > diag->mix_peak) diag->mix_peak = p;
        if (diag->last_host) {
            const Float64 ms = (Float64)(host - diag->last_host) / gHostTicksPerFrame / (kRate / 1000.0);
            diag->interval[ms < 15 ? 0 : ms < 25 ? 1 : ms < 40 ? 2 : ms < 80 ? 3 : ms < 160 ? 4 : 5] += 1;
            if (ms < 160 && t > diag->last_end) {diag->gaps += 1; diag->gap_frames += (uint32_t)(t - diag->last_end);}
        }
        diag->last_host = host;
        diag->last_end = t + frames;
        diag->frames_total += frames;
        const uint64_t written = gControl->out_written;
        if (t < written) {
            diag->overlaps += 1;
            if (written - t > diag->overlap_max) diag->overlap_max = (uint32_t)(written - t);
        }
        if (stream == kRcvOutStream) {
            // Receiver: feed mono into slot 0 (amp0 top earpiece) without -6 dB loss on single-channel sources; keep slot 1 = 0.
            const Boolean onlyL = peakR < 1e-6f;
            const Boolean onlyR = !onlyL && peakL < 1e-6f;
            for (UInt32 i = 0; i < frames; ++i, ++t) {
                int16_t *dst = gOut + 2 * (t % SHENG_AUDIO_RING_FRAMES);
                const Float32 m = onlyL ? src[2 * i] : onlyR ? src[2 * i + 1] : 0.5f * (src[2 * i] + src[2 * i + 1]);
                dst[0] = toS16(dst[0] / 32767.0f + m * g);
                dst[1] = 0;
            }
        } else {
            for (UInt32 i = 0; i < frames; ++i, ++t) {
                int16_t *dst = gOut + 2 * (t % SHENG_AUDIO_RING_FRAMES);
                dst[0] = toS16(dst[0] / 32767.0f + src[2 * i] * g);
                dst[1] = toS16(dst[1] / 32767.0f + src[2 * i + 1] * g);
            }
        }
        if (t > gControl->out_written) gControl->out_written = t;
        gControl->out_written_host = host;
    } else if (op == kAudioServerPlugInIOOperationReadInput && stream == kInStream) {
        const int32_t behind = (int32_t)(nowFrames - (int64_t)info->mInputTime.mSampleTime);
        if (!diag->behind_max || behind < diag->behind_min) diag->behind_min = behind;
        if (behind > diag->behind_max) diag->behind_max = behind;
        Float32 *dst = main;
        uint64_t t = (uint64_t)info->mInputTime.mSampleTime;
        const uint64_t written = gControl->in_written;
        if (t + frames > written) diag->in_misses += 1;
        for (UInt32 i = 0; i < frames; ++i, ++t) dst[i] = t < written ? gIn[t % SHENG_AUDIO_RING_FRAMES] / 32768.0f : 0.0f;
    }
    return 0;
}
static OSStatus EndIOOperation(AudioServerPlugInDriverRef d, AudioObjectID o, UInt32 client, UInt32 op, UInt32 frames, const AudioServerPlugInIOCycleInfo *info) {
    (void)d; (void)o; (void)client; (void)op; (void)frames; (void)info; return 0;
}

static AudioServerPlugInDriverInterface gInterface = {
    NULL, QueryInterface, AddRef, Release, Initialize, CreateDevice, DestroyDevice, AddDeviceClient, RemoveDeviceClient,
    PerformDeviceConfigurationChange, AbortDeviceConfigurationChange, HasProperty, IsPropertySettable, GetPropertyDataSize,
    GetPropertyData, SetPropertyData, StartIO, StopIO, GetZeroTimeStamp, WillDoIOOperation, BeginIOOperation, DoIOOperation, EndIOOperation};
static AudioServerPlugInDriverInterface *gInterfacePtr = &gInterface;

static HRESULT QueryInterface(void *self, REFIID uuid, LPVOID *out) {
    CFUUIDRef requested = CFUUIDCreateFromUUIDBytes(NULL, uuid);
    HRESULT r = E_NOINTERFACE;
    if (CFEqual(requested, IUnknownUUID) || CFEqual(requested, kAudioServerPlugInDriverInterfaceUUID)) {
        AddRef(self);
        *out = &gInterfacePtr;
        r = S_OK;
    }
    CFRelease(requested);
    return r;
}

__attribute__((visibility("default"))) void *ShengAudio_Create(CFAllocatorRef allocator, CFUUIDRef type) {
    (void)allocator;
    if (!CFEqual(type, kAudioServerPlugInTypeUUID)) return NULL;
    if (!gHostTicksPerFrame) {
        mach_timebase_info_data_t tb;
        mach_timebase_info(&tb);
        gHostTicksPerFrame = 1e9 / kRate * tb.denom / tb.numer;
    }
    return &gInterfacePtr;
}
