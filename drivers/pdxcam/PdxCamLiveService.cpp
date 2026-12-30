// SPDX-License-Identifier: BSD-2-Clause-Patent
// NM-CAM c17: the IOKit service UniXNUCam.dylib opens from cameracaptured to get one physical sensor's frames (interface: PdxCamLiveAbi.h).
// It only passes requests on; the session, its rules and the hardware are in PdxCamSensorProbe.cpp and PdxCamLiveCore.h. That file runs this
// file's static initializer (taken out of __mod_init_func by the build) and starts the service: pdx_cam_live_publish().
#include <IOKit/IOBufferMemoryDescriptor.h>
#include <IOKit/IOLib.h>
#include <IOKit/IOPlatformExpert.h>
#include <IOKit/IOService.h>
#include <IOKit/IOUserClient.h>
#include <string.h>
#include "PdxCamLiveAbi.h"
#include <kern/clock.h>
#include "../source/drivers/SonyButtons/SonyShutter.h"

extern "C" {
int  pdx_cam_live_call(const void *who, uint32_t selector, uint64_t a, uint64_t b, void *out);
IOBufferMemoryDescriptor *pdx_cam_live_memory(void);
int  pdx_cam_live_service_start(void);
void proc_selfname(char *buf, int size);
}

class PdxCamLive : public IOService {
    OSDeclareDefaultStructors(PdxCamLive)
public:
    void publish() {
        setName(PDX_CAM_LIVE_SERVICE);
        // The sandbox knows no such service; the kernel lets this one process open it (native_sandbox_grant in IOUserClient.cpp).
        setProperty("NativeSandboxGrantProcess", "cameracaptured");
        setProperty("IOUserClientClass", PDX_CAM_LIVE_CLIENT);
        registerService();
    }
};
OSDefineMetaClassAndStructors(PdxCamLive, IOService)

class PdxCamLiveUserClient : public IOUserClient {
    OSDeclareDefaultStructors(PdxCamLiveUserClient)

    // The session belongs to this object: when the process closes it or dies, the camera goes off.
    unsigned liveClosed = 0;
    void end() {
        __atomic_store_n(&liveClosed, 1u, __ATOMIC_RELEASE);
        PdxCamLiveStatus status;
        (void)pdx_cam_live_call(this, PDX_CAM_LIVE_STOP, 0, 0, &status);
    }

public:
    bool initWithTask(task_t task, void *security, UInt32 type, OSDictionary *properties) override {
        char name[17] = {};
        proc_selfname(name, sizeof(name));
        if (type != 0 || strcmp(name, "cameracaptured") != 0) return false;
        return IOUserClient::initWithTask(task, security, type, properties);
    }
    bool start(IOService *provider) override {return OSDynamicCast(PdxCamLive, provider) && IOUserClient::start(provider);}
    IOReturn clientDied() override { return clientClose(); }
    IOReturn clientClose() override {
        end();
        if (!isInactive()) terminate();
        return kIOReturnSuccess;
    }
    void stop(IOService *provider) override {
        end();
        IOUserClient::stop(provider);
    }
    IOReturn clientMemoryForType(UInt32 type, IOOptionBits *options, IOMemoryDescriptor **memory) override {
        if (type != PDX_CAM_LIVE_MEMORY) return kIOReturnBadArgument;
        IOBufferMemoryDescriptor *frames = pdx_cam_live_memory();
        if (!frames) return kIOReturnNoMemory;
        *options = kIOMapReadOnly;
        *memory = frames;       // the caller consumes the reference
        return kIOReturnSuccess;
    }
    IOReturn externalMethod(uint32_t selector, IOExternalMethodArguments *args, IOExternalMethodDispatch *, OSObject *, void *) override {
        if (__atomic_load_n(&liveClosed, __ATOMIC_ACQUIRE)) return kIOReturnNotOpen;
        static const struct {uint32_t in, out;} shape[PDX_CAM_LIVE_SELECTORS] = {
            {0, sizeof(PdxCamLiveStatus)}, {2, sizeof(PdxCamLiveStatus)}, {0, sizeof(PdxCamLiveStatus)}, {1, sizeof(PdxCamLiveFrame)}, {2, sizeof(PdxCamLiveStatus)}, {2, sizeof(WireReply)}};
        if (!args || selector >= PDX_CAM_LIVE_SELECTORS) return kIOReturnUnsupported;
        if (args->scalarInputCount != shape[selector].in || args->structureInputSize || args->structureInputDescriptor || args->scalarOutputCount ||
            args->structureOutputSize != shape[selector].out || !args->structureOutput) return kIOReturnBadArgument;
        const uint64_t a = shape[selector].in > 0 ? args->scalarInput[0] : 0, b = shape[selector].in > 1 ? args->scalarInput[1] : 0;
        union {WireReply wire; PdxCamLiveStatus status; PdxCamLiveFrame frame;} reply;          // the caller's buffer may be aligned to 4 only
        if (pdx_cam_live_call(this, selector, a, b, &reply)) return kIOReturnBadArgument;
        if (selector==PDX_CAM_LIVE_START && __atomic_load_n(&liveClosed,__ATOMIC_ACQUIRE)) {end();return kIOReturnNotOpen;}
        if(selector==PDX_CAM_LIVE_WIRE && (reply.wire.events&SH_SHOT)){
            uint64_t now=0;
            clock_get_uptime(&now);
            IOService *provider=getProvider();
            if(!provider || !provider->setProperty("PDXShutterTicks",now,64))
                reply.wire.events&=~(uint32_t)SH_SHOT;
        }
        memcpy(args->structureOutput, &reply, shape[selector].out);
        return kIOReturnSuccess;
    }
};
OSDefineMetaClassAndStructors(PdxCamLiveUserClient, IOUserClient)

extern "C" int pdx_cam_live_service_start(void) {
    IOService *provider = IOService::getResourceService();
    if (!provider) return -19;                  // too early; the caller tries again
    PdxCamLive *service = OSTypeAlloc(PdxCamLive);
    if (!service) return -12;
    if (!service->init() || !service->attach(provider)) {service->release(); return -12;}
    if (!service->start(provider)) {service->detach(provider); service->release(); return -5;}
    service->publish();
    service->release();                         // kept by the registry
    return 0;
}
