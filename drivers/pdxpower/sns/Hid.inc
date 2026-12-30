extern "C" void pdx_see_register(int (*)(uint32_t,const int32_t *));
// Same 24A446 IOHIDDevice ABI and late metaclass initialization as NativeHidInput.
// No provider creation or reports until a real stream arrives in mode 3.
class PdxSeeDevice : public IOHIDDevice {
    OSDeclareDefaultStructors(PdxSeeDevice)
    unsigned kind;
    IOWorkLoop *loop;
public:
    IOWorkLoop *getWorkLoop() const override { return loop; }
    OSString *newTransportString() const override { return OSString::withCString("Embedded"); }
    OSString *newProductString() const override {
        return OSString::withCString(kind?"PDX234 Gyroscope":"PDX234 Accelerometer");
    }
    OSNumber *newPrimaryUsageNumber() const override {
        return OSNumber::withNumber(kind?0x76ULL:0x73ULL,32);
    }
    OSNumber *newPrimaryUsagePageNumber() const override { return OSNumber::withNumber(32ULL,32); }
    IOReturn newReportDescriptor(IOMemoryDescriptor **out) const override {
        if(!out) return kIOReturnBadArgument;
        const uint8_t x=kind?0x57:0x53;
        uint8_t desc[]={
            0x05,0x20,0x09,(uint8_t)(kind?0x76:0x73),0xa1,1,
            0x0a,x,4,0x0a,(uint8_t)(x+1),4,0x0a,(uint8_t)(x+2),4,
            0x17,0,0,0,0x80,0x27,0xff,0xff,0xff,0x7f,
            0x55,(uint8_t)(kind?0x0d:0x0c),0x75,32,0x95,3,0x81,2,0xc0
        };
        *out=IOBufferMemoryDescriptor::withBytes(desc,sizeof(desc),kIODirectionNone);
        return *out?kIOReturnSuccess:kIOReturnNoMemory;
    }
    bool start(IOService *parent) override {
        loop=IOWorkLoop::workLoop();
        return loop && IOHIDDevice::start(parent);
    }
    void stop(IOService *parent) override { IOHIDDevice::stop(parent); }
    void free() override { OSSafeReleaseNULL(loop); IOHIDDevice::free(); }
    static int push(uint32_t id,const int32_t *values) {
        // Called serially by the SEE worker. Do not retry failed allocations at stream rate.
        static PdxSeeDevice *devices[2];
        static bool tried[2];
        if(id>1) return -1;
        PdxSeeDevice *d=devices[id];
        if(!d) {
            if(tried[id]) return -2;
            tried[id]=true;
            OSDictionary *match=IOService::serviceMatching("IOHIDResource");
            IOService *parent=match?IOService::waitForMatchingService(match,100000000ULL):nullptr;
            OSSafeReleaseNULL(match);
            if(!parent) return -3;
            d=new PdxSeeDevice;
            bool attached=false;
            if(d) { d->kind=id; d->loop=nullptr; }
            if(!d || !d->init() || !(attached=d->attach(parent)) || !d->start(parent)) {
                if(attached) d->detach(parent);
                OSSafeReleaseNULL(d);
            }
            parent->release();
            if(!d) return -4;
            devices[id]=d; // retained for the boot, like the touch provider
        }
        int32_t xyz[3];
        for(unsigned i=0;i<3;i++) xyz[i]=seeHidAxis(id,values[i]);
        auto b=IOBufferMemoryDescriptor::withBytes(xyz,sizeof(xyz),kIODirectionOut);
        if(!b) return -5;
        IOReturn result=d->handleReport(b,kIOHIDReportTypeInput,0);
        b->release();
        return result==kIOReturnSuccess?0:-6;
    }
};
OSDefineMetaClassAndStructors(PdxSeeDevice,IOHIDDevice)
