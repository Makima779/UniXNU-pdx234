// Included within pdxbt. No ADT mutation. Only publish after HCI reset.
static int libStage,binStage;
static unsigned requested;
extern "C" int pdx_bt_sk_result(void);
extern "C" void pdx_bt_runtime(int ls,int le,int bs,int be){
    libStage=le?-le:ls;binStage=be?-be:bs;
    device.stats.lib=libStage;device.stats.bin=binStage;publish();
}
// PDX234's sealed ADT has no /arm-io/bluetooth node. When it is absent, publish the
// node of ci/platform069/radio_adt.py expected_nodes() from memory. Device tree values
// must be data: IOMobileFramebuffer walks this plane and calls getBytes on device_type,
// so a string there aborts backboardd. A present but different node still fails.
static bool publishNode(const unsigned &enc,const unsigned &speed){
    IORegistryEntry *node=IORegistryEntry::fromPath("/arm-io/bluetooth",gIODTPlane);
    if(node){
        OSData *wire=Board::property(node,"transport-encoding");
        OSData *rate=Board::property(node,"transport-speed");
        bool match=wire&&rate&&wire->getLength()==4&&rate->getLength()==4&&
            !memcmp(wire->getBytesNoCopy(),&enc,4)&&!memcmp(rate->getBytesNoCopy(),&speed,4);
        node->release();
        return match;
    }
    IORegistryEntry *bus=IORegistryEntry::fromPath("/arm-io",gIODTPlane);
    if(!bus) return false;
    static char type[]="bluetooth",compatible[]="qcom,wcn7850-bt";
    bool ok=false;
    node=new IORegistryEntry;
    if(node&&node->init()){
        node->setName(type);
        ok=node->setProperty("name",type,sizeof type)&&
            node->setProperty("device_type",type,sizeof type)&&
            node->setProperty("compatible",compatible,sizeof compatible)&&
            node->setProperty("transport-encoding",const_cast<unsigned *>(&enc),4)&&
            node->setProperty("transport-speed",const_cast<unsigned *>(&speed),4)&&
            node->setProperty("local-mac-address",device.mac,6)&&
            node->attachToParent(bus,gIODTPlane);
    }
    if(node) node->release();
    bus->release();
    return ok;
}
static bool publishRadio(){
    unsigned enc=1,speed=3200000;
    if(!publishNode(enc,speed)) return false;
    IORegistryEntry *chosen=IORegistryEntry::fromPath("/chosen",gIODTPlane);
    if(!chosen) return false;
    bool ok=Board::property(chosen,"mac-address-bluetooth0")||
        chosen->setProperty("mac-address-bluetooth0",device.mac,6);
    chosen->release();
    auto radio=ok?new IOService:nullptr;
    ok=false;
    if(radio&&radio->init()){
        radio->setName("bluetooth");
        auto provider=IOService::getPlatform();
        ok=provider&&radio->setProperty("device_type","bluetooth")&&
            radio->setProperty("transport-encoding",&enc,4)&&radio->setProperty("transport-speed",&speed,4)&&
            radio->setProperty("local-mac-address",device.mac,6)&&radio->attach(provider);
        if(ok) radio->registerService();
    }
    if(radio) radio->release();
    return ok;
}
struct Sky {
    bool active(){return qbt_transport_active();}
    unsigned deliver(const uint8_t *p,unsigned n){return qbt_transport_receive(p,n);}
    unsigned take(uint8_t *p,unsigned n){return qbt_transport_tx_take(p,n);}
};
static Pump<Sky> pump;
extern "C" int armcpu_spi_attach(uint32_t,bool,void(*)(void *),void *,uint32_t *,uint64_t *);
extern "C" int armcpu_spi_share(uint32_t,void(*)(void *),void *);
extern "C" int armcpu_spi_mask(uint32_t,bool);
static constexpr unsigned uartId=493,rxEvents=3u<<26;
static Signal signalPending,rxEdge;
static Window wakePin; // SPI 240 callback outlives every controller session
static void kick(void *){
    signalPending.post();
    thread_wakeup((event_t)&signalPending);
}
static void serialIrq(void *){
    armcpu_spi_mask(uartId,true);
    __atomic_fetch_add(events,1u,__ATOMIC_RELAXED);
    kick(nullptr);
}
static void pinIrq(void *){
    auto r=wakePin.p;
    if(!(r[2]&1) || !(r[3]&1)) return;
    rxEdge.post();
    wakePin.write(8,0);
    __atomic_fetch_add(events,1u,__ATOMIC_RELAXED);
    kick(nullptr);
}
static bool interrupts(){
    static bool serial,pin;
    if(!serial){
        if(armcpu_spi_attach(uartId,false,serialIrq,nullptr,nullptr,nullptr)) return false;
        serial=true;
    }
    if(armcpu_spi_mask(uartId,true)) return false;
    if(!pin){
        if(!wakePin.p && !wakePin.open(0xf14f000,4096)) return false;
        wakePin.write(8,0);
        if(armcpu_spi_share(240,pinIrq,nullptr)) return false;
        pin=true;
    }
    return true;
}
static void idle(unsigned ms){
    if(signalPending.take()) return;
    if(ms){
        uint64_t ticks=0;
        nanoseconds_to_absolutetime(uint64_t(ms)*1000000,&ticks);
        assert_wait_deadline((event_t)&signalPending,THREAD_UNINT,mach_absolute_time()+ticks);
    }else assert_wait((event_t)&signalPending,THREAD_UNINT);
    if(signalPending.take()) clear_wait(current_thread(),THREAD_AWAKENED);
    else thread_block(THREAD_CONTINUE_NULL);
    __atomic_fetch_add(events+1,1u,__ATOMIC_RELAXED);
}
static int power(void *,bool on){
    if(!on) return ENXIO;
    __atomic_store_n(&requested,1u,__ATOMIC_RELEASE);
    kick(nullptr);return 0;
}
static void disarm(){
    wakePin.write(8,0);wakePin.write(12,0);wakePin.write(0,4);
}
static Fault park(){
    auto &se=device.se;
    // Assert flow control before handing GPIO79 to TLMM. No RX DMA.
    se.w(G_MANUAL_RFR,G_RFR_OFF);
    IODelay(10);
    if(se.r(0x804)&0x1ffffff || qbt_transport_tx_pending()){
        se.w(G_MANUAL_RFR,0);return OK;
    }
    if(!se.cancel(false)) return Timeout;
    bool edge=false;
    rxEdge.take();
    wakePin.write(12,0);wakePin.write(0,3);
    wakePin.write(8,(3u<<5)|(2u<<2)|(1u<<4)|1u);
    if(!(wakePin.p[1]&1) || (wakePin.p[3]&1)) edge=true;
    if(!edge && !(se.r(0x804)&0x1ffffff) && !se.failed()){
        se.w(G_MANUAL_RFR,0x80000001);
        if(!se.io.releaseClock()){disarm();return Clock;}
        __atomic_store_n(events+3,1u,__ATOMIC_RELAXED);
        idle(0);
        __atomic_store_n(events+3,0u,__ATOMIC_RELAXED);
        if(!se.io.clock()){disarm();return Clock;}
    }
    wakePin.write(8,0);
    edge=edge || rxEdge.take() || (wakePin.p[3]&1);
    disarm();
    se.w(G_S_CLEAR,~0u);
    se.w(G_S_CMD,(1u<<27)|(1u<<7));
    if(!se.wait(G_STATUS,G_S_ACTIVE,G_S_ACTIVE,2000)) return Timeout;
    se.w(G_MANUAL_RFR,0);
    device.sleepAllowed=false;
    return edge?device.action(device.ibs.onByte(kWake,se.io.us()/1000)):OK;
}
static Fault waitRx(){
    auto &se=device.se;
    bool partial=device.fragment || pump.outSince;
    auto tx=device.ibs.tx();
    if(device.sleepAllowed && !partial && !pump.pending.n && !pump.ready &&
       tx==IbsLink::Tx::Asleep && !device.ibs.rxAwake()) return park();
    if(pump.pending.n){idle(50);return OK;}
    // Clear only consumed RX notifications. Recheck FIFO after enabling.
    se.w(G_S_CLEAR,rxEvents);se.w(G_M_CLEAR,1u<<31);
    se.w(G_S_IRQ_EN,rxEvents|G_LINE_ERRORS|G_CMD_ERRORS);
    se.w(G_M_IRQ_EN,(1u<<31)|0x3300000e);
    se.w(G_IRQ_EN,0xc);
    if(armcpu_spi_mask(uartId,false)) return Runtime;
    if(!se.failed() && !(se.r(0x804)&0x1ffffff))
        idle(deadlineMs(partial,pump.pending.n,tx));
    armcpu_spi_mask(uartId,true);
    se.w(G_IRQ_EN,0);se.w(G_S_IRQ_EN,0);se.w(G_M_IRQ_EN,0);
    return OK;
}
static Fault serve(Recovery &budget){
    static bool published;
    if(!interrupts() || (!published && !publishRadio())) return Runtime;
    published=true;
    qbt_transport_boot_result(0,"hmtbtfw20",3200000);
    if(pdx_bt_sk_result()) return Runtime;
    device.stats.phase=9;device.stats.health=1;publish();
    uint64_t since=device.se.io.us();
    for(;;){
        if(__atomic_exchange_n(&requested,0u,__ATOMIC_ACQ_REL))
            qbt_transport_power_result(true,0,"hmtbtfw20",3200000);
        if(device.se.io.us()-since>=60000000) budget.attempts=0;
        Fault e=pump.step(device);
        if(e) return e;
        publish();
        if(!pump.pending.n && device.se.left) continue;
        if(!pump.ready && (pump.used<pump.count ||
           (pump.port.active() && qbt_transport_tx_pending()))) continue;
        if((e=waitRx())) return e;
    }
}
static void supervise(){
    Recovery budget;
    for(;;){
        Fault e=device.run(3);
        if(!e){
            e=serve(budget);
            if(device.se.io.clocked) device.se.w(G_IRQ_EN,0);
            else device.se.owned=false;
            device.close(e);
        }
        publish();
        pump={};
        unsigned delay=budget.backoff(e);
        if(delay){
            qbt_transport_recovering();
            __atomic_fetch_add(events+2,1u,__ATOMIC_RELAXED);
            IOSleep(delay);
        }else{
            qbt_transport_boot_result(EIO,"",0);
            while(!__atomic_exchange_n(&requested,0u,__ATOMIC_ACQ_REL)) idle(0);
            budget.attempts=0;
        }
    }
}
