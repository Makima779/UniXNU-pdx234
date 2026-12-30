// Compiled by the existing ASan/UBSan harness with the production lifecycle,
// worker and EF parser. All buffers below are synthetic and never printed.
static void configured(){
    init();auto &x=br76;x.single126=0;
    x.firstPush92=clk-200;x.firstConfig92=clk-100;x.resetRequest92=clk;
    x.pushReq92=x.segments89=14;x.transfers89=x.segDone90=2;
    x.abort91[0]=x.abort91[1]=clk;
    assert(!x.ending95(0,1)&&x.ending95(1,1));x.sahOpens93=2;
    verify(x);assert(x.cycles96==1&&!x.cached86(clk));
    clk+=B::kSettled86;
}
static void testConfigured(){
    configured();auto &x=br76;assert(x.configured86(clk)&&!x.configured86(clk-1));
    unsigned t=clk;stop();
    assert(signals==1&&x.triesC3==1&&x.sentC3==1&&x.ticketC3.at==t&&x.lastC3==t+30000);
    assert(!x.thaw86(3,clk));x.noteAbortC4(0);assert(!x.thaw86(3,clk));
    ++clk;x.noteAbortC4(1);assert(x.thaw86(++x.sahOpens93,clk));
    assert(x.abort91[0]==t+30000&&x.abort91[1]==clk&&!x.notified94&&!x.confirmed94);
    verify(x);assert(x.cycles96==2&&x.sahOpens93==3&&x.sahBase96==0);
    x.rearmTick86(clk+2000);assert(x.rearmOk86==1&&x.rearmDrop86==0);
    puts("PASS configured natural reopen -> stop20 -> one signal, fresh abort pair -> open 3 -> DMS online -> rearm");
    for(auto m:{&B::firstPush92,&B::firstConfig92,&B::pushReq92,&B::segments89,&B::transfers89,&B::segDone90,
          &B::cycles96,&B::notified94,&B::confirmed94,&B::autoArm86,&B::modeSeen89,&B::reg101}){
        configured();x.*m=0;stop();assert(!signals);
    }
    configured();x.cycles96=B::kMaxRecoveryCycles96;stop();assert(!signals);
    configured();--clk;stop();assert(!signals);
    configured();x.drop[1]=1;stop();assert(!signals);
    configured();x.bad=1;stop();assert(!signals);
    configured();native_data_persist_errors=1;stop();assert(!signals);native_data_persist_errors=0;
    void (*race[])()={[]{br76.count=1;},[]{br76.verifySlot90=1;},[]{br76.mode89=1;},[]{br76.segDone90=0;},
        []{br76.busy=1;},[]{br76.lpa=1;},[]{br76.uiDds135.valid=1;},[]{br76.ddsSwitching132=1;},
        []{br76.wmsSmsWin128=1;},[]{br76.lpmActive127=1;},[]{native_modem_ipa[0]=1;},[]{++runs61;},
        []{gIpcUp=false;},[]{++pdx_cc_pid71;},[]{++br76.sahOpens93;},[]{br76.notified94=0;}};
    for(auto f:race){configured();duringWait=f;stop();assert(!signals&&x.cancelC3==1);}
    init();
    puts("PASS incomplete configuration, unstable link, cap, conflicts and delayed revalidation");
}
static void testNumber(){
    EF x{};
    uint8_t q[33]={};q[1]=3;q[3]=0x21;q[5]=22;
    uint8_t *p=q+7;p[0]=1;p[1]=2;p[3]=2;p[5]=2;p[6]=7;p[8]=0x40;p[9]=0x6f;
    p[10]=4;p[12]=0x3f;p[13]=0xff;p[14]=0x7f;p[15]=3;p[16]=4;p[18]=1;p[20]=14;
    assert(shape90(p,22)&&ef90(0x21,p,22,true));
    p[3]=7;assert(!ef90(0x21,p,22,true));x.requestNumC4(8,q,29,true,false,false);
    assert(x.numRowsC4[4].reason==2);p[3]=2;
    p[22]=0x12;p[23]=1;q[5]=26;
    assert(!ef90(0x21,p,26,true));x.requestNumC4(8,q,33,true,false,false);
    assert(x.numRowsC4[1].reason==3);q[5]=22;
    for(unsigned fid:{0x4au,4u,0x17u}){
        p[8]=fid;assert(!ef90(0x21,p,22,true));x.requestNumC4(8,q,29,true,false,false);
    }
    assert(ef90(0x20,p,22,true));assert(x.numRowsC4[10].reason==4&&x.numRowsC4[19].reason==1&&x.numRowsC4[28].reason==1);
    p[8]=0x40;
    for(unsigned m:{0x22u,0x23u}){q[3]=m;x.requestNumC4(8,q,29,true,false,false);}
    assert(x.numWriteC4==2);q[3]=0x21;
    x.requestNumC4(8,q,29,true,true,false);assert(x.numRowsC4[1].reason==7);
    puts("PASS MSISDN policy: record, transparent, slot/session, optional TLV, EXT1, IMPU and write rejection counters");
    uint8_t a[33]={};a[0]=2;a[1]=3;a[3]=0x21;a[5]=26;a[7]=2;a[8]=4;
    a[14]=0x11;a[15]=16;a[17]=14;memset(a+19,0xff,14);
    auto &r=x.numRowsC4[1];
    x.requestNumC4(8,q,29,true,true,true);
    x.replyNumC4(9,a,33);a[1]=4;x.replyNumC4(8,a,33);a[1]=3;
    a[3]=0x20;x.replyNumC4(8,a,33);a[3]=0x21;assert(!r.reply);
    x.replyNumC4(8,a,33);assert(r.blank==1&&!r.present);
    a[19]=3;a[21]=0;x.requestNumC4(8,q,29,true,true,true);x.replyNumC4(8,a,33);
    assert(r.present==1&&r.bcdLen==2&&r.record==1);
    a[19]=12;x.requestNumC4(8,q,29,true,true,true);x.replyNumC4(8,a,33);assert(r.invalid==1);
    a[10]=1;a[12]=42;x.requestNumC4(8,q,29,true,true,true);x.replyNumC4(8,a,33);assert(r.err==42&&r.invalid==2);
    p[3]=0;x.requestNumC4(8,q,29,true,true,true);x.replyNumC4(8,a,33);assert(x.numRowsC4[7].reply==0);
    p[3]=2;for(unsigned n=0;n<29;++n){q[5]=n>=7?n-7:0;x.requestNumC4(8,q,n,true,false,false);}
    puts("PASS nonempty, all-FF, bounded lengths, error, malformed, primary isolation and reply matching");
}
