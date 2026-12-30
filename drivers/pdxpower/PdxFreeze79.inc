// Called with lk73 already held in the GLINK pump. No lock on the fatal edge.
static void sample79(){
    auto &e=ev79;unsigned now=dMs(0),dt=now-e.last;
    if(dt<250)return;
    auto &x=br76;
    unsigned srv=0,cli=0,w=0,t=0,r=0,deny=0;
    for(auto &s:x.b.server)srv+=!!s.present;
    for(auto &c:x.b.client)cli+=!!c.used;
    for(unsigned i=0;i<x.used;i++){
        auto &a=x.st[i];w+=a.hits;t+=a.tx;r+=a.rx;deny+=a.deny;
    }
    unsigned n=snprintf(e.sample,sizeof e.sample,"sample=%u srv=%u cli=%u req=%u tx=%u rx=%u deny=%u bad=%u pend=%u del=%u delta=%u dt=%u img=%u sah=%u\n",
        now,srv,cli,w,t,r,deny,x.bad,x.count,x.del,x.del-e.del,dt,img73,sahOpens73);
    for(unsigned i=0;i<2&&n<sizeof e.sample;i++){
        auto &c=ch73[1+2*i];
        n+=snprintf(e.sample+n,sizeof e.sample-n,"qmux%u wr=%u rd=%u ab=%u drop=%u q=%u pend=%u\n",i+1,c.writes,c.rdone,c.aborts,x.drop[i],x.rx[i].count,c.nr);
    }
    if(n<sizeof e.sample)snprintf(e.sample+n,sizeof e.sample-n,
        "c91 halt=%u at=%u abort=%u/%u firstOnline=%u resetAt=%u why=%u lastWire=%u lastRx=%u firstBlock=%u noCredit=%u mode=%u regPlus1=%u ack=%x pass=%x ef=%x\n",
        x.stopped91,x.second91,x.abort91[0],x.abort91[1],x.firstMode91,x.firstReset91,x.whyReset91,x.lastWire91,x.lastRx91,x.firstBacklog91,x.firstNoCredit91,x.mode89,x.reg90,x.ack90,x.pass90,x.have89);
    e.last=now;e.del=x.del;
}
static void freeze79(unsigned at,int ipa){
    auto &e=ev79;
    e.used=snprintf(e.proof,sizeof e.proof,
        "proof79 state=2 ms=%u ipa=%d reasonMask=%x glink=%u ipc=%u queued=%u txdrop=%d revoked=%u cur=%d mask=%x timeout=%d phase=%u ch=%u slot=%u valid=%u uimMs=%u slotMs=%u closeMs=%u readyMs=%u sel2=%u sel3=%u getreset=%u\n%s",
        at,ipa,e.reason,(unsigned)gGlinkMStarted,(unsigned)gIpcUp,gTxCount,(int)native_modem_hlos[HTxDrop],e.revoked,(int)gQmiCur,(unsigned)gQmiMask,
        (int)native_modem_r11[KQTo],__atomic_load_n(&es.phase,__ATOMIC_ACQUIRE),__atomic_load_n(&es.ch,__ATOMIC_ACQUIRE),(unsigned)__atomic_load_n(&es.slot,__ATOMIC_ACQUIRE),(unsigned)__atomic_load_n(&es.valid,__ATOMIC_ACQUIRE),e.uim,e.slot,e.close,e.ready,nload(e.s2),nload(e.s3),nload(sel369),e.sample);
    e.publish();
}
