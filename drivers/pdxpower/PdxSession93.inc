    // The host cannot submit a provisioning SDU. The isolated one-shot worker
    // checks the physical mapping and asks MPSS for a fresh status first.
    unsigned at106[6]; // c106: ms of stages 2..4 and of the end (5)
    unsigned arm93,stage93,slot93,reason93,at93,commit93,result93,error93,when93,version93;
    uint8_t auto93En = 1, auto93Tried;
    unsigned sahOpens93;
    unsigned firstSah87,lateUntil87;
    // Only the first observed open can recover a missed cold-start window.
    // Never replay an issued request. Leave 40s before the 180s A126 deadline.
    void firstOpen87(unsigned now){
        if(sahOpens93!=1||firstSah87)return;
        firstSah87=now?now:1;
        if(!pdxFix84(2u)||!auto93En||arm93||stage93||commit93||stopped91||
           resetRequest92||firstReset91||now<56000u||now>124000u||
           (auto93Tried&&auto93Tried!=2))return;
        lateUntil87=now+16000u;
        if(auto93Tried==2)auto93Tried=0;
    }
    unsigned limit87()const{return lateUntil87&&pdxFix84(2u)?lateUntil87:72000u;}
    bool lateSafe87(unsigned now)const{
        return now<72000u||(!voiceBusy132()&&!lpaBusy136b()&&!ddsSwitching132);
    }
    bool canArm93(unsigned now,bool fatal=false)const{
        const auto &a=tape.latest92;
        return !arm93&&!stage93&&!commit93&&!stopped91&&!fatal&&!resetRequest92&&!absent90&&!firstReset91&&
            sahOpens93==1&&cellPhysical&&active89&&card89&&firstCard91&&firstEF91&&
            modeSeen89&&mode89==0&&firstMode91&&now>=firstMode91&&now-firstMode91>=250&&
            !count&&!slot89[1]&&tape.ready&&tape.states[0]==1&&
            a.primary==1&&a.secondary==1&&a.eligible&&a.apps==1&&a.kind==2&&a.state==1&&
            tape.gwCount==2&&tape.aidLen90>=7&&tape.aidLen90<=16&&
            now>=56000&&now<limit87()&&lateSafe87(now);
    }
    bool auto93Due(unsigned now,bool fatal=false)const{
        return auto93En&&!auto93Tried&&!arm93&&!stopped91&&!fatal&&sahOpens93==1&&now>=55000&&now<limit87()+500u;
    }
    bool tryAuto93(bool fatal=false){
        if(!auto93En||auto93Tried)return false;
        const unsigned now=dMs(0);
        if(now>=limit87()){auto93Tried=2;return false;}
        if(!canArm93(now,fatal))return false;
        auto93Tried=1;arm93=now;stage93=1;at106[1]=when93=now;
        return true;
    }
    bool eligible93()const{
        const auto &a=tape.latest92;
        return arm93&&cellPhysical&&active89&&card89&&tape.ready&&tape.states[0]==1&&
            a.primary==1&&a.secondary==1&&a.eligible&&a.apps==1&&a.kind==2&&a.state==1&&
            tape.gwCount==2&&tape.aidLen90>=7&&tape.aidLen90<=16&&
            !stopped91&&!resetRequest92&&!absent90&&!firstReset91&&modeSeen89&&mode89==0&&
            !commit93&&dMs(0)<limit87()+2000u&&lateSafe87(dMs(0));
    }
    static bool slotCheck93(const uint8_t *p,unsigned n){
        if(n<7||!shape90(p+7,n-7)||!success89(p,n))return false;
        uint32_t l=0;auto *v=cbq_tlv(p+7,n-7,16,&l);
        if(!v||l<21||v[0]!=2)return false;
        const uint8_t physical[]={2,0,0,0,1,0,0,0,1,10};
        if(memcmp(v+1,physical,10)||l<31||v[29]!=2||l!=31u+v[30])return false;
        v=cbq_tlv(p+7,n-7,17,&l);
        if(!v||l<15||v[0]!=2||!v[6]||v[6]>l-15||v[7+v[6]]!=0)return false;
        unsigned j=8+v[6];
        return l==j+7u+v[j+5]&&v[l-1]==1;
    }
    bool empty93(const uint8_t *p,unsigned n)const{
        if(n<7||!shape90(p+7,n-7)||!success89(p,n)||!eligible93())return false;
        uint32_t l=0;auto *busy=cbq_tlv(p+7,n-7,21,&l);
        if(!busy||l!=3||busy[0]!=2||busy[1])return false;
        auto *hot=cbq_tlv(p+7,n-7,20,&l);
        if(!hot||l!=3||hot[0]!=2||hot[1]>2)return false;
        auto *v=cbq_tlv(p+7,n-7,19,&l);
        if(!v||l<31||v[0]!=2||cbq_rd16(v+1)!=0xffff||cbq_rd16(v+3)!=0xffff||v[5]!=2||
            cbq_rd16(v+6)!=0xffff||cbq_rd16(v+8)!=0xffff||v[10]!=2)return false;
        unsigned i=11;
        for(unsigned j=0;j<2;j++){
            if(i+6>l||v[i]!=1||v[i+5]>16)return false;
            unsigned apps=v[i+5];
            if(!j&&(apps!=1||(v[i+1]!=0&&v[i+1]!=2&&v[i+1]!=3)))return false;
            i+=6;
            for(unsigned k=0;k<apps;k++){
                if(i+14>l||v[i+6]>l-i-14)return false;
                unsigned az=v[i+6];
                if(!j){
                    unsigned pin=v[i+8+az];
                    if(v[i]!=2||v[i+1]!=1||(v[i+2]!=0&&v[i+2]!=2)||az!=tape.aidLen90||
                       memcmp(v+i+7,tape.usim90,az)||(pin!=0&&pin!=2&&pin!=3))return false;
                }
                i+=14+az;
            }
        }
        return i==l;
    }
    void finish93(unsigned why){
        if(!arm93||stage93==5)return;
        if(slot93&&b.client[slot93-1].used&&b.client[slot93-1].channel==CBQ_INTERNAL)cbq_client_free(&b,slot93-1);
        slot93=0;reason93=why;stage93=5;at106[5]=when93=dMs(0);
    }
    // A lost read response must not strand the one-shot provisioning path.
    // Restart BOTH reads on the same internal client, never the 0x38 write.
    unsigned retries93,late93,timeouts93;
    unsigned txn93(unsigned st)const{return 90u+st+(st==4?0u:4u*retries93);}
    void request93(unsigned next){
        auto *srv=cbq_server_find(&b,11);
        if(tape.aidLen90>sizeof tape.usim90||!slot93||!srv||count>=255||!eligible93()){finish93(1);return;}
        unsigned i=slot93-1;
        if(!b.client[i].used||b.client[i].channel!=CBQ_INTERNAL||b.client[i].service!=11){finish93(2);return;}
        unsigned msg=next==2?0x47:next==3?0x2f:0x38;
        auto &j=jobs[(head+count++)%256];
        auto *q=j.sdu;unsigned l=0;
        stage93=next;at106[next]=when93=dMs(0);
        if(next==3){const uint8_t ext[]={16,1,0,1};memcpy(q+7,ext,4);l=4;}
        if(next==4){
            // Only the detected physical application. No deactivate, replacement,
            // alternate subscription, slot remap, persistence flag or retry.
            const unsigned n=tape.aidLen90;
            const uint8_t fields[]={1,2,0,0,1,16,(uint8_t)(n+2),0,1,(uint8_t)n};
            if (n>sizeof tape.usim90 || n>__builtin_dynamic_object_size(q+17,1)) {--count;finish93(1);return;}
            memcpy(q+7,fields,10);memcpy(q+17,tape.usim90,n);l=n+10;
            version93=tape.seen92;at93=dMs(0);
        }
        q[0]=0;cbq_wr16(q+1,txn93(next));cbq_wr16(q+3,msg);cbq_wr16(q+5,l);
        j.r={CBQ_TO_MODEM,l+7,srv->node,srv->port,cbq_port85(&b,i),CBQ_INTERNAL,11,b.client[i].cid};
    }
    void work93(bool fatal=false){
        tryAuto93(fatal);
        if(!arm93||stage93==5)return;
        if(stage93>1){
            const unsigned now=dMs(0);
            if(now-when93>2000u){
                ++timeouts93;
                if((stage93==2||stage93==3)&&auto93En&&auto93Tried==1&&retries93<2u&&
                   !fatal&&!commit93&&now<limit87()&&!count&&!slot89[1]&&
                   sahOpens93==1&&!voiceBusy132()&&!ddsSwitching132&&!lpaBusy136b()&&eligible93()){
                    ++retries93;
                    request93(2);
                }else finish93(3);
            }
            return;
        }
        if(dMs(0)>=limit87()+2000u||stopped91||resetRequest92){finish93(4);return;}
        if(!eligible93()||!firstMode91||dMs(0)-firstMode91<250||count||slot89[1])return;
        int i=cbq_client_alloc(&b,CBQ_INTERNAL,11);if(i<0){finish93(5);return;}
        slot93=i+1;request93(2);
    }
    bool payload93(const uint8_t *p,unsigned available,unsigned len)const{
        unsigned az=tape.aidLen90;
        const uint8_t exact[]={0,94,0,56,0,(uint8_t)(az+10),0,1,2,0,0,1,16,(uint8_t)(az+2),0,1,(uint8_t)az};
        return az>=7&&az<=16&&len==17+az&&len<=available&&!memcmp(p,exact,17)&&!memcmp(p+17,tape.usim90,az);
    }
    bool wire93(unsigned port,unsigned msg){
        if(msg!=56)return true;
        if(!slot93||stage93!=4||cbq_port85(&b,slot93-1)!=port||!eligible93()||
           tape.seen92!=version93||dMs(0)-at93>150){finish93(6);return false;}
        return true;
    }
    void reply93(const uint8_t *p,unsigned n){
        if(stage93<2||stage93>4||n<7||p[0]!=2)return;
        if(cbq_rd16(p+1)!=txn93(stage93)){++late93;return;}
        unsigned m=cbq_rd16(p+3);
        if(!shape90(p+7,n-7)){finish93(7);return;}
        if(stage93==2&&m==0x47){
            if(!slotCheck93(p,n)){finish93(8);return;}
            request93(3);
        }else if(stage93==3&&m==0x2f){
            if(!empty93(p,n)){finish93(9);return;}
            request93(4);
        }else if(stage93==4&&m==0x38&&commit93){
            result93=val90(p,n,2,4);error93=val90(p,n,2,4,2);
            finish93(success89(p,n)?10:11);
        }else finish93(12);
    }

    // c132 D1-1: Independent one-shot GW_SECONDARY (session_type=2) provisioning for Slot 2 eUICC USIM.
    // Strictly gated by dsdsEn132 (default 1; 0 = byte-for-byte parity with .before132). Never alters Slot 1 once93.
    struct Sec132 {
        unsigned arm,stage,slot,reason,at,commit,result,error,when,version,priReadyMs;
        uint8_t tried;
        uint8_t rebind133;
        unsigned rebindAtMs;
    } sec132;
    bool canArmSec132(unsigned now,bool fatal=false)const{
        const auto &a=tape.latest92;
        const bool isRebind=(lpaEn133!=0u)&&(sec132.rebind133!=0u);
        const bool priOk=((stage93==5&&reason93==10)||a.primary==2)&&tape.gwReady90&&a.state==7;
        const bool settleOk=isRebind
            ?(sec132.rebindAtMs&&now>=sec132.rebindAtMs&&now-sec132.rebindAtMs>=400u)
            :(sec132.priReadyMs&&now>=sec132.priReadyMs&&now-sec132.priReadyMs>=600u);
        const bool winOk=isRebind
            ?(sec132.rebindAtMs&&now>=sec132.rebindAtMs&&now-sec132.rebindAtMs<15000u)
            :(now>=56000&&now<180000);
        const bool bootOk=isRebind?(!absent90):(!resetRequest92&&!absent90&&!firstReset91);
        return dsdsEn132&&!sec132.arm&&!sec132.stage&&!sec132.commit&&!stopped91&&!fatal&&
            bootOk&&cellPhysical&&active89&&card89&&
            modeSeen89&&mode89==0&&priOk&&settleOk&&!slot93&&count<=16&&
            tape.ready&&tape.states[1]==1&&tape.gwCount>=2&&
            a.secondary==1&&tape.sec132.eligible&&tape.secAidLen132>=7&&tape.secAidLen132<=16&&
            winOk;
    }
    bool sec132Due(unsigned now,bool fatal=false)const{
        if(!dsdsEn132||stopped91||fatal)return false;
        if(sec132.stage>=1&&sec132.stage<=4)return true;
        if(lpaEn133&&sec132.rebind133&&!sec132.arm&&!sec132.commit&&tape.states[1]==1&&
           tape.latest92.secondary==1&&tape.sec132.eligible&&sec132.rebindAtMs&&
           now>=sec132.rebindAtMs&&now-sec132.rebindAtMs<15000u)return true;
        if(sec132.priReadyMs&&!sec132.arm&&!sec132.commit&&tape.states[1]==1&&tape.latest92.secondary==1&&
           tape.sec132.eligible&&now>=sec132.priReadyMs&&now-sec132.priReadyMs<1000u)return true;
        return canArmSec132(now,fatal);
    }
    bool eligibleSec132()const{
        const auto &a=tape.latest92;
        const unsigned now=dMs(0);
        const bool isRebind=(lpaEn133!=0u)&&(sec132.rebind133!=0u);
        const bool winOk=isRebind?(sec132.rebindAtMs&&now>=sec132.rebindAtMs&&now-sec132.rebindAtMs<18000u):(now<185000);
        return dsdsEn132&&sec132.arm&&cellPhysical&&active89&&card89&&tape.ready&&tape.states[1]==1&&
            tape.gwCount>=2&&tape.sec132.eligible&&tape.secAidLen132>=7&&tape.secAidLen132<=16&&
            !stopped91&&!absent90&&modeSeen89&&mode89==0&&
            winOk&&
            ((sec132.stage<4&&!sec132.commit&&a.secondary==1)||(sec132.stage==4&&sec132.commit!=0));
    }
    bool emptySec132(const uint8_t *p,unsigned n)const{
        if(n<7||!shape90(p+7,n-7)||!success89(p,n)||!eligibleSec132())return false;
        uint32_t l=0;auto *v=cbq_tlv(p+7,n-7,19,&l);
        if(!v||l<31||v[0]<2||cbq_rd16(v+3)!=0xffff)return false;
        unsigned i=1u+2u*v[0];
        if(i>=l)return false;
        unsigned x1=v[i++];
        if(x1>8||i+2u*x1>=l)return false;
        i+=2u*x1;
        if(v[i++]!=2)return false;
        for(unsigned j=0;j<2;j++){
            if(i+6>l||v[i+5]>16)return false;
            unsigned stCard=v[i],apps=v[i+5];
            if(j==1&&(stCard!=1||apps<1))return false;
            i+=6;
            bool matched=false;
            for(unsigned k=0;k<apps;k++){
                if(i+14>l||v[i+6]>l-i-14)return false;
                unsigned az=v[i+6];
                if(j==1&&k==tape.sec132.appIdx){
                    unsigned pin=v[i+8+az];
                    if(v[i]==2&&(v[i+1]==1||v[i+1]==2||v[i+1]==7)&&az==tape.secAidLen132&&
                       !memcmp(v+i+7,tape.secUsim132,az)&&pin<=3u)matched=true;
                }
                i+=14+az;
            }
            if(j==1&&!matched)return false;
        }
        return i==l;
    }
    void finishSec132(unsigned why){
        if(!sec132.arm||sec132.stage==5)return;
        if(sec132.slot&&b.client[sec132.slot-1].used&&b.client[sec132.slot-1].channel==CBQ_INTERNAL)
            cbq_client_free(&b,sec132.slot-1);
        sec132.slot=0;sec132.reason=why;sec132.stage=5;sec132.when=dMs(0);
        if(sec132.rebind133){
            if(why==10u){
                ++lpa133.secRebind;
                lpa133.rebindPending=0u;
                if(nas4b132.wantMask!=0x03u){nas4b132.wantMask=0x03u;nas4b132.retries=0u;}
                if(s2RoamEn134)onS2ProfileChanged134();
            }
            sec132.rebind133=0u;
        }
    }
    void requestSec132(unsigned next){
        auto *srv=cbq_server_find(&b,11);
        if(tape.secAidLen132>sizeof tape.secUsim132||!sec132.slot||!srv||count>=255){finishSec132(1);return;}
        if(next!=4&&!eligibleSec132()){finishSec132(1);return;}
        unsigned i=sec132.slot-1;
        if(!b.client[i].used||b.client[i].channel!=CBQ_INTERNAL||b.client[i].service!=11){finishSec132(2);return;}
        const unsigned msg=(next==3)?0x38u:0x2fu;
        auto &j=jobs[(head+count++)%256];
        auto *q=j.sdu;unsigned l=0;
        sec132.stage=next;sec132.when=dMs(0);
        if(next==2||next==4){const uint8_t ext[]={16,1,0,1};memcpy(q+7,ext,4);l=4;}
        else if(next==3){
            // GW_SECONDARY (session_type=2), activate=1, slot=2, validated Slot-2 USIM AID.
            const unsigned n=tape.secAidLen132;
            const uint8_t fields[]={1,2,0,2,1,16,(uint8_t)(n+2),0,2,(uint8_t)n};
            if (n>sizeof tape.secUsim132 || n>__builtin_dynamic_object_size(q+17,1)) {--count;finishSec132(1);return;}
            memcpy(q+7,fields,10);memcpy(q+17,tape.secUsim132,n);l=n+10;
            sec132.version=tape.seen92;sec132.at=dMs(0);
        }
        q[0]=0;cbq_wr16(q+1,0x60u+next);cbq_wr16(q+3,msg);cbq_wr16(q+5,l);
        j.r={CBQ_TO_MODEM,l+7,srv->node,srv->port,cbq_port85(&b,i),CBQ_INTERNAL,11,b.client[i].cid};
    }
    void workSec132(bool fatal=false){
        if(!dsdsEn132)return;
        const unsigned now=dMs(0);
        if(!sec132.priReadyMs&&tape.gwReady90&&tape.latest92.primary==2u&&tape.latest92.state==7u){
            sec132.priReadyMs=now?now:1u;
        }
        if(!sec132.arm&&!sec132.commit&&tape.seen92&&tape.latest92.secondary==2u){
            sec132.tried=3;sec132.stage=5;sec132.reason=10;sec132.when=now;return;
        }
        const bool isRebind=(lpaEn133!=0u)&&(sec132.rebind133!=0u);
        if(!sec132.arm&&!sec132.commit&&sec132.tried==0){
            if(isRebind){
                if(!sec132.rebindAtMs||now-sec132.rebindAtMs>=15000u){sec132.tried=2;sec132.rebind133=0u;return;}
            }else if(now>=180000){sec132.tried=2;return;}
            if(canArmSec132(now,fatal)){
                sec132.tried=1;sec132.arm=now?now:1u;sec132.stage=1;sec132.when=now;
            }
        }
        if(!sec132.arm||sec132.stage==5)return;
        if(sec132.stage>1){
            if(now-sec132.when>2500)finishSec132(3);
            return;
        }
        const bool expWin=isRebind?(!sec132.rebindAtMs||now-sec132.rebindAtMs>=18000u):(now>=184000);
        if(expWin||stopped91){finishSec132(4);return;}
        if(!eligibleSec132()||count>16||slot93)return;
        int i=cbq_client_alloc(&b,CBQ_INTERNAL,11);if(i<0){finishSec132(5);return;}
        sec132.slot=(unsigned)i+1;requestSec132(2);
    }
    bool payloadSec132(const uint8_t *p,unsigned available,unsigned len)const{
        if(!dsdsEn132)return false;
        const unsigned az=tape.secAidLen132;
        const uint8_t exact[]={0,0x63,0,56,0,(uint8_t)(az+10),0,1,2,0,2,1,16,(uint8_t)(az+2),0,2,(uint8_t)az};
        return az>=7&&az<=16&&len==17+az&&len<=available&&!memcmp(p,exact,17)&&!memcmp(p+17,tape.secUsim132,az);
    }
    bool wireSec132(unsigned port,unsigned msg){
        if(!dsdsEn132||msg!=56)return false;
        if(!sec132.slot||sec132.stage!=3||cbq_port85(&b,sec132.slot-1)!=port||!eligibleSec132()||
           dMs(0)-sec132.at>1000){finishSec132(6);return false;}
        return true;
    }
    void replySec132(const uint8_t *p,unsigned n){
        if(sec132.stage<2||sec132.stage>4||cbq_rd16(p+1)!=0x60u+sec132.stage||p[0]!=2)return;
        unsigned m=cbq_rd16(p+3);
        if(!shape90(p+7,n-7)){finishSec132(7);return;}
        if(sec132.stage==2&&m==0x2f){
            uint32_t l19=0;auto *v19=cbq_tlv(p+7,n-7,19,&l19);
            if(v19)tape.extended82(v19,l19);
            if(tape.latest92.secondary==2u){finishSec132(10);return;}
            if(!emptySec132(p,n)){finishSec132(9);return;}
            requestSec132(3);
        }else if(sec132.stage==3&&m==0x38&&sec132.commit){
            sec132.result=val90(p,n,2,4);sec132.error=val90(p,n,2,4,2);
            if(success89(p,n)||sec132.error==0x1au)requestSec132(4);
            else finishSec132(11);
        }else if(sec132.stage==4&&m==0x2f){
            if(success89(p,n)){
                uint32_t l19=0;auto *v19=cbq_tlv(p+7,n-7,19,&l19);
                if(v19)tape.extended82(v19,l19);
            }
            finishSec132(tape.latest92.secondary==2u?10:15);
        }else finishSec132(12);
    }
