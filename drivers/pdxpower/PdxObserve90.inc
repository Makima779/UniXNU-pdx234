    // Metadata only. Never expose identifiers, APDUs, raw EF data, PLMNs or cells.
    struct RF90 {unsigned ms,kind,txn,mode,result,error,reason,hw;};
    RF90 rf90[64];unsigned rn90,verify90,verifySlot90,verifyAt90;
    struct EF90 {unsigned ms,file,internal,result,error,sw,gw;};
    EF90 ef90log[32];unsigned en90;
    unsigned ind90,converted90,absent90,ready90,retry90,pass90,reg90,signal90,net90,ack90,segDone90;
    static unsigned val90(const uint8_t *q,unsigned n,unsigned t,unsigned width,unsigned at=0){
        uint32_t l=0;auto *v=cbq_tlv(q+7,n-7,t,&l);
        if(!v||l!=width)return 0xffffffffu;
        return width==1?v[0]:cbq_rd16(v+at);
    }
    void logRF90(unsigned kind,const uint8_t *q,unsigned n){
        bool response=q[0]==2,get=response&&cbq_rd16(q+3)==0x2d;
        unsigned mode=val90(q,n,q[0]==4?0x14:1,1);
        if(q[0]==4&&mode>255)return;
        rf90[rn90++%64]={dMs(0),kind,cbq_rd16(q+1),mode,val90(q,n,2,4),val90(q,n,2,4,2),
            get?val90(q,n,16,2):~0u,get?val90(q,n,17,1):~0u};
        if((get&&success89(q,n))||q[0]==4){
            if(mode<256){if(!mode)first91(firstMode91);mode89=mode;++modeSeen89;}
        }
        if(response&&!get)verify90=dMs(0);
    }
    void verifyMode90(){
        const unsigned now=dMs(0);
        if(verifySlot90&&verifyAt90&&now-verifyAt90>=10000u){
            if(b.client[verifySlot90-1].used&&b.client[verifySlot90-1].channel==CBQ_INTERNAL)
                cbq_client_free(&b,verifySlot90-1);
            verifySlot90=0;verifyAt90=0;
        }
        if(!verify90||verifySlot90||now-verify90<3000||count>=255)return;
        auto *srv=cbq_server_find(&b,2);if(!srv)return;
        int i=cbq_client_alloc(&b,CBQ_INTERNAL,2);if(i<0)return;
        verifySlot90=i+1;verifyAt90=now?now:1u;verify90=0;
        auto &j=jobs[(head+count++)%256];
        j.r={CBQ_TO_MODEM,7,srv->node,srv->port,cbq_port85(&b,i),CBQ_INTERNAL,2,b.client[i].cid};
        const uint8_t q[]={0,6,0,45,0,0,0};memcpy(j.sdu,q,7);
    }
    unsigned servingMs96,radio96,sigMs96;
    void outcome90(unsigned s,unsigned m,const uint8_t *q,unsigned n){
        if(q[0]==2&&!success89(q,n))return;
        if(s==2&&m==0x25&&q[0]==2){
            uint32_t l=0;auto *v=cbq_tlv(q+7,n-7,0x11,&l);
            if(v&&l>=14&&l<=16)pass90|=4;
        }
        if(s==3){
            if(m==0x24&&q[0]==2)pass90|=8;
            if(m==0x4d&&q[0]==2)pass90|=16;
            if(m==0x4f&&q[0]==2)pass90|=32;
            if(m==0x24||m==0x4d||m==0x4e||m==0x4f||m==0x51)++net90;
            uint32_t l=0;
            if(m==0x24){auto *v=cbq_tlv(q+7,n-7,1,&l);if(v&&l>=5&&v[0]<=4&&v[4]<=l-5){
                reg90=1+v[0];servingMs96=dMs(0);radio96=0;
                for(unsigned j=0;j<v[4];++j)if(v[5+j]<16)radio96|=1u<<v[5+j];
            }}
            if(m==0x4f||m==0x51){
                for(unsigned k=16;k<=24;k++)if(cbq_tlv(q+7,n-7,k,&l)&&l){signal90|=1u<<(k-16);sigMs96=dMs(0);}
            }
        }
        if(q[0]!=2)return;
        if(s==2&&m==1)ack90|=1;
        if(s==3&&m==3)ack90|=2;
        if(s==11&&m==46)ack90|=4;
        if(s==42&&m==37)ack90|=8;
    }
