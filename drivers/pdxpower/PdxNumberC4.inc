// Aggregate only. No byte buffers, strings, subscriber identities or pointers.
// Row index = file * 9 + session * 3 + operation. Last row is secondary auth.
struct NumRowC4 {
    unsigned req,pass,block,reason,reply,err,cardFail,invalid,blank,present,bcdLen,record;
} numRowsC4[37];
struct NumWaitC4 { unsigned port,txn,msg,row; } numWaitC4[16];
unsigned numLostC4,numWriteC4,imsReqC4,imsDenyC4,imsWhyC4,imsTxC4,imsRxC4,imsErrC4,imsUpC4;
void requestNumC4(unsigned port,const uint8_t *q,unsigned n,bool route,bool beforeSlot,bool pass){
    if(!dsdsEn132||!s2SvcEn135||n<7u||q[0]!=0||cbq_rd16(q+5)!=n-7u)return;
    const unsigned m=cbq_rd16(q+3),txn=cbq_rd16(q+1);
    if((m<0x20u||m>0x24u)&&m!=0x34u)return;
    const uint8_t *p=q+7; n-=7;
    if(!shape90(p,n))return;
    uint32_t l=0;const auto *s=cbq_tlv(p,n,1,&l);
    if(!s||!l)return;
    const unsigned sess=s[0];
    unsigned row=36u,why=0u,record=0u;
    if(m==0x34u){
        if(sess!=2u&&sess!=5u)return;
    }else{
        const auto *f=cbq_tlv(p,n,2,&l);
        if(!f||l<2u)return;
        const unsigned id=cbq_rd16(f);
        const unsigned fi=id==0x6f40u?0u:id==0x6f17u?1u:id==0x6f4au?2u:id==0x6f04u?3u:4u;
        if(fi==4u)return;
        const unsigned si=sess==2u?0u:sess==7u?1u:2u;
        if(m==0x22u||m==0x23u){if(si<2u&&!pass)++numWriteC4;return;}
        row=fi*9u+si*3u+(m==0x20u?0u:m==0x21u?1u:2u);
        if(m==0x21u){const auto *r=cbq_tlv(p,n,3,&l);if(r&&l==4u)record=cbq_rd16(r);}
        // Classify policy refusals only after the real ef90 returned false.
        if(!pass&&!ef90(m,p,n,true)){
            why=fi>=2u?1u:sess==7u?2u:(m==0x21u&&cbq_tlv(p,n,0x12u,&l))?3u:
                (m!=0x24u&&m!=(fi==0u?0x21u:0x20u))?4u:5u;
        }
    }
    auto &r=numRowsC4[row];++r.req;r.record=record;
    if(!pass){++r.block;r.reason=!route?6u:beforeSlot?7u:why?why:8u;return;}
    ++r.pass;
    // Other sessions are request counts only; never inspect primary results.
    if(row<36u&&row%9u>=6u)return;
    NumWaitC4 *freeSlot=nullptr;
    for(auto &w:numWaitC4){
        if(!w.port&&!freeSlot)freeSlot=&w;
        if(w.port==port&&w.txn==txn&&w.msg==m){w={};++numLostC4;return;}
    }
    if(!port||!freeSlot){++numLostC4;return;}
    *freeSlot={port,txn,m,row};
}
void replyNumC4(unsigned port,const uint8_t *p,unsigned n){
    if(!port||n<7u||p[0]!=2u||cbq_rd16(p+5)!=n-7u)return;
    const unsigned txn=cbq_rd16(p+1u),m=cbq_rd16(p+3u);
    for(auto &w:numWaitC4){
        if(w.port!=port||w.txn!=txn||w.msg!=m)continue;
        const unsigned row=w.row;w={};auto &r=numRowsC4[row];++r.reply;
        p+=7;n-=7;
        if(!shape90(p,n)){++r.invalid;return;}
        uint32_t l=0;const auto *res=cbq_tlv(p,n,2u,&l);
        if(!res||l!=4u){++r.invalid;return;}
        if(cbq_rd16(res)||cbq_rd16(res+2)){r.err=cbq_rd16(res+2);++r.invalid;return;}
        if(m==0x34u)return;
        const auto *sw=cbq_tlv(p,n,0x10u,&l);
        if(sw&&(l!=2u||sw[0]!=0x90u||sw[1])){++r.cardFail;return;}
        if(m==0x24u)return;
        const auto *v=cbq_tlv(p,n,0x11u,&l);
        if(!v||l<3u||cbq_rd16(v)!=l-2u){++r.invalid;return;}
        v+=2;l-=2;
        bool blank=true;
        for(unsigned i=0;i<l;++i)if(v[i]!=0xffu){blank=false;break;}
        if(blank){++r.blank;return;}
        // ADN record footer: length includes TON/NPI, then up to ten BCD bytes.
        if(row<9u&&m==0x21u){
            if(l<14u){++r.invalid;return;}
            const auto *tail=v+l-14u;
            if(!tail[0]||tail[0]==0xffu)return;
            if(tail[0]>11u){++r.invalid;return;}
            r.bcdLen=tail[0]-1u;
            for(unsigned i=0;i<r.bcdLen;++i)if(tail[2+i]!=0xffu){++r.present;break;}
        }else ++r.present;
        return;
    }
}
