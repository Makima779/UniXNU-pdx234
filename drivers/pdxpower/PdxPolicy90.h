#pragma once
// nm-r84 b2: audit-fix runtime mask (MODEM bb fix84 <hex>). 0 => c136b/F3a-c4 behaviour byte-for-byte.
#ifndef PDX_FIX84_DEFAULT
#define PDX_FIX84_DEFAULT 0x1bffu
#endif
static uint32_t gFix84 = PDX_FIX84_DEFAULT;
static unsigned g6c84[4];   // 0x6c seen / rejected by fix84 / last rejected len / last fail (why<<16|tag<<8|len)
static inline bool pdxFix84(uint32_t b){return (__atomic_load_n(&gFix84,__ATOMIC_RELAXED)&b)!=0u;}
static inline uint32_t pdxFix84Mask(){return __atomic_load_n(&gFix84,__ATOMIC_RELAXED);}
static inline void pdxFix84Set(uint32_t m){__atomic_store_n(&gFix84,m&0x1fffu,__ATOMIC_RELAXED);}
// 0x6c CONFIG_SIG_INFO2: optional TLVs only (tag >= 0x10), each 1..130 B, exact chain, total <= 256 B.
// b2 used 0x10..0x3f and rejected 19/19 genuine 84 B requests on device (newer RATs use higher tags).
static inline bool sig6c84(const uint8_t *p,unsigned n){
    if(n>256u||(n&&!p)){__atomic_store_n(&g6c84[3],(1u<<16)|(n&0xffu),__ATOMIC_RELAXED);return false;}
    unsigned o=0;
    while(o<n){
        if(n-o<3u){__atomic_store_n(&g6c84[3],(2u<<16)|((n-o)&0xffu),__ATOMIC_RELAXED);return false;}
        const unsigned t=p[o],l=(unsigned)p[o+1]|((unsigned)p[o+2]<<8);
        o+=3u;
        const unsigned why=l>n-o?3u:(t<0x10u?4u:((l==0u||l>130u)?5u:0u));
        if(why){__atomic_store_n(&g6c84[3],(why<<16)|(t<<8)|(l&0xffu),__ATOMIC_RELAXED);return false;}
        o+=l;
    }
    return true;
}
// Service policy at the SDU boundary. No guessed removals based on bit 7:
// optional Qualcomm TLVs may use it. Reject ambiguous or truncated encodings.
static bool shape90(const uint8_t *p,unsigned n){
    unsigned seen[8]={};
    while(n){
        if(n<3)return false;
        unsigned t=*p,z=3u+cbq_rd16(p+1),bit=1u<<(t&31);
        if(!t||z>n||(seen[t>>5]&bit))return false;
        seen[t>>5]|=bit;p+=z;n-=z;
    }
    return true;
}
static bool field90(const uint8_t *p,unsigned n,unsigned id,unsigned width){
    return n==3+width&&p[0]==id&&cbq_rd16(p+1)==width;
}
static bool ef90(unsigned m,const uint8_t *p,unsigned n,bool dsds132=false){
    uint32_t l=0;
    auto *s=cbq_tlv(p,n,1,&l);
    if(!dsds132){
        if(!s||l!=2||s[1]||(s[0]!=0&&s[0]!=6))return false;
    }else{
        if(!s||l!=2||s[1]||(s[0]!=0&&s[0]!=2&&s[0]!=6&&s[0]!=7))return false;
    }
    auto *v=cbq_tlv(p,n,2,&l);
    if(!v||(l!=5&&l!=7)||v[2]!=l-3||cbq_rd16(v+3)!=0x3f00)return false;
    unsigned f=cbq_rd16(v),df=l==7?cbq_rd16(v+5):0;
    bool record=false;
    switch(f){
    case 0x2fe2: if(l!=5)return false;break;
    case 0x6f40: if(df!=0x7f10&&df!=0x7fff)return false;record=true;break;
    case 0x6fc5:case 0x6fc6:record=true;break; // PNN, OPL
    case 0x6f07:case 0x6f46:case 0x6fad:case 0x6f3e:case 0x6f3f:case 0x6f38:case 0x6fcd:break;
    default:
        if(!dsds132)return false;
        switch(f){
        case 0x2f05: if(l!=5)return false;break; // EF_PL (MF)
        case 0x6f42:case 0x6f49:case 0x6fc7:case 0x6fc8:case 0x6fc9:case 0x6fca:case 0x6fcb:
            record=true;break; // SMSP, SDN, MBDN, EXT6, MBI, MWIS, CFIS
        case 0x6f05:case 0x6f14:case 0x6f15:case 0x6f16:case 0x6f17:case 0x6f18:
        case 0x6f31:case 0x6f60:case 0x6f61:case 0x6f62:case 0x6f78:case 0x6f7b:case 0x6f7e:
        case 0x6fd9:case 0x6fdb:case 0x6fdc:
            break; // LI, CPHS/ONS, HPLMN, PLMNwAcT, ACC, FPLMN, LOCI, EHPLMN
        default:return false;
        }
        break;
    }
    const bool mfFile=(f==0x2fe2||(dsds132&&f==0x2f05));
    const bool gwSess=(s[0]==0||(dsds132&&s[0]==2));
    if(!mfFile&&(!gwSess||(f!=0x6f40&&df!=0x7f20&&df!=0x7fff)))return false;
    if(!dsds132){
        if(m==0x24)return n==8+l;
        if(n!=15+l||m!=(record?0x21u:0x20u))return false;
    }else{
        if(m!=0x24&&m!=(record?0x21u:0x20u))return false;
        for(unsigned pos=0;pos<n;){
            const unsigned t=p[pos],zl=cbq_rd16(p+pos+1);
            if(t==1||t==2){}
            else if(t==3){if(m==0x24||zl!=4)return false;}
            else if(t==0x10){if(zl!=(m==0x21u?2u:4u))return false;}
            else if(t==0x11){if(zl!=(m==0x21u?4u:1u))return false;}
            else if(t==0x12){if(m!=0x20u||zl!=1u)return false;}
            else return false;
            pos+=3u+zl;
        }
        if(m==0x24)return true;
    }
    auto *r=cbq_tlv(p,n,3,&l);if(!r||l!=4)return false;
    unsigned off=cbq_rd16(r),len=cbq_rd16(r+2);
    if(f==0x2fe2||f==0x6f07)return !off&&(!len||len==(f==0x2fe2?10u:9u));
    return off<=255 && len<=256;
}
static bool pinDigits132(const uint8_t *p,unsigned len){
    if(len<4u||len>8u)return false;
    for(unsigned i=0;i<len;++i)if(p[i]<'0'||p[i]>'9')return false;
    return true;
}
// c132 D1-4: Strict TLV guard for UIM 0x0025/0x0026/0x0027/0x0028 (SM8550 IDL verified).
// Host-originated only; kernel never synthesizes or guesses any PIN.
static bool uimPinReq132(unsigned m,const uint8_t *p,unsigned n){
    if(m<0x25u||m>0x28u||!p||!n)return false;
    const unsigned maxWire=(m==0x26u)?320u:(m==0x25u?62u:70u);
    if(n>maxWire)return false;
    uint32_t l1=0,l2=0;
    const uint8_t *v1=cbq_tlv(p,n,1u,&l1),*v2=cbq_tlv(p,n,2u,&l2);
    if(!v1||l1<2u||2u+(unsigned)v1[1]!=l1)return false;
    const unsigned st=v1[0],al=v1[1];
    if(st==0u||st==2u||st==6u||st==7u){if(al!=0u)return false;}
    else if(st==4u||st==5u){if(al<7u||al>32u)return false;}
    else return false;
    if(!v2)return false;
    if(m==0x25u){
        // TLV 0x02: {enum8 pin_id(1..3), enum8 pin_op(0..1), u8 pin_len(4..8), u8 pin[]}
        if(l2<7u||v2[0]<1u||v2[0]>3u||v2[1]>1u||l2!=3u+(unsigned)v2[2]||!pinDigits132(v2+3u,v2[2]))return false;
    }else if(m==0x26u){
        // TLV 0x02: {enum8 pin_id(1..3), u8 pin_len(4..8), u8 pin[]}
        if(l2<6u||v2[0]<1u||v2[0]>3u||l2!=2u+(unsigned)v2[1]||!pinDigits132(v2+2u,v2[1]))return false;
    }else{
        // 0x27 UnblockPIN / 0x28 ChangePIN: {enum8 pin_id(1..3), u8 len1, u8 d1[], u8 len2, u8 d2[]}
        if(l2<11u||v2[0]<1u||v2[0]>3u)return false;
        const unsigned n1=v2[1];
        if(n1<4u||n1>8u||3u+n1>l2)return false;
        const unsigned n2=v2[2u+n1];
        if(l2!=3u+n1+n2||!pinDigits132(v2+2u,n1)||!pinDigits132(v2+3u+n1,n2))return false;
    }
    for(unsigned pos=0;pos<n;){
        const unsigned t=p[pos],zl=cbq_rd16(p+pos+1);
        if(t==1u||t==2u){}
        else if(m==0x26u){
            if(t==0x10u){if(zl<1u||1u+(unsigned)p[pos+3u]!=zl||p[pos+3u]>255u)return false;}
            else if(t==0x11u){if(zl!=1u)return false;}
            else if(t==0x12u){if(zl!=4u)return false;}
            else return false;
        }else{
            if(t==0x10u){if(zl!=1u)return false;}
            else if(t==0x11u){if(zl!=4u)return false;}
            else return false;
        }
        pos+=3u+zl;
    }
    return true;
}
static bool reg115(const uint8_t *p,unsigned n){
    return n==4&&p&&p[0]==0x18&&p[1]==1&&!p[2]&&p[3]==1;
}
// 0x2e is an indication only on SM8550.
static bool dsd34Req135(const uint8_t *p,unsigned n){
    if(!p||!n||n>23u||!shape90(p,n))return false;
    for(unsigned pos=0;pos<n;){
        const unsigned t=p[pos],zl=cbq_rd16(p+pos+1u);
        if(t==0x10u||t==0x11u||t==0x13u||t==0x14u){if(zl!=1u||p[pos+3u]>1u)return false;}
        else if(t==0x12u){if(zl!=4u)return false;}
        else return false;
        pos+=3u+zl;
    }
    return true;
}
// nm-r84 b4 (feat85): opt-in enablement (MODEM bb feat85 <hex>). 0 => b3 behaviour byte-for-byte.
#define PDX_FEAT85_DEFAULT 0x0u
static uint32_t gFeat85 = PDX_FEAT85_DEFAULT;
// 0 nas33Ok 1 nas33Rej 2 cbOk 3 cbRej 4 catOk 5 catRej 6 lastMode33 7 lastFail(why<<16|tag<<8|svc) 8 lastNoNr 9 nrCancel
static unsigned gF85[10];
static inline bool pdxFeat85(uint32_t b){return (__atomic_load_n(&gFeat85,__ATOMIC_RELAXED)&b)!=0u;}
static inline uint32_t pdxFeat85Mask(){return __atomic_load_n(&gFeat85,__ATOMIC_RELAXED);}
static inline void pdxFeat85Set(uint32_t m){__atomic_store_n(&gFeat85,m&0x7u,__ATOMIC_RELAXED);}
static inline void fail85(unsigned why,unsigned t,unsigned s){gF85[7]=(why<<16)|((t&0xffu)<<8)|(s&0xffu);}
// Deny sampler: first 64 (reserve 16 for VOICE) distinct refused host (svc,msg,len) -> TLV ids/lengths; small values only for NAS/WMS/CAT. 0 PII.
struct Deny85 {uint16_t s,m,n,hits;uint8_t nt,more,t[8];uint16_t l[8];uint32_t v[8];};
static Deny85 gDeny85[64];
static unsigned gDeny85N,gDeny85Over;
static inline void deny85(unsigned s,unsigned m,const uint8_t *p,unsigned n){
    for(unsigned i=0;i<gDeny85N;++i){Deny85 &e=gDeny85[i];if(e.s==s&&e.m==m&&e.n==n){if(e.hits<0xffffu)++e.hits;return;}}
    if(gDeny85N>=64u||(s!=9&&gDeny85N>=48u)){++gDeny85Over;return;}
    Deny85 &e=gDeny85[gDeny85N++];
    e=Deny85{};e.s=(uint16_t)s;e.m=(uint16_t)m;e.n=(uint16_t)n;e.hits=1;
    const bool val=(s==3u||s==5u||s==10u);
    for(unsigned o=0;p&&n-o>=3u;){
        const unsigned t=p[o],l=cbq_rd16(p+o+1);o+=3u;
        if(l>n-o){e.more|=0x80u;break;}
        if(e.nt<8u){
            e.t[e.nt]=(uint8_t)t;e.l[e.nt]=(uint16_t)l;
            if(val&&l&&l<=4u){uint32_t v=0;for(unsigned k=0;k<l;++k)v|=(uint32_t)p[o+k]<<(8u*k);e.v[e.nt]=v;}
            ++e.nt;
        }else if(e.more<0x7fu)++e.more;
        o+=l;
    }
}
static inline uint32_t le85(const uint8_t *v,unsigned l){uint32_t x=0;for(unsigned k=0;k<l&&k<4u;++k)x|=(uint32_t)v[k]<<(8u*k);return x;}
// NAS 0x33: volatile selection only. mode_pref must keep LTE (0x10) and use only bits <= NR5G (0x40);
// srv_domain keeps PS (1..3); no registration restriction; unknown TLVs refused.
static bool nas33Req85(const uint8_t *p,unsigned n){
    gF85[8]=0u;
    if(!p||!n||n>64u||!shape90(p,n)){fail85(1u,0u,3u);return false;}
    unsigned noNr=0u;
    for(unsigned o=0;o<n;){
        const unsigned t=p[o],l=cbq_rd16(p+o+1);const uint8_t *v=p+o+3u;o+=3u+l;
        const uint32_t x=le85(v,l);
        bool ok;
        switch(t){
        case 0x11u:ok=l==2u&&(x&0x10u)&&!(x&~0x7fu);if(ok){gF85[6]=x;noNr=(x&0x40u)?0u:1u;}break;
        case 0x16u:ok=l==5u&&v[0]<=1u;break;
        case 0x17u:ok=l==1u&&v[0]<=1u;break;
        case 0x18u:ok=l==4u&&x>=1u&&x<=3u;break;
        case 0x1eu:ok=l==4u&&x==0u;break;
        case 0x20u:ok=l==4u&&x>=1u&&x<=2u;break;
        case 0x22u:ok=l==4u&&x<=3u;break;
        default:ok=false;break;
        }
        if(!ok){fail85(2u,t,3u);return false;}
    }
    gF85[8]=noNr;
    return true;
}
// WMS cell broadcast (receive only). 3GPP/3GPP2 config entries are 5 B each.
static bool wmsCb85(unsigned m,const uint8_t *p,unsigned n){
    if(!p||!n||n>256u||!shape90(p,n))return false;
    uint32_t l1=0;const uint8_t *v1=cbq_tlv(p,n,1u,&l1);
    if(!v1||!l1||v1[0]>1u)return false;
    if(m==0x3eu)return l1==1u&&n==4u;
    if(m==0x3cu){
        if(l1!=2u||v1[1]>1u)return false;
        uint32_t l=0;const uint8_t *v=cbq_tlv(p,n,0x10u,&l);
        if(v&&(l!=1u||v[0]>1u))return false;
        return n==5u+(v?4u:0u);
    }
    if(m!=0x3du||l1!=1u)return false;
    uint32_t l10=0,l11=0;
    const uint8_t *a=cbq_tlv(p,n,0x10u,&l10),*b=cbq_tlv(p,n,0x11u,&l11);
    if(a&&(l10<3u||a[0]>1u||l10!=3u+5u*cbq_rd16(a+1)))return false;
    if(b&&(l11<3u||b[0]>1u||l11!=3u+5u*cbq_rd16(b+1)))return false;
    return n==4u+(a?3u+l10:0u)+(b?3u+l11:0u);
}
// CAT (STK): event masks, service state, terminal response / envelope with exact inner length.
static bool cat85(unsigned m,const uint8_t *p,unsigned n){
    if(n>256u||(n&&!p)||!shape90(p,n))return false;
    if(m==0x1eu||m==0x20u||m==0x2fu)return !n;
    for(unsigned o=0;o<n;){
        const unsigned t=p[o],l=cbq_rd16(p+o+1);const uint8_t *v=p+o+3u;o+=3u+l;
        bool ok=false;
        if(t==0x10u&&m!=0x01u&&m!=0x26u)ok=l==1u&&v[0]>=1u&&v[0]<=2u;   // slot
        else switch(m){
        case 0x01u:ok=((t==0x10u||t==0x11u||t==0x13u)&&l==4u)||(t==0x12u&&l==1u);break;
        case 0x21u:ok=t==0x01u&&l>=6u&&l==6u+cbq_rd16(v+4);break;
        case 0x22u:ok=t==0x01u&&l>=4u&&l==4u+cbq_rd16(v+2);break;
        case 0x23u:ok=t==0x01u&&l==5u;break;
        case 0x26u:ok=t>=0x10u&&t<=0x13u&&l==1u&&v[0]<=1u;break;
        default:ok=false;break;
        }
        if(!ok)return false;
    }
    uint32_t l85=0;
    return m==0x01u||m==0x23u||m==0x26u||((m==0x21u||m==0x22u)&&cbq_tlv(p,n,1u,&l85));
}
static bool feat85Permit(unsigned s,unsigned m,const uint8_t *p,unsigned n,bool wms128){
    if(s==3u&&m==0x33u){
        if(!pdxFeat85(1u))return false;
        const bool ok=nas33Req85(p,n);++gF85[ok?0:1];return ok;
    }
    if(s==5u&&(m==0x3cu||m==0x3du||m==0x3eu)){
        if(!pdxFeat85(2u)||!wms128)return false;
        const bool ok=wmsCb85(m,p,n);if(!ok)fail85(4u,m,5u);++gF85[ok?2:3];return ok;
    }
    if(s==10u){
        if(!pdxFeat85(4u))return false;
        const bool ok=cat85(m,p,n);if(!ok)fail85(5u,m,10u);++gF85[ok?4:5];return ok;
    }
    return false;
}

// VOICE v02, allow only the supported subset. Bits 1 control, 2 reads, 4 USSD, 8 writes.
static unsigned gVoice86, gPass86, gReject86;
static unsigned mask86(){return __atomic_load_n(&gVoice86,__ATOMIC_RELAXED);}
static bool digits86(const uint8_t *p,unsigned n){
    if(!n)return false;
    for(unsigned i=0;i<n;++i)if(p[i]<'0'||p[i]>'9')return false;
    return true;
}
static bool voice86(unsigned mask,unsigned m,const uint8_t *p,unsigned n){
    if(!mask||n>256u||(n&&!p)||!shape90(p,n))return false;
    // Index 0 = mandatory tag 1, indices 1..4 = optional tags 10..13.
    const uint8_t *v[5]={};
    unsigned l[5]={},seen=0;
    for(unsigned o=0;o<n;){
        unsigned t=p[o],z=cbq_rd16(p+o+1);
        if(!z||(t!=1&&(t<16||t>19)))return false;
        unsigned i=t==1?0:t-15;
        if(seen&(1u<<i))return false;
        seen|=1u<<i;v[i]=p+o+3;l[i]=z;o+=3+z;
    }
    const unsigned a=v[0]?v[0][0]:0;
    switch(m){
    case 0x29:case 0x2a:
        if(!(mask&1)||seen!=1||!a||a==255)return false;
        if(m==0x2a)return l[0]==1;
        return l[0]==2&&(digits86(v[0]+1,1)||v[0][1]=='*'||v[0][1]=='#');
    case 0x31:
        if(!(mask&1)||l[0]!=1||seen>3||!a||a>11||a==6||a==7)return false;
        return (a==4||a==9)?(l[1]==1&&*v[1]&&*v[1]!=255):seen==1;
    case 0x36:case 0x37:return (mask&2)&&!n;
    case 0x34:case 0x35:case 0x38:
        if(!(mask&2)||seen>7||(l[1]&&l[2])||l[1]>1||(l[2]&&l[2]!=4))return false;
        if(m==0x34)return !v[0];
        return l[0]==1&&(m==0x35?(a>=7&&a<=14):(a>=1&&a<=6));
    case 0x33:{
        if(!(mask&8)||l[0]!=2||a<1||a>4||l[1]>1)return false;
        const unsigned r=v[0][1];
        if(r>=7&&r<=14)return a<=2&&seen<=7&&l[2]==4&&digits86(v[2],4);
        if(r>=15&&r<=17)return a<=2&&seen<=3;
        if(!r||r>6||v[2]||(a==3&&!v[3]))return false;
        if(v[4]&&(r!=3||a!=3||l[4]!=1||*v[4]<5||*v[4]>30||*v[4]%5))return false;
        if(!v[3])return true;
        unsigned skip=*v[3]=='+';
        return (a==1||a==3)&&l[3]<=81&&digits86(v[3]+skip,l[3]-skip);
    }
    case 0x39:
        if(!(mask&8)||seen!=1||l[0]!=13||a<7||a>14||!digits86(v[0]+1,12))return false;
        for(unsigned i=5;i<9;++i)if(v[0][i]!=v[0][i+4])return false;
        return true;
    case 0x3a:case 0x3b:
        return (mask&4)&&seen==1&&l[0]>=3&&l[0]<=184&&a>=1&&a<=3&&
               v[0][1]==l[0]-2&&(a!=3||!(l[0]&1));
    case 0x3c:return (mask&4)&&!n;
    default:return false; // Never grants DIAL (20), reserved 30 or indication 32.
    }
}
static bool voiceReq130(unsigned m){
    switch(m){
    case 3:case 0x20:case 0x21:case 0x22:case 0x28:case 0x2f:
    case 0x31:case 0x40:case 0x41:case 0x44:return true;
    default:return false;
    }
}
static bool policy90(unsigned s,unsigned m,const uint8_t *p,unsigned n,bool wms128=false,bool ims129=false,bool voice130=false,bool dsds132=false,bool s2svc135=false){
    const unsigned maxN=((voice130&&s==9u&&m==0x20u)||(wms128&&s==5u)||(ims129&&s==4u))?776u:(dsds132&&s==11u&&m==0x26u?320u:256u);
    if(s>=0xe0||(m&0xff00u)==0x5500||s==0x24||s==0x1a||n>maxN||!shape90(p,n))return false;
    // No general passthrough for unknown writes. Bind changes the calling client only.
    if((s==1&&m==0xaf)||(s==2&&m==0x54)||(s==42&&m==0x27))
        return field90(p,n,1,4)&&(p[3]==1||p[3]==2)&&!p[4]&&!p[5]&&!p[6];
    if((s==3&&m==0x45)||(s==9&&m==0x44)||(s==5&&m==0x4c))
        return field90(p,n,1,1)&&p[3]<=1;
    switch(s){
    case 1:
        switch(m){
        case 0x20:case 0x21:case 0x27:case 0x28:case 0x29:case 0xa2:return false;
        case 0x4d:return field90(p,n,1,1)&&(p[3]==4||p[3]==6);
        case 1:case 3:case 0x24:case 0x2a:case 0x2b:case 0x2c:case 0x2d:return true;
        case 0x1e:case 0x22:case 0x23:case 0x30:case 0x34:case 0x37:case 0x44:case 0x85:case 0x92:case 0x94:case 0xb0:return !n;
        default:return false;
        }
    case 2:
        if(m==0x2e)return field90(p,n,1,1)&&p[3]<=1;
        if(m==1||m==3)return true;
        return !n&&(m==0x1e||(m>=0x20&&m<=0x26)||m==0x2b||m==0x2c||m==0x2d||
            m==0x30||m==0x31||m==0x45||m==0x47||m==0x49||m==0x4d||m==0x4f||m==0x51||m==0x55);
    case 3:
        switch(m){
        case 0x33:case 0x99:return false; // system selection, MCC
        case 2:case 3:case 0x20:case 0x43:case 0x44:case 0x5a:return true;
        case 0x1e:case 0x24:case 0x25:case 0x26:case 0x2b:case 0x31:case 0x34:case 0x39:
        case 0x3b:case 0x40:case 0x41:case 0x49:case 0x4d:case 0x4f:case 0x69:case 0x73:
        case 0x7d:case 0x89:case 0xac:case 0xe8:return !n;
        case 0x6c:{
            __atomic_fetch_add(&g6c84[0],1u,__ATOMIC_RELAXED);
            const bool ok=pdxFix84(0x400u)?false:(pdxFix84(0x40u)?sig6c84(p,n):n<=256u);
            if(!ok&&n<=256u){__atomic_fetch_add(&g6c84[1],1u,__ATOMIC_RELAXED);__atomic_store_n(&g6c84[2],n,__ATOMIC_RELAXED);}
            return ok;
        } // QMI_NAS_CONFIG_SIG_INFO2 (setThresholds): volatile per-client thresholds, shape90+len checked, 0 NV/EFS write
        case 0x7c:return ims129&&!n;
        default:return false;
        }
    case 4:
        if(!ims129)return false;
        if(m==0x00u||m==0x27u||m==0x2eu||m==0x36u||m==0x38u)return !n;
        if(m==0x2au){uint32_t l=0;const uint8_t *v=cbq_tlv(p,n,1u,&l);return v&&l==1u&&(v[0]==4u||v[0]==6u);}
        if(m==0x2cu||m==0x2du||m==0x33u){uint32_t l=0;const uint8_t *v=cbq_tlv(p,n,1u,&l);return v&&l==4u;}
        if(m==0x2bu){
            uint32_t l=0;const uint8_t *v=cbq_tlv(p,n,0x11u,&l);
            if(!v||l!=1u||v[0]<1u||v[0]>4u)return false;
            uint32_t l10=0;const uint8_t *v10=cbq_tlv(p,n,0x10u,&l10);
            return !v10||l10==8u;
        }
        return m==0x01u||(m>=0x20u&&m<=0x26u)||m==0x28u||m==0x2fu||m==0x30u||m==0x32u||m==0x35u||m==0x37u;
    case 11:
        if(m==0x20||m==0x21||m==0x24)return ef90(m,p,n,dsds132);
        if(dsds132&&(m==0x25||m==0x26||m==0x27||m==0x28))return uimPinReq132(m,p,n);
        if(ims129&&m==0x34){
            uint32_t l1=0,l2=0;
            const uint8_t *v1=cbq_tlv(p,n,1u,&l1),*v2=cbq_tlv(p,n,2u,&l2);
            return v1&&l1>=2u&&2u+(unsigned)v1[1]==l1&&v1[0]<=15u&&
                   v2&&l2>=3u&&3u+cbq_rd16(v2+1u)==l2&&v2[0]<=15u;
        }
        return (m==0x2e&&field90(p,n,1,4))||m==0x2f||m==0x3a||(!n&&(m==0x47||m==0x1e));
    case 42:return m==0x25||(m==0x38&&reg115(p,n))||(s2svc135&&m==0x34&&dsd34Req135(p,n))||(!n&&(m==0x24||m==0x28||m==0x4f||(s2svc135&&m==0x35)));
    case 9:
        if(voice130){
            if(!voiceReq130(m))return false;
            if(m==0x20){
                uint32_t len=0;
                return cbq_tlv(p,n,1,&len)&&len&&len<=81;
            }
            return m!=0x2f||!n;
        }
        return m==3||m==0x41||(!n&&(m==0x1e||m==0x2f));
    case 5:
        if(!wms128)return m==1||m==0x47||(!n&&(m==0x1e||m==0x30||m==0x33||m==0x4a));
        if(m==0x30||m==0x33||m==0x4a||m==0x53||m==0x5c)return !n;
        if(m==0x01||m==0x34||m==0x47)return true;
        if(m==0x20||m==0x21||m==0x22||m==0x23||m==0x24||m==0x31||m==0x32||m==0x37||m==0x59||m==0x5f){
            uint32_t l=0;return cbq_tlv(p,n,1,&l)!=nullptr&&l>=1u;
        }
        return false;
    case 10:return m==1||m==2||(!n&&(m==3||m==0xe));
    case 12: // c108: client-only setup, slot 1 own number / MBDN record 1 only.
        if(m==0x1a)return field90(p,n,1,1)&&p[3]<=1;
        if(m==1)return field90(p,n,1,4)&&p[3]==7&&!p[4]&&!p[5]&&!p[6];
        if((m!=0x11&&m!=0x22)||!field90(p,n,1,m==0x11?3:7))return false;
        if(p[5]||!((p[3]==0&&(p[4]==4||p[4]==8))||(dsds132&&p[3]==2&&(p[4]==4||p[4]==8))||(p[3]==6&&p[4]==4)))return false;
        return m==0x11||(p[6]==1&&!p[7]&&p[8]==1&&!p[9]);
    default:return false;
    }
}
// No confirmed Apple-only TLVs in the c89 length-only trace. Rebuild the
// bounded SDU without dropping unknown optional Qualcomm fields.
static unsigned clean90(uint8_t *dst,const uint8_t *src,unsigned n,unsigned room){
    if(n<7||n>room||cbq_rd16(src+5)!=n-7||!shape90(src+7,n-7))return 0;
    memcpy(dst,src,n);cbq_wr16(dst+5,n-7);return n;
}
