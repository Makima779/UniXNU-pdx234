// c73: device end of the pbl registers and the SAHARA channel, kernel-agnostic so it builds in the host test.
// Nothing here talks to MPSS. Image bytes the host offers are counted and dropped; only ELF header and program
// headers are kept, to know which ranges to ask for. Identity values are synthetic or public constants:
//   PK hash   = BBUEUR20Loader default hash (libBBUpdaterDynamic 0x20ee28bc0) -> fusingState 1
//   chip id   = Mav22 bbfw Info.plist ChipId 0x001720E1
//   serial    = fixed 0x0000C0DE, never a real device serial
#pragma once
#include <stdint.h>
#include <string.h>

static const uint8_t kSahPk73[48]={
 0xd4,0x0e,0xee,0x56,0xf3,0x19,0x46,0x65,0x57,0x41,0x09,0xa3,0x92,0x67,0x72,0x4a,
 0xe7,0x94,0x41,0x34,0xcd,0x53,0xcb,0x76,0x7e,0x29,0x3d,0x3c,0x40,0x49,0x79,0x55,
 0xbc,0x8a,0x45,0x19,0xff,0x99,0x2b,0x03,0x1f,0xad,0xc6,0x35,0x50,0x15,0xac,0x87};
static const uint32_t kSahChip73=0x001720E1u, kSahSerial73=0x0000C0DEu, kSahImage73=0x15u, kSahChunk73=0x10000u;

// pbl readRegister (IOABPClass sel 5): BBUEUR20Loader::queryChipInfo reads 4 (96 B, first 48 = PK hash),
// 3 (24 B, chip id at +4), 0 (4 B, serial). Returns bytes filled (= len), unknown registers are zero.
static inline unsigned sahReg73(unsigned reg,uint8_t *out,unsigned len){
    if(!out)return 0;
    memset(out,0,len);
    if(reg==4)memcpy(out,kSahPk73,len<48?len:48);
    else if(reg==3 && len>=8)memcpy(out+4,&kSahChip73,4);
    else if(reg==0)memcpy(out,&kSahSerial73,len<4?len:4);
    return len;
}

enum { SAH_IDLE=0,SAH_HELLO=1,SAH_CMD=2,SAH_DATA=3,SAH_WAITDONE=4,SAH_DONE=5,SAH_FAIL=6 };
struct Sah73 {
    void (*emit)(void *ctx,const void *p,unsigned n);
    void (*note)(void *ctx,const char *what,unsigned a,unsigned b,unsigned c);
    void *ctx;
    unsigned state,hostMode,hostStatus,stage,need,got,seg,segOff,phnum,phent,elf64,nreq,last,cmds,unk,helloes;
    unsigned long long phoff,bytes,reqOff;
    unsigned pkn;
    uint8_t pk[64];
    uint8_t hdr[2048];
};
static inline void sahEmit73(Sah73 *s,const uint32_t *w,unsigned n){ s->emit(s->ctx,w,n*4); }
static inline void sahNote73(Sah73 *s,const char *w,unsigned a,unsigned b){ if(s->note)s->note(s->ctx,w,a,b,s->state); }
static inline void sahReset73(Sah73 *s){
    void (*e)(void*,const void*,unsigned)=s->emit; void (*nt)(void*,const char*,unsigned,unsigned,unsigned)=s->note; void *c=s->ctx;
    memset(s,0,sizeof *s); s->emit=e; s->note=nt; s->ctx=c;
}
static inline void sahHello73(Sah73 *s,unsigned mode){
    const uint32_t w[12]={1,0x30,2,1,0x400,mode,0,0,0,0,0,0};
    s->state=SAH_HELLO; s->helloes++; sahEmit73(s,w,12); sahNote73(s,"hello",mode,s->helloes);
}
static inline void sahAsk73(Sah73 *s,unsigned long long off,unsigned len){
    const uint32_t w[5]={3,0x14,kSahImage73,(uint32_t)off,len};
    s->state=SAH_DATA; s->need=len; s->got=0; s->reqOff=off; s->nreq++;
    sahEmit73(s,w,5); sahNote73(s,"read",(unsigned)off,len);
}
static inline void sahEnd73(Sah73 *s,unsigned status){
    const uint32_t w[4]={4,0x10,kSahImage73,status};
    s->state=SAH_WAITDONE; sahEmit73(s,w,4); sahNote73(s,"end",status,s->nreq);
}
static inline uint32_t sahU32(const uint8_t *p){ uint32_t v; memcpy(&v,p,4); return v; }
static inline uint16_t sahU16(const uint8_t *p){ uint16_t v; memcpy(&v,p,2); return v; }
static inline unsigned long long sahU64(const uint8_t *p){ unsigned long long v; memcpy(&v,p,8); return v; }
// Next PT_* range with data, in chunks of kSahChunk73. Returns 0 when every segment was asked for.
static inline int sahNextSeg73(Sah73 *s){
    for(;s->seg<s->phnum;s->seg++,s->segOff=0){
        const uint8_t *ph=s->hdr+64+s->seg*s->phent;
        unsigned long long off=s->elf64?sahU64(ph+8):sahU32(ph+4);
        unsigned long long fsz=s->elf64?sahU64(ph+32):sahU32(ph+16);
        if(!fsz || s->segOff>=fsz)continue;
        unsigned long long left=fsz-s->segOff; unsigned n=left>kSahChunk73?kSahChunk73:(unsigned)left;
        if(off+s->segOff>0xffffffffull)return 0;
        sahAsk73(s,off+s->segOff,n); s->segOff+=n; return 1;
    }
    return 0;
}
static inline void sahAdvance73(Sah73 *s){
    if(s->stage==0){
        const uint8_t *h=s->hdr;
        if(memcmp(h,"\x7f" "ELF",4) || (h[4]!=1 && h[4]!=2)){ sahNote73(s,"notelf",sahU32(h),0); sahEnd73(s,0); return; }
        s->elf64=h[4]==2;
        s->phoff=s->elf64?sahU64(h+32):sahU32(h+28);
        s->phent=s->elf64?sahU16(h+54):sahU16(h+42);
        s->phnum=s->elf64?sahU16(h+56):sahU16(h+44);
        if(s->phent<(s->elf64?56u:32u) || s->phent>64){ s->phnum=0; sahNote73(s,"phent",s->phent,0); sahEnd73(s,0); return; }
        if(s->phnum*s->phent>sizeof s->hdr-64)s->phnum=(unsigned)((sizeof s->hdr-64)/s->phent);
        sahNote73(s,"elf",s->phnum,s->elf64);
        if(!s->phnum || s->phoff>0xffffffffull){ sahEnd73(s,0); return; }
        s->stage=1; sahAsk73(s,s->phoff,s->phnum*s->phent); return;
    }
    if(s->stage==1){ s->stage=2; s->seg=0; s->segOff=0; }
    if(!sahNextSeg73(s))sahEnd73(s,0);
}
static inline unsigned sahCmdLen73(unsigned c){ return c==1?4:c==2?8:c==3?48:0; }
static inline void sahCmdData73(Sah73 *s,unsigned c){
    uint8_t b[48]={}; unsigned n=sahCmdLen73(c);
    if(c==1)memcpy(b,&kSahSerial73,4);
    else if(c==2)memcpy(b+4,&kSahChip73,4);
    else if(c==3)memcpy(b,kSahPk73,48);
    if(n)s->emit(s->ctx,b,n);
}
static inline void sahPacket73(Sah73 *s,const uint8_t *p,unsigned len);
// Feed host bytes (one sel 2 write). Returns bytes used; the caller loops until all are used or the state fails.
static inline unsigned sahFeed73(Sah73 *s,const uint8_t *p,unsigned n){
    if(!n)return 0;
    if(s->state==SAH_DATA){
        unsigned take=s->need-s->got; if(take>n)take=n;
        if(s->stage<2){
            unsigned base=s->stage==0?0:64, at=base+s->got;
            if(at<sizeof s->hdr){ unsigned c=take; if(c>sizeof s->hdr-at)c=sizeof s->hdr-at; memcpy(s->hdr+at,p,c); }
        }
        s->got+=take; s->bytes+=take;
        if(s->got==s->need)sahAdvance73(s);
        return take;
    }
    if(s->pkn || n<8 || sahU32(p+4)>n){ // reassemble a packet split over writes (max 64 B)
        unsigned c=0;
        if(s->pkn<8){ c=8-s->pkn; if(c>n)c=n; memcpy(s->pk+s->pkn,p,c); s->pkn+=c; }
        if(s->pkn>=8){
            const unsigned L=sahU32(s->pk+4);
            if(L<s->pkn || L>sizeof s->pk){ s->unk++; sahNote73(s,"badlen",sahU32(s->pk),L); s->pkn=0; return n; }
            unsigned m=L-s->pkn; if(m>n-c)m=n-c; memcpy(s->pk+s->pkn,p+c,m); s->pkn+=m; c+=m;
            if(s->pkn==L){ uint8_t t[64]; memcpy(t,s->pk,L); s->pkn=0; sahPacket73(s,t,L); }
        }
        return c;
    }
    const unsigned len=sahU32(p+4);
    if(len<8){ s->unk++; sahNote73(s,"badlen",sahU32(p),len); return n; }
    sahPacket73(s,p,len); return len;
}
static inline void sahPacket73(Sah73 *s,const uint8_t *p,unsigned len){
    const uint32_t cmd=sahU32(p);
    s->last=cmd;
    if(cmd==2 && s->state==SAH_HELLO && len>=0x18){
        s->hostStatus=sahU32(p+16); s->hostMode=sahU32(p+20);
        sahNote73(s,"hello_resp",s->hostMode,s->hostStatus);
        if(s->hostStatus){ s->state=SAH_FAIL; return; }
        if(s->hostMode==3){ const uint32_t w[2]={0xB,8}; s->state=SAH_CMD; sahEmit73(s,w,2); }
        else if(s->hostMode==0){ s->stage=0; memset(s->hdr,0,sizeof s->hdr); sahAsk73(s,0,64); }
        else s->state=SAH_FAIL;
        return;
    }
    if(cmd==0xD && s->state==SAH_CMD && len>=12){
        const unsigned c=sahU32(p+8); const uint32_t w[4]={0xE,0x10,c,sahCmdLen73(c)};
        s->cmds++; sahEmit73(s,w,4); sahNote73(s,"exec",c,w[3]); return;
    }
    if(cmd==0xF && s->state==SAH_CMD && len>=12){ sahCmdData73(s,sahU32(p+8)); return; }
    if(cmd==0xC && len>=12){ sahNote73(s,"switch",sahU32(p+8),0); sahHello73(s,sahU32(p+8)); return; }
    if(cmd==5 && s->state==SAH_WAITDONE){ const uint32_t w[3]={6,0xC,1}; s->state=SAH_DONE; sahEmit73(s,w,3); sahNote73(s,"done",s->nreq,(unsigned)(s->bytes>>10)); return; }
    if(cmd==7){ const uint32_t w[2]={8,8}; s->state=SAH_IDLE; sahEmit73(s,w,2); sahNote73(s,"reset",0,0); return; }
    s->unk++; sahNote73(s,"unknown",cmd,len); return;
}
