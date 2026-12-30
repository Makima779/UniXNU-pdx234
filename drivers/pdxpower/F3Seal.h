#pragma once
// AES-256-CTR, random 96-bit nonce + big-endian 32-bit block number.
// Encrypt then MAC the version, length, nonce, seed identity and ciphertext.
// Key provider supplies independent, device-bound, per-enrollment-epoch keys.
enum { F3_HEAD=64,F3_TAG=32,F3_OVER=96,F3_MAX=4*1024*1024+4096 };
static int f3_seal(int save,uint8_t *p,unsigned n,const uint8_t keys[64],const uint8_t seed[32]) {
    if(n<64 || n>F3_MAX)return 0;
    uint8_t tag[32]={0};
#if PDX_F3B_HW_KEYS
    uint32_t epoch=F3_KEY_VERSION;
    if(!save && memcmp(p+24,&epoch,4))return 0;
#endif
    if(save) {
        memset(p,0,F3_HEAD);memcpy(p,"PDXF3B01",8);
#if PDX_F3B_HW_KEYS
        memcpy(p+24,&epoch,4);
#endif
        memcpy(p+8,&n,4);f3_nonce(p+12);
        memcpy(p+32,seed,32);
    } else {
        if(memcmp(p,"PDXF3B01",8)||memcmp(p+8,&n,4)||memcmp(p+32,seed,32))return 0;
        f3_mac(keys+32,p,n+F3_HEAD,tag);
        unsigned diff=0;
        for(unsigned i=0;i<32;++i)diff|=tag[i]^p[F3_HEAD+n+i];
        if(diff)return 0;
    }
    if(!f3_ctr(keys,p+12,p+F3_HEAD,n))return 0;
    if(save)f3_mac(keys+32,p,n+F3_HEAD,p+n+F3_HEAD);
    return 1;
}
