#pragma once
// RFC 5869 with a provisioned, high entropy IKM. The public device descriptor
// is the extraction salt. Changing the epoch requires a fresh secret and a
// controlled re-enrolment. Never use a build identifier or a TA envelope.
enum { F3_KEY_VERSION=1, F3_DEVICE_BYTES=32 };

static int f3_material_ok(const uint8_t *b) {
    unsigned diff=0;
    for(unsigned i=1;i<32;++i)diff|=b[i]^b[0];
    return diff!=0;
}
static int f3_derive(uint8_t out[64],const uint8_t id[32],const uint8_t secret[32],
                     uint32_t key_version) {
    uint8_t prk[32]={0};
    uint8_t info[32]="PDX234/F3b/CTR-HMAC/v1";
    int rc=-1;
    f3_wipe(out,64);
    if (!key_version || !f3_material_ok(id) || !f3_material_ok(secret))goto done;
    f3_mac(id,secret,32,prk);
    for(unsigned i=0;i<4;i++)info[24+i]=(uint8_t)(key_version>>(8*i));
    // Two separate one-block HKDF-Expand operations. Last byte is counter 1.
    info[31]=1;
    for(unsigned i=0;i<2;++i) {
        info[30]=(uint8_t)(i+1);
        f3_mac(prk,info,sizeof(info),out+32*i);
    }
    rc=0;
done:
    f3_wipe(prk,sizeof(prk));
    f3_wipe(info,sizeof(info));
    return rc;
}
static int f3_provider(uint8_t out[64]) {
    uint8_t id[32]={0},secret[32]={0};
    int rc=-1;
    f3_wipe(out,64);
    if(!f3_read_secret(secret) && !f3_device_digest(id))
        rc=f3_derive(out,id,secret,F3_KEY_VERSION);
    f3_wipe(secret,sizeof(secret));
    f3_wipe(id,sizeof(id));
    return rc;
}

// Retain a one-way binding only. No key material survives the I/O operation.
static int f3_same_epoch(const uint8_t keys[64]) {
    static const uint8_t label[]="PDX234/F3b/session";
    static uint8_t fingerprint[32];
    static int initialized;
    uint8_t check[32];
    f3_mac(keys+32,label,sizeof(label)-1,check);
    if(!initialized){memcpy(fingerprint,check,32);initialized=1;}
    unsigned diff=0;
    for(unsigned i=0;i<32;++i)diff|=check[i]^fingerprint[i];
    f3_wipe(check,sizeof(check));
    return !diff;
}
