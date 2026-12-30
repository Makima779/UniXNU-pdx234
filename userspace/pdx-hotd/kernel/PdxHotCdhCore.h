#ifndef PDX_HOTCDH_CORE_H
#define PDX_HOTCDH_CORE_H
/* Development code hash table: 16 slots, memory only, empty after every start. No locking, no allocation, integer registers only.
 * The kernel wraps it in a lock; the Linux tests use the same file. Hashes are 40 lower-case hex digits.
 * Commands: add:<hash>  del:<hash>  clear. Results are errno values. */
#include <stdint.h>
#ifdef KERNEL
#include <sys/errno.h>
#else
#include <errno.h>
#endif
#define PDX_HOTCDH_SLOTS 16u
#define PDX_HOTCDH_TEXT (32u+PDX_HOTCDH_SLOTS*41u)
typedef struct { unsigned used; uint8_t hash[PDX_HOTCDH_SLOTS][20]; } PdxHotTable;

static inline int pdx_hot_find(const PdxHotTable *t,const uint8_t *h) {
    for(unsigned i=0;i<t->used && i<PDX_HOTCDH_SLOTS;i++) {
        unsigned diff=0;
        for(unsigned j=0;j<20;j++) diff|=(unsigned)(t->hash[i][j]^h[j]);
        if(!diff) return (int)i;
    }
    return -1;
}
static inline int pdx_hot_hex(const char *p,uint8_t *h) {
    unsigned any=0;
    for(unsigned i=0;i<40;i++) {
        unsigned c=(unsigned char)p[i],d=c>='0' && c<='9' ? c-'0' : c>='a' && c<='f' ? c-'a'+10 : 16;
        if(d>15) return 0;
        h[i/2]=(uint8_t)(i&1 ? h[i/2]|d : d<<4);
        any|=d;
    }
    return any!=0; /* the all-zero hash is never accepted */
}
static inline int pdx_hot_command(PdxHotTable *t,const char *p,unsigned n) {
    uint8_t h[20];
    if(n==5 && p[0]=='c' && p[1]=='l' && p[2]=='e' && p[3]=='a' && p[4]=='r') {
        for(unsigned i=0;i<PDX_HOTCDH_SLOTS;i++) for(unsigned j=0;j<20;j++) t->hash[i][j]=0;
        t->used=0;
        return 0;
    }
    int add=n==44 && p[0]=='a' && p[1]=='d' && p[2]=='d' && p[3]==':';
    int del=n==44 && p[0]=='d' && p[1]=='e' && p[2]=='l' && p[3]==':';
    if((!add && !del) || !pdx_hot_hex(p+4,h)) return EINVAL;
    int at=pdx_hot_find(t,h);
    if(add) {
        if(at>=0) return 0;
        if(t->used>=PDX_HOTCDH_SLOTS) return ENOSPC;
        for(unsigned j=0;j<20;j++) t->hash[t->used][j]=h[j];
        t->used++;
        return 0;
    }
    if(at<0) return ENOENT;
    t->used--;
    for(unsigned j=0;j<20;j++) { t->hash[at][j]=t->hash[t->used][j]; t->hash[t->used][j]=0; }
    return 0;
}
/* "slots=16 used=N\n", then one hash per line. out holds PDX_HOTCDH_TEXT bytes. Returns the length without the final zero. */
static inline unsigned pdx_hot_format(const PdxHotTable *t,char *out) {
    const char *head="slots=16 used=";
    unsigned k=0;
    while(head[k]) { out[k]=head[k]; k++; }
    if(t->used>=10) { out[k++]='1'; out[k++]=(char)('0'+(t->used-10)); }
    else out[k++]=(char)('0'+t->used);
    out[k++]='\n';
    for(unsigned i=0;i<t->used;i++) {
        for(unsigned j=0;j<20;j++) {
            out[k++]="0123456789abcdef"[t->hash[i][j]>>4];
            out[k++]="0123456789abcdef"[t->hash[i][j]&15];
        }
        out[k++]='\n';
    }
    out[k]=0;
    return k;
}
#endif
