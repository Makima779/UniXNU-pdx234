#pragma once
// Shared by the v3 requests: key=value arguments, JSON output, SHA-256, monotonic time.
#include <inttypes.h>
#include <limits.h>
#include <stdarg.h>

static uint64_t mono_us(void) {
    struct timespec t;
    if(clock_gettime(CLOCK_MONOTONIC,&t)) abort();
    return (uint64_t)t.tv_sec*1000000+(uint64_t)t.tv_nsec/1000;
}
static void reject(Conn *s,const char *code) { sendf(s,ERROR,code,(unsigned)strlen(code)); }

enum { ARGS=16, ARG_TEXT=4096 };
typedef struct { char *key[ARGS],*val[ARGS]; unsigned n,used; char text[ARG_TEXT+1]; } Args;
// One key=value per line. Duplicate keys, control bytes and a trailing newline are refused, unknown keys by args_ok().
static int args_parse(Args *a,Conn *s) {
    a->n=a->used=0;
    if(s->n>ARG_TEXT || (s->n && s->data[s->n-1]=='\n')) return 0;
    for(unsigned i=0;i<s->n;i++) if((s->data[i]<32 && s->data[i]!='\n') || s->data[i]==127) return 0;
    memcpy(a->text,s->data,s->n); a->text[s->n]=0;
    char *rest=a->text,*p;
    while(s->n && (p=strsep(&rest,"\n"))) {
        char *v=strchr(p,'=');
        if(!v || v==p || a->n==ARGS) return 0;
        *v++=0;
        for(unsigned i=0;i<a->n;i++) if(!strcmp(a->key[i],p)) return 0;
        a->key[a->n]=p; a->val[a->n++]=v;
    }
    return 1;
}
static const char *arg(Args *a,const char *key) {
    for(unsigned i=0;i<a->n;i++) if(!strcmp(a->key[i],key)) { a->used|=1u<<i; return a->val[i]; }
    return NULL;
}
static int args_ok(const Args *a) { return a->used==(1u<<a->n)-1; }
static int number(const char *v,int base,uint64_t *out) {
    size_t n=strlen(v);
    if(!n || n>19 || strspn(v,base==8 ? "01234567" : "0123456789")!=n) return 0;
    *out=strtoull(v,NULL,base);
    return 1;
}
// Absent keys give the default. A present key must be a number in range.
static int arg_num(Args *a,const char *key,uint64_t def,uint64_t lo,uint64_t hi,uint64_t *out) {
    const char *v=arg(a,key);
    *out=def;
    return !v || (number(v,10,out) && *out>=lo && *out<=hi);
}
static int arg_mode(Args *a,const char *key,unsigned def,unsigned *out) {
    const char *v=arg(a,key);
    uint64_t m=def;
    if(v && (!number(v,8,&m) || m>0777)) return 0;
    *out=(unsigned)m;
    return 1;
}
static int hex_bytes(const char *v,unsigned char *out,unsigned n) {
    if(strlen(v)!=2*n) return 0;
    for(unsigned i=0;i<2*n;i++) {
        unsigned c=(unsigned char)v[i],d=c>='0' && c<='9' ? c-'0' : c>='a' && c<='f' ? c-'a'+10 : 16;
        if(d>15) return 0;
        out[i/2]=(unsigned char)(i%2 ? out[i/2]|d : d<<4);
    }
    return 1;
}
static void hex_text(char *dst,const unsigned char *p,unsigned n) {
    for(unsigned i=0;i<n;i++) { dst[2*i]="0123456789abcdef"[p[i]>>4]; dst[2*i+1]="0123456789abcdef"[p[i]&15]; }
    dst[2*n]=0;
}

typedef struct { char *p; size_t n,cap; int bad; } Out;
static void put_raw(Out *o,const char *p,size_t n) {
    if(o->bad || n>=o->cap-o->n) { o->bad=1; return; }
    memcpy(o->p+o->n,p,n); o->n+=n; o->p[o->n]=0;
}
__attribute__((format(printf,2,3))) static void putf(Out *o,const char *fmt,...) {
    if(o->bad) return;
    va_list ap; va_start(ap,fmt);
    int k=vsnprintf(o->p+o->n,o->cap-o->n,fmt,ap);
    va_end(ap);
    if(k<0 || (size_t)k>=o->cap-o->n) o->bad=1; else o->n+=(size_t)k;
}
static unsigned utf8_len(const unsigned char *p) { // 0 for anything malformed
    unsigned n=p[0]<128 ? 1 : p[0]>=194 && p[0]<224 ? 2 : p[0]>=224 && p[0]<240 ? 3 : p[0]>=240 && p[0]<245 ? 4 : 0;
    for(unsigned i=1;i<n;i++) if((p[i]&192)!=128) return 0;
    if((n==3 && ((p[0]==224 && p[1]<160) || (p[0]==237 && p[1]>159))) || (n==4 && ((p[0]==240 && p[1]<144) || (p[0]==244 && p[1]>143)))) return 0;
    return n;
}
static void put_str(Out *o,const char *text) {
    const unsigned char *p=(const unsigned char *)text;
    put_raw(o,"\"",1);
    while(*p) {
        unsigned n=utf8_len(p);
        if(!n) { putf(o,"\\ufffd"); p++; }
        else if(*p<32 || *p==127) { putf(o,"\\u%04x",*p); p++; }
        else { if(*p=='"' || *p=='\\') put_raw(o,"\\",1); put_raw(o,(const char *)p,n); p+=n; }
    }
    put_raw(o,"\"",1);
}
static int send_out(Conn *s,unsigned op,Out *o) {
    if(o->bad) { reject(s,"reply-too-large"); return 0; }
    return sendf(s,op,o->p,(unsigned)o->n);
}
// JSON lines collected in the frame buffer. Room for one row is guaranteed by the caller-visible limit.
enum { ROW_ROOM=8192 };
static Out rows(Conn *s) { return (Out){(char *)s->data,0,CHUNK,0}; }
static int row_end(Conn *s,Out *o) {
    putf(o,"\n");
    if(o->bad) return 0;
    if(o->n<=CHUNK-ROW_ROOM) return 1;
    int ok=sendf(s,DATA,s->data,(unsigned)o->n);
    o->n=0;
    return ok;
}
static int rows_end(Conn *s,Out *o) { return !o->n || sendf(s,DATA,s->data,(unsigned)o->n); }

#ifdef __APPLE__
typedef CC_SHA256_CTX Sha;
static int sha_init(Sha *c) { return CC_SHA256_Init(c); }
static int sha_add(Sha *c,const void *p,size_t n) { return CC_SHA256_Update(c,p,(CC_LONG)n); }
static int sha_end(Sha *c,unsigned char out[32]) { return CC_SHA256_Final(out,c); }
static void sha_drop(Sha *c) { (void)c; }
static int hash384(const void *p,size_t n,unsigned char out[48]) { return CC_SHA384(p,(CC_LONG)n,out)!=NULL; }
#else
typedef EVP_MD_CTX *Sha;
static int sha_init(Sha *c) { *c=EVP_MD_CTX_new(); return *c && EVP_DigestInit_ex(*c,EVP_sha256(),NULL); }
static int sha_add(Sha *c,const void *p,size_t n) { return EVP_DigestUpdate(*c,p,n); }
static void sha_drop(Sha *c) { EVP_MD_CTX_free(*c); *c=NULL; }
static int sha_end(Sha *c,unsigned char out[32]) { unsigned n=0; int ok=EVP_DigestFinal_ex(*c,out,&n) && n==32; sha_drop(c); return ok; }
static int hash384(const void *p,size_t n,unsigned char out[48]) { unsigned k=0; return EVP_Digest(p,n,out,&k,EVP_sha384(),NULL) && k==48; }
#endif
static int sha_fd(int fd,void *buf,size_t cap,unsigned char out[32]) {
    Sha c;
    if(!sha_init(&c)) { sha_drop(&c); return 0; }
    off_t at=0;
    for(;;) {
        ssize_t k=pread(fd,buf,cap,at);
        if(k<0 && errno==EINTR) continue;
        if(k<0 || (k>0 && !sha_add(&c,buf,(size_t)k))) { sha_drop(&c); return 0; }
        if(!k) return sha_end(&c,out);
        at+=k;
    }
}
