#pragma once
// Application end of an inherited, connected AF_UNIX/SOCK_DGRAM socketpair.
// Call only on a dedicated logging queue. No daemon credentials are needed here.
#include <stdint.h>
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>
#include <arpa/inet.h>

enum { PDX_TOKEN=16, PDX_HEAD=26, PDX_PUBLIC_MAX=3072 };
enum pdx_log_level { PDX_NOTICE, PDX_ERROR, PDX_FAULT, PDX_INFO, PDX_DEBUG };
typedef struct { int fd, granted; unsigned char token[PDX_TOKEN]; } pdx_log_session;

// Nonblocking. A successful request still needs explicit approval from the app.
static inline int pdx_log_request(int fd,pdx_log_session *s) {
    unsigned char m[21];
    ssize_t n=recv(fd,m,sizeof m,MSG_DONTWAIT);
    if(n!=20 || memcmp(m,"PLA1",4)) return 0;
    s->fd=fd;
    s->granted=0;
    memcpy(s->token,m+4,PDX_TOKEN);
    return 1;
}
static inline int pdx_log_packet(pdx_log_session *s,unsigned char op,unsigned char level,
                                 const char *text,size_t n) {
    if(n>PDX_PUBLIC_MAX || level>PDX_DEBUG || (!s->granted && op!='A' && op!='X')) return 0;
    unsigned char m[PDX_HEAD+PDX_PUBLIC_MAX];
    uint32_t pid=htonl((uint32_t)getpid());
    memcpy(m,"PLA1",4);
    memcpy(m+4,s->token,PDX_TOKEN);
    m[20]=op; m[21]=level;
    memcpy(m+22,&pid,4);
    if(n) memcpy(m+PDX_HEAD,text,n);
    return send(s->fd,m,PDX_HEAD+n,MSG_DONTWAIT)==(ssize_t)(PDX_HEAD+n);
}
// Call after consent and renew within five seconds while consent remains valid.
// A failed write is observable. Retry revocation if the socket is backpressured.
static inline int pdx_log_consent(pdx_log_session *s,int allow) {
    s->granted=0;
    int ok=pdx_log_packet(s,allow?'A':'X',0,NULL,0);
    s->granted=allow && ok;
    return ok;
}
// PUBLIC ONLY. Pass a reviewed, single-line UTF-8 message, never private values.
static inline int pdx_log_public(pdx_log_session *s,enum pdx_log_level level,const char *text) {
    if(!s->granted || !text || !*text || (unsigned)level>PDX_DEBUG) return 0;
    size_t n=strnlen(text,PDX_PUBLIC_MAX+1);
    if(n>PDX_PUBLIC_MAX) return 0;
    for(size_t i=0;i<n;i++) if((unsigned char)text[i]<32 || text[i]==127) return 0;
    return pdx_log_packet(s,'P',(unsigned char)level,text,n);
}
// Intentionally takes no private data. Only a marker travels over the socket.
static inline int pdx_log_private(pdx_log_session *s,enum pdx_log_level level) {
    return (unsigned)level<=PDX_DEBUG && pdx_log_packet(s,'R',(unsigned char)level,NULL,0);
}
