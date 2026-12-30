#pragma once
#include <stdint.h>
#include <string.h>
#include <zlib.h>

enum { CHUNK=262144, HEADER=16, MAGIC=0x50445832 };
enum { AUTH=1, PING, LS, STAT, GET, PUT, TX, RX, DATA, END, OK, ERROR, SYSREAD, PS, RPUT, RGET, CHECKPOINT, SPUT, SGET, RUN, SYSLOG,
    // v3. Bodies are key=value lines (util.h), replies are JSON.
    SCREEN_SHOT, SCREEN_STREAM, HOTPUSH, HOTREVERT, HOTLIST, PROC_KILL, PROC_INFO, APP_OPEN,
    FS_LS, FS_STAT, FS_GET, FS_PUT, FS_RM, FS_MKDIR, FS_CHMOD, FS_DF, TELEM, SYSCTL_RW, CRASH_LIST, LOG_TAIL, OP_END };
static inline uint32_t read32(const unsigned char *p) {
    return (uint32_t)p[0]<<24 | (uint32_t)p[1]<<16 | (uint32_t)p[2]<<8 | p[3];
}
static inline void write32(unsigned char *p, uint32_t v) {
    for (int i=3; i>=0; --i,v>>=8) p[i]=(unsigned char)v;
}
static inline uint32_t checksum(const unsigned char *h, const void *data, unsigned n) {
    uLong c=crc32(0,h,12);
    return (uint32_t)(n ? crc32(c,data,n) : c);
}
static inline void frame(unsigned char *h, unsigned op, const void *data, unsigned n) {
    write32(h,MAGIC); write32(h+4,op); write32(h+8,n);
    write32(h+12,checksum(h,data,n));
}
static inline int valid(const unsigned char *h) {
    return read32(h)==MAGIC && read32(h+8)<=CHUNK && read32(h+4)>=AUTH && read32(h+4)<OP_END;
}
