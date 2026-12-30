#pragma once
// Client of the kernel's development hash table, sysctl debug.pdx_hotload. The node exists only in a PDX_DEV_HOTLOAD=1 kernel.
#include "PdxHotCdhCore.h"
#ifdef __APPLE__
static int hotload_read(char text[PDX_HOTCDH_TEXT]) {
    size_t n=PDX_HOTCDH_TEXT-1;
    if(sysctlbyname("debug.pdx_hotload",text,&n,NULL,0)) return errno;
    text[n]=0;
    return 0;
}
static int hotload_command(const char *verb,const char *hex) {
    char m[256]; int k=snprintf(m,sizeof m,"%s%s",verb,hex);
    if(k>=(int)sizeof m) return ENAMETOOLONG;
    return sysctlbyname("debug.pdx_hotload",NULL,NULL,m,(size_t)k) ? errno : 0;
}
#else
static PdxHotTable test_table; // the same table code the kernel uses, guarded by lock
static int hotload_read(char text[PDX_HOTCDH_TEXT]) {
    if(!getenv("PDX_TEST_HOTLOAD")) return ENOENT;
    pthread_mutex_lock(&lock); pdx_hot_format(&test_table,text); pthread_mutex_unlock(&lock);
    return 0;
}
static int hotload_command(const char *verb,const char *hex) {
    if(!getenv("PDX_TEST_HOTLOAD")) return ENOENT;
    if(!strcmp(verb,"flush:")) return 0; // the test tree has no overlay mount
    char m[64]; int k=snprintf(m,sizeof m,"%s%s",verb,hex);
    pthread_mutex_lock(&lock); int e=pdx_hot_command(&test_table,m,(unsigned)k); pthread_mutex_unlock(&lock);
    return e;
}
#endif
static const char *hotload_why(int e) {
    return e==ENOENT ? "kernel_disabled" : e==ENOSPC ? "slots_full" : e==EPERM ? "not_root" : "kernel_error";
}
static void hotload_json(Out *o) {
    char text[PDX_HOTCDH_TEXT]; unsigned slots=0,used=0;
    int e=hotload_read(text);
    if(e || sscanf(text,"slots=%u used=%u",&slots,&used)!=2) putf(o,"{\"enabled\":false,\"reason\":\"%s\"}",hotload_why(e ? e : EIO));
    else putf(o,"{\"enabled\":true,\"slots\":%u,\"used\":%u}",slots,used);
}
static int hotload_has(const char *text,const char *hex) { return hex[0] && strstr(text,hex)!=NULL; }
