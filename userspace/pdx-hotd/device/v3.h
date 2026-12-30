#pragma once
// Version 3 requests. Each header states its own rules; this file only routes them.
#include "util.h"
#include "paths.h"
#include "run.h"
#include "screen.h"
#include "fsops.h"
#include "hotpush.h"
#include "proc.h"
#include "telem.h"

// caps: bits 0..14 as in version 2, then one bit for every later request number (bit op-6, SYSLOG first).
static void ping(Conn *s) {
    static const char *const names[]={"v2","resume","run","syslog","screen_shot","screen_stream","hotpush","hotrevert","hotlist","proc_kill","proc_info","app_open",
        "fs_ls","fs_stat","fs_get","fs_put","fs_rm","fs_mkdir","fs_chmod","fs_df","telem","sysctl_rw","crash_list","log_tail"};
    char text[1536],rss[32]; Out o={text,0,sizeof text,0};
    uint64_t caps=32767;
    for(int op=SYSLOG;op<OP_END;op++) caps|=1ull<<(op-6);
    rss_string(rss,getpid());
    putf(&o,"{\"version\":3,\"build\":\"3.2\",\"pid\":%ld,\"uptime\":%ld,\"rss\":%s,\"caps\":%" PRIu64 ",\"features\":[",(long)getpid(),(long)(now()-started),rss,caps);
    for(unsigned i=0;i<sizeof names/sizeof *names;i++) putf(&o,"%s\"%s\"",i ? "," : "",names[i]);
    putf(&o,"],\"streaming\":%s,\"hotload\":",atomic_load(&stream_on) ? "true" : "false"); hotload_json(&o); putf(&o,"}");
    send_out(s,OK,&o);
}
static void v3_request(Conn *s,unsigned op) {
    Args a;
    if(!args_parse(&a,s)) { reject(s,"bad-arguments"); return; }
    switch(op) {
        case SCREEN_SHOT: screen_request(s,&a,0); return;
        case SCREEN_STREAM: screen_request(s,&a,1); return;
        case HOTPUSH: hot_push(s,&a); return;
        case HOTREVERT: hot_revert(s,&a); return;
        case HOTLIST: hot_list(s,&a); return;
        case PROC_KILL: proc_kill(s,&a); return;
        case PROC_INFO: proc_info(s,&a); return;
        case APP_OPEN: app_open(s,&a); return;
        case FS_LS: fs_ls(s,&a); return;
        case FS_STAT: fs_stat(s,&a); return;
        case FS_GET: fs_get(s,&a); return;
        case FS_PUT: fs_put(s,&a); return;
        case FS_RM: case FS_MKDIR: case FS_CHMOD: fs_change(s,&a,op); return;
        case FS_DF: fs_df(s,&a); return;
        case TELEM: telem(s,&a); return;
        case SYSCTL_RW: sysctl_rw(s,&a); return;
        case CRASH_LIST: crash_list(s,&a); return;
        case LOG_TAIL: log_tail(s,&a); return;
        default: fail(s);
    }
}
