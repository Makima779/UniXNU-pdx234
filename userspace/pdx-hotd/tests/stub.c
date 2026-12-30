// Test tool started by RUN. The first argument selects what it does.
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
int main(int argc,char **argv) {
    const char *m=argc>1 ? argv[1] : "";
    setvbuf(stdout,NULL,_IONBF,0);
    printf("pid %d %s\n",(int)getpid(),m);
    if(!strcmp(m,"ok")) return 0;
    if(!strcmp(m,"code")) return 7;
    if(!strcmp(m,"--serve")) { pause(); return 0; }
    if(!strcmp(m,"closed-sleep")) { signal(SIGTERM,SIG_IGN); close(1); close(2); sleep(300); return 0; } // output closed, still running
    if(!strcmp(m,"closed-exit")) { close(1); close(2); usleep(300000); return 5; }
    if(!strcmp(m,"family")) { // leaves a process behind that keeps the output open
        pid_t p=fork();
        if(!p) { sleep(300); _exit(0); }
        printf("child %d\n",(int)p); return 3;
    }
    if(!strcmp(m,"flood")) for(;;) printf("0123456789abcdef0123456789abcdef0123456789abcdef\n");
    if(!strcmp(m,"fds")) { for(int i=0;i<256;i++) if(!access((char[]){'/','p','r','o','c','/','s','e','l','f','/','f','d','/',(char)(i>99?'0'+i/100:i>9?'0'+i/10:'0'+i),(char)(i>99?'0'+i/10%10:i>9?'0'+i%10:0),(char)(i>99?'0'+i%10:0),0},F_OK)) printf("fd %d\n",i); return 0; }
    pause();
    return 0;
}
