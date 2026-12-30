#pragma once
// Child processes. RUN starts one fixed tool from newline separated words; helper.h starts this program again for the work that
// loads system frameworks. A child leads its own process group, never outlives its connection and is never waited for without a limit.
#define RUN_SECONDS 600
typedef struct { pid_t pid; int out; } Child;
static pid_t orphans[16]; // killed but not collected within the limit; guarded by lock

static void collect_orphans(void) {
    pthread_mutex_lock(&lock);
    for(unsigned i=0;i<sizeof orphans/sizeof *orphans;i++)
        if(orphans[i] && waitpid(orphans[i],NULL,WNOHANG)) orphans[i]=0;
    pthread_mutex_unlock(&lock);
}
// The child stays a zombie, so its process group number cannot be reused before child_stop().
static int child_exited(pid_t pid) {
    siginfo_t si={0};
    return !waitid(P_PID,(id_t)pid,&si,WEXITED|WNOHANG|WNOWAIT) && si.si_signo==SIGCHLD;
}
static int child_start(Child *c,const char *path,char *const av[],char *const env[],int errors) {
    int fd[2];
#ifdef __APPLE__
    if(pipe(fd)) return errno;
    fcntl(fd[0],F_SETFD,FD_CLOEXEC); fcntl(fd[1],F_SETFD,FD_CLOEXEC); // CLOEXEC_DEFAULT below already covers the gap
#else
    if(pipe2(fd,O_CLOEXEC)) return errno;
#endif
    posix_spawn_file_actions_t fa; posix_spawnattr_t at; sigset_t def;
    posix_spawn_file_actions_init(&fa); posix_spawnattr_init(&at);
    posix_spawn_file_actions_addopen(&fa,0,"/dev/null",O_RDONLY,0);
    posix_spawn_file_actions_adddup2(&fa,fd[1],1);
    if(errors) posix_spawn_file_actions_adddup2(&fa,fd[1],2);
    else posix_spawn_file_actions_addopen(&fa,2,"/dev/null",O_WRONLY,0);
    sigemptyset(&def); sigaddset(&def,SIGPIPE); sigaddset(&def,SIGTERM); sigaddset(&def,SIGINT);
    posix_spawnattr_setsigdefault(&at,&def);
    posix_spawnattr_setpgroup(&at,0);
    short flags=POSIX_SPAWN_SETSIGDEF|POSIX_SPAWN_SETPGROUP;
#ifdef __APPLE__
    flags|=POSIX_SPAWN_CLOEXEC_DEFAULT;
#else
    posix_spawn_file_actions_addclosefrom_np(&fa,3);
#endif
    posix_spawnattr_setflags(&at,flags);
    int e=posix_spawn(&c->pid,path,&fa,&at,av,env);
    posix_spawn_file_actions_destroy(&fa); posix_spawnattr_destroy(&at);
    close(fd[1]);
    if(e) close(fd[0]); else c->out=fd[0];
    return e;
}
// Ends the whole group, then collects the leader. A leader that already ended keeps its own status.
static int child_stop(Child *c,int *status) {
    kill(-c->pid,SIGKILL); kill(c->pid,SIGKILL);
    close(c->out);
    for(uint64_t end=mono_us()+2000000;;) {
        pid_t k=waitpid(c->pid,status,WNOHANG);
        if(k==c->pid) return 1;
        if(k<0 && errno!=EINTR) return 0;
        if(mono_us()>=end) break;
        usleep(1000);
    }
    pthread_mutex_lock(&lock);
    for(unsigned i=0;i<sizeof orphans/sizeof *orphans;i++) if(!orphans[i]) { orphans[i]=c->pid; break; }
    pthread_mutex_unlock(&lock);
    return 0;
}

static int run_word(const char *p) {
    size_t n=strlen(p);
    return n && n<=64 && strspn(p,"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-")==n;
}
// The three test tools need an argument. pdx-run has only a service mode. Further diagnostics are files named pdx-diag-*,
// which can be placed with HOTPUSH; nothing else in the directory can be started.
static int run_tool_ok(const char *name,int words,const char *first) {
    if(!strcmp(name,"iris_enc_test") || !strcmp(name,"iris_dec_test")) return words>1 && strcmp(first,"--serve");
    if(!strcmp(name,"pdx-run")) return words==2 && !strcmp(first,"--serve");
    return !strncmp(name,"pdx-diag-",9) && name[9] && strspn(name+9,"abcdefghijklmnopqrstuvwxyz0123456789-")==strlen(name+9);
}
static void run_tool(Conn *s) {
    char line[512],path[PATH_TEXT+128],*av[17]={0},*save=NULL;
    int c=0; uint64_t seconds=RUN_SECONDS;
    if(!s->n || s->n>=sizeof line || memchr(s->data,0,s->n)) { fail(s); return; }
    memcpy(line,s->data,s->n); line[s->n]=0;
    for(char *w=strtok_r(line,"\n",&save);w;w=strtok_r(NULL,"\n",&save)) {
        if(!c && seconds==RUN_SECONDS && !strncmp(w,"@timeout=",9)) { // before the tool name; older services refuse it
            if(!number(w+9,10,&seconds) || !seconds || seconds>=RUN_SECONDS) { fail(s); return; }
            continue;
        }
        if(c>=15 || !run_word(w)) { fail(s); return; }
        av[c++]=w;
    }
    if(!c || !run_tool_ok(av[0],c,av[1])) { fail(s); return; }
    snprintf(path,sizeof path,"%s/usr/libexec/%s",lab_root,av[0]);
    char *env[]={"HOME=/private/var/root","TMPDIR=/private/var/tmp","UNIXNU_VIDEO=1",NULL};
    Child child;
    int e=child_start(&child,path,av,env,1);
    if(e) { char m[40]; int k=snprintf(m,sizeof m,"spawn errno=%d",e); sendf(s,ERROR,m,(unsigned)k); return; }
    unsigned char id[4]; write32(id,(unsigned)child.pid);
    int alive=sendf(s,OK,id,4),reading=1,late=0,st=0;
    uint64_t end=mono_us()+seconds*1000000,gone=0;
    while(alive) {
        // Closing its output does not end a tool, and a tool that ended may leave its output open in a process it started.
        if(!gone && child_exited(child.pid)) gone=mono_us();
        if(gone && (!reading || mono_us()-gone>1000000)) break;
        if((late=mono_us()>=end)) break;
        struct pollfd p[3]={{reading ? child.out : -1,POLLIN,0},{s->fd,POLLIN,0},{quit[0],POLLIN,0}};
        int k=poll(p,3,gone ? 0 : reading ? 500 : 20);
        if(k<0 && errno!=EINTR) break;
        if(k<=0) { if(gone) break; continue; }
        if(p[1].revents || p[2].revents) { alive=0; break; } // the host never speaks during RUN: data or EOF both mean it is gone
        if(p[0].revents) {
            ssize_t n=read(child.out,s->data,CHUNK);
            if(n<=0) reading=0; else alive=sendf(s,DATA,s->data,(unsigned)n);
        }
    }
    int done=child_stop(&child,&st);
    char m[64]; int k=snprintf(m,sizeof m,"exit=%d sig=%d late=%d",done && WIFEXITED(st)?WEXITSTATUS(st):-1,done && WIFSIGNALED(st)?WTERMSIG(st):0,late);
    sendf(s,END,m,(unsigned)k);
}
