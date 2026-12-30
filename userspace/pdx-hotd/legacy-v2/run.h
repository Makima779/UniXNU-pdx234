#pragma once
// RUN: newline separated argv. The first word selects one of two fixed paths; arguments are plain words. Output is streamed as DATA,
// END carries the exit status. The child dies with the connection.
#define RUN_SECONDS 600
static int run_word(const char *p) {
    size_t n=strlen(p);
    return n && n<=64 && strspn(p,"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-")==n;
}
static void run_tool(Conn *s) {
    static const char *const tools[]={"iris_enc_test","iris_dec_test"};
    static const char *const paths[]={"/usr/libexec/iris_enc_test","/usr/libexec/iris_dec_test"};
    char line[512],*av[16]={0},*save=NULL;
    int c=0,which=-1;
    if(!s->n || s->n>=sizeof line || memchr(s->data,0,s->n)) { fail(s); return; }
    memcpy(line,s->data,s->n); line[s->n]=0;
    for(char *w=strtok_r(line,"\n",&save);w;w=strtok_r(NULL,"\n",&save)) {
        if(c>=15 || !run_word(w)) { fail(s); return; }
        av[c++]=w;
    }
    for(int i=0;c>1 && i<2;i++) if(!strcmp(av[0],tools[i])) which=i;
    if(which<0 || !strcmp(av[1],"--serve")) { fail(s); return; }
    int fd[2];
    if(pipe(fd)) { fail(s); return; }
    posix_spawn_file_actions_t fa; posix_spawnattr_t at; sigset_t def; pid_t pid=0;
    posix_spawn_file_actions_init(&fa); posix_spawnattr_init(&at);
    posix_spawn_file_actions_addopen(&fa,0,"/dev/null",O_RDONLY,0);
    posix_spawn_file_actions_adddup2(&fa,fd[1],1); posix_spawn_file_actions_adddup2(&fa,fd[1],2);
    sigemptyset(&def); sigaddset(&def,SIGPIPE); sigaddset(&def,SIGTERM); sigaddset(&def,SIGINT);
    posix_spawnattr_setsigdefault(&at,&def);
    posix_spawnattr_setflags(&at,POSIX_SPAWN_CLOEXEC_DEFAULT|POSIX_SPAWN_SETSIGDEF);
    char *env[]={"HOME=/private/var/root","TMPDIR=/private/var/tmp","UNIXNU_VIDEO=1",NULL};
    int e=posix_spawn(&pid,paths[which],&fa,&at,av,env);
    posix_spawn_file_actions_destroy(&fa); posix_spawnattr_destroy(&at); close(fd[1]);
    unsigned char id[4]; write32(id,(unsigned)pid);
    if(e) { char m[40]; int k=snprintf(m,sizeof m,"spawn errno=%d",e); sendf(s,ERROR,m,(unsigned)k); close(fd[0]); return; }
    int alive=sendf(s,OK,id,4),st=0,late=0; time_t t0=now();
    struct pollfd p[2]={{fd[0],POLLIN,0},{s->fd,POLLIN,0}};
    while(alive) {
        if(interrupted || (late=now()-t0>RUN_SECONDS)) { alive=0; break; }
        if(poll(p,2,500)<=0) continue;
        if(p[1].revents) { alive=0; break; } // the host never speaks during RUN: data or EOF both mean it is gone
        if(p[0].revents) {
            ssize_t n=read(fd[0],s->data,CHUNK);
            if(n<=0) break;
            alive=sendf(s,DATA,s->data,(unsigned)n);
        }
    }
    if(!alive) kill(pid,SIGKILL);
    close(fd[0]);
    while(waitpid(pid,&st,0)<0 && errno==EINTR) {}
    char m[64]; int k=snprintf(m,sizeof m,"exit=%d sig=%d late=%d",WIFEXITED(st)?WEXITSTATUS(st):-1,WIFSIGNALED(st)?WTERMSIG(st):0,late);
    sendf(s,END,m,(unsigned)k);
}
