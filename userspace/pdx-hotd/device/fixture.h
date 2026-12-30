// Synthetic generator included only in the Linux test build.
static void *generate_samples(void *arg) {
    LogQueue *q=arg;
    static const char *names[]={"cameracaptured","videocodecd","mediaplaybackd","Camera",
                                "SpringBoard","CommCenter","wifid","audiomxd"};
    static const char *levels[]={"Notice","Error","Fault","Info","Debug"};
    for(uint64_t i=0;!q->burst || i<50000;i++) {
        unsigned k=i%8,l=i%5;
        const char *name=names[k];
        char msg[96],line[ROW_MAX];
        int m=snprintf(msg,sizeof msg,"fixture id=%08" PRIu64 " %s 测试 <private>",
                       i,(i%3)?"normal":"marker");
        int n=snprintf(line,sizeof line,"Dec 24 12:00:00 iPhone %s(mock)[%u] <%s>: %s\n",
                       name,100+k,levels[l],msg);
        int match=l<3+q->level && strstr(name,q->proc) && strstr(msg,q->substr);
        if(atomic_load(&q->stop)) break;
        if(n<=0 || n>=ROW_MAX || m<=0 || (size_t)m>=sizeof msg) {
            pthread_mutex_lock(&q->mu);
            q->failed=1;
            pthread_mutex_unlock(&q->mu);
            break;
        }
        if(match && !enqueue(q,line,(unsigned)n)) break;
        if(!q->burst) usleep(5000);
        else if(i%192==191) usleep(1000);
    }
    pthread_mutex_lock(&q->mu);
    q->done=1;
    pthread_mutex_unlock(&q->mu);
    wake_reader(q);
    return NULL;
}
