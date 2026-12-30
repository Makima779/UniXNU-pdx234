/* NM-R24 frame timeline, observe-only: no branch anywhere depends on these values.
 * At every submission of the compositor (the caller's own thread, inside the user client call) it records
 * the wall time since the previous submission of the same process and how much CPU time the submitting
 * thread and the whole task used in between. It also leaves the last submit / last kernel-observed
 * completion time for the display's per-frame timeline (frame_tl). Clock: mach_absolute_time in us,
 * the same base as NativeLegacyDisplay::nowUs(). */
struct R24TimesMach {uint64_t user,system;};
extern "C" uint64_t r24ThreadTimeMach(void *thread) __asm__("_recount_thread_time_mach");
extern "C" R24TimesMach r24TaskTimes(void *task) __asm__("_recount_task_times");
extern "C" void *r24CurrentThread(void) __asm__("_current_thread");
extern "C" void *r24CurrentTask(void) __asm__("_current_task");
extern "C" int r24SelfPid(void) __asm__("_proc_selfpid");
extern "C" uint64_t r24MachAbsolute(void) __asm__("_mach_absolute_time");
extern "C" void r24AbsToNs(uint64_t abstime,uint64_t *ns) __asm__("_absolutetime_to_nanoseconds");
extern "C" {
volatile uint64_t r24_last_submit_us=0,r24_last_done_us=0;
volatile uint32_t r24_last_submit_pid=0,r24_last_done_pid=0;
/* r24_frame_cpu: [0] frames, [1] wall us, [2] submitting-thread CPU us (same thread as the previous
 * submission only), [3] task CPU us, [4] largest wall, [5] largest task CPU, [6] frames submitted from a
 * different thread than the previous one, [7] frames whose task CPU exceeded half their wall time. */
volatile uint64_t r24_frame_cpu[8];
}
static uint64_t r24MachToUs(uint64_t t) {uint64_t ns=0;r24AbsToNs(t,&ns);return ns/1000;}
static uint64_t r24NowUs() {return r24MachToUs(r24MachAbsolute());}
/* NM-R25 additions, observe-only.
 * r25_frame: [0..2] compositor submissions made on c0-2 (d0), c3-6 (d1), c7 (d2), [3] task CPU us on
 * performance cores (same frames as r24_frame_cpu[3]), [4..6] count/sum/max us from the display's frame
 * completion to the compositor's first GPU user-client call after it, [7..9] count/sum/max us from that
 * first call to the frame's submission, [10] GPU calls in that span, [11] frames counted in [3]. */
extern "C" int r25CpuNumber(void) __asm__("_cpu_number");
extern "C" void r25TaskTimesPerf(void *task,R24TimesMach *sum,R24TimesMach *perf) __asm__("_recount_task_times_perf_only");
extern "C" {
volatile uint64_t r25_frame[12];
extern volatile uint64_t r25_display_complete_us __attribute__((weak_import));
}
static uint64_t r25SeenComplete,r25FirstCallUs;
static uint32_t r25CallsSinceFirst;
static void r25Row(unsigned at,uint64_t us) {
    r25_frame[at]=r25_frame[at]+1;r25_frame[at+1]=r25_frame[at+1]+us;if(us>r25_frame[at+2])r25_frame[at+2]=us;
}
extern "C" void r25NoteGpuCall(void)
{
    const uint32_t pid=r24_last_submit_pid;
    if(!pid || r24SelfPid()!=(int)pid)return;
    if(r25FirstCallUs){++r25CallsSinceFirst;return;}
    if(!&r25_display_complete_us)return;
    const uint64_t complete=r25_display_complete_us;
    if(!complete || complete==r25SeenComplete)return;
    const uint64_t now=r24NowUs();
    if(now<complete)return;
    r25SeenComplete=complete;r25FirstCallUs=now;r25CallsSinceFirst=1;
    if(now-complete<1000000)r25Row(4,now-complete);
}
/* NM-R57 per-frame split (observe-only). Submissions of r57_pid (0 = any owner) since the display's last
 * validation; the display copies and clears this into its frame ring at every validation.
 * r57_acc: [0] first submit us, [1] last submit us, [2] submissions, [3] cluster mask of own-thread submits
 * (bit0 c0-2, bit1 c3-6, bit2 c7), [4] owner task CPU us, [5] first compositor GPU call us (frame start),
 * [6] owner task CPU us on performance cores. r57_last_done_us: last job of r57_pid finished on the GPU. */
extern "C" {
volatile uint32_t r57_pid;
volatile uint64_t r57_acc[8];
volatile uint64_t r57_last_done_us;
}
/* NM-R59 c1 (observe-only): compositor user-client calls per frame (copied + cleared by the display at validation).
 * r59_drv: [0] calls [1] us inside calls [2] longest call us [3] its method (tunnel method, or 0x10000|selector)
 * [4] calls >= 2 ms [5] us inside calls >= 1 ms. pdx_r59_note_submit (kernel): submitting thread + task faults. */
extern "C" {
volatile uint64_t r59_drv[6];
void pdx_r59_note_submit(void) __attribute__((weak_import));
}
extern "C" uint64_t r59CallBegin(void)
{
    const uint32_t pid=r24_last_submit_pid;
    if(!pid || r24SelfPid()!=(int)pid)return 0;
    return r24MachAbsolute()|1;
}
extern "C" void r59CallEnd(uint64_t t0,uint32_t method)
{
    if(!t0)return;
    const uint64_t us=r24MachToUs(r24MachAbsolute()-(t0&~1ULL));
    __atomic_fetch_add(&r59_drv[0],1,__ATOMIC_RELAXED);
    __atomic_fetch_add(&r59_drv[1],us,__ATOMIC_RELAXED);
    if(us>r59_drv[2]){r59_drv[2]=us;r59_drv[3]=method;}
    if(us>=2000)__atomic_fetch_add(&r59_drv[4],1,__ATOMIC_RELAXED);
    if(us>=1000)__atomic_fetch_add(&r59_drv[5],us,__ATOMIC_RELAXED);
}
static void r24NoteSubmit(uint32_t owner)
{
    static uint32_t prevPid;static void *prevThread;static uint64_t prevUs,prevThreadMach,prevTaskMach,prevPerfMach;
    const uint64_t now=r24NowUs();
    r24_last_submit_us=now;r24_last_submit_pid=owner;
    const bool r57Mine=!r57_pid || owner==r57_pid;
    if(r57Mine) {
        if(!r57_acc[2]){r57_acc[0]=now;r57_acc[5]=r25FirstCallUs;}
        r57_acc[1]=now;r57_acc[2]=r57_acc[2]+1;
    }
    /* Only a submission made on the owner's own thread says anything about the owner's CPU time. */
    if(!owner || r24SelfPid()!=(int)owner)return;
    if(r57Mine && &pdx_r59_note_submit)pdx_r59_note_submit();
    void *thread=r24CurrentThread();void *task=r24CurrentTask();
    if(!thread || !task)return;
    {const int cpu=r25CpuNumber();const unsigned b=cpu<3?0:cpu<7?1:2;r25_frame[b]=r25_frame[b]+1;
     if(r57Mine)r57_acc[3]=r57_acc[3]|(1u<<b);}
    if(r25FirstCallUs) {
        if(now>=r25FirstCallUs && now-r25FirstCallUs<1000000) {
            r25Row(7,now-r25FirstCallUs);r25_frame[10]=r25_frame[10]+r25CallsSinceFirst;
        }
        r25FirstCallUs=0;r25CallsSinceFirst=0;
    }
    const uint64_t threadMach=r24ThreadTimeMach(thread);
    R24TimesMach times={},perf={};
    r25TaskTimesPerf(task,&times,&perf);
    const uint64_t taskMach=times.user+times.system;
    const uint64_t perfMach=perf.user+perf.system;
    if(owner==prevPid && prevUs && now>prevUs && now-prevUs<200000 && taskMach>=prevTaskMach && perfMach>=prevPerfMach) {
        r25_frame[3]=r25_frame[3]+r24MachToUs(perfMach-prevPerfMach);r25_frame[11]=r25_frame[11]+1;
        const uint64_t wall=now-prevUs;
        const uint64_t taskUs=r24MachToUs(taskMach-prevTaskMach);
        const bool sameThread=thread==prevThread && threadMach>=prevThreadMach;
        const uint64_t threadUs=sameThread?r24MachToUs(threadMach-prevThreadMach):0;
        r24_frame_cpu[0]=r24_frame_cpu[0]+1;
        r24_frame_cpu[1]=r24_frame_cpu[1]+wall;
        r24_frame_cpu[2]=r24_frame_cpu[2]+threadUs;
        r24_frame_cpu[3]=r24_frame_cpu[3]+taskUs;
        if(wall>r24_frame_cpu[4])r24_frame_cpu[4]=wall;
        if(taskUs>r24_frame_cpu[5])r24_frame_cpu[5]=taskUs;
        if(!sameThread)r24_frame_cpu[6]=r24_frame_cpu[6]+1;
        if(taskUs*2>wall)r24_frame_cpu[7]=r24_frame_cpu[7]+1;
        if(r57Mine){r57_acc[4]=r57_acc[4]+taskUs;r57_acc[6]=r57_acc[6]+r24MachToUs(perfMach-prevPerfMach);}
    }
    prevPid=owner;prevThread=thread;prevUs=now;prevThreadMach=threadMach;prevTaskMach=taskMach;prevPerfMach=perfMach;
}
static void r24NoteDone(uint32_t owner)
{
    r24_last_done_us=r24NowUs();r24_last_done_pid=owner;
    if(!r57_pid || owner==r57_pid)r57_last_done_us=r24_last_done_us;
}
/* NM-R26 C1 latch guard. Compiled in every build, inert unless the display arms it (only the R26_C1 display
 * build does). When the display completes a frame at latch-write time instead of at DPU confirm, the
 * compositor may start the next frame at once; the guard makes that process's next GPU submission wait
 * until the DPU confirms the latch (r26_guard_release), so no GPU write can reach a surface the panel may
 * still scan. The wait is bounded: 20 ms from arming, then the guard expires on its own.
 * native_r26_guard: [0] arms, [1] releases, [2] waits, [3] wait us sum, [4] wait us max, [5] timeouts,
 * [6] submissions let through because the armed pid was unknown, [7] submissions after expiry. */
extern "C" int r26LockSleepDeadline(void *lock,void *event,uint64_t deadline,uint32_t inter) __asm__("_IOLockSleepDeadline");
extern "C" void r26IntervalToDeadline(uint32_t interval,uint32_t scale,uint64_t *result) __asm__("_clock_interval_to_deadline");
extern "C" {volatile uint64_t native_r26_guard[8];}
static IOLock *r26GuardLock;
static volatile int r26GuardPid;
static volatile uint64_t r26GuardDeadlineUs;
static volatile uint32_t r26GuardActive;
static IOLock *r26Lock() {
    IOLock *l=__atomic_load_n(&r26GuardLock,__ATOMIC_ACQUIRE);
    if(l)return l;
    IOLock *n=IOLockAlloc();
    if(!n)return nullptr;
    IOLock *expected=nullptr;
    if(!__atomic_compare_exchange_n(&r26GuardLock,&expected,n,false,__ATOMIC_ACQ_REL,__ATOMIC_ACQUIRE)) {IOLockFree(n);return expected;}
    return n;
}
extern "C" void r26_guard_arm(int pid) {
    IOLock *l=r26Lock();
    if(!l)return;
    IOLockLock(l);
    if(pid<=0)pid=(int)r24_last_submit_pid;      // the frame just latched was the last one submitted
    r26GuardPid=pid;r26GuardDeadlineUs=r24NowUs()+20000;r26GuardActive=1;
    native_r26_guard[0]=native_r26_guard[0]+1;
    IOLockUnlock(l);
}
extern "C" void r26_guard_release(void) {
    IOLock *l=__atomic_load_n(&r26GuardLock,__ATOMIC_ACQUIRE);
    if(!l)return;
    IOLockLock(l);
    if(r26GuardActive) {
        r26GuardActive=0;native_r26_guard[1]=native_r26_guard[1]+1;
        IOLockWakeup(l,(void *)&r26GuardActive,false);
    }
    IOLockUnlock(l);
}
extern "C" void r26_guard_wait(uint32_t method) {
    if(method!=5 && method!=19)return;            // Submit, SubmitManifest
    if(!r26GuardActive)return;
    IOLock *l=__atomic_load_n(&r26GuardLock,__ATOMIC_ACQUIRE);
    if(!l)return;
    const int pid=r26GuardPid;
    if(pid<=0){native_r26_guard[6]=native_r26_guard[6]+1;return;}
    if(r24SelfPid()!=pid)return;
    IOLockLock(l);
    const uint64_t start=r24NowUs();
    bool waited=false,timedOut=false;
    while(r26GuardActive) {
        const uint64_t now=r24NowUs();
        if(now>=r26GuardDeadlineUs) {
            r26GuardActive=0;
            if(waited)timedOut=true;else native_r26_guard[7]=native_r26_guard[7]+1;
            break;
        }
        uint64_t deadline=0;
        r26IntervalToDeadline((uint32_t)(r26GuardDeadlineUs-now),1000,&deadline);
        waited=true;
        r26LockSleepDeadline(l,(void *)&r26GuardActive,deadline,0 /* THREAD_UNINT */);
    }
    IOLockUnlock(l);
    if(waited) {
        const uint64_t us=r24NowUs()-start;
        native_r26_guard[2]=native_r26_guard[2]+1;native_r26_guard[3]=native_r26_guard[3]+us;
        if(us>native_r26_guard[4])native_r26_guard[4]=us;
        if(timedOut)native_r26_guard[5]=native_r26_guard[5]+1;
    }
}
