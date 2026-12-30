// One delayed attempt per stopped session. Neither sleep nor call BSD under lk73.
// No synthetic SAH or DMS success: launchd and the normal QMUX reopen must do both.
static void reopenWorkerC3(void *,wait_result_t){
    IOLockLock(lk73);
    const auto t=br76.ticketC3;
    const unsigned elapsed=dMs(0)-t.at;
    IOLockUnlock(lk73);
    if(elapsed<t.delay)IOSleep(t.delay-elapsed);

    IOLockLock(lk73);
    const unsigned now=dMs(0);
    const bool pending=br76.currentC3(t,now)&&now-t.at>=t.delay&&now-t.at-t.delay<10000u;
    IOLockUnlock(lk73);
    proc_t tp=pending?proc_find(t.pid):nullptr;
    char name[32]={};
    if(tp)proc_name(t.pid,name,sizeof name);
    IOLockLock(lk73);
    const unsigned at=dMs(0);
    const bool send=tp&&!strcmp(name,"CommCenter")&&nload(bbStage)==3u&&
        at-t.at-t.delay<10000u&&br76.currentC3(t,at);
    if(send){++br76.triesC3;br76.lastC3=at;}
    else ++br76.cancelC3;
    IOLockUnlock(lk73);
    if(send){
        // Hold the proc reference across the final identity and hardware checks.
        const bool valid=__atomic_load_n(&pdx_cc_pid71,__ATOMIC_ACQUIRE)==t.pid&&
            __atomic_load_n(&runs61,__ATOMIC_ACQUIRE)==t.exec&&
            __atomic_load_n(&gGlinkMStarted,__ATOMIC_ACQUIRE)&&!native_modem_ipa[IFatalMs];
        if(valid)psignal(tp,15);
        IOLockLock(lk73);
        if(valid)++br76.sentC3;else ++br76.cancelC3;
        IOLockUnlock(lk73);
    }
    if(tp)proc_rele(tp);
}
static void dispatchReopenC3(){
    if(!__atomic_exchange_n(&br76.kickC3,0u,__ATOMIC_ACQ_REL))return;
    thread_t thread=nullptr;
    if(kernel_thread_start(reopenWorkerC3,nullptr,&thread)==KERN_SUCCESS){
        if(thread)thread_deallocate(thread);
    }else{
        IOLockLock(lk73);
        ++br76.cancelC3;
        IOLockUnlock(lk73);
    }
}
