// MPSS only. No timer or wake from inspection. Clock is boot milliseconds.
static ModemCredit lossCredit;
struct LossEvent {unsigned n,at;};
static unsigned lossClock(){
    uint64_t ns=0;absolutetime_to_nanoseconds(mach_absolute_time(),&ns);
    return (unsigned)(ns/1000000);
}
#if PDX_DEV_DIAG
static void lossNote(LossEvent &e){
    __atomic_store_n(&e.at,lossClock(),__ATOMIC_RELAXED);
    __atomic_fetch_add(&e.n,1u,__ATOMIC_RELEASE);
}
static LossEvent lossIrq,lossSmp,lossKick,lossPoll,lossChanged,lossVote,lossBcm,lossFull,lossRx,lossTimeout;
#else
#define lossNote(event) ((void)0)
#endif
static unsigned lossLastChanged,lossCx,lossMss,lossBcmOn,lossTxAgain,lossNoCredit;
static int lossVoteRC,lossBcmRC;
#if PDX_DEV_DIAG
static unsigned lossRq[12],lossAns[12],lossLast[12];
#endif
#if PDX_DEV_DIAG
static constexpr unsigned lossCapacity=1024*1024;
static char *lossLog;
static unsigned lossUsed,lossDrop,lossRecords;
// Single writer. Publish only complete lines. Keep the entire e6 text fields,
// including messages too large for the legacy sq record. Mask decimal IDs.
static void lossLine(const char *line,unsigned len){
    unsigned at=__atomic_load_n(&lossUsed,__ATOMIC_RELAXED);
    if(!lossLog || len>lossCapacity-at){++lossDrop;return;}
    unsigned digits=0;
    for(unsigned j=0;j<len;j++){
        char c=line[j];
        digits=(c>='0' && c<='9')?digits+1:0;
        lossLog[at+j]=digits>8?'*':c;
    }
    ++lossRecords;
    __atomic_store_n(&lossUsed,at+len,__ATOMIC_RELEASE);
}
#else
#define lossLine(line, len) ((void)0)
#endif
