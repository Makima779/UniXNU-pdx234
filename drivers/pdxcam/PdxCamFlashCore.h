#ifndef PDX_CAM_FLASH_CORE_H
#define PDX_CAM_FLASH_CORE_H
#include <stdint.h>

/* Exclusive offline plan for PM8550 SID 1, base EE00. No SPMI transport. */
enum { PF_TIMER=0x3e, PF_CURRENT=0x42, PF_MODULE=0x46, PF_IRES=0x49, PF_CHANNEL=0x4e };
enum { PF_OFF, PF_TORCH, PF_PREFLASH, PF_MAIN, PF_PULSE };
enum { PF_IDLE, PF_PENDING, PF_LIT, PF_TRIPPED };
enum { PF_EPERM=-1, PF_FAULT=-2, PF_TIMEOUT=-3 };
typedef struct {
    unsigned mode, level, mask, ms, resources;
} PfRequest;
typedef struct {
    uint64_t now_ms;
    int temp_c, mv;
    unsigned timed_pulse; /* verified PM8550 FLASH identity, not a thermal-cutoff claim */
    unsigned valid, hw_cutoff, hw_fault, io_error, thermal_trip, ires_ok;
    uint8_t timer[4], current[4], module, channels;
} PfSense;
typedef struct {
    uint8_t timer[4], current[4], module, channels;
} PfPlan;
typedef struct {
    PfPlan out;
    uint64_t last, deadline, ready;
    unsigned stage, mask, duration, mode;
} PfState;
static inline int pf_battery(PfSense *v,uint64_t word){
    int t=(int16_t)(word>>16);
    v->mv=(uint16_t)word;
    v->temp_c=t/100;
    v->valid=word&&t>=0&&t<=4500&&v->mv>=3700&&v->mv<=4600&&
        (uint32_t)(v->now_ms-(word>>32))<=5000;
    return v->valid?0:PF_FAULT;
}
static inline int pf_stop(PfState *s,int why) {
    s->out=(PfPlan){{0},{0},0,0};
    s->mask=s->duration=s->mode=0; s->deadline=0;
    if (s->stage==PF_LIT || s->stage==PF_PENDING)
        s->ready=s->last>UINT64_MAX-250 ? UINT64_MAX:s->last+250;
    s->stage=why ? PF_TRIPPED:PF_IDLE;
    return why;
}
static inline int pf_monitor(PfState *s,const PfSense *v) {
    if (!v || v->now_ms<s->last || v->now_ms>UINT64_MAX-2000)
        return pf_stop(s,PF_FAULT);
    s->last=v->now_ms;
    if (v->valid!=1 || (v->hw_cutoff!=1 && !(v->timed_pulse==1&&
           (s->mode==PF_PULSE||s->stage==PF_IDLE))) || v->ires_ok!=1 || v->hw_fault ||
        v->thermal_trip || v->io_error || v->temp_c<0 || v->temp_c>=55 ||
        v->mv<3500 || v->mv>4600 || s->stage==PF_TRIPPED ||
        ((s->mode==PF_MAIN||v->timed_pulse) && (v->mv<3700 || v->temp_c>45)))
        return pf_stop(s,PF_FAULT);
    if (s->stage!=PF_IDLE && v->now_ms>=s->deadline)
        return pf_stop(s,PF_TIMEOUT);
    return 0;
}
/* OFF is also explicit fault acknowledgement after cooling and verifying dark. */
static inline int pf_start(PfState *s,const PfSense *v,PfRequest q) {
    if (!s) return PF_FAULT;
    if (q.resources) return pf_stop(s,PF_EPERM);
    if (!q.mode && !q.level && !q.mask && !q.ms) {
        if (s->stage==PF_TRIPPED && v && v->temp_c<=45 && v->mv>=3650 &&
            !v->channels && !v->module && v->now_ms>=s->ready) s->stage=PF_IDLE;
        int rc=pf_monitor(s,v);
        return rc?rc:pf_stop(s,0);
    }
    int rc=pf_monitor(s,v);
    if (rc) return rc;
    if (v->timed_pulse && (q.mode!=PF_PULSE||q.mask!=1||q.level!=1||q.ms!=100))
        return pf_stop(s,PF_EPERM);
    if (s->stage!=PF_IDLE || v->channels || v->module || s->last<s->ready ||
        (q.mode!=PF_PULSE && q.mask!=9 && q.mask!=6 && q.mask!=15) || q.ms<10 || q.ms%10)
        return pf_stop(s,PF_FAULT);
    unsigned ma=0;
    if (q.mode==PF_PULSE&&v->timed_pulse==1)ma=25;
    if (q.mode==PF_TORCH && q.level>=1 && q.level<=4 && q.ms<=1000)
        ma=q.level*25;
    if (q.mode==PF_PREFLASH && !q.level && q.ms<=100) ma=125;
    if (q.mode==PF_MAIN && !q.level && q.ms<=500 && v->mv>=3700 && v->temp_c<=45)
        ma=q.mask==15?250:500;
    if (!ma) return pf_stop(s,PF_FAULT);
    s->out=(PfPlan){{0},{0},0,0};
    for (unsigned i=0;i<4;i++) if ((q.mask>>i)&1u) {
        s->out.timer[i]=(uint8_t)(0x80u | (q.ms/10-1));
        s->out.current[i]=(uint8_t)(ma*1000/12500-1);
    }
    s->stage=PF_PENDING; s->deadline=s->last+20;
    s->duration=q.mode==PF_PULSE?10:q.ms; s->mask=q.mask; s->mode=q.mode;
    return 0;
}
/* Readback of every timer and current is mandatory BEFORE enabling and on tick. */
static inline int pf_tick(PfState *s,const PfSense *v) {
    if (!s) return PF_FAULT;
    int rc=pf_monitor(s,v);
    if (rc) return rc;
    if (v->channels!=s->out.channels || v->module!=s->out.module)
        return pf_stop(s,PF_FAULT);
    if (s->stage==PF_IDLE) return 0;
    for (unsigned i=0;i<4;i++)
        if ((s->mode!=PF_PULSE||!i)&&(v->timer[i]!=s->out.timer[i] || v->current[i]!=s->out.current[i]))
            return pf_stop(s,PF_FAULT);
    if (s->stage==PF_PENDING) {
        s->out.module=0x80; s->out.channels=(uint8_t)s->mask;
        s->deadline=s->last+s->duration; s->stage=PF_LIT;
    }
    return 0;
}
#endif
