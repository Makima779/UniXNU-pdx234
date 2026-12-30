// SPDX-License-Identifier: BSD-2-Clause-Patent
#ifndef SONY_SHUTTER_H
#define SONY_SHUTTER_H
#include <stdint.h>
enum { SH_FOCUS=1, SH_SHOT=2, SH_UP=4, SH_UNLOCK=8, SH_LAUNCH=16 };
enum { SH_SNAPSHOT_PPID=0x78e, SH_FOCUS_PPID=0x78f };
typedef struct {
    uint64_t last, since[2], held;
    unsigned candidate, stable, locked, down, asleep, launched, inhibit;
} SonyShutter;
static inline unsigned sh_cancel(SonyShutter *s) {
    unsigned ev=s->asleep ? 0u : (s->down?SH_UP:0)|(s->locked?SH_UNLOCK:0);
    SonyShutter zero={0, {0,0},0,0,0,0,0,0,0,0};
    *s=zero; s->inhibit=1;
    return ev;
}
/* RT_STS bit 0, active low. Process FOCUS before SHOT, UP before UNLOCK.
 * A full press implies focus even when the intermediate edge was missed. */
static inline unsigned sh_sample(SonyShutter *s,uint64_t now,int ok,
                                 unsigned focus_rt,unsigned snap_rt,int asleep) {
    if (!ok || now<s->last) return sh_cancel(s);
    unsigned raw=(!(focus_rt&1u)) | ((!(snap_rt&1u))<<1);
    s->last=now;
    if (s->inhibit) {
        if (raw) s->inhibit=1;
        else if (s->inhibit==1) { s->since[0]=now; s->inhibit=2; }
        else if (now-s->since[0]>=15) s->inhibit=0;
        return 0;
    }
    for (int i=0;i<2;i++) {
        unsigned bit=1u<<i;
        if ((s->candidate^raw)&bit) {
            s->candidate^=bit; s->since[i]=now;
        } else if (now-s->since[i]>=15)
            s->stable=(s->stable&~bit)|(raw&bit);
    }
    unsigned ev=0;
    if (s->stable && !s->locked) {
        s->locked=1; s->asleep=!!asleep;
        if (!s->asleep) ev|=SH_FOCUS;
    }
    if ((s->stable&2) && !s->down) {
        s->down=1; s->held=now;
        if (!s->asleep) ev|=SH_SHOT;
    }
    if (!(s->stable&2) && s->down) {
        s->down=0;
        if (!s->asleep) ev|=SH_UP;
    }
    if (s->asleep && s->down && (raw&2) && !s->launched && now-s->held>=700) {
        ev|=SH_LAUNCH; s->launched=1;
    }
    if (!s->stable && s->locked) {
        if (!s->asleep) ev|=SH_UNLOCK;
        s->locked=s->launched=s->asleep=0;
    }
    return ev;
}
#endif
