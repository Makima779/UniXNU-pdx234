/* SPDX-License-Identifier: BSD-2-Clause-Patent */
/* Register layout/AMC protocol: Linux rpmh-rsc.c, locked Ath12k Linux source;
 * read response path follows RPMh read-message protocol (8-byte v3 messages).
 * New code uses non-destructive dynamic reservation, never private TCS0. */
#include "SonyRpmh.h"
#ifdef KERNEL
#include <sys/errno.h>
#else
#include <errno.h>
#endif
#include <string.h>
/* NM-CAM c32. Wi-Fi, the DSP and modem loaders and the shared votes each keep their own struct over the same three TCSs.
 * The owner of a TCS is therefore recorded once for all of them. Bits stay set for a TCS whose command never finished. */
static uint32_t g_owned;
static struct {uint32_t pending,base,addr,irq,seen;} quarantine[16];
/* The last failure: count, stage, TCS, address, DRV status, command status, polls, interrupt seen. Printed by CAMHW. */
volatile uint32_t sony_rpmh_fault[8];
static int fault(int e,uint32_t stage,uint32_t tcs,uint32_t address,uint32_t status,uint32_t command,uint32_t polls,uint32_t seen){
    sony_rpmh_fault[1]=stage;sony_rpmh_fault[2]=tcs;sony_rpmh_fault[3]=address;sony_rpmh_fault[4]=status;
    sony_rpmh_fault[5]=command;sony_rpmh_fault[6]=polls;sony_rpmh_fault[7]=seen;
    __atomic_fetch_add(&sony_rpmh_fault[0],1,__ATOMIC_RELEASE);return e;
}
static uint32_t rd(struct sony_rpmh *r,uint32_t o){return r->io.read(r->io.context,r->tcs_base+o);}
static void wr(struct sony_rpmh *r,uint32_t o,uint32_t v){r->io.write(r->io.context,r->tcs_base+o,v);}
static int sync_write(struct sony_rpmh *r,uint32_t o,uint32_t v){
    wr(r,o,v);
    for(unsigned n=0;n<1000;n++){if(rd(r,o)==v)return 0;r->io.delay_us(r->io.context,1);}
    return EIO;
}
int sony_rpmh_init(struct sony_rpmh *r,const struct sony_rpmh_io *io,uint32_t base,unsigned drv,uint32_t active){
    if(!r || !io || !io->read || !io->write || !io->delay_us || !active || drv>2 || base%4)return EINVAL;
    memset(r,0,sizeof(*r));r->io=*io;r->tcs_base=base;r->active_mask=active;
    uint32_t id=io->read(io->context,0),major=(id>>16)&255;
    if(id==UINT32_MAX || major<2 || major>3)return ENOTSUP;
    uint32_t cfg=io->read(io->context,0x0c);
    unsigned count=(cfg>>(6*drv))&63;r->ncpt=(cfg>>27)&31;
    if(!count || count>16 || !r->ncpt || r->ncpt>16 || active&~((1u<<count)-1))return ENOTSUP;
    r->cmd_stride=major>=3?24:20;
    r->wait=major>=3?0x20:0x10;r->control=major>=3?0x24:0x14;
    r->status=major>=3?0x28:0x18;r->cmd_enable=major>=3?0x2c:0x1c;
    r->msgid=major>=3?0x34:0x30;r->cmd_addr=major>=3?0x38:0x34;
    r->cmd_data=major>=3?0x3c:0x38;r->cmd_status=major>=3?0x40:0x3c;r->resp_data=major>=3?0x44:0x40;
    return 0;
}
int sony_rpmh_transfer(struct sony_rpmh *r,uint32_t address,bool write,uint32_t *value){
    if(!r || !value || !address || address%4)return EINVAL;
    unsigned selected=32;
    /* Reserve only an actually idle ACTIVE TCS. Never touch solver sleep/wake
     * tables, pending retained commands, or an earlier uncertain transaction. */
    for(unsigned attempt=0;selected==32 && attempt<200;attempt++){
        bool elsewhere=false;   /* held by another struct right now: worth a short wait */
        for(int i=31;i>=0;i--){
            uint32_t bit=1u<<(unsigned)i,b=(unsigned)i*672u;
            if(i>=16 || !(r->active_mask&bit))continue;
            if(__atomic_fetch_or(&g_owned,bit,__ATOMIC_ACQUIRE)&bit){elsewhere=true;continue;}
            // g_owned serializes quarantine records across client instances.
            if(quarantine[i].pending){
                if(quarantine[i].base!=r->tcs_base || rd(r,b+r->cmd_addr)!=quarantine[i].addr)
                    goto unavailable;
                quarantine[i].seen|=rd(r,4)&bit;
                if(!quarantine[i].seen || !(rd(r,b+r->status)&1u) ||
                   (rd(r,b+r->cmd_status)&0x10100u)!=0x10100u)goto unavailable;
                if(sync_write(r,b+r->control,1u<<16)||sync_write(r,b+r->control,0)||
                   sync_write(r,b+r->cmd_enable,0))goto unavailable;
                wr(r,8,bit);
                if(sync_write(r,0,(rd(r,0)&~bit)|quarantine[i].irq))goto unavailable;
                quarantine[i].pending=0;
            }
            if(rd(r,b+r->cmd_enable) || (rd(r,b+r->control)&((1u<<16)|(1u<<24))) || !(rd(r,b+r->status)&1u)){
unavailable:
                __atomic_fetch_and(&g_owned,~bit,__ATOMIC_RELEASE);continue;
            }
            selected=(unsigned)i;break;
        }
        if(selected==32){if(!elsewhere)break;r->io.delay_us(r->io.context,10);}
    }
    if(selected==32)return fault(EBUSY,1,32,address,0,0,0,0);
    const uint32_t bit=1u<<selected,b=selected*672u;
    r->poisoned&=~bit;r->claimed|=bit;r->last_tcs=selected;r->last_address=address;
    const uint32_t irq=rd(r,0);r->irq_original=irq;
    int e=sync_write(r,0,irq|bit);
    if(!e){wr(r,8,bit);if(r->io.completed)(void)r->io.completed(r->io.context);}
    if(!e)e=sync_write(r,b+r->control,0);
    /* MSGID payload8, response required, write only when requested. Do not
     * fake boot vote zero if a read isn't supported by AOP/secure firmware. */
    if(!e)e=sync_write(r,b+r->msgid,8u|(1u<<8)|(write?(1u<<16):0));
    if(!e)e=sync_write(r,b+r->cmd_addr,address);
    if(!e && write)e=sync_write(r,b+r->cmd_data,*value);
    if(!e)e=sync_write(r,b+r->wait,1);
    if(!e)e=sync_write(r,b+r->cmd_enable,1);
    if(!e)e=sync_write(r,b+r->control,1u<<16);
    if(e){
        /* No trigger was issued. Return only our temporary configuration to
         * idle and restore IRQ bit; leave every other slot/IRQ owner alone. */
        wr(r,b+r->cmd_enable,0);wr(r,b+r->control,0);wr(r,0,(rd(r,0)&~bit)|(irq&bit));r->claimed&=~bit;
        __atomic_fetch_and(&g_owned,~bit,__ATOMIC_RELEASE);
        r->last_error=e;return fault(e,2,selected,address,rd(r,b+r->status),rd(r,b+r->cmd_status),0,0);
    }
    wr(r,b+r->control,(1u<<16)|(1u<<24));
    /* c32: the interrupt only says when to look. The TCS may not read idle yet, or the bit may be a late one of the command before,
     * so the state is read until it is final. c31 read it once and gave up, which left a camera rail on until the reboot. */
    bool seen=false,done=false;unsigned poll=0;
    for(;poll<100000;poll++){
        uint32_t observed=rd(r,4);if(r->io.completed)observed|=r->io.completed(r->io.context);
        if(observed&bit)seen=true;
        if(seen){
            r->last_status=rd(r,b+r->status);r->last_command=rd(r,b+r->cmd_status);
            if((r->last_status&1u) && (r->last_command&((1u<<8)|(1u<<16)))==((1u<<8)|(1u<<16))){done=true;break;}
        }
        r->io.delay_us(r->io.context,1);
    }
    if(!done){
        r->last_status=rd(r,b+r->status);r->last_command=rd(r,b+r->cmd_status);
        r->poisoned|=bit;r->last_error=!seen?ETIMEDOUT:EIO;
        (void)fault(r->last_error,3,selected,address,r->last_status,r->last_command,poll,seen);
        // Release software ownership only. Hardware stays isolated until proven done.
        quarantine[selected].base=r->tcs_base;
        quarantine[selected].addr=address;
        quarantine[selected].irq=irq&bit;
        quarantine[selected].seen=seen?bit:0;
        quarantine[selected].pending=1;
        r->claimed&=~bit;
        __atomic_fetch_and(&g_owned,~bit,__ATOMIC_RELEASE);
        return r->last_error;
    }
    if(!write)*value=rd(r,b+r->resp_data);
    e=sync_write(r,b+r->control,1u<<16);if(!e)e=sync_write(r,b+r->control,0);
    if(!e)e=sync_write(r,b+r->cmd_enable,0);
    wr(r,8,bit);wr(r,0,(rd(r,0)&~bit)|(irq&bit));
    if(e){r->poisoned|=bit;(void)fault(e,4,selected,address,rd(r,b+r->status),rd(r,b+r->cmd_status),poll,1);}
    else{r->claimed&=~bit;__atomic_fetch_and(&g_owned,~bit,__ATOMIC_RELEASE);}
    r->last_error=e;return e;
}
