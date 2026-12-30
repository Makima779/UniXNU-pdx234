#include "board.h"
#include <string.h>
extern uint8_t *pdx_vpu_pil(int on);
/* Off-line grant check, re-evaluate while holding the shared lock before committing. */
int pdx_inventory(const struct pdx_snapshot *s){
 if(!s||s->video!=0xaa00000||s->length!=0xf0000||s->cc!=0xaaf0000||s->cc_length!=0x10000||
    s->apps!=0x15000000||s->fw!=0x9bb00000||s->fw_bytes!=0x700000||s->pas!=9||s->spi!=174||
    s->sid[0]!=0x1940||s->sid[1]!=0x1947||s->faults||s->dma_blocked!=1||
    !s->global_vote_ready||!s->lock_held||s->ncb!=70||s->nsmr!=105||
    pdx_denied_cb(s->cb)||s->cb>=s->ncb-1||s->grant[s->cb]!=1||s->busy[s->cb])return PDX_DENIED;
 unsigned free_slots=0;
 for(unsigned i=0;i<s->nsmr;i++){
  if(!s->stream[i].used){if(i>=14&&i<104)++free_slots;continue;}
  uint16_t mask=s->stream[i].mask,id=s->stream[i].sid;
  if(s->stream[i].cb==s->cb||s->stream[i].cb>=s->ncb||
     !((id^0x1940u)&~mask)||!((id^0x1947u)&~mask))return PDX_DENIED;
 }
 return free_slots>=2?0:PDX_DENIED;
}
int pdx_pil_step(struct pdx_pas *p,const struct pdx_snapshot *s,int op,int undo){
 static const uint8_t sha[32]={0xa1,0x48,0xb2,0x6e,0x22,0xac,0x4d,0x8b,0x7c,0xa0,0x13,0xe5,0x23,0xee,0xf9,0x2f,
  0x23,0xc7,0x5b,0xd1,0xfa,0x6d,0xc9,0x69,0x39,0x89,0x53,0xb1,0x07,0x19,0x19,0x49};
 if(!p||op<PAS_INIT||op>PAS_RESET||!p->shutdown)return PDX_BAD;
 if(undo){
  if(!p->active)return 0;
  if(p->shutdown(p->ctx,9))return PDX_DIRTY;
  p->active=0;return 0;
 }
 if(pdx_inventory(s)||!p->file||!p->carveout||p->capacity!=s->fw_bytes||
    !p->verify_pin||!p->init||!p->reserve||!p->flush||!p->auth_reset)return PDX_DENIED;
 if(op==PAS_INIT){
  if(p->active||pdx_parse(&p->plan,p->file,p->len)||p->verify_pin(p->ctx,p->file,p->len,sha))return PDX_DENIED;
  p->active=0xffu;
  if(p->init(p->ctx,9,p->file,p->plan.header,p->file+p->plan.hash_off,p->plan.hash_len))return PDX_IO;
 }else{
  if(p->active!=(unsigned)op-1)return PDX_DENIED;
  p->active=0xffu;
  if(op==PAS_MEM && p->reserve(p->ctx,9,s->fw,s->fw_bytes))return PDX_IO;
  if(op==PAS_LOAD){
   uint8_t *to=pdx_vpu_pil(1);
   int rc=!to||pdx_stage(&p->plan,p->file,p->len,to,p->capacity)||p->flush(p->ctx,to,p->capacity);
   (void)pdx_vpu_pil(0);
   if(rc)return PDX_IO;
  }
  if(op==PAS_RESET && p->auth_reset(p->ctx,9))return PDX_IO;
 }
 p->active=(unsigned)op;return 0;
}
