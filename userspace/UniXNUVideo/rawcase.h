#pragma once
/* NM-VPU-V2: one encode or decode case per process, artefacts in the current directory (the pdx-hotd file store).
 *   iris_enc_test --case  avc|hevc W H FPS N NAME [abort]   -> NAME.bs, NAME.idx ("len hw_us flags tag" per access unit)
 *   iris_dec_test --file  avc|hevc W H N NAME               <- the two files above; luma/chroma PSNR against the source pattern
 */
#include <math.h>
#include <fcntl.h>
#include <sys/stat.h>
#define RC_RING 6u
static int rc_name(const char *s){size_t n=strlen(s);return n&&n<=48&&strspn(s,"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-")==n;}
static void rc_fill(uint8_t *y,uint8_t *uv,size_t st,uint32_t w,uint32_t h,uint32_t f){
	/* moving gradient + a block with sharp edges, so motion, texture and plane order are all visible */
	for(uint32_t r=0;r<h;r++){uint8_t *p=y+r*st;for(uint32_t c=0;c<w;c++)p[c]=(uint8_t)(32+(((c>>2)+(r>>2)+f*5)&127));}
	uint32_t bx=64+f*48,by=96+f*32;
	for(uint32_t r=by;r<by+128&&r<h;r++)for(uint32_t c=bx;c<bx+192&&c<w;c++)y[r*st+c]=((r>>4)+(c>>4))&1?220:24;
	for(uint32_t r=0;r<h/2;r++){uint8_t *p=uv+r*st;for(uint32_t c=0;c<w;c+=2){p[c]=(uint8_t)(80+((c>>4)&63));p[c+1]=(uint8_t)(176-((r>>3)&63));}}
}
static FILE *rc_file(const char *name,const char *ext,const char *mode){
	char p[64];snprintf(p,sizeof p,"%s.%s",name,ext);
	if(mode[0]=='w')unlink(p);
	FILE *f=fopen(p,mode);if(!f)printf("open %s errno=%d\n",p,errno);
	return f;
}
