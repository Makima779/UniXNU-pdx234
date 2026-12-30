#include <dirent.h>
#include <copyfile.h>
/* newest camera recording -> NAME.mov in the current directory */
static int rc_import(const char *name){
	static const char root[]="/private/var/mobile/Media/DCIM";char best[512]="",to[64];time_t bt=0;off_t sz=0;
	if(!rc_name(name))return 2;
	DIR *d=opendir(root);if(!d){printf("FAIL opendir errno=%d\n",errno);return 1;}
	for(struct dirent *e;(e=readdir(d));){
		if(e->d_name[0]=='.')continue;
		char sub[300];snprintf(sub,sizeof sub,"%s/%s",root,e->d_name);DIR *q=opendir(sub);if(!q)continue;
		for(struct dirent *f;(f=readdir(q));){
			size_t n=strlen(f->d_name);struct stat s;char p[512];
			if(n<5||strcasecmp(f->d_name+n-4,".mov"))continue;
			snprintf(p,sizeof p,"%s/%s",sub,f->d_name);
			if(!lstat(p,&s)&&S_ISREG(s.st_mode)&&s.st_mtime>=bt){bt=s.st_mtime;sz=s.st_size;strlcpy(best,p,sizeof best);}
		}
		closedir(q);
	}
	closedir(d);if(!best[0]){printf("no recording\n");return 1;}
	snprintf(to,sizeof to,"%s.mov",name);unlink(to);
	if(copyfile(best,to,0,COPYFILE_DATA)){printf("FAIL copy errno=%d\n",errno);return 1;}
	printf("%s %lld bytes mtime=%lld\n",strrchr(best,'/')+1,(long long)sz,(long long)bt);return 0;
}
static double rc_psnr(uint64_t se,uint64_t px){return se?10.0*log10(65025.0*(double)px/(double)se):99.0;}
static int rc_decode(char **a){
	uint32_t codec=strcmp(a[0],"avc")?IRIS_CODEC_HEVC:IRIS_CODEC_H264,w=(uint32_t)atoi(a[1]),h=(uint32_t)atoi(a[2]),n=(uint32_t)atoi(a[3]);
	if(w<128||h<128||w>4096||h>2304||!n||n>1200||!rc_name(a[4]))return 2;
	FILE *bs=rc_file(a[4],"bs","rb"),*ix=rc_file(a[4],"idx","r");if(!bs||!ix)return 1;
	int fd=pdx_open();if(fd<0)return 1;
	struct iris_session_params sp={.codec_type=codec,.width=w,.height=h,.domain=IRIS_DOMAIN_DECODER};
	if(pdx_call(fd,IRIS_IOC_OPEN_SESSION,&sp)){printf("FAIL open errno=%d\n",errno);pdx_close(fd);return 1;}
	size_t st=(w+63u)&~63u,fr=st*h*3/2;uint32_t cap=6u<<20;
	uint8_t *ref=malloc(fr*RC_RING),*out=malloc(fr),*in=malloc(cap);if(!ref||!out||!in)return 1;
	for(uint32_t i=0;i<RC_RING;i++)rc_fill(ref+i*fr,ref+i*fr+st*h,st,w,h,i);
	uint32_t got=0,fed=0,idle=0;double lo_y=99,lo_c=99,sy=0,sc=0;uint64_t us=0,mx=0;int bad=0;uint64_t last=0;uint32_t reorder=0;
	while(got<n&&!bad&&idle<24){
		unsigned len=0,hw,fl;unsigned long long tag=0;
		struct iris_decode_frame df={.session_id=sp.session_id,.out_user_y=(uint64_t)(uintptr_t)out,.out_user_uv=(uint64_t)(uintptr_t)(out+st*h),.out_stride=(uint32_t)st};
		if(fed<n&&fscanf(ix,"%u %u %u %llu",&len,&hw,&fl,&tag)==4){
			if(!len||len>cap||fread(in,1,len,bs)!=len){printf("FAIL short stream\n");bad=1;break;}
			fed++;df.input_user_addr=(uint64_t)(uintptr_t)in;df.input_len=len;df.in_tag=tag;df.flags=IRIS_FRAME_SYNC;
		}else{df.flags=IRIS_FRAME_DRAIN;idle++;}
		uint64_t t=now_us();
		if(pdx_call(fd,IRIS_IOC_DECODE_FRAME,&df)){printf("FAIL decode fed=%u got=%u errno=%d\n",fed,got,errno);bad=1;break;}
		t=now_us()-t;us+=t;if(t>mx)mx=t;
		if(!(df.flags&IRIS_FRAME_DECODED))continue;
		idle=0;got++;if(df.flags&IRIS_FRAME_CORRUPT){printf("corrupt frame %u\n",got);bad=1;}
		if(df.out_tag<=last)reorder++;last=df.out_tag;
		const uint8_t *r=ref+((uint32_t)(df.out_tag-1)%RC_RING)*fr;uint64_t ey=0,ec=0;
		for(uint32_t y=0;y<h*3/2;y++){const uint8_t *p=out+y*st,*q=r+y*st;uint32_t e=0;for(uint32_t x=0;x<w;x++){int d=p[x]-q[x];e+=(uint32_t)(d*d);}if(y<h)ey+=e;else ec+=e;}
		double py=rc_psnr(ey,(uint64_t)w*h),pc=rc_psnr(ec,(uint64_t)w*h/2);
		sy+=py;sc+=pc;if(py<lo_y)lo_y=py;if(pc<lo_c)lo_c=pc;
		if(got==1){FILE *y=rc_file(a[4],"nv12","wb");if(y){for(uint32_t k=0;k<h*3/2;k++)fwrite(out+k*st,1,w,y);fclose(y);}}
	}
	print_iris_stats("live",NULL);
	uint32_t sid=sp.session_id;if(pdx_call(fd,IRIS_IOC_CLOSE_SESSION,&sid)){printf("FAIL close errno=%d\n",errno);bad=1;}
	if(got!=n||lo_y<30||lo_c<30||reorder)bad=1;
	printf("%s DEC %s %ux%u fed=%u frames=%u/%u reorder=%u psnr_y avg=%.2f min=%.2f psnr_uv avg=%.2f min=%.2f call_avg=%.2fms max=%.2fms\n",bad?"FAIL":"PASS",a[0],w,h,
	    fed,got,n,reorder,got?sy/got:0.0,lo_y,got?sc/got:0.0,lo_c,got?us/1e3/got:0.0,mx/1e3);
	pdx_close(fd);free(ref);free(out);free(in);return bad;
}
