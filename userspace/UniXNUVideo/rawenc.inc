static int rc_encode(char **a,int abort_mid){
	uint32_t codec=strcmp(a[0],"avc")?IRIS_CODEC_HEVC:IRIS_CODEC_H264,w=(uint32_t)atoi(a[1]),h=(uint32_t)atoi(a[2]),fps=(uint32_t)atoi(a[3]),n=(uint32_t)atoi(a[4]);
	if(w<128||h<128||w>4096||h>2304||!fps||fps>240||!n||n>1200||!rc_name(a[5]))return 2;
	int fd=pdx_open();if(fd<0)return 1;
	struct iris_session_params sp={.codec_type=codec,.width=w,.height=h,.domain=IRIS_DOMAIN_ENCODER,.fps=fps,
	    .bitrate_bps=(uint32_t)((uint64_t)w*h*fps/8u),.gop_frames=fps,.rc_mode=IRIS_RC_MODE_VBR};
	uint64_t t0=now_us();
	if(pdx_call(fd,IRIS_IOC_OPEN_SESSION,&sp)){printf("FAIL open errno=%d\n",errno);print_iris_stats("open");pdx_close(fd);return 1;}
	uint64_t open_us=now_us()-t0;
	size_t st=(w+63u)&~63u,fr=st*h*3/2;uint32_t cap=6u<<20;
	uint8_t *ring=malloc(fr*RC_RING),*out=malloc(cap);
	FILE *bs=rc_file(a[5],"bs","wb"),*ix=rc_file(a[5],"idx","w");
	if(!ring||!out||!bs||!ix)return 1;
	for(uint32_t i=0;i<RC_RING;i++)rc_fill(ring+i*fr,ring+i*fr+st*h,st,w,h,i);
	uint32_t got=0,key=0;uint64_t bytes=0,sum=0,mx=0,io=0,wall=now_us();int bad=0,eos=0;
	for(uint32_t i=0;i<n+24&&!bad&&!eos;i++){
		uint8_t *src=ring+(i%RC_RING)*fr;
		struct iris_encode_frame ef={.session_id=sp.session_id,.out_user_addr=(uint64_t)(uintptr_t)out,.out_capacity=cap};
		if(i<n){ef.flags=i?0:IRIS_ENC_FLAG_FORCE_KEYFRAME;ef.in_user_y=(uint64_t)(uintptr_t)src;ef.in_user_uv=(uint64_t)(uintptr_t)(src+st*h);
			ef.in_y_stride=ef.in_uv_stride=(uint32_t)st;ef.in_tag=i+1;}
		else{if(got>=n)break;ef.flags=IRIS_ENC_FLAG_DRAIN;}
		uint64_t c0=now_us();
		if(pdx_call(fd,IRIS_IOC_ENCODE_FRAME,&ef)){printf("FAIL encode #%u errno=%d\n",i,errno);bad=1;break;}
		io+=now_us()-c0;
		if((ef.flags&IRIS_ENC_OUT_ENCODED)&&ef.out_len){
			got++;bytes+=ef.out_len;sum+=ef.encode_us;if(ef.encode_us>mx)mx=ef.encode_us;if(ef.flags&IRIS_ENC_OUT_KEYFRAME)key++;
			if(fwrite(out,1,ef.out_len,bs)!=ef.out_len){printf("FAIL write\n");bad=1;}
			fprintf(ix,"%u %u %u %llu\n",ef.out_len,ef.encode_us,ef.flags,(unsigned long long)ef.out_tag);
		}
		if(ef.flags&IRIS_ENC_OUT_EOS)eos=1;
		if(abort_mid&&got>=n/2){printf("ABORT with session %u open after %u frames\n",sp.session_id,got);fflush(stdout);_exit(9);}
	}
	wall=now_us()-wall;fclose(bs);fclose(ix);print_iris_stats("live");
	uint32_t sid=sp.session_id;if(pdx_call(fd,IRIS_IOC_CLOSE_SESSION,&sid)){printf("FAIL close errno=%d\n",errno);bad=1;}
	if(got!=n||!key)bad=1;
	printf("%s ENC %s %ux%u@%u sid=%u open=%.1fms frames=%u/%u key=%u bytes=%llu hw_avg=%.2fms hw_max=%.2fms call_avg=%.2fms fps=%.1f\n",bad?"FAIL":"PASS",a[0],w,h,fps,
	    sp.session_id,open_us/1e3,got,n,key,(unsigned long long)bytes,got?sum/1e3/got:0.0,mx/1e3,got?io/1e3/got:0.0,got*1e6/(double)(wall?wall:1));
	pdx_close(fd);free(ring);free(out);return bad;
}
