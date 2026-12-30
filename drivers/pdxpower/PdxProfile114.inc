// c114 pages (MODEM bb c76 9614/9615): local 0xC7 answers for 3gnet and the refused 0x20/0x29/0xC4 that follow. Metadata only.
static unsigned page114(const Bridge76 &x,char *out,unsigned size){
    unsigned n=snprintf(out,size,"c114 ms=%u ok=%u no=%u tok=%u-%u s20=%u d29=%u c4=%u rec=%u over=%u\n",
        (unsigned)dMs(0),x.ok114,x.no114,x.ok114t[0],x.ok114t[1],x.wds113[3],x.wds113[1],x.wds113[2],x.nreq114,x.reqOver114);
    for(unsigned i=0;i<x.nreq114&&n<size;i++){
        const auto &e=x.req114[i];
        n+=snprintf(out+n,size-n,"q%u m=%x t=%u last=%u x=%u c=%u/%u n=%u sh=%u more=%x tl=",i,e.m,e.t,e.last,e.hits,e.cid,e.cid2,e.n,e.shape,e.more);
        for(unsigned k=0;k<e.nt&&n<size;k++)n+=snprintf(out+n,size-n,"%x:%x,",e.tl[k],e.ln[k]);
        if(n<size)n+=snprintf(out+n,size-n," v=");
        for(unsigned k=0;k+2<=e.nv&&n<size;){
            const unsigned l=e.val[k+1];
            n+=snprintf(out+n,size-n,"%x=",e.val[k]);k+=2;
            for(unsigned j=0;j<l&&k<e.nv&&n<size;j++)n+=snprintf(out+n,size-n,"%02x",e.val[k++]);
            if(n<size)n+=snprintf(out+n,size-n,";");
        }
        if(n<size)n+=snprintf(out+n,size-n,"\n");
    }
    return n;
}
static unsigned events114(const Bridge76 &x,char *out,unsigned size){
    unsigned n=snprintf(out,size,"c114ev n=%u over=%u\n",x.nev114,x.evOver114);
    for(unsigned i=0;i<x.nev114&&n<size;i++){
        const auto &e=x.ev114[i];
        n+=snprintf(out+n,size-n,"%u:%x.%u.%u%c",e.t,e.m,e.cid,e.ok,i%8==7?'\n':' ');
    }
    if(n<size)n+=snprintf(out+n,size-n,"\n");
    return n;
}
