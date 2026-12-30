// c113 page (MODEM bb c76 9613): profile creation answers and what CommCenter asks to write next. No user/password/auth bytes.
static unsigned page113(const Bridge76 &x,char *out,unsigned size){
    unsigned n=snprintf(out,size,"c113 ms=%u prof=%u bad=%u c7=%u d29=%u c4=%u s20=%u t27=%u-%u tc7=%u-%u rec=%u over=%u\n",
        (unsigned)dMs(0),x.prof113,x.bad113,x.wds113[0],x.wds113[1],x.wds113[2],x.wds113[3],
        x.first113[0],x.last113[0],x.first113[1],x.last113[1],x.nmod113,x.modOver113);
    for(unsigned i=0;i<x.nmod113&&n<size;i++){
        const auto &e=x.mod113[i];
        n+=snprintf(out+n,size-n,"m%u t=%u last=%u x=%u c=%u n=%u sh=%u more=%x have=%x id=%u/%u pdp=%u ims=%u dd=",
            i,e.t,e.last,e.hits,e.cid,e.n,e.shape,e.more,e.have,e.id[0],e.id[1],e.pdp,e.ims);
        for(unsigned k=0;k<8&&n<size;k++)n+=snprintf(out+n,size-n,"%02x",e.dd[k]);
        if(n<size)n+=snprintf(out+n,size-n," apn=%u:%s tl=",e.napn,e.apn);
        for(unsigned k=0;k<e.nt&&n<size;k++)n+=snprintf(out+n,size-n,"%x:%u,",e.tl[k],e.ln[k]);
        if(n<size)n+=snprintf(out+n,size-n,"\n");
    }
    return n;
}
