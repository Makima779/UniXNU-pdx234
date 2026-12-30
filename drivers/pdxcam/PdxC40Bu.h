#pragma once
/* Diagnostic only. Called on the existing exclusive 888 level-4 path.
 * No pass bit, servo commands, firmware programming, raw dump or AF grant.
 * The first window was opened by c24. All destinations are ordinary RAM.
 * A transport failure returns immediately to the existing power-down path. */
static inline int pdxC40Window(PdxR *b,unsigned index,uint8_t rate){
    if(!b->calBound||b->variant!=PDXR_V_INSPECT||!rate||rate==255||index>3)return -PDX_CAM_EPERM;
    /* spiPreReadCalibrationDataStart @161f00. Address and length are BE16.
     * 15d0d0 is the second calibration bank, 15eed0 the version word. */
    const PdxRCalOp windows[4][2]={
        {{0x50,2,0xfff0,{0xd7,0},0,0},{0x50,2,0xfff2,{0x16,0x50},0,0}},
        {{0x50,2,0xfff0,{0x40,0xcc},0,0},{0x50,2,0xfff2,{0,4},0,0}},
        {{0x50,2,0xfff0,{0xc0,0},0,0},{0x50,2,0xfff2,{0x17,0},0,0}},
        {{0x50,2,0xfff0,{0,0},0,0},{0x50,2,0xfff2,{0x40,0},0,0}}
    };
    const PdxRCalOp speed={0x3e,4,0x6084,{0,0,0,(uint8_t)(rate>>1)},1,1000};
    int rc=pdxRCalSend(b,pdxRCalRate+REAR_N(pdxRCalRate)-1);
    if(!rc)rc=pdxRCalSend(b,&speed);
    /* speed.ready already polls once after its 1 ms delay. */
    if(!rc)rc=pdxRCalRun(b,windows[index],2);
    if(!rc)rc=pdxRCalRun(b,pdxRCalFetch+2,REAR_N(pdxRCalFetch)-2);
    return rc;
}
/* 15d200 saves the same fd in w23. 15d284 and 15d314 place the
 * 0xc000 bank at raw+0x5650. 15d69c and 1607c0 verify and consume it.
 * Only a short model candidate may be logged, never serial or raw data. */
static inline int pdxC40UWide(PdxR *b,uint8_t rate){
    uint8_t *u=b->cal+0x5650;
    int rc=pdxC40Window(b,2,rate);
    for(unsigned i=0;!rc&&i<0x1700;i+=8)rc=pdxRCalGet(b,i,u+i);
    if(!rc)rc=pdxRCalSend(b,pdxRCalClose);
    if(rc)return rc;
    if(__builtin_memcmp(u,"SEM12BC9",8)||__builtin_memcmp(u+0x20,"IMX563",6)||
       pdxRBe16(u+0x50)!=pdxRSum(u,0x1500,1)||!pdxRNonblank(u+0x1500,0x6f)||
       pdxRBe16(u+0x1575)!=pdxRSum(u+0x1500,0x6f,0))return -PDX_CAM_EIO;
    char token[9]={0};unsigned letters=0;
    for(unsigned j=0;j<8;j++){
        unsigned c=u[0x30+j];
        if(!c||c==32||c==255)break;
        if((c>='A'&&c<='Z')||(c>='a'&&c<='z'))letters++;
        else if(c<'0'||c>'9'){letters=0;break;}
        token[j]=(char)c;
    }
    PDX_HW_LOG(b->h,"UW bank=SEM12BC9 sums=ok tag30=%s raw84_86_88=%x/%x/%x armed=0\n",
        letters?token:"unknown",pdxRBe16(u+0x84),pdxRBe16(u+0x86),pdxRBe16(u+0x88));
    return 0;
}
/* Only a completed read followed by a local comparison failure may
 * close the still-open window. A transport fault goes straight to power-down. */
static inline int pdxC40RejectOpen(PdxR *b,int error){
    int close=pdxRCalSend(b,pdxRCalClose);
    return close?close:error;
}
static inline int pdxC40Inspect(PdxR *b,uint8_t rate){
    uint8_t *d=b->cal;
    if(!d||!b->calBound||!b->prior||b->variant!=PDXR_V_INSPECT||b->p->sensor!=888||
       b->level!=PDXR_ID||b->flags!=REAR_ALLOW_GPIO72||b->act||b->live||
       b->p->m->cci_master!=1||b->h->cci.bus||!b->h->cci_open||!b->reset||
       b->h->chip_id!=0x888||!rate||rate==255)return -PDX_CAM_EPERM;
    if(pdxRCalCheck(d))return pdxC40RejectOpen(b,-PDX_CAM_EIO);
    for(unsigned j=0;j<PDXR_CAL_BYTES;j++)if(d[j]!=b->prior[j])return pdxC40RejectOpen(b,-PDX_CAM_EIO);
    if(__builtin_memcmp(d+0x20,"IMX888MP",8)||__builtin_memcmp(d+0x30,"BU24532G",8)||
       pdxRBe16(d+0x16)!=7||pdxRBe16(d+0x84)!=175||pdxRBe16(d+0x88)!=805||
       pdxRBe16(d+0x50)!=0x58b2||pdxRBe16(d+0x1575)!=0x07de)return pdxC40RejectOpen(b,-PDX_CAM_EPERM);
    int rc=0;
    for(unsigned j=PDXR_CAL_BYTES;!rc&&j<0x4000;j+=8)rc=pdxRCalGet(b,j,d+j);
    if(!rc)rc=pdxRCalSend(b,pdxRCalClose);
    if(!rc)rc=pdxC40Window(b,0,rate);
    for(unsigned j=0;!rc&&j<0x1650;j+=8)rc=pdxRCalGet(b,j,d+0x4000+j);
    if(!rc)rc=pdxRCalSend(b,pdxRCalClose);
    if(rc)return rc;
    const PdxRView v={d,0x5650};
    if(pdxRFactory(888,v))return -PDX_CAM_EIO;
    /* The known factory checksums exclude the tail. Check two independent
     * window fills before using it for diagnostics. Never use it as proof. */
    for(unsigned bank=0;bank<2;bank++){
        rc=pdxC40Window(b,bank?0:3,rate);
        for(unsigned j=bank?0:PDXR_CAL_BYTES;!rc&&j<(bank?0x1650u:0x4000u);j+=8){
            uint8_t sample[8];
            rc=pdxRCalGet(b,j,sample);
            if(!rc&&__builtin_memcmp(sample,d+(bank?0x4000:0)+j,8))return pdxC40RejectOpen(b,-PDX_CAM_EIO);
        }
        if(!rc)rc=pdxRCalSend(b,pdxRCalClose);
        if(rc)return rc;
    }
    uint8_t rev[4]={0};
    rc=pdxC40Window(b,1,rate);
    if(!rc)rc=pdxInspectTime(b);
    if(!rc)rc=pdx_cci_read16(&b->h->cci,1,0x50,0,rev,4);
    if(!rc)rc=b->io_error;
    if(!rc)rc=pdxRCalSend(b,pdxRCalClose);
    if(rc)return rc;
    const uint32_t version=pdxRLe(rev);
    PDX_HW_LOG(b->h,"BU inspect n=22096 sums=58b2/07de tail_same=1 stored=%x target=16903040 armed=0\n",version);
    if(version!=0x16903040u)return -PDX_CAM_EPERM;
    return pdxC40UWide(b,rate);
}
