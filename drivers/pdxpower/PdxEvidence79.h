#pragma once
// Modem worker only. No raw crash text or payload goes into the record.
struct Evidence79 {
    unsigned state,reason,revoked,ready,close,uim,slot,s2,s3,last,del,total,used;
    char sample[768],proof[2048];
    struct Entry {unsigned dir,svc,port,len,msg,txn;} ring[8];
    void note(unsigned dir,unsigned svc,unsigned port,const uint8_t *p,unsigned n){
        if(n<7||!p)return;
        auto &e=ring[total++%8];
        e={dir,svc,port,n,unsigned(p[3])+256u*p[4],unsigned(p[1])+256u*p[2]};
    }
    void classify(const char *p,unsigned n){
        const char *labels[]={"uim","qrtr","qmi","glink","assert","watchdog","timeout","memory","rmtfs","ipa","dog","fatal","subs","efs","card","sim","nas","q6","exception","err_","modem","task","ssr","remote","data","trx","l1","rf","fault","timer"};
        reason=n?1:0;
        for(unsigned k=0;k<sizeof labels/sizeof labels[0];k++)for(unsigned i=0;i<n;i++){
            unsigned j=0;
            while(labels[k][j]&&j<n-i&&(p[i+j]|32)==labels[k][j])++j;
            if(!labels[k][j]){reason|=2u<<k;break;}
        }
    }
    bool claim(){
        unsigned zero=0;
        return __atomic_compare_exchange_n(&state,&zero,1,false,__ATOMIC_ACQ_REL,__ATOMIC_RELAXED);
    }
    void publish(){
        for(unsigned j=0;j<8&&j<total&&used<sizeof proof;j++){
            auto &e=ring[(total-1-j)%8];
            used+=snprintf(proof+used,sizeof proof-used,"%u %x %x %u %x %u\n",e.dir,e.svc,e.port,e.len,e.msg,e.txn);
        }
        __atomic_store_n(&state,2u,__ATOMIC_RELEASE);
    }
    unsigned read(char *out,unsigned size){
        if(!size||!out)return 0;
        unsigned v=__atomic_load_n(&state,__ATOMIC_ACQUIRE);
        unsigned n=v==2?snprintf(out,size,"%s",proof):snprintf(out,size,"proof79 state=%u\n",v);
        return n<size?n:size-1;
    }
};
