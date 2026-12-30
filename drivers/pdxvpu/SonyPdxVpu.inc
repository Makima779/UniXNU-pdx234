
/* NM-VPU-V1: status of client 8 as in audit/owners.patch, plus the cmd-db words of one resource (no RPMh traffic). */
extern "C" unsigned sony_pdx_slots(void);
static_assert(SONY_SHARED_CLIENTS==9 && SONY_VOTE_CLIENTS==9,"inconsistent vote ABI");
extern "C" int sony_pdx_db(const char *name,uint32_t out[8]);
extern "C" int sony_pdx_db(const char *name,uint32_t out[8]){
    if(!name || !out)return EINVAL;
    int e=native_sony_shared_resources_init();if(e)return e;
    e=sony_shared_config_lock();if(e)return e;
    sony_cmd_resource entry={};
    const bool arc=strchr(name,'.')!=nullptr;
    e=sony_cmd_db_find(database,0x20000,name,arc?3:5,&entry);
    if(!e){
        out[0]=entry.address;
        if(!arc)e=sony_cmd_bcm_aux(&entry,&out[1],&out[2],&out[3]);
        else{static const uint32_t corner[6]={0x40,0x80,0xc0,0x100,0x180,0x1a0};
            for(unsigned i=0;i<6;i++)if(sony_cmd_arc_index(&entry,corner[i],&out[1+i]))out[1+i]=0xff;}
    }
    sony_shared_config_unlock();return e;
}
/* The acknowledged word of a resource, this client's part of it, whether the ledger is poisoned, and whether anybody else votes. */
extern "C" int sony_pdx_vote_words(unsigned client,const char *name,uint32_t out[4]);
extern "C" int sony_pdx_vote_words(unsigned client,const char *name,uint32_t out[4]){
    if(!name || !out || client>=SONY_SHARED_CLIENTS)return EINVAL;
    int e=sony_shared_config_lock();if(e)return e;
    e=ENOENT;out[0]=out[1]=out[2]=out[3]=0;
    for(unsigned i=0;i<arc_count;i++)if(!strcmp(name,arcs[i].name)){
        auto &r=arcs[i].vote;e=0;out[0]=r.applied;out[1]=r.enabled[client]?r.client[client]+0x100:0;out[2]=r.poisoned||!r.initialized;
        for(unsigned c=0;c<SONY_SHARED_CLIENTS;c++)if(c!=client&&r.enabled[c])out[3]|=1u<<c;
    }
    for(unsigned i=0;i<bcm_count;i++)if(!strcmp(name,bcms[i].name)){
        auto &r=bcms[i].vote;e=0;out[0]=r.applied;out[1]=r.client[client].average||r.client[client].peak;out[2]=r.poisoned||!r.initialized;
        for(unsigned c=0;c<SONY_SHARED_CLIENTS;c++)if(c!=client&&(r.client[c].average||r.client[c].peak))out[3]|=1u<<c;
    }
    sony_shared_config_unlock();return e;
}
