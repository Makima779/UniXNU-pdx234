
/* NM-CAM c10 (appended to the trimmed SonySharedResources.cpp by stage3_display_builder.py): reads this processor's current RPMh vote of a
 * command-database resource. Issues one RPMh read command and never a write. Positive errno, as the functions above. */
extern "C" int sony_shared_peek(const char *name,unsigned offset,uint32_t *value){
    if(!name || !value || offset>8 || offset%4)return EINVAL;
    int e=native_sony_shared_resources_init();if(e)return e;
    e=sony_shared_config_lock();if(e)return e;
    QcomRpmhResource entry={};uint32_t v=0;
    if(qcom_cmd_db_find(database,0x20000,name,&entry) || !entry.address)e=ENOENT;
    if(!e)e=transfer(nullptr,entry.address+offset,false,&v);
    if(!e)*value=v;
    sony_shared_config_unlock();return e;
}
/* The level index of an ARC resource that this processor's owners have voted and RPMh has acknowledged. Touches no hardware. */
extern "C" int sony_shared_arc_voted(const char *name,uint32_t *index){
    if(!name || !index)return EINVAL;
    int e=sony_shared_config_lock();if(e)return e;
    e=ENOENT;
    for(unsigned i=0;i<arc_count;i++)if(!strcmp(name,arcs[i].name)){
        if(arcs[i].vote.poisoned || !arcs[i].vote.initialized)e=EIO;
        else{*index=arcs[i].vote.applied;e=0;}
    }
    sony_shared_config_unlock();return e;
}
/* NM-CAM c12: three more read-only questions about the same tables; none of them sends anything to RPMh. */
extern "C" int sony_shared_rail_state(const char *name,uint32_t *millivolts,uint32_t *enabled){
    if(!name || !millivolts || !enabled)return EINVAL;
    int e=sony_shared_config_lock();if(e)return e;
    e=ENOENT;
    for(unsigned i=0;resources && i<resource_count;i++)if(!strcmp(name,kSonyResources[i].name)){
        const sony_vote_resource &r=resources[i].rail;
        if(!r.initialized || r.poisoned)e=EIO;
        else{*millivolts=r.applied.millivolts;*enabled=r.applied.enabled;e=0;}
    }
    sony_shared_config_unlock();return e;
}
extern "C" int sony_shared_vote_room(uint32_t *arcs_used,uint32_t *bcms_used){
    if(!arcs_used || !bcms_used)return EINVAL;
    int e=sony_shared_config_lock();if(e)return e;
    *arcs_used=arc_count;*bcms_used=bcm_count;
    sony_shared_config_unlock();return 0;
}
extern "C" int sony_shared_cmd_db(const char *name,uint32_t *address){
    if(!name || !address)return EINVAL;
    int e=native_sony_shared_resources_init();if(e)return e;
    e=sony_shared_config_lock();if(e)return e;
    QcomRpmhResource entry={};
    if(qcom_cmd_db_find(database,0x20000,name,&entry) || !entry.address)e=ENOENT;
    else *address=entry.address;
    sony_shared_config_unlock();return e;
}
