"""C49 actually compiles the R7 reference, not the Adreno740 snapshot."""
from pathlib import Path
here=Path(__file__).parent
def once(s,a,b):
    if s.count(a)!=1: raise ValueError('unexpected C49 anchor '+a[:70])
    return s.replace(a,b)
def gpu(src,out):
    out.mkdir(exist_ok=True,parents=True)
    for p in src.glob('*.h'):
        s=p.read_text()
        if p.name=='NativeAdrenoMemory.h':
            a='    bool imported() const'
            s=once(s,a,'    IOMemoryDescriptor *scanoutImport() const {return imported_;}\n'+a)
        # Keep the original allocation overflow checks. Assign complete cells
        # so padding and byte-count inference cannot cross a subobject.
        if p.name=='NativeAdrenoHandleIndex.h':
            s=once(s,'memset(made,0,sizeof(Cell)*oldSize*2);','for(size_t i=0;i<oldSize*2;++i)made[i]=Cell{};')
        if p.name in ('NativeAdrenoPhysPageIndex.h','NativeAdrenoGlobalImportIndex.h'):
            typ='uint64_t' if 'PhysPage' in p.name else 'Cell'
            s=once(s,'memset(made, 0, sizeof('+typ+') * targetSize);',
                   'for(size_t i=0;i<targetSize;++i)made[i]='+typ+'{};')
        d=out/p.name
        if not d.exists() or d.read_text()!=s:d.write_text(s)
def stage(name,s):
    if name=='NativeAdrenoSmmuMemory.cpp':
        a='    if(self->count_==self->capacity_) {'
        s=once(s,a,'''    if(self->count_>self->capacity_ || self->capacity_>SIZE_MAX/2/sizeof(Page))return 1;
'''+a)
        s=once(s,'if(self->count_)memcpy(made,self->pages_,sizeof(Page)*self->count_);',
               'for(size_t i=0;i<self->count_;++i)made[i]=self->pages_[i];')
    if name=='NativeAdrenoVm.cpp':
        a='    if(mapping_capacity_>SIZE_MAX/2/sizeof(Mapping))return false;'
        s=once(s,a,a+'''
    if(order_count_[0]>mapping_capacity_ || order_count_[1]>mapping_capacity_-order_count_[0] ||
       care_count_>mapping_capacity_)return false;
    const size_t orderN=order_count_[0]+order_count_[1],careN=care_count_;''')
        s=once(s,'memcpy(order,order_,sizeof(uint32_t)*(order_count_[0]+order_count_[1]));',
               'for(size_t i=0;i<orderN;++i)order[i]=order_[i];')
        s=once(s,'memcpy(care,care_,sizeof(uint32_t)*care_count_);',
               'for(size_t i=0;i<careN;++i)care[i]=care_[i];')
        a='    const uint32_t a=s1<s2?s1:s2;'
        s=once(s,a,'''    if(alias_edges_count_>alias_edges_capacity_ || alias_edges_capacity_>SIZE_MAX/2/sizeof(AliasEdge)){
        alias_degraded_=true;return false;
    }
'''+a)
        s=once(s,'if(alias_edges_count_)memcpy(made,alias_edges_,sizeof(AliasEdge)*alias_edges_count_);',
               'for(size_t i=0;i<alias_edges_count_;++i)made[i]=alias_edges_[i];')
    if name=='NativeAdrenoUserClient.cpp':
        a='    if(request->bytes)memcpy(entry->metadata,request->text,request->bytes);'
        s=once(s,a,(here/'Metadata.inc').read_text()+a)
        s=once(s,'params->flags=NativeAdrenoParamsHostImport','params->flags=(pdx4_mode()<<10)|NativeAdrenoParamsHostImport')
        s=once(s,'#include <kern/task.h>','''#include <kern/task.h>
extern "C" unsigned pdx4_mode();
extern "C" bool pdx4_tagging();
extern "C" void pdx4_write_note(uint64_t);
extern "C" void native_adreno_clear_ubwc_by_anchor(uint64_t);
extern "C" bool pdx4_anchor(uint64_t);
extern "C" bool pdx4_note(uint64_t,void*,void*,unsigned,unsigned,unsigned,unsigned);''')
        a="        Entry *e=find(bo_handle);"
        s=once(s,a,a+"\n        if((acc&2) && e && e->memory.spanCount() && e->memory.imported())pdx4_write_note(e->memory.spans()[0].physical);")
    if name=='NativeAdrenoMemory.cpp':
        s=once(s,'IOReturn NativeAdrenoMemory::release()', 'extern "C" void pdx4_forget(void*);\nIOReturn NativeAdrenoMemory::release()')
        a='            IOReturn status=imported_->complete();'
        s=once(s,a+'\n','            pdx4_forget(imported_);\n'+a+'\n')
    return s
PLANES='''
extern "C" uint64_t native_legacy_surface_plane_offset(OSObject *,uint32_t),native_legacy_surface_plane_size(OSObject *,uint32_t);
extern "C" uint64_t native_legacy_surface_plane_width(OSObject *,uint32_t),native_legacy_surface_plane_height(OSObject *,uint32_t);
extern "C" uint64_t native_legacy_surface_plane_stride(OSObject *,uint32_t);
extern "C" uint32_t native_legacy_surface_plane_element(OSObject *,uint32_t);
extern "C" OSObject *native_legacy_surface_copy_value(OSObject *,const char *,uint32_t *);
'''
def frontend(s):
    a='#include <IOKit/IOMemoryDescriptor.h>'
    s=once(s,a,a+'\n#include "Interface.hpp"\nextern "C" void pdx4_gop_gone();'+PLANES)
    # IOMFB registers inside the base start. Prepare the retry event before
    # IOService publication, when the family has installed its workloop.
    a='        if(!publishOneLayer() || !startDisplay(provider))return false;'
    s=once(s,a,'        if(!pdxPublish(pdx4_stage()) || !startDisplay(provider))return false;')
    s=once(s,'mandatory single-layer contract','initial layer contract')
    i=s.index('        if(IOWorkLoop *loop=getWorkLoop()) {',s.index('        startVsync();'))
    j=s.index('        r127WakeTarget=this;',i)
    timer=s[i:j].replace('if(IOWorkLoop','if(!ownerRetryTimer)if(IOWorkLoop')
    s=s[:i]+timer+s[j:]
    a='        IOService::registerService(options);native_legacy_registration_observed(this);'
    s=once(s,a,timer+'        if(!ownerRetryTimer)publishOneLayer();\n'+a)
    a='    bool validateSwap(const OriginalLegacySwapRequest *request) override {'
    s=once(s,a,(here/'Frontend.inc').read_text()+'\n'+a)
    a='        if(enabled==1 && logicalPM && primary && bootMapping && request) {'
    s=once(s,a,'''        if(ownerRetryTimer && pdx4_expected() && enabled==1 && logicalPM && primary && bootMapping && request && !pdxEmpty(request) && (word(kRequestMasks)&15u)){
            PdxFrame sample{};
            accepted=pdxDecode(request,sample,true);
            if(accepted){reason=0;memcpy(&surface,bytes+kRequestSurfaces,sizeof(surface));}
        }\n        if(!accepted && enabled==1 && logicalPM && primary && bootMapping && request) {''')
    a='            if(surface && surface->metaCast("IOSurface") && !surfaces[1]'
    s=once(s,a,a.replace('if(surface &&','if(surface && pdxLayerSafe(bytes,0) &&'))
    a='                       memory && memory->metaCast("IOMemoryDescriptor") &&'
    s=once(s,a,a+' pdx4_legacy_safe(memory) &&')
    a='        r127PaceFrame(request);'
    s=once(s,a,a+'\n        if(pdxDispatch(request))return;')
    # The owner keeps a pointer into this mapping only while it exists.
    a='OSSafeReleaseNULL(bootMapping);'
    if s.count(a)!=3: raise ValueError('bootMapping release sites')
    s=s.replace(a,'pdx4_gop_gone();'+a)
    a='        r127Waiting=nullptr;\n        r127AbortPending();'
    s=once(s,a,'''        if((pdxHead || pdx4_stage()) && !r127_display_fallback())return false;
        pdxHead=nullptr;
'''+a)
    return s+'''
extern "C" bool pdx4_properties(unsigned stage){
    auto *d=r127WakeTarget;
    return d && d->pdxPublish(stage);
}
'''
