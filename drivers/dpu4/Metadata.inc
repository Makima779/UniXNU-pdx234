    // Rust backend-xnu-adreno 0389d5f, packed little endian. Never accept a
    // user PA or an IOKit pointer. Only handles from this client are valid.
    if(request->bytes>=4 && entry->memory.imported() && entry->memory.spanCount()){
        auto pa=entry->memory.spans()[0].physical;
        const auto *p=reinterpret_cast<const unsigned char*>(request->text);
        if(!memcmp(p,"UBW0",4)){
            if(request->bytes!=4 || !pa)return kIOReturnBadArgument;
            native_adreno_clear_ubwc_by_anchor(pa);
            return kIOReturnSuccess;
        }
        bool direct=!memcmp(p,"UBW4",4),pair=!memcmp(p,"UBWC",4),ask=!memcmp(p,"DPUQ",4);
        if(ask || pair){
            if(ask?(!pdx4_mode() || !pdx4_anchor(pa)):!pdx4_tagging())return kIOReturnNotReady;
            if(ask)return request->bytes==4?kIOReturnSuccess:kIOReturnBadArgument;
        }
        if(pair || (direct && pdx4_tagging())){
            if(request->bytes!=(pair?28u:20u))return kIOReturnBadArgument;
            uint32_t f[4]={};memcpy(f,p+(pair?12:4),16);
            Entry *back=entry;
            if(pair){
                uint64_t h=0;memcpy(&h,p+4,8);back=find(h);
                if(!back || back==entry || back->unreleasable || !back->memory.imported() ||
                   !back->memory.spanCount() || back->memory.spans()[0].physical==pa)return kIOReturnBadArgument;
            }
            if(back->memory.readOnly() || f[3]>back->memory.bytes())return kIOReturnBadArgument;
            if(!pdx4_note(pa,entry->memory.scanoutImport(),pair?back->memory.scanoutImport():nullptr,
                          f[3],f[0],f[1],f[2]))return kIOReturnNotReady;
        }
    }
