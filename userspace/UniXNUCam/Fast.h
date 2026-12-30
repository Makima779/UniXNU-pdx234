#pragma once
#include <stdint.h>
static inline uint32_t chooseFile(uint32_t type,bool fast,bool special){
 return fast&&!special&&(type==0x68656963u||type==0x68656966u)?0x6a666966u:type;
}
// c32: the encoder wants the codec and the file type of the same scheme. Only 'hvc1' goes, and only when the file type goes too.
static inline uint32_t chooseCodec(uint32_t codec,uint32_t type,bool fast,bool special){
 return codec==0x68766331u&&chooseFile(type,fast,special)!=type?0x6a706567u:codec;
}
