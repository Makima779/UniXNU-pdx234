// PMK8550 counter is unsigned. Never extend a wrap without an external era.
#pragma once
#include <stdint.h>
namespace pdxrtc {
enum Result { Applied, Map, Channel, Io, Disabled, Torn, Wrap, Epoch, Ahead, Verify };
struct Sample {
    uint32_t raw, attempts;
    uint64_t utc;
};
template<class Port>
Result read(Port &port, Sample &s) {
    uint32_t en, a, b;
    if (!port.get(0x46,1,en)) return Io;
    if (!(en & 128)) return Disabled;
    for (unsigned i=0; i<4; ++i) {
        s.attempts=i+1;
        if (!port.get(0x48,4,a) || !port.get(0x48,4,b)) return Io;
        s.raw=b;
        if (a==0xffffffffU && !b) return Wrap;
        if (a!=b && (b<a || b-a!=1)) continue;
        if (!port.get(0x46,1,en)) return Io;
        return (en&128) ? Applied : Disabled;
    }
    return Torn;
}
// An Android offset, if known independently, is signed seconds, never guessed.
inline Result resolve(Sample &s, uint64_t wall, int64_t offset) {
    if (!s.raw || offset < -4294967295LL || offset > 4294967295LL) return Epoch;
    int64_t t=(int64_t)s.raw+offset;
    if (t<1704067200LL || t>4294967295LL) return Epoch;
    s.utc=(uint64_t)t;
    return wall>=s.utc ? Ahead : Applied;
}
}
