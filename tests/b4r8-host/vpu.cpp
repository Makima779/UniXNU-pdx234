#include <cassert>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <initializer_list>

struct pdx_i3 {
    struct { unsigned level = 0, held = 0, fault = 0, poison = 0, all_off = 1; } gate;
    unsigned broken = 0, lease_cb = 0, last_status = 1, polls = 10;
    unsigned version_size = 128, boot_size = 128, boot_error = 0x0002fffau;
    uint8_t version[128], boot_version[128];
} gHw;
static unsigned gPublished = 2;
static int gRoInstall = 0, gFwState = 0;
static const pdx_i3 *pdx_vpu_hw(unsigned *live) { *live = 0; return &gHw; }

static bool fail=false;
#define snprintf(...) (fail ? -1 : std::snprintf(__VA_ARGS__))
#include "unit.inc"
#undef snprintf
int main() {
    memset(gHw.version, 'V', 128);
    memset(gHw.boot_version, 'B', 128);
    char buf[200];
    unsigned n = pdx_vpu_report(buf, sizeof(buf));
    assert(n == sizeof(buf) - 1 && strlen(buf) == sizeof(buf) - 1);
    char big[512];
    unsigned m = pdx_vpu_report(big, sizeof(big));
    assert(m > 300 && m < sizeof(big) && strlen(big) == m);
    assert(strstr(big, "step=2 rc=-6") != nullptr);
    assert(pdx_vpu_report(buf, 0) == 0);
    puts("PASS Task D: pdx_vpu_report clamps return length to size-1 and handles size=0");
    assert(!pdx_vpu_report(nullptr,0));char one[1]={'x'};
    assert(!pdx_vpu_report(one,1)&&!one[0]);fail=true;
    assert(!pdx_vpu_report(buf,200)&&!buf[0]);puts("PASS negative snprintf, null/zero, size one");
    return 0;
}
