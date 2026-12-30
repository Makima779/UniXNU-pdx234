// nm-r84 b4 (feat85) unit tests: real PdxPolicy90.h via PdxBridge76.h with c136b host stubs.
#include "head_stubs.inc"
#include "PdxBridge76.h"
#include <cassert>
#include <cstdio>
#include <cstdlib>
#include <vector>

using V = std::vector<uint8_t>;
static void tlv(V &b, unsigned t, std::initializer_list<unsigned> v) {
    b.push_back((uint8_t)t); b.push_back((uint8_t)(v.size() & 0xff)); b.push_back((uint8_t)(v.size() >> 8));
    for (unsigned x : v) b.push_back((uint8_t)x);
}
static bool P(unsigned s, unsigned m, const V &b, bool wms = true) { return feat85Permit(s, m, b.empty() ? nullptr : b.data(), (unsigned)b.size(), wms); }
static uint32_t rng = 0x85u;
static uint32_t rnd() { rng ^= rng << 13; rng ^= rng >> 17; rng ^= rng << 5; return rng; }

int main() {
    // T1: mask 0 => never permits, fuzzed (incl. bogus lengths) - b3 parity at the policy layer.
    pdxFeat85Set(0);
    uint8_t buf[300];
    for (int i = 0; i < 300000; ++i) {
        const unsigned n = rnd() % 270, s = rnd() % 16, m = (i & 1) ? (0x30 + rnd() % 0x10) : rnd() % 0x60;
        for (unsigned k = 0; k < n; ++k) buf[k] = (uint8_t)rnd();
        assert(!feat85Permit(s, m, n ? buf : nullptr, n, true));
    }
    for (unsigned k = 0; k < 10; ++k) assert(gF85[k] == 0);
    puts("T1 feat85=0 never permits (300k fuzz) PASS");

    // T2: NAS 0x33 whitelist.
    pdxFeat85Set(1);
    { V b; tlv(b, 0x11, {0x50, 0}); assert(P(3, 0x33, b) && gF85[8] == 0 && gF85[6] == 0x50); }
    { V b; tlv(b, 0x11, {0x10, 0}); tlv(b, 0x17, {0}); assert(P(3, 0x33, b) && gF85[8] == 1); }
    { V b; tlv(b, 0x11, {0x5c, 0}); tlv(b, 0x17, {1}); tlv(b, 0x18, {2, 0, 0, 0}); assert(P(3, 0x33, b) && gF85[8] == 0); }
    { V b; tlv(b, 0x11, {0x40, 0}); assert(!P(3, 0x33, b)); }              // NR only: no LTE anchor
    { V b; tlv(b, 0x11, {0x0c, 0}); assert(!P(3, 0x33, b)); }              // GW only
    { V b; tlv(b, 0x11, {0x90, 0}); assert(!P(3, 0x33, b)); }              // unknown bit
    { V b; tlv(b, 0x18, {0, 0, 0, 0}); assert(!P(3, 0x33, b)); }           // CS only drops PS
    { V b; tlv(b, 0x18, {4, 0, 0, 0}); assert(!P(3, 0x33, b)); }           // PS detach
    { V b; tlv(b, 0x1e, {1, 0, 0, 0}); assert(!P(3, 0x33, b)); }           // camped-only restriction
    { V b; tlv(b, 0x12, {0, 0, 0, 0, 0, 0, 0, 0}); assert(!P(3, 0x33, b) && (gF85[7] >> 8 & 0xff) == 0x12); } // band pref
    { V b; tlv(b, 0x17, {2}); assert(!P(3, 0x33, b)); }
    { V b; tlv(b, 0x16, {1, 0x60, 0x01, 0x01, 0x00}); tlv(b, 0x17, {0}); assert(P(3, 0x33, b)); } // manual select
    { V b; tlv(b, 0x16, {2, 0, 0, 0, 0}); assert(!P(3, 0x33, b)); }
    { V b; tlv(b, 0x22, {3, 0, 0, 0}); tlv(b, 0x20, {2, 0, 0, 0}); assert(P(3, 0x33, b)); }
    { V b; tlv(b, 0x11, {0x50, 0}); tlv(b, 0x11, {0x50, 0}); assert(!P(3, 0x33, b)); } // duplicate
    { V b; tlv(b, 0x11, {0x50, 0}); b.pop_back(); assert(!P(3, 0x33, b)); }           // truncated
    { V b; assert(!P(3, 0x33, b)); }                                                  // empty
    { V b; tlv(b, 0x11, {0x50, 0}); pdxFeat85Set(6); assert(!P(3, 0x33, b)); pdxFeat85Set(1); }
    { V b; tlv(b, 0x11, {0x50, 0}); assert(!P(3, 0x34, b) && !P(5, 0x3c, b) && !P(10, 0x01, b)); }
    puts("T2 NAS 0x33 whitelist PASS");

    // T3: WMS cell broadcast.
    pdxFeat85Set(2);
    { V b; tlv(b, 0x01, {1, 1}); assert(P(5, 0x3c, b) && !P(5, 0x3c, b, false)); }
    { V b; tlv(b, 0x01, {1, 1}); tlv(b, 0x10, {1}); assert(P(5, 0x3c, b)); }
    { V b; tlv(b, 0x01, {1, 2}); assert(!P(5, 0x3c, b)); }
    { V b; tlv(b, 0x01, {2, 1}); assert(!P(5, 0x3c, b)); }
    { V b; tlv(b, 0x01, {1}); assert(P(5, 0x3e, b)); }
    { V b; tlv(b, 0x01, {1}); tlv(b, 0x10, {1, 2, 0, 0x12, 0x11, 0x2f, 0x11, 1, 0x00, 0x11, 0x00, 0x11, 1}); assert(P(5, 0x3d, b)); }
    { V b; tlv(b, 0x01, {1}); tlv(b, 0x10, {1, 3, 0, 0x12, 0x11, 0x2f, 0x11, 1}); assert(!P(5, 0x3d, b)); }  // count mismatch
    { V b; tlv(b, 0x01, {1}); tlv(b, 0x12, {0}); assert(!P(5, 0x3d, b)); }                              // unknown TLV
    { V b; tlv(b, 0x01, {1}); assert(!P(5, 0x20, b) && !P(5, 0x38, b)); }
    puts("T3 WMS broadcast PASS");

    // T4: CAT.
    pdxFeat85Set(4);
    { V b; tlv(b, 0x10, {0xff, 0xff, 0x03, 0}); tlv(b, 0x12, {1}); assert(P(10, 0x01, b)); }
    { V b; tlv(b, 0x14, {0, 0, 0, 0}); assert(!P(10, 0x01, b)); }
    { V b; assert(P(10, 0x20, b) && P(10, 0x2f, b) && P(10, 0x1e, b)); }
    { V b; tlv(b, 0x10, {1}); assert(!P(10, 0x20, b)); }
    { V b; tlv(b, 0x01, {1, 0, 0, 0, 3, 0, 0x81, 0x03, 0x01}); assert(P(10, 0x21, b)); }
    { V b; tlv(b, 0x01, {1, 0, 0, 0, 4, 0, 0x81, 0x03, 0x01}); assert(!P(10, 0x21, b)); }
    { V b; tlv(b, 0x01, {1, 0, 0, 0, 3, 0, 0x81, 0x03, 0x01}); tlv(b, 0x10, {1}); assert(P(10, 0x21, b)); }
    { V b; tlv(b, 0x01, {1, 0, 0, 0, 3, 0, 0x81, 0x03, 0x01}); tlv(b, 0x10, {3}); assert(!P(10, 0x21, b)); }
    { V b; tlv(b, 0x01, {1, 0, 2, 0, 0xd3, 0x00}); assert(P(10, 0x22, b)); }
    { V b; tlv(b, 0x10, {1}); assert(!P(10, 0x22, b)); }                     // envelope without body
    { V b; tlv(b, 0x01, {1, 0, 0, 0, 1}); assert(P(10, 0x23, b)); }
    { V b; tlv(b, 0x10, {1}); tlv(b, 0x11, {0}); assert(P(10, 0x26, b)); }
    { V b; assert(!P(10, 0x00, b) && !P(10, 0x24, b) && !P(10, 0x25, b)); }
    puts("T4 CAT PASS");

    // T5: memory safety with every bit on (ASan run): random shapes into all paths.
    pdxFeat85Set(7);
    for (int i = 0; i < 300000; ++i) {
        const unsigned n = rnd() % 270, s = (i % 3 == 0) ? 3 : (i % 3 == 1) ? 5 : 10;
        const unsigned m = s == 3 ? 0x33 : s == 5 ? 0x3c + rnd() % 3 : rnd() % 0x30;
        uint8_t *h = (uint8_t *)malloc(n ? n : 1);
        for (unsigned k = 0; k < n; ++k) h[k] = (uint8_t)rnd();
        if (n >= 3 && (i & 2)) { h[1] = (uint8_t)(n - 3); h[2] = 0; }
        (void)feat85Permit(s, m, n ? h : nullptr, n, true);
        free(h);
    }
    puts("T5 fuzz all bits (heap-exact buffers) PASS");

    // T6: deny sampler.
    gDeny85N = gDeny85Over = 0;
    { V b; tlv(b, 0x11, {0x10, 0}); tlv(b, 0x17, {0}); deny85(3, 0x33, b.data(), (unsigned)b.size()); deny85(3, 0x33, b.data(), (unsigned)b.size());
      assert(gDeny85N == 1 && gDeny85[0].hits == 2 && gDeny85[0].nt == 2 && gDeny85[0].v[0] == 0x10 && gDeny85[0].l[1] == 1); }
    { V b; tlv(b, 0x01, {1, 2, 3}); deny85(11, 0x20, b.data(), (unsigned)b.size()); assert(gDeny85[1].v[0] == 0 && gDeny85[1].l[0] == 3); } // no values for UIM
    { V b; tlv(b, 0x01, {1, 2, 3}); b.pop_back(); deny85(3, 0x34, b.data(), (unsigned)b.size()); assert(gDeny85[2].more & 0x80); }
    { V b; for (unsigned t = 0x10; t < 0x1a; ++t) tlv(b, t, {1}); deny85(5, 0x3a, b.data(), (unsigned)b.size()); assert(gDeny85[3].nt == 8 && gDeny85[3].more == 2); }
    deny85(1, 0x20, nullptr, 0);
    for (unsigned i = 0; i < 64; ++i) deny85(2, 0x100 + i, nullptr, 0);
    assert(gDeny85N == 48 && gDeny85Over == 21);
    for (int i = 0; i < 100000; ++i) {
        const unsigned n = rnd() % 270; uint8_t *h = (uint8_t *)malloc(n ? n : 1);
        for (unsigned k = 0; k < n; ++k) h[k] = (uint8_t)rnd();
        gDeny85N = 0; deny85(3, 0x33, n ? h : nullptr, n); free(h);
    }
    puts("T6 deny85 sampler PASS");
    puts("bb85_all_tests=PASS");
    return 0;
}
