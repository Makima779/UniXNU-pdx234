// NM-R72 c120: hold one chosen AP reply on each of four QRTR ports (mlog 400a, IPA 4006, pd 4002, TA 4009) for a set time.
// Off unless USB "MODEM lag" sets delays before READY. Runs on the DSP thread; nothing here waits. The four held replies leave
// through the normal TX queue when due, so other channels are never blocked.
struct Lag120 {
    static constexpr unsigned kN = 4, kCap = 4160, kTimes = 24, kOneMax = 3200, kSumMax = 6000;
    struct Slot {
        uint32_t port, nth, ms = 0, seen = 0, len = 0, node = 0, dport = 0;
        int32_t at[kTimes] = {}, rq = -1, due = -1, q = -1, tx = -1, rc = 0;  // request times; held request, planned, queued, sent (ms since READY)
        uint32_t st = 0;                             // 0 idle, 1 held, 2 queued, 3 sent, 4 peer gone, 5 send error
        uint8_t data[kCap] = {};
        constexpr Slot(uint32_t p, uint32_t n) : port(p), nth(n) {}
    } s[kN] = {{0x400a, 7}, {0x4006, 4}, {0x4002, 4}, {0x4009, 18}};
    uint32_t held = 0, sent = 0, full = 0, dup = 0, gone = 0;
    int cur = -1;  // slot whose reply is being built, or -1
    void request(uint32_t port, int32_t now) {
        cur = -1;
        for (unsigned i = 0; i < kN; ++i) {
            Slot &x = s[i];
            if (x.port != port) continue;
            if (x.seen < kTimes) x.at[x.seen] = now;
            ++x.seen;
            if (x.st == 1 || x.st == 2) ++dup;
            if (x.seen == x.nth) {x.rq = now; if (x.ms) cur = (int)i;}
        }
    }
    void end() {cur = -1;}
    // True: the packet was taken and must not be queued now.
    bool hold(uint32_t sp, uint32_t dn, uint32_t dp, const uint8_t *d, uint32_t len) {
        if (cur < 0 || s[cur].port != sp || s[cur].st || len > kCap) return false;
        Slot &x = s[cur];
        memcpy(x.data, d, len);
        x.len = len; x.node = dn; x.dport = dp; x.due = x.rq + (int32_t)x.ms; x.st = 1;
        ++held;
        cur = -1;
        return true;
    }
    void peerGone(uint32_t node, uint32_t port) {
        for (Slot &x : s) if (x.st == 1 && x.node == node && x.dport == port) {x.st = 4; ++gone;}
    }
    bool due(int32_t now) const {for (const Slot &x : s) if (x.st == 1 && now >= x.due) return true; return false;}
    uint32_t wait(uint32_t ms, int32_t now) const {
        for (const Slot &x : s) if (x.st == 1) {
            const uint32_t left = now >= x.due ? 1u : (uint32_t)(x.due - now);
            if (left < ms) ms = left;
        }
        return ms;
    }
    // Next due slot, earliest first, or -1.
    int next(int32_t now) const {
        int b = -1;
        for (unsigned i = 0; i < kN; ++i) if (s[i].st == 1 && now >= s[i].due && (b < 0 || s[i].due < s[b].due)) b = (int)i;
        return b;
    }
    void done(unsigned tag, int rc, bool ok, int32_t now) {
        if (!tag || tag > kN) return;
        Slot &x = s[tag - 1];
        x.rc = rc; x.tx = now; x.st = ok ? 3 : 5;
        if (ok) ++sent;
    }
    // "m i p t [nm ni np nt]"; 0 ok, else the reason.
    int set(const char *a) {
        uint32_t v[2 * kN];
        unsigned n = 0;
        while (*a) {
            while (*a == ' ') ++a;
            if (!*a) break;
            if (n == 2 * kN || *a < '0' || *a > '9') return 1;
            uint32_t x = 0;
            while (*a >= '0' && *a <= '9') {x = x * 10 + (uint32_t)(*a++ - '0'); if (x > 99999) return 1;}
            if (*a && *a != ' ') return 1;
            v[n++] = x;
        }
        if (n != kN && n != 2 * kN) return 1;
        uint32_t sum = 0;
        for (unsigned i = 0; i < kN; ++i) {if (v[i] > kOneMax) return 2; sum += v[i];}
        if (sum > kSumMax) return 2;
        for (unsigned i = kN; i < n; ++i) if (!v[i]) return 1;
        for (unsigned i = 0; i < kN; ++i) {if (n > kN) s[i].nth = v[kN + i]; s[i].ms = v[i];}
        return 0;
    }
};
