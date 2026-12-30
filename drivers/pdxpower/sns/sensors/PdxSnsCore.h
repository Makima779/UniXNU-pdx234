// M3 SEE client. Wire fields from the PDX234 stock SNS IDL. Integer kernel subset.
#pragma once
#include "../common/PdxWire.h"

namespace pdx {
namespace sns {

// ---- protobuf ----
constexpr int kMaxDepth = 8;
enum Wire : uint8_t { kVarint = 0, kFixed64 = 1, kLen = 2, kFixed32 = 5 };

class PbReader {
public:
    explicit PbReader(Bytes b, int depth = 0) : b_(b), depth_(depth), ok_(depth <= kMaxDepth) {}
    // true: 取到一个字段。数值放 num，长度型放 view。
    bool next() {
        if (!ok_ || off_ == b_.n) return false;
        uint64_t tag;
        if (!varint(tag) || tag > 0xFFFFFFFFull) return bad();
        field = (uint32_t)(tag >> 3);
        wire = (uint8_t)(tag & 7);
        num = 0;
        view = Bytes();
        if (!field) return bad();
        switch (wire) {
            case kVarint: return varint(num) || bad();
            case kFixed64: if (b_.n - off_ < 8) return bad(); num = rd64(b_.p + off_); off_ += 8; return true;
            case kFixed32: if (b_.n - off_ < 4) return bad(); num = rd32(b_.p + off_); off_ += 4; return true;
            case kLen: {
                uint64_t len;
                if (!varint(len) || len > b_.n - off_) return bad();
                view.p = b_.p + off_;
                view.n = (size_t)len;
                off_ += (size_t)len;
                return true;
            }
            default: return bad();   // group 与保留类型
        }
    }
    bool is(uint32_t f, uint8_t w) const { return field == f && wire == w; }
    PbReader sub() const { return PbReader(view, depth_ + 1); }
    bool ok() const { return ok_; }
    int depth() const { return depth_; }
    uint32_t field = 0;
    uint8_t wire = 0;
    uint64_t num = 0;
    Bytes view;
private:
    bool bad() { ok_ = false; return false; }
    bool varint(uint64_t &v) {
        v = 0;
        for (int i = 0; i < 10; i++) {
            if (off_ == b_.n) return false;
            const uint8_t c = b_.p[off_++];
            if (i == 9 && c > 1) return false;   // 超过 64 位
            v |= (uint64_t)(c & 0x7F) << (7 * i);
            if (!(c & 0x80)) return true;
        }
        return false;
    }
    Bytes b_;
    size_t off_ = 0;
    int depth_;
    bool ok_;
};

class PbWriter : public Writer {
public:
    PbWriter(uint8_t *p, size_t cap) : Writer(p, cap) {}
    void varint(uint64_t v) {
        while (v >= 0x80) { u8((uint8_t)(v | 0x80)); v >>= 7; }
        u8((uint8_t)v);
    }
    void tag(uint32_t f, uint8_t w) { varint(((uint64_t)f << 3) | w); }
    void uintField(uint32_t f, uint64_t v) { tag(f, kVarint); varint(v); }
    void fixed32(uint32_t f, uint32_t v) { tag(f, kFixed32); u32(v); }
    void fixed64(uint32_t f, uint64_t v) { tag(f, kFixed64); u64(v); }
    void lenField(uint32_t f, const uint8_t *p, size_t n) { tag(f, kLen); varint(n); bytes(p, n); }
    // 嵌套消息：begin 记位置，end 把正文后移并插入最短长度 varint。
    size_t begin(uint32_t f) { tag(f, kLen); return n_; }
    void end(size_t start) {
        if (!ok_ || start > n_) { ok_ = false; return; }
        const size_t len = n_ - start;
        size_t k = 1;
        for (size_t v = len; v >= 0x80; v >>= 7) k++;
        if (k > cap_ - n_) { ok_ = false; return; }
        for (size_t i = len; i--;) p_[start + k + i] = p_[start + i];
        n_ = start;
        varint(len);
        n_ += len;
    }
};

// 无符号整数 -> float 位模式（|v| < 2^24 精确），避免内核侧用浮点指令。
static inline uint32_t u32ToF32(uint32_t v) {
    if (!v) return 0;
    if (v >= (1u << 24)) v = (1u << 24) - 1;
    const int msb = 31 - __builtin_clz(v);
    return ((uint32_t)(127 + msb) << 23) | ((v << (23 - msb)) & 0x7FFFFFu);
}

// ---- SNS_CLIENT 线格式 ----
constexpr uint32_t kService = 400;
constexpr uint16_t kQmiReq = 0x0020, kQmiReport = 0x0021, kQmiJumbo = 0x0022;
constexpr size_t kMaxRequest = 192;
constexpr size_t kMaxReport = 1000, kMaxJumbo = 62000;
enum MsgId : uint32_t {
    kAttrReq = 1, kDisableReq = 10, kAttrEvent = 128, kFlushEvent = 129, kErrorEvent = 130,
    kSuidReq = 512, kStreamConfig = 513, kOnChangeConfig = 514,
    kSuidEvent = 768, kPhysicalConfigEvent = 768, kProximityEvent = 769, kStdEvent = 1025, kProximityRecurrent = 1031,
};

struct Suid {
    uint64_t lo = 0, hi = 0;
    bool operator==(const Suid &o) const { return lo == o.lo && hi == o.hi; }
    bool valid() const { return lo || hi; }
};
constexpr uint64_t kLookup = 0xABABABABABABABABull;

enum class Type : uint8_t { Accel, Gyro, Proximity, AmbientLight, Count };
constexpr size_t kTypes = (size_t)Type::Count;
static inline const char *dataType(Type t) {
    switch (t) {
        case Type::Accel: return "accel";
        case Type::Gyro: return "gyro";
        case Type::Proximity: return "proximity";
        case Type::AmbientLight: return "ambient_light";
        default: return "";
    }
}

struct StreamSpec {
    uint32_t rateHz = 50;
    uint32_t batchUs = 0;      // 0 = 不攒批
    bool onChange = false;     // 接近/环境光走 514，其余走 513
};

// sns_client_request_msg，再包进 QMI 0x0020 TLV 0x01（u16 长度前缀）。返回总长度，0 = 放不下。
static inline size_t encodeClientRequest(uint8_t *out, size_t cap, uint16_t txn, const Suid &suid, uint32_t msgId,
                                         Bytes payload, uint32_t batchUs) {
    qmi::MsgWriter q(out, cap, qmi::kRequest, txn, kQmiReq);
    q.head(0x01, 0);
    const size_t lenAt = q.pos() - 2;
    q.u16(0);
    if (!q.ok()) return 0;
    const size_t at = q.pos();
    PbWriter w(q.data() + at, cap - at);
    size_t m = w.begin(1);
    w.fixed64(1, suid.lo);
    w.fixed64(2, suid.hi);
    w.end(m);
    w.fixed32(2, msgId);
    m = w.begin(3);
    w.uintField(1, 1);         // 处理器 APSS
    w.uintField(2, 1);         // 不唤醒 AP
    w.end(m);
    m = w.begin(4);
    if (batchUs) {
        const size_t s = w.begin(1);
        w.uintField(1, batchUs);
        w.end(s);
    }
    if (payload.n) w.lenField(2, payload.p, payload.n);
    w.end(m);
    const size_t n = w.size();
    if (!n || n > kMaxReport) return 0;
    q.patch16(lenAt, (uint16_t)(n + 2));
    q.patch16(lenAt + 2, (uint16_t)n);
    q.patch16(5, (uint16_t)(at + n - qmi::kHeader));
    return q.ok() ? at + n : 0;
}
static inline size_t encodeSuidLookup(uint8_t *out, size_t cap, uint16_t txn, Type t) {
    const char *s = dataType(t);
    size_t n = 0;
    while (s[n]) n++;
    if (!n) return 0;
    uint8_t b[40];
    PbWriter w(b, sizeof b);
    w.lenField(1, (const uint8_t *)s, n);
    w.uintField(2, 0);         // 不要后续更新
    w.uintField(3, 1);         // 只要默认传感器
    Suid look;
    look.lo = look.hi = kLookup;
    return w.ok() ? encodeClientRequest(out, cap, txn, look, kSuidReq, {b, w.size()}, 0) : 0;
}
static inline size_t encodeAttrRequest(uint8_t *out, size_t cap, uint16_t txn, const Suid &s) {
    return encodeClientRequest(out, cap, txn, s, kAttrReq, Bytes(), 0);
}
static inline size_t encodeDisable(uint8_t *out, size_t cap, uint16_t txn, const Suid &s) {
    return encodeClientRequest(out, cap, txn, s, kDisableReq, Bytes(), 0);
}
static inline size_t encodeEnable(uint8_t *out, size_t cap, uint16_t txn, const Suid &s, const StreamSpec &c) {
    if (c.onChange) return encodeClientRequest(out, cap, txn, s, kOnChangeConfig, Bytes(), c.batchUs);
    if (c.rateHz < 1 || c.rateHz > 500) return 0;   // LSM6DSO 原厂配置上限 500 Hz
    uint8_t b[8];
    PbWriter w(b, sizeof b);
    w.fixed32(1, u32ToF32(c.rateHz));
    return encodeClientRequest(out, cap, txn, s, kStreamConfig, {b, w.size()}, c.batchUs);
}

static inline bool readSuid(PbReader r, Suid &s) {
    bool a = false, b = false;
    while (r.next()) {
        if (r.is(1, kFixed64)) { s.lo = r.num; a = true; }
        else if (r.is(2, kFixed64)) { s.hi = r.num; b = true; }
    }
    return r.ok() && a && b;
}

// QMI 指示 -> client_id + protobuf 视图。
static inline qmi::Err openReport(const uint8_t *p, size_t n, uint64_t &client, Bytes &pb) {
    qmi::Header h; Bytes b;
    qmi::Err e = qmi::parse(p, n, h, b);
    if (e != qmi::Err::Ok) return e;
    if (h.type != qmi::kIndication || (h.msg != kQmiReport && h.msg != kQmiJumbo)) return qmi::Err::WrongMessage;
    qmi::TlvReader rd(b); qmi::Seen seen; uint8_t t; Bytes v;
    while (rd.next(t, v)) {
        if (t != 0x01 && t != 0x02) continue;
        if (!seen.first(t)) return qmi::Err::Malformed;
        if (t == 0x01) {
            if (v.n != 8) return qmi::Err::Malformed;
            client = rd64(v.p);
        } else {
            if (v.n < 2 || rd16(v.p) != v.n - 2) return qmi::Err::Malformed;
            if (v.n - 2 > (h.msg == kQmiReport ? kMaxReport : kMaxJumbo)) return qmi::Err::TooMany;
            pb.p = v.p + 2;
            pb.n = v.n - 2;
        }
    }
    if (rd.err() != qmi::Err::Ok) return rd.err();
    return seen.has(1) && seen.has(2) ? qmi::Err::Ok : qmi::Err::Missing;
}

// 逐条遍历 sns_client_event_msg；先整体校验，避免半包数据被消费。
struct Event {
    uint32_t msgId = 0;
    uint64_t ticks = 0;        // 19.2 MHz
    Bytes payload;
};
static inline bool readEvent(PbReader r, Event &e) {
    bool id = false;
    e = Event();
    while (r.next()) {
        if (r.is(1, kFixed32)) { e.msgId = (uint32_t)r.num; id = true; }
        else if (r.is(2, kFixed64)) e.ticks = r.num;
        else if (r.is(3, kLen)) e.payload = r.view;
    }
    return r.ok() && id;
}
class EventIter {
public:
    explicit EventIter(Bytes pb) : r_(pb), pb_(pb) {
        PbReader c(pb);
        bool haveSuid = false;
        ok_ = true;
        while (ok_ && c.next()) {
            if (c.is(1, kLen)) { ok_ = readSuid(c.sub(), suid_); haveSuid = true; }
            else if (c.is(2, kLen)) { Event e; ok_ = readEvent(c.sub(), e); }
        }
        ok_ = ok_ && c.ok() && haveSuid;
    }
    bool ok() const { return ok_; }
    const Suid &suid() const { return suid_; }
    bool next(Event &e) {
        while (ok_ && r_.next())
            if (r_.is(2, kLen)) return readEvent(r_.sub(), e);
        return false;
    }
private:
    PbReader r_;
    Bytes pb_;
    Suid suid_;
    bool ok_ = false;
};
static inline uint64_t ticksToNs(uint64_t t) { return t / 12 * 625 + t % 12 * 625 / 12; }

// ---- 事件载荷 ----
constexpr size_t kMaxData = 16;
struct Sample {
    Type type;
    uint8_t count;             // 有效 data 个数
    uint8_t status;            // 0 不可靠 .. 3 高
    bool near;                 // 仅接近
    uint32_t rawAdc;           // 仅接近
    uint64_t ticks;
    uint32_t data[kMaxData];   // float 位模式
};
static inline bool decodeStdEvent(Bytes b, Sample &s) {
    PbReader r(b);
    s.count = 0;
    s.status = 0;
    while (r.next()) {
        if (r.is(1, kFixed32)) {
            if (s.count >= kMaxData) return false;
            s.data[s.count++] = (uint32_t)r.num;
        } else if (r.is(1, kLen)) {      // 兼容 packed
            if (r.view.n % 4 || r.view.n / 4 > kMaxData - s.count) return false;
            for (size_t i = 0; i < r.view.n; i += 4) s.data[s.count++] = rd32(r.view.p + i);
        } else if (r.is(2, kVarint)) {
            if (r.num > 3) return false;
            s.status = (uint8_t)r.num;
        }
    }
    return r.ok() && s.count > 0;
}
static inline bool decodeProximity(Bytes b, Sample &s) {
    PbReader r(b);
    bool type = false;
    s.rawAdc = 0;
    s.status = 0;
    s.count = 0;
    while (r.next()) {
        if (r.is(1, kVarint)) { if (r.num > 1) return false; s.near = r.num == 1; type = true; }
        else if (r.is(2, kVarint)) { if (r.num > 0xFFFFFFFFull) return false; s.rawAdc = (uint32_t)r.num; }
        else if (r.is(3, kVarint)) { if (r.num > 3) return false; s.status = (uint8_t)r.num; }
    }
    return r.ok() && type;
}
// 返回命中的 SUID 个数（可为 0 = 本机没有该传感器）；-1 = 损坏。
static inline int decodeSuidEvent(Bytes b, Bytes &name, Suid &first) {
    PbReader r(b);
    int n = 0;
    name = Bytes();
    while (r.next()) {
        if (r.is(1, kLen)) name = r.view;
        else if (r.is(2, kLen)) {
            Suid s;
            if (!readSuid(r.sub(), s)) return -1;
            if (n++ == 0) first = s;
        }
    }
    return r.ok() && name.n ? n : -1;
}
// 属性树：按深度上限递归，叶子交给 visit(attrId, reader)。首测用它读芯片名/厂商。
template <class V> static inline bool walkAttrValue(PbReader values, uint32_t id, V &visit) {
    while (values.next()) {
        if (!values.is(1, kLen)) continue;
        PbReader d = values.sub();
        while (d.next()) {
            if (d.is(1, kLen)) { if (!walkAttrValue(d.sub(), id, visit)) return false; }
            else visit(id, d);
        }
        if (!d.ok()) return false;
    }
    return values.ok();
}
template <class V> static inline bool decodeAttrEvent(Bytes b, V &visit) {
    PbReader r(b);
    while (r.next()) {
        if (!r.is(1, kLen)) continue;
        PbReader a = r.sub();
        uint32_t id = 0;
        while (a.next()) {
            if (a.is(1, kVarint)) id = (uint32_t)a.num;
            else if (a.is(2, kLen) && !walkAttrValue(a.sub(), id, visit)) return false;
        }
        if (!a.ok()) return false;
    }
    return r.ok();
}

// ---- 坐标：带符号置换，直接翻转 float 符号位，无舍入 ----
struct AxisMap {
    uint8_t src[3];
    bool neg[3];
    bool valid() const {
        return src[0] < 3 && src[1] < 3 && src[2] < 3 && src[0] != src[1] && src[1] != src[2] && src[0] != src[2];
    }
    int det() const {
        const int p = (src[1] - src[0]) * (src[2] - src[0]) * (src[2] - src[1]) > 0 ? 1 : -1;   // 置换奇偶
        return (neg[0] ^ neg[1] ^ neg[2]) ? -p : p;
    }
    void apply(const uint32_t in[3], uint32_t out[3]) const {
        uint32_t t[3];
        for (int i = 0; i < 3; i++) t[i] = in[src[i]] ^ (neg[i] ? 0x80000000u : 0);
        for (int i = 0; i < 3; i++) out[i] = t[i];
    }
};
// 原厂 kailua_*_somc_* 配置：芯片轴 -> 机身轴。SEE 驱动按同一份 .orient 已转换过事件，
// 因此事件默认用 kIdentity；芯片映射只用于直读芯片或发现重力方向不对时排查，切勿重复旋转。
constexpr AxisMap kIdentity = {{0, 1, 2}, {false, false, false}};
constexpr AxisMap kLsm6dsoChipToBody = {{1, 0, 2}, {true, false, false}};
constexpr AxisMap kAk0991xChipToBody = {{0, 1, 2}, {true, true, false}};

// ---- 接近迟滞：原厂阈值 near 7000 / far 6900，外加去抖 ----
class ProximityFilter {
public:
    enum class Out : uint8_t { Unknown, Far, Near };
    explicit ProximityFilter(uint32_t nearAt = 7000, uint32_t farAt = 6900, uint32_t holdMs = 30)
        : near_(nearAt), far_(farAt < nearAt ? farAt : nearAt), hold_(holdMs) {}
    // 返回稳定状态；首个明确样本立即生效，之后翻转需持续 holdMs。
    Out update(uint32_t raw, uint64_t nowMs) {
        const Out c = raw >= near_ ? Out::Near : raw <= far_ ? Out::Far : cur_;
        if (c == cur_) { pending_ = false; return cur_; }
        if (cur_ == Out::Unknown) { cur_ = c; return cur_; }
        if (!pending_) { pending_ = true; since_ = nowMs; }
        if (nowMs - since_ >= hold_) { cur_ = c; pending_ = false; }
        return cur_;
    }
    void reset() { cur_ = Out::Unknown; pending_ = false; }
    Out state() const { return cur_; }
private:
    uint32_t near_, far_, hold_;
    uint64_t since_ = 0;
    Out cur_ = Out::Unknown;
    bool pending_ = false;
};

// ---- 客户端状态机 ----
class Client {
public:
    enum class Slot : uint8_t { Unknown, Finding, Absent, Found, Enabling, Streaming, Disabling, Failed };
    typedef void (*Sink)(void *ctx, const Sample &s);

    constexpr Client() {
        slot_[(size_t)Type::Proximity].spec.onChange = true;
        slot_[(size_t)Type::AmbientLight].spec.onChange = true;
    }
    void serviceUp() { if (!up_) { reset(); up_ = true; } }
    void serviceDown() { reset(); up_ = false; }     // ADSP 重启：SUID 与 client id 全部作废，期望值保留
    void want(Type t, bool on) { if ((size_t)t < kTypes) slot_[(size_t)t].want = on; }
    bool configure(Type t, const StreamSpec &s) {
        if ((size_t)t >= kTypes || (!s.onChange && (s.rateHz < 1 || s.rateHz > 500))) return false;
        Entry &e = slot_[(size_t)t];
        e.spec = s;
        if (e.st == Slot::Streaming) e.st = Slot::Found;   // 重新下发即覆盖旧配置
        else if (e.st == Slot::Enabling) e.redo = true;    // 在途的是旧配置，应答后再发一次
        return true;
    }
    // 重新尝试曾缺席/失败的传感器。
    void retry(Type t) {
        if ((size_t)t >= kTypes) return;
        Entry &e = slot_[(size_t)t];
        if (e.st == Slot::Absent || e.st == Slot::Failed) { e.st = e.suid.valid() ? Slot::Found : Slot::Unknown; e.tries = 0; }
    }
    Slot state(Type t) const { return (size_t)t < kTypes ? slot_[(size_t)t].st : Slot::Failed; }
    Suid suid(Type t) const { return (size_t)t < kTypes ? slot_[(size_t)t].suid : Suid(); }
    uint32_t dropped() const { return dropped_; }

    size_t poll(uint64_t now, uint8_t *out, size_t cap) {
        if (!up_) return 0;
        if (busy_) {
            if (now - sentAt_ < kTimeoutMs) return 0;
            busy_ = false;
            rollback(slot_[active_], false);
        }
        for (size_t i = 0; i < kTypes; i++) {
            Entry &e = slot_[i];
            size_t n = 0;
            Slot to = e.st;
            const uint16_t txn = (uint16_t)(txn_ == UINT16_MAX ? 1u : txn_ + 1u);
            if (e.want && e.st == Slot::Unknown) { n = encodeSuidLookup(out, cap, txn, (Type)i); to = Slot::Finding; }
            else if (e.want && e.st == Slot::Found) { n = encodeEnable(out, cap, txn, e.suid, e.spec); to = Slot::Enabling; }
            else if (!e.want && e.st == Slot::Streaming) { n = encodeDisable(out, cap, txn, e.suid); to = Slot::Disabling; }
            else continue;
            if (!n) { e.st = Slot::Failed; continue; }
            e.st = to;
            txn_ = txn;
            active_ = i;
            sentAt_ = now;
            busy_ = true;
            return n;
        }
        return 0;
    }

    void onMessage(const uint8_t *p, size_t n, Sink sink, void *ctx) {
        qmi::Header h; Bytes b;
        if (qmi::parse(p, n, h, b) != qmi::Err::Ok) { dropped_++; return; }
        if (h.type == qmi::kResponse) { onResponse(h, b); return; }
        uint64_t id; Bytes pb;
        if (openReport(p, n, id, pb) != qmi::Err::Ok || (haveId_ && id != id_)) { dropped_++; return; }
        EventIter it(pb);
        if (!it.ok()) { dropped_++; return; }
        const Suid s = it.suid();
        Event e;
        while (it.next(e)) {
            if (s.lo == kLookup && s.hi == kLookup) { onSuid(e); continue; }
            size_t i = 0;
            while (i < kTypes && !(slot_[i].suid.valid() && slot_[i].suid == s)) i++;
            if (i == kTypes) { dropped_++; continue; }
            if (e.msgId == kErrorEvent) {
                slot_[i].st = Slot::Failed;
                if (busy_ && active_ == i) busy_ = false;
                continue;
            }
            Sample out;
            out.type = (Type)i;
            out.ticks = e.ticks;
            out.near = false;
            out.rawAdc = 0;
            bool good;
            if (e.msgId == kStdEvent) good = decodeStdEvent(e.payload, out);
            else if (e.msgId == kProximityEvent && i == (size_t)Type::Proximity) good = decodeProximity(e.payload, out);
            else continue;                          // 物理配置、flush 等
            if (!good) { dropped_++; continue; }
            // 关闭过程中的残余数据不再上报。
            if (sink && slot_[i].want && (slot_[i].st == Slot::Streaming || slot_[i].st == Slot::Enabling)) sink(ctx, out);
        }
    }
private:
    static constexpr uint32_t kTimeoutMs = 2000;
    static constexpr uint8_t kAttempts = 3;
    struct Entry {
        Suid suid;
        StreamSpec spec;
        Slot st = Slot::Unknown;
        uint8_t tries = 0;
        bool want = false;
        bool redo = false;
    };
    void reset() {
        for (Entry &e : slot_) { e.suid = Suid(); e.st = Slot::Unknown; e.tries = 0; e.redo = false; }
        busy_ = haveId_ = false;
        id_ = 0;
    }
    // 请求失败/超时：退回上一步，次数用尽则标失败。关闭失败也要重试，不能留着传感器空转。
    void rollback(Entry &e, bool refused) {
        const bool more = ++e.tries < kAttempts;
        e.redo = false;
        // 启用应答丢失而用户已不要数据：ADSP 可能已经开着，按“在流”处理以便补发关闭。
        if (e.st == Slot::Enabling && !refused && !e.want) { e.st = Slot::Streaming; e.tries = 0; return; }
        if (e.st == Slot::Finding) e.st = more ? Slot::Unknown : Slot::Failed;
        else if (e.st == Slot::Enabling) e.st = more ? Slot::Found : Slot::Failed;
        else if (e.st == Slot::Disabling) e.st = more ? Slot::Streaming : Slot::Failed;
    }
    void onResponse(const qmi::Header &h, Bytes b) {
        qmi::Result r;
        if (!busy_ || h.msg != kQmiReq || h.txn != txn_ || qmi::parseResult(b, r) != qmi::Err::Ok) { dropped_++; return; }
        Entry &e = slot_[active_];
        if (!r.ok()) { busy_ = false; rollback(e, true); return; }
        qmi::TlvReader rd(b); uint8_t t; Bytes v;
        while (rd.next(t, v)) if (t == 0x10 && v.n == 8) { id_ = rd64(v.p); haveId_ = true; }
        if (e.st == Slot::Finding) return;          // 还要等 SUID 事件
        if (e.st == Slot::Enabling) { e.st = e.redo && e.want ? Slot::Found : Slot::Streaming; e.redo = false; }
        else if (e.st == Slot::Disabling) e.st = Slot::Found;
        e.tries = 0;
        busy_ = false;
    }
    void onSuid(const Event &e) {
        if (e.msgId != kSuidEvent) return;
        Bytes name; Suid s;
        const int n = decodeSuidEvent(e.payload, name, s);
        if (n < 0) { dropped_++; return; }
        for (size_t i = 0; i < kTypes; i++) {
            const char *d = dataType((Type)i);
            size_t k = 0;
            while (k < name.n && d[k] && (uint8_t)d[k] == name.p[k]) k++;
            if (k != name.n || d[k] || slot_[i].st != Slot::Finding) continue;
            slot_[i].tries = 0;
            slot_[i].suid = n && s.valid() ? s : Suid();
            slot_[i].st = slot_[i].suid.valid() ? Slot::Found : Slot::Absent;
            if (busy_ && active_ == i) busy_ = false;
            return;
        }
    }
    Entry slot_[kTypes]{};
    uint64_t sentAt_ = 0, id_ = 0;
    size_t active_ = 0;
    uint32_t dropped_ = 0;
    uint16_t txn_ = 0;
    bool up_ = false, busy_ = false, haveId_ = false;
};
}} // pdx::sns
