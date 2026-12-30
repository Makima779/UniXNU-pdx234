// PdxWire.h - 有界小端读写、整数版 IEEE754 定标、QMI 消息/TLV 编解码。
// 零分配、零平台依赖、不使用浮点指令（内核 -mgeneral-regs-only 可编）。
#pragma once
#include <stddef.h>
#include <stdint.h>

namespace pdx {

struct Bytes {
    const uint8_t *p = nullptr;
    size_t n = 0;
};

static inline uint16_t rd16(const uint8_t *p) { return (uint16_t)(p[0] | (p[1] << 8)); }
static inline uint32_t rd32(const uint8_t *p) { return (uint32_t)rd16(p) | ((uint32_t)rd16(p + 2) << 16); }
static inline uint64_t rd64(const uint8_t *p) { return (uint64_t)rd32(p) | ((uint64_t)rd32(p + 4) << 32); }
static inline uint32_t rd24(const uint8_t *p) { return (uint32_t)rd16(p) | ((uint32_t)p[2] << 16); }

// 顺序写；一旦溢出 ok 置假且不再写，调用方只需最后检查一次。
class Writer {
public:
    Writer(uint8_t *out, size_t cap) : p_(out), cap_(out ? cap : 0) {}
    void u8(uint8_t v) {
        if (!ok_ || n_ >= cap_) { ok_ = false; return; }
        p_[n_++] = v;
    }
    void u16(uint16_t v) { u8((uint8_t)v); u8((uint8_t)(v >> 8)); }
    void u32(uint32_t v) { u16((uint16_t)v); u16((uint16_t)(v >> 16)); }
    void u64(uint64_t v) { u32((uint32_t)v); u32((uint32_t)(v >> 32)); }
    void bytes(const uint8_t *src, size_t len) {
        if (!ok_ || len > cap_ - n_ || (len && !src)) { ok_ = false; return; }
        for (size_t i = 0; i < len; i++) p_[n_ + i] = src[i];
        n_ += len;
    }
    // 在 pos 处回填 u16（用于 QMI 长度）。
    void patch16(size_t pos, uint16_t v) {
        if (!ok_ || pos > n_ || n_ - pos < 2) { ok_ = false; return; }
        p_[pos] = (uint8_t)v;
        p_[pos + 1] = (uint8_t)(v >> 8);
    }
    void fail() { ok_ = false; }
    bool ok() const { return ok_; }
    size_t size() const { return ok_ ? n_ : 0; }
    size_t pos() const { return n_; }
    uint8_t *data() { return p_; }
    size_t cap() const { return cap_; }
protected:
    uint8_t *p_;
    size_t cap_;
    size_t n_ = 0;
    bool ok_ = true;
};

// ---- IEEE754 位模式 -> round(value * scale)，四舍五入（远离零）。NaN/Inf/溢出返回 false ----
static inline bool scaleMantissa(bool neg, uint64_t mant, int exp2, uint32_t scale, int64_t &out) {
    unsigned __int128 v = (unsigned __int128)mant * scale;  // < 2^85
    if (v && exp2 > 0) {
        if (exp2 > 40) return false;
        v <<= exp2;
    } else if (exp2 < 0) {
        const int s = -exp2;
        v = s > 100 ? 0 : (v + ((unsigned __int128)1 << (s - 1))) >> s;
    }
    if (v > (unsigned __int128)INT64_MAX) return false;
    out = neg ? -(int64_t)(uint64_t)v : (int64_t)(uint64_t)v;
    return true;
}
static inline bool f64Scaled(uint64_t bits, uint32_t scale, int64_t &out) {
    const int e = (int)((bits >> 52) & 0x7FF);
    uint64_t m = bits & 0xFFFFFFFFFFFFFull;
    if (e == 0x7FF) return false;
    if (e) m |= 1ull << 52;
    return scaleMantissa(bits >> 63, m, (e ? e : 1) - 1075, scale, out);
}
static inline bool f32Scaled(uint32_t bits, uint32_t scale, int64_t &out) {
    const int e = (int)((bits >> 23) & 0xFF);
    uint32_t m = bits & 0x7FFFFF;
    if (e == 0xFF) return false;
    if (e) m |= 1u << 23;
    return scaleMantissa(bits >> 31, m, (e ? e : 1) - 150, scale, out);
}

// ---- QMI ----
namespace qmi {
constexpr size_t kHeader = 7;
enum Type : uint8_t { kRequest = 0, kResponse = 2, kIndication = 4 };

enum class Err : uint8_t {
    Ok = 0,
    Truncated,      // 缓冲短于声明长度
    Malformed,      // TLV 长度/重复/数组计数非法
    Missing,        // 缺必选 TLV
    WrongMessage,   // 消息类型或 ID 不符
    TooMany,        // 数组超过 IDL 上限
};

struct Header {
    uint8_t type = 0;
    uint16_t txn = 0;
    uint16_t msg = 0;
    uint16_t len = 0;
};

// 要求载荷长度与缓冲严格相等：QRTR 按报文交付，尾随字节视为损坏。
static inline Err parse(const uint8_t *p, size_t n, Header &h, Bytes &body) {
    if (!p || n < kHeader) return Err::Truncated;
    h.type = p[0];
    h.txn = rd16(p + 1);
    h.msg = rd16(p + 3);
    h.len = rd16(p + 5);
    if (h.type != kRequest && h.type != kResponse && h.type != kIndication) return Err::Malformed;
    if (h.len > n - kHeader) return Err::Truncated;
    if (h.len != n - kHeader) return Err::Malformed;
    body.p = p + kHeader;
    body.n = h.len;
    return Err::Ok;
}

class TlvReader {
public:
    explicit TlvReader(Bytes b) : b_(b) {}
    // true: 取到一个 TLV；false: 结束或出错（看 err）。
    bool next(uint8_t &type, Bytes &v) {
        if (off_ == b_.n || err_ != Err::Ok) return false;
        if (b_.n - off_ < 3) { err_ = Err::Truncated; return false; }
        type = b_.p[off_];
        const size_t len = rd16(b_.p + off_ + 1);
        off_ += 3;
        if (len > b_.n - off_) { err_ = Err::Truncated; return false; }
        v.p = b_.p + off_;
        v.n = len;
        off_ += len;
        return true;
    }
    Err err() const { return err_; }
private:
    Bytes b_;
    size_t off_ = 0;
    Err err_ = Err::Ok;
};

// 256 位 TLV 去重位图。
class Seen {
public:
    bool first(uint8_t t) {
        const uint64_t b = 1ull << (t & 63);
        if (w_[t >> 6] & b) return false;
        w_[t >> 6] |= b;
        return true;
    }
    bool has(uint8_t t) const { return w_[t >> 6] >> (t & 63) & 1; }
private:
    uint64_t w_[4] = {0, 0, 0, 0};
};

class MsgWriter : public Writer {
public:
    MsgWriter(uint8_t *out, size_t cap, uint8_t type, uint16_t txn, uint16_t msg) : Writer(out, cap) {
        u8(type); u16(txn); u16(msg); u16(0);
    }
    void head(uint8_t t, size_t len) {
        if (len > 0xFFFF) { fail(); return; }
        u8(t); u16((uint16_t)len);
    }
    void tlv8(uint8_t t, uint8_t v) { head(t, 1); u8(v); }
    void tlv16(uint8_t t, uint16_t v) { head(t, 2); u16(v); }
    void tlv32(uint8_t t, uint32_t v) { head(t, 4); u32(v); }
    void tlv64(uint8_t t, uint64_t v) { head(t, 8); u64(v); }
    void tlv(uint8_t t, const uint8_t *p, size_t n) { head(t, n); bytes(p, n); }
    size_t finish() {
        if (!ok() || n_ - kHeader > 0xFFFF) return 0;
        patch16(5, (uint16_t)(n_ - kHeader));
        return size();
    }
};

struct Result {
    uint16_t result = 0xFFFF;   // 0 = 成功
    uint16_t error = 0xFFFF;
    bool ok() const { return result == 0 && error == 0; }
};
static inline Err parseResult(Bytes body, Result &r) {
    TlvReader rd(body);
    uint8_t t; Bytes v; bool got = false;
    while (rd.next(t, v)) {
        if (t != 0x02) continue;
        if (got || v.n != 4) return Err::Malformed;
        r.result = rd16(v.p);
        r.error = rd16(v.p + 2);
        got = true;
    }
    if (rd.err() != Err::Ok) return rd.err();
    return got ? Err::Ok : Err::Missing;
}
}  // namespace qmi
}  // namespace pdx
