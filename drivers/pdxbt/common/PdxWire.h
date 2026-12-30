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
}
