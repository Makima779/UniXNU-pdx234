// PdxBtHciCore.h - WCN7850（kiwi / hmtbtfw20）蓝牙：H4 组帧、IBS 休眠、版本/板号、固件分片下发、波特率切换。
// 纯协议层：不碰 UART、GPIO、电源。上电只能走既有 sony_wcn_power_get(SONY_WCN_BLUETOOTH)。
#pragma once
#include "../common/PdxWire.h"

namespace pdx {
namespace bt {

enum H4 : uint8_t { kCmd = 1, kAcl = 2, kSco = 3, kEvt = 4, kIso = 5 };
enum Ibs : uint8_t { kWakeAck = 0xFC, kWake = 0xFD, kSleep = 0xFE };
constexpr uint16_t kOpEdl = 0xFC00, kOpNvm = 0xFC0B, kOpBaud = 0xFC48, kOpReset = 0x0C03;
constexpr uint8_t kEvCmdComplete = 0x0E, kEvVendor = 0xFF;
constexpr uint8_t kEdlVersion = 0x19, kEdlTlv = 0x1E, kEdlBuild = 0x20, kEdlBoard = 0x23;
constexpr size_t kMaxSegment = 243;
constexpr size_t kMaxCommand = 4 + 2 + kMaxSegment;
constexpr uint32_t kSocWcn7850V2 = 0x40170200;

// ---- H4 组帧 ----
// 逐字节喂入，每次最多产出一帧；cap 是单帧上限（含类型字节）。
enum class Rx : uint8_t { More, Frame, Ibs, Bad };
template <size_t Cap> class H4Parser {
    static_assert(Cap >= 1 + 2 + 255, "must hold any HCI event");
public:
    // 返回已消费字节数；result 说明结果。Bad 后需调用 resync。
    size_t feed(const uint8_t *p, size_t n, Rx &result) {
        size_t i = 0;
        result = Rx::More;
        if (bad_) { result = Rx::Bad; return 0; }
        if (done_) { n_ = need_ = 0; done_ = false; }
        while (i < n) {
            if (n_ == 0) {
                const uint8_t c = p[i++];
                if (c == kWakeAck || c == kWake || c == kSleep) { ibs_ = c; result = Rx::Ibs; return i; }
                const size_t h = headerLen(c);
                if (!h) { bad_ = true; result = Rx::Bad; return i; }
                buf_[n_++] = c;
                need_ = 1 + h;
                header_ = true;
                continue;
            }
            size_t k = need_ - n_;
            if (k > n - i) k = n - i;
            for (size_t j = 0; j < k; j++) buf_[n_ + j] = p[i + j];
            n_ += k;
            i += k;
            if (n_ < need_) break;
            if (header_) {
                header_ = false;
                need_ += bodyLen();
                if (need_ > Cap) { bad_ = true; result = Rx::Bad; return i; }
            }
            if (n_ == need_) { done_ = true; result = Rx::Frame; return i; }
        }
        return i;
    }
    Bytes frame() const { return done_ ? Bytes{buf_, n_} : Bytes(); }
    uint8_t ibs() const { return ibs_; }
    bool idle() const { return n_ == 0 || done_; }   // 只有帧间空闲才允许关 UART 时钟
    // H4 没有同步字，失步后只能丢弃并重新初始化控制器；这里仅清状态。
    void resync() { n_ = need_ = 0; bad_ = done_ = header_ = false; }
private:
    static size_t headerLen(uint8_t t) { return t == kEvt ? 2 : t == kSco || t == kCmd ? 3 : t == kAcl || t == kIso ? 4 : 0; }
    size_t bodyLen() const {
        switch (buf_[0]) {
            case kEvt: return buf_[2];
            case kCmd: case kSco: return buf_[3];
            case kIso: return rd16(buf_ + 3) & 0x3FFF;
            default: return rd16(buf_ + 3);
        }
    }
    uint8_t buf_[Cap];
    size_t n_ = 0, need_ = 0;
    uint8_t ibs_ = 0;
    bool header_ = false, done_ = false, bad_ = false;
};

// ---- 命令 ----
static inline size_t encodeCommand(uint8_t *out, size_t cap, uint16_t op, const uint8_t *param, size_t n) {
    if (n > 255) return 0;
    Writer w(out, cap);
    w.u8(kCmd);
    w.u16(op);
    w.u8((uint8_t)n);
    w.bytes(param, n);
    return w.size();
}
static inline size_t encodeEdlQuery(uint8_t *out, size_t cap, uint8_t sub) {
    if (sub != kEdlVersion && sub != kEdlBuild && sub != kEdlBoard) return 0;   // 只读查询
    return encodeCommand(out, cap, kOpEdl, &sub, 1);
}
static inline size_t encodeReset(uint8_t *out, size_t cap) { return encodeCommand(out, cap, kOpReset, nullptr, 0); }
static inline size_t encodeSegment(uint8_t *out, size_t cap, const uint8_t *p, size_t n) {
    if (!n || n > kMaxSegment || !p) return 0;
    Writer w(out, cap);
    w.u8(kCmd);
    w.u16(kOpEdl);
    w.u8((uint8_t)(n + 2));
    w.u8(kEdlTlv);
    w.u8((uint8_t)n);
    w.bytes(p, n);
    return w.size();
}

// Command Complete 的返回参数；操作码不符返回空。
static inline Bytes commandComplete(Bytes f, uint16_t op) {
    if (f.n < 7 || f.p[0] != kEvt || f.p[1] != kEvCmdComplete || (size_t)f.p[2] + 3 != f.n || rd16(f.p + 4) != op) return Bytes();
    return Bytes{f.p + 6, f.n - 6};
}
static inline Bytes edlResult(Bytes f, uint8_t sub) {
    const Bytes r = commandComplete(f, kOpEdl);
    if (r.n < 2 || r.p[0] != 0 || r.p[1] != sub) return Bytes();
    return Bytes{r.p + 2, r.n - 2};
}

struct Version {
    uint32_t product = 0, soc = 0;
    uint16_t patch = 0, rom = 0;
    uint32_t socVersion() const { return (soc << 16) | rom; }
};
static inline bool parseVersion(Bytes f, Version &v) {
    const Bytes r = edlResult(f, kEdlVersion);     // 前置 1 字节状态，再接 12 字节
    if (r.n < 13) return false;
    v.product = rd32(r.p + 1);
    v.patch = rd16(r.p + 5);
    v.rom = rd16(r.p + 7);
    v.soc = rd32(r.p + 9);
    return v.soc && v.rom;
}
static inline bool parseBoardId(Bytes f, uint16_t &id) {
    const Bytes r = edlResult(f, kEdlBoard);
    if (r.n < 3) return false;
    id = (uint16_t)((r.p[1] << 8) | r.p[2]);       // 大端
    return true;
}

// ---- 固件文件 ----
constexpr size_t kPatchHeader = 28;                 // 4 字节类型/长度 + 24 字节补丁头
enum DownloadMode : uint8_t { kAckAll = 0, kSkipVse = 1, kSkipCc = 2, kSkipBoth = 3 };
struct PatchInfo {
    uint32_t totalSize = 0, dataLen = 0;
    uint16_t product = 0, rom = 0, patch = 0;
    uint8_t mode = 0;
};
static inline bool parsePatch(Bytes f, PatchInfo &o) {
    if (!f.p || f.n < kPatchHeader || f.p[0] != 1) return false;
    const uint32_t len = rd24(f.p + 1);
    if (len < kPatchHeader - 4 || len > f.n - 4) return false;
    o.totalSize = rd32(f.p + 4);
    o.dataLen = rd32(f.p + 8);
    o.mode = f.p[14];
    o.product = rd16(f.p + 16);
    o.rom = rd16(f.p + 18);
    o.patch = rd16(f.p + 20);
    return o.mode <= kSkipBoth && o.dataLen <= o.totalSize && o.totalSize <= f.n;
}
// 型号不符的补丁绝不下发。
static inline bool patchMatches(const PatchInfo &p, const Version &v) {
    return v.socVersion() == kSocWcn7850V2 && p.rom == v.rom && p.product == v.product;
}

enum Baud : uint8_t { kBaud115200 = 0, kBaud3M = 14, kBaud4M = 15, kBaud3M2 = 17, kBaud3M5 = 18, kBaudInvalid = 0xFF };
static inline uint8_t baudCode(uint32_t bps) {
    switch (bps) {
        case 115200: return kBaud115200;
        case 3000000: return kBaud3M;
        case 3200000: return kBaud3M2;
        case 3500000: return kBaud3M5;
        case 4000000: return kBaud4M;
        default: return kBaudInvalid;
    }
}
static inline size_t encodeBaud(uint8_t *out, size_t cap, uint32_t bps) {
    const uint8_t c = baudCode(bps);
    return c == kBaudInvalid ? 0 : encodeCommand(out, cap, kOpBaud, &c, 1);
}

// 就地修改 NVM：tag17 开 IBS 并写入波特率码，tag27 开深睡。先完整校验，失败时缓冲保持原样。
struct NvmInfo {
    uint32_t tags = 0;
    bool uart = false, sleep = false;
};
static inline bool patchNvm(uint8_t *f, size_t n, uint32_t bps, NvmInfo &o) {
    const uint8_t code = baudCode(bps);
    o = NvmInfo();
    if (!f || n < 4 || f[0] != 2 || code == kBaudInvalid) return false;
    const size_t len = rd24(f + 1);
    if (len > n - 4) return false;
    size_t t17 = 0, t27 = 0;
    for (size_t off = 0; off < len;) {
        if (len - off < 12) return false;
        const uint8_t *h = f + 4 + off;
        const uint16_t id = rd16(h);
        const size_t k = rd16(h + 2);
        if (k > len - off - 12) return false;
        if (id == 17) { if (k < 3 || t17) return false; t17 = 4 + off + 12; }
        if (id == 27) { if (k < 1 || t27) return false; t27 = 4 + off + 12; }
        o.tags++;
        off += 12 + k;
    }
    if (!t17) return false;
    f[t17] |= 0x80;
    f[t17 + 1] = code;
    o.uart = true;
    if (t27) { f[t27] |= 1; o.sleep = true; }
    return true;
}

// ---- 分片下发：每段等 ACK；补丁声明跳过时只等最后一段 ----
class Downloader {
public:
    enum class State : uint8_t { Idle, Sending, WaitAck, Done, Failed };
    enum Error : uint8_t { kNone, kTimeout, kRejected, kNoBuffer };
    bool begin(Bytes file, uint8_t mode, uint32_t timeoutMs = 2000) {
        if (!file.p || !file.n || mode > kSkipBoth || s_ == State::Sending || s_ == State::WaitAck) return false;
        f_ = file;
        off_ = 0;
        // 只有同时跳过 VSE 与 CC 才真正收不到中间应答；其余情况中间段仍有一种应答要等。
        quiet_ = mode == kSkipBoth;
        timeout_ = timeoutMs;
        error_ = kNone;
        s_ = State::Sending;
        return true;
    }
    size_t poll(uint64_t now, uint8_t *out, size_t cap) {
        if (s_ == State::WaitAck) {
            // 不重发：重复写同一段会破坏控制器的补丁流，只能断电重来。
            if (now - sentAt_ >= timeout_) { s_ = State::Failed; error_ = kTimeout; }
            return 0;
        }
        if (s_ != State::Sending) return 0;
        const size_t left = f_.n - off_, seg = left < kMaxSegment ? left : kMaxSegment;
        const size_t n = encodeSegment(out, cap, f_.p + off_, seg);
        if (!n) { s_ = State::Failed; error_ = kNoBuffer; return 0; }
        off_ += seg;
        segments_ = (uint32_t)((off_ + kMaxSegment - 1) / kMaxSegment);
        if (off_ == f_.n || !quiet_) { s_ = State::WaitAck; sentAt_ = now; }
        return n;
    }
    // 返回 true 表示该事件属于下发流程。
    bool onFrame(Bytes f) {
        if (s_ != State::WaitAck) return false;
        bool good;
        const Bytes cc = commandComplete(f, kOpEdl);
        if (cc.p) {
            good = cc.p[0] == 0 && (cc.n < 2 || cc.p[1] == kEdlTlv || cc.p[1] == 4);
        } else if (f.n >= 5 && f.p[0] == kEvt && f.p[1] == kEvVendor && (size_t)f.p[2] + 3 == f.n && f.p[3] == 0 && f.p[4] == 4) {
            good = f.n < 6 || f.p[5] == 0;          // {cresp=0, rtype=TLV 下发, result}
        } else {
            return false;                           // 其他异步事件交回上层
        }
        if (!good) { s_ = State::Failed; error_ = kRejected; }
        else s_ = off_ == f_.n ? State::Done : State::Sending;
        return true;
    }
    State state() const { return s_; }
    Error error() const { return error_; }
    uint32_t segments() const { return segments_; }
private:
    Bytes f_;
    size_t off_ = 0;
    uint64_t sentAt_ = 0;
    uint32_t timeout_ = 0, segments_ = 0;
    State s_ = State::Idle;
    Error error_ = kNone;
    bool quiet_ = false;
};

// ---- IBS 休眠 ----
class IbsLink {
public:
    enum class Tx : uint8_t { Asleep, Waking, Awake };
    enum Action : uint32_t {
        kSendWake = 1, kSendAck = 2, kSendSleep = 4,
        kClockOn = 8,      // 申请 UART 时钟引用（与音频功放/马达共用 QUPv3_2 包装器，只计数不关断）
        kClockOff = 16,    // 释放本驱动自己的引用
        kTxReady = 32, kDead = 64,
    };
    // 有数据要发。返回动作位；kTxReady 出现前不得发 H4 帧。
    uint32_t wantTx(uint64_t now) {
        lastTx_ = now;
        if (dead_) return kDead;
        if (tx_ == Tx::Awake) return kTxReady;
        if (tx_ == Tx::Waking) return 0;
        tx_ = Tx::Waking;
        wakeAt_ = now;
        tries_ = 1;
        return kSendWake | clock();
    }
    uint32_t onByte(uint8_t c, uint64_t now) {
        if (dead_) return kDead;
        switch (c) {
            case kWake: rx_ = true; return kSendAck | clock();
            case kSleep: rx_ = false; return clock();
            case kWakeAck:
                if (tx_ != Tx::Waking) return 0;    // 迟到的 ACK
                tx_ = Tx::Awake;
                lastTx_ = now;
                return kTxReady;
        }
        return 0;
    }
    // txBusy：FIFO 或队列仍有数据；此时绝不发 SLEEP。
    uint32_t tick(uint64_t now, bool txBusy) {
        if (dead_) return kDead;
        if (tx_ == Tx::Waking && now - wakeAt_ >= kRetryMs) {
            if (tries_ >= kMaxWake) { dead_ = true; return kDead; }
            tries_++;
            wakeAt_ = now;
            return kSendWake;
        }
        if (tx_ == Tx::Awake) {
            if (txBusy) lastTx_ = now;
            else if (now - lastTx_ >= kIdleMs) { tx_ = Tx::Asleep; return kSendSleep | clock(); }
        }
        return 0;
    }
    Tx tx() const { return tx_; }
    bool rxAwake() const { return rx_; }
    bool dead() const { return dead_; }
    void reset() { *this = IbsLink(); }
private:
    static constexpr uint32_t kRetryMs = 100, kIdleMs = 2000;
    static constexpr uint8_t kMaxWake = 10;
    uint32_t clock() {
        const bool on = rx_ || tx_ != Tx::Asleep;
        if (on == clock_) return 0;
        clock_ = on;
        return on ? kClockOn : kClockOff;           // 与 kSendSleep 同时出现时，须先发完再释放
    }
    uint64_t lastTx_ = 0, wakeAt_ = 0;
    Tx tx_ = Tx::Asleep;
    uint8_t tries_ = 0;
    bool rx_ = false, clock_ = false, dead_ = false;
};

}  // namespace bt
}  // namespace pdx
