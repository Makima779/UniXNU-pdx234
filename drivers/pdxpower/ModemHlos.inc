// ===== NM-R72 c11 (evidence): Sony AP QMI services 0xe3 TA / 0xe4 MiscTA / 0xe6 mlog announced (instance field 0x0001) and answered
// with the Sony IDL's mandatory TLV 0x01 u32 status (flag 524288: not offered; 8388608: read-class -> status 0 + empty 0x10), every
// request logged (MODEM sq), the modem's mlog text kept; a 64-entry ring of every modem QRTR message with ms since READY (MODEM ts;
// flag 2097152 off); tftp OACK like upstream tqftpserv (blksize/timeoutms/wsize always, RAM wsize, WRQ unlink; flag 1048576 = c10a);
// GLINK RX_INTENT_REQ / oversize counters (passive; flag 16777216 keeps them out of the ring); pd-mapper modem domain only (flag
// 4194304, default off). Counters in native_modem_r11 (enum K*). =====
// ===== NM-R72 c8: tftp /readonly/firmware/<path> read from modem_a's FAT by block (tqftpserv: rsize/seek/wsize), every tftp request
// logged in full (native_modem_hlos_tf, USB "MODEM tf"), /readwrite/ota_firewall/ruleset as an empty RAM file (flag 2048: absent),
// DHMS (memshare, QMI 0x34 v1 instance 1) and SSREQ (QMI 0x35 v1 instance 16) announced and served (flag 4096: neither). =====
// ===== NM-R72 c7 (tftp RAM files, lookup record/answer) on top of c6: the host services the modem waits for during its init (Linux: qrtr ns + rmtfs + pd-mapper + tqftpserv) =====
// Included inside AdspProbe.cpp's anonymous namespace, on the DSP/modem thread; nothing here waits.
// c5 showed the modem opening the GLINK channel "IPCRTR" right after READY, nobody answering, and its watchdog firing ~35 s later
// ("DOG detects stalled initialization"). Here:
//  - IPCRTR is answered passively (intents as the devicetree's qcom,modem_qrtr asks for, 0x2000 bytes x 8);
//  - QRTR with v1 headers, local node 1; a name service that says HELLO and, on the modem's HELLO, answers once and announces our
//    three servers (Linux net/qrtr/ns.c ctrl_cmd_hello: say_hello + announce_servers);
//  - rmtfs, QMI service 14 v1: the four EFS partitions read once from UFS into kernel memory (RAM shadow), never written back; the
//    shared buffer is 0xd4a80000 + 0x280000 (the devicetree's rmtfs size, client-id 1), in the free low DRAM right below mpss_dsm,
//    hyp-assigned to HLOS and MSS_MSA, both read-write;
//  - pd-mapper (servreg locator, service 0x40 v1 instance 1): the table of modem_a:image/*.jsn (read 2026-12-12), written in;
//  - tftp (service 4096): c6 answered every request with ERROR 1; c7 serves RAM files (tqftpserv semantics: RRQ/WRQ, blksize/tsize
//    options -> OACK, DATA/ACK, ERROR), the content of a finished write noted. Flag 1024 = c6 behaviour.
//  - c7 records every NEW_LOOKUP (svc.ins), a histogram of control commands, and the modem's servers as svc.ins; lookups are answered
//    with our matching NEW_SERVERs (ns.c ctrl_cmd_new_lookup).
// Counters in native_modem_hlos (enum H*), names in native_modem_hlos_text, the modem's own servers in native_modem_hlos_srv.
// Sends are queued here and leave after each GLINK poll (never from inside a receive callback).
enum {
    HRx, HTx, HTxDrop, HChan, HNode, HHello, HSrv, HLast, HCtl, HUnk,
    ROpen, RAlloc, RRead, RWrite, RKiB, RErr, RFmt, RAsg, HEfs,
    PReq, PHit, TReq, HUp,
    HLook, TRdOk, TWrOk, TErr, TInErr, TBytesR, TBytesW, TUnk, HCmd /* 12 slots: cmd 0..11 (0 = other) */ = 32,
    DReq = 44, DAlloc, DFree, DQuery, DErr, DKiB, DAsg, DUfs, SReq, SLast, TRo, TRoMiss, TRoBytes, TLog, TLogDrop,  // c8, up to 63
};
enum {KAnn, KE3, KE4, KE6, KOther, KLastSvc, KLastId, KLastMs, KReqDrop, KMlog, KMlogDrop, KRingN, KRingFirst, KRingLast,  // c11
      KOack, KTo, KUnlink, KDup, KEndOk, KEndErr, KPdSkip, KLastTxMs};
void rcount(int i, int32_t d = 1) {native_modem_r11[i] = native_modem_r11[i] + d;}
int32_t ipaMs();
#include "PdxFast5g136.h"
#define PDX_FAST5G136_STATE_DEFINED 1
static Fast5gState136 fast5g136;
constexpr uint64_t kRmtBase = 0xd4a80000, kRmtSize = 0x280000;
constexpr uint32_t kLocalNode = 1, kCtrlPort = 0xfffffffeu, kBcastNode = 0xffffffffu;
constexpr uint32_t kPortRmt = 0x4001, kPortPd = 0x4002, kPortTftp = 0x4003, kPortDhms = 0x4004, kPortSsreq = 0x4005,
                   kPortIpa = 0x4006, kPortIpaC = 0x4007,  // c9
                   kPortE3 = 0x4008, kPortE4 = 0x4009, kPortE6 = 0x400a;  // c11: Sony TA / MiscTA / mlog
enum {QData = 1, QHello = 2, QBye = 3, QNewServer = 4, QDelServer = 5, QDelClient = 6, QResumeTx = 7, QExit = 8, QPing = 9,
      QNewLookup = 10, QDelLookup = 11};
constexpr unsigned kTxSlots = 32,  /* c9: 16 -> 32; c16: kTxMax 576 -> 4160 for e4.2 TA units (0x7da=627, 0x7d3=2254) */ kTxMax = 4160, kIpcIntent = 0x2000, kIpcIntents = 8;

uint8_t gIpcStore[kIpcIntent * kIpcIntents];
QcomGlinkChannel *gIpc;
bool gIpcUp, gHelloSent, gAnnounced, gRmtMapped, gRmtAssigned;
uint64_t gReadyAt, gRmtBytes;
// c121: 0x4000..0x400b are loss counters, the bridge starts at 0x4100. c122a adds private client port 0x400d.
constexpr uint32_t kPort423 = 0x400c, kPort5a = 0x400d;
enum : unsigned { ExpFrozen = 4, ExpRows = 8 };
enum ExpResult : unsigned { ExpNone, ExpQueued, ExpOk, ExpFail, ExpFull };
enum Exp5aState : unsigned { C5aIdle = 0, C5aQueued = 1, C5aSent = 2, C5aFail = 3 };
struct ExpRow {
    unsigned ms, id, len, txn, tid, resp, ind;
};
struct Exp5aRow {
    unsigned ms, flags, txn, id, len, ok, res, err;
};
static struct Exp121 {
    unsigned mode = 3, ann, requests, bad, shortHeader, nextInd;  // c123: mode 3 (0x5a:0x0051 once) by default; "exp 0" before READY
    unsigned ok[2], fail[2], full[2];
    ExpRow rows[ExpRows];
    QcomGlinkUnknown a;
    struct {
        unsigned seen, badAnn, annMs, node, port, inst;
        unsigned state, txQueued, txOk, txFail, txAgain, txFull, txMs;
        unsigned rx, resp, ind, ind52, rxBad;
        unsigned r51, r51Ms, r51Txn, r51Len, r51Res, r51Err;
        Exp5aRow rows[ExpRows];
    } c;
} exp121;

static unsigned expGet(const unsigned &x) {return __atomic_load_n(&x, __ATOMIC_ACQUIRE);}
static void expPut(unsigned &x, unsigned v) {__atomic_store_n(&x, v, __ATOMIC_RELEASE);}
static void expInc(unsigned &x) {__atomic_fetch_add(&x, 1u, __ATOMIC_RELAXED);}
static unsigned expMode() {return expGet(exp121.mode) & 3u;}
static void expFreeze() {__atomic_fetch_or(&exp121.mode, ExpFrozen, __ATOMIC_ACQ_REL);}
static void expLink(QcomGlink &g) {
    exp121.a.ms = ipaMs;
    g.unknown_stats = &exp121.a;
    g.ack_unknown = expMode() == 1;
}
static void expSent(unsigned row, bool ind, ExpResult result) {
    unsigned i = ind ? 1 : 0;
    if (result == ExpOk) expInc(exp121.ok[i]);
    if (result == ExpFail) expInc(exp121.fail[i]);
    if (result == ExpFull) expInc(exp121.full[i]);
    if (row < ExpRows) {
        ExpRow &r = exp121.rows[row];
        expPut(ind ? r.ind : r.resp, result);
    }
}

struct TxSlot {uint32_t len; uint8_t data[kTxMax]; uint32_t lag, expRow;};  // c120: lag = held-reply slot + 1
#include "PdxLag120.h"
__attribute__((require_constant_initialization)) static Lag120 lag120;
TxSlot gTxq[kTxSlots];
unsigned gTxHead, gTxCount, cellWireTxn, cellWireMs;
Window gRmt;
struct Efs {const char *path, *part; uint8_t *data; uint64_t size;};
Efs gEfs[4] = {{"/boot/modem_fs1", "modemst1", nullptr, 0}, {"/boot/modem_fs2", "modemst2", nullptr, 0},
               {"/boot/modem_fsg", "fsg", nullptr, 0}, {"/boot/modem_fsc", "fsc", nullptr, 0}};

inline void p16(uint8_t *p, uint32_t v) {p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8);}
inline void p32(uint8_t *p, uint32_t v) {p16(p, v); p16(p + 2, v >> 16);}
inline uint32_t g16(const uint8_t *p) {return p[0] | (uint32_t)p[1] << 8;}
inline uint32_t g32(const uint8_t *p) {return g16(p) | g16(p + 2) << 16;}
void hcount(int i, int32_t d = 1) {native_modem_hlos[i] = native_modem_hlos[i] + d;}

// Appends "tag" + text + ' ' to a note buffer unless that entry is already there or it is full.
void hnoteTo(char *buf, size_t cap, const char *tag, const char *text, size_t n) {
    char entry[48];
    size_t e = 0;
    for (; tag[e] && e < sizeof entry - 2; ++e) entry[e] = tag[e];
    for (size_t i = 0; i < n && e < sizeof entry - 2; ++i) entry[e++] = (text[i] >= 32 && text[i] < 127 && text[i] != ' ') ? text[i] : '.';
    entry[e++] = ' ';
    size_t at = strlen(buf);
    for (size_t i = 0; i + e <= at; ++i) if (!memcmp(buf + i, entry, e) && (i == 0 || buf[i - 1] == ' ')) return;
    if (at + e >= cap) return;
    memcpy(buf + at, entry, e);
    buf[at + e] = 0;
}
void hnote(const char *tag, const char *text, size_t n) {hnoteTo(native_modem_hlos_text, sizeof native_modem_hlos_text, tag, text, n);}

// ---- QRTR ----
void qrtrSend(uint32_t type, uint32_t sp, uint32_t dn, uint32_t dp, const uint8_t *p, uint32_t len) {
    if (len > kTxMax-32) {hcount(HTxDrop); return;}
    const uint32_t padded = (len + 3) & ~3u;
    if (gTxCount == kTxSlots || 32 + padded > kTxMax) {hcount(HTxDrop); return;}
    TxSlot &s = gTxq[(gTxHead + gTxCount) % kTxSlots];
    bzero(s.data, 32 + padded);
    p32(s.data, 1); p32(s.data + 4, type); p32(s.data + 8, kLocalNode); p32(s.data + 12, sp);
    p32(s.data + 16, 0); p32(s.data + 20, len); p32(s.data + 24, dn); p32(s.data + 28, dp);
    if (len) memcpy(s.data + 32, p, len);
    s.len = 32 + padded;
    s.lag = 0;
    if (type == QData && lag120.hold(sp, dn, dp, s.data, s.len)) return;  // c120
    ++gTxCount;
}
static bool wire91(unsigned);
static int dispatch38_115(unsigned,TxSlot &);
static void progress91(unsigned);
// NM-IDLE-G P9. A stalled send used to be retried only when the modem rang, so a lost doorbell or a lost intent
// request was final. gStall: [0] timed retries, [1] doorbells repeated, [2] intent requests repeated, [3] stalls over 2 s that recovered.
extern "C" {volatile uint32_t native_modem_stall[4], native_modem_stall_inject;}   // inject: seconds, USB "HEAL stall"
static unsigned stallSince,stallRing,stallAsk,stallUntil;
static bool stallHeld(unsigned now) {
    if (!native_modem_stall_inject) return false;
    if (!stallUntil) stallUntil=(now+native_modem_stall_inject*1000u)|1u;
    if ((int)(stallUntil-now)>0) return true;
    stallUntil=0;native_modem_stall_inject=0;return false;
}
static void stallAgain(unsigned now,bool fit) {
    if (!stallSince) {stallSince=stallRing=stallAsk=now?now:~0u;return;}   // 0 means none
    if (now-stallRing>=100u && gGlinkM.kick) {stallRing=now;gGlinkM.kick(gGlinkM.kick_context);native_modem_stall[1]=native_modem_stall[1]+1;}
    if (!fit && gIpc->intent_asked && now-stallAsk>=2000u) {stallAsk=now;gIpc->intent_asked=0;native_modem_stall[2]=native_modem_stall[2]+1;}
}
static void stallOver(unsigned now) {
    if (stallSince && now-stallSince>=2000u) native_modem_stall[3]=native_modem_stall[3]+1;
    stallSince=0;
}
void hFlush() {
    while (gTxCount && gIpcUp) {
        TxSlot &s = gTxq[gTxHead];
        if (s.len>sizeof s.data) {hcount(HTxDrop);gTxHead=(gTxHead+1)%kTxSlots;--gTxCount;continue;}
        const unsigned sp91=g32(s.data+12);
        bool bridge91=g32(s.data+4)==QData&&sp91>=0x4100u&&sp91<0x8000u;
        // GLINK can leave frames queued on AGAIN. Re-check a revoked LOC session before retry.
        if (sp91-0x4010u<4 && g32(s.data+4)==QData &&
            (s.len<39 || !pdxGnssWireAllowed(sp91,g32(s.data+28),g16(s.data+35)))) {
            gTxHead=(gTxHead+1)%kTxSlots; --gTxCount; continue;
        }
        if(bridge91&&!wire91(sp91)){
            progress91(3);if(s.len<=sizeof s.data)bzero(s.data,s.len);s.len=0;
            gTxHead=(gTxHead+1)%kTxSlots;--gTxCount;continue;
        }
        const bool msg38=bridge91&&s.len>=39&&g16(s.data+35)==0x38;
        const int rc=bridge91&&stallHeld(ipaMs())?QcomGlinkAgain:msg38?dispatch38_115(sp91,s):qcom_glink_send(&gGlinkM,gIpc,s.data,s.len);
        if (rc == QcomGlinkAgain){
            if (sp91 == kPort5a && g32(s.data+4) == QData) expInc(exp121.c.txAgain);
            ++lossTxAgain;
            Ga5Trace::put(ga5.blockAt,lossClock());
            Ga5Trace::put(ga5.blockBytes,s.len);
            Ga5Trace::put(ga5.blockKind,lossNoCredit);
            bool fit=false;
            for(const auto &v:gIpc->remote)if(v.valid && !v.busy && v.size>=s.len)fit=true;
            if(!fit)++lossNoCredit;
            stallAgain(ipaMs(),fit);
            if(bridge91)progress91(fit?2:1);
            return;
        }
        stallOver(ipaMs());
        // c121/c122a: count only final GLINK outcomes. Again leaves the same slot queued.
        if (sp91 == kPort423 && g32(s.data+4) == QData)
            expSent(s.expRow, s.data[32] == 4, rc == QcomGlinkOk ? ExpOk : ExpFail);
        if (sp91 == kPort5a && g32(s.data+4) == QData) {
            if (rc == QcomGlinkOk) {
                expPut(exp121.c.txMs, (unsigned)ipaMs());
                expInc(exp121.c.txOk);
                expPut(exp121.c.state, C5aSent);
            } else {
                expInc(exp121.c.txFail);
                expPut(exp121.c.state, C5aFail);
            }
        }
        if (rc == QcomGlinkOk && g32(s.data+4) == QNewServer && s.len == 52 &&
            g32(s.data+36) == 0x423 && g32(s.data+48) == kPort423) expPut(exp121.ann, 1);
#if PDX_DEV_DIAG
        if(rc==QcomGlinkOk && g32(s.data+4)==QData){
            unsigned ix=g32(s.data+12)-0x4000u;
            if(ix<12)++lossAns[ix];
        }
#endif
        if (rc == QcomGlinkOk && s.len>=39 && g32(s.data+12)==0x400b) {
            cellWireTxn=g16(s.data+33);cellWireMs=ipaMs();
            depthNote(2,cellWireTxn);
        }
        if(rc==QcomGlinkOk)ga5.traffic(true,g32(s.data+4),sp91,lossClock());
        else {Ga5Trace::put(ga5.errCount,Ga5Trace::get(ga5.errCount)+1);Ga5Trace::put(ga5.errAt,lossClock());}
        hcount(rc == QcomGlinkOk ? HTx : HTxDrop);
        if (rc == QcomGlinkOk) native_modem_r11[KLastTxMs] = ipaMs();  // c11
        if (s.lag) {lag120.done(s.lag, rc, rc == QcomGlinkOk, ipaMs()); s.lag = 0;}
        if(bridge91){progress91(rc==QcomGlinkOk?0:3);if(s.len<=sizeof s.data)bzero(s.data,s.len);s.len=0;}
        gTxHead = (gTxHead + 1) % kTxSlots;
        --gTxCount;
    }
    if(!gTxCount)stallSince=0;   // dropped with a revoked session or a stopped bridge
}
void ctrl(uint32_t cmd, uint32_t dn, uint32_t a, uint32_t b, uint32_t c, uint32_t d) {
    uint8_t p[20];
    p32(p, cmd); p32(p + 4, a); p32(p + 8, b); p32(p + 12, c); p32(p + 16, d);
    qrtrSend(cmd, kCtrlPort, dn, kCtrlPort, p, sizeof p);
}
struct Srv {uint32_t svc, inst, port;};
const Srv kSrvs[] = {{14, 1, kPortRmt}, {0x40, 0x101, kPortPd}, {4096, 1, kPortTftp},  // instance field = version | instance << 8
                     {0x34, 0x101, kPortDhms}, {0x35, 0x1001, kPortSsreq},
                     {0x423, 1, kPort423},  // c121: version 1, instance 0
                     {0x31, 0x101, kPortIpa},
                     {0xe3, 1, kPortE3}, {0xe4, 1, kPortE4}, {0xe6, 1, kPortE6}};  // c11: Sony, qmi_csi_register idl v1 inst 0  // c9: IPA QMI v1 instance 1 (flag 131072: not offered)          // c8: DHMS v1 inst 1, SSREQ v1 inst 16
bool srvOn(const Srv &s) {
    if (s.port == kPort423) return expMode() == 2;
    if (s.port >= kPortE3) return !(gMFlags & 524288);  // c11
    return s.port == kPortIpa ? !(gMFlags & 131072) : !(s.port >= kPortDhms && (gMFlags & 4096));}
void announce(uint32_t dn) {
    for (const Srv &s : kSrvs) if (srvOn(s)) {
        ctrl(QNewServer, dn, s.svc, s.inst, kLocalNode, s.port);
        if (s.port == kPort423) continue;
        if (s.port == kPortIpa) native_modem_ipa[0] = native_modem_ipa[0] | 16;
        if (s.port >= kPortE3) native_modem_r11[KAnn] = native_modem_r11[KAnn] | (int32_t)(1u << (s.port - kPortE3));  // c11
    }
}
void lookup(uint32_t dn, uint32_t svc) {  // ns.c ctrl_cmd_new_lookup: the servers of that service go back as NEW_SERVER
    for (const Srv &s : kSrvs) if (s.svc == svc && srvOn(s)) ctrl(QNewServer, dn, s.svc, s.inst, kLocalNode, s.port);
}

// ---- QMI ----
struct Tlv {const uint8_t *v; uint32_t n;};
bool tlv(const uint8_t *m, uint32_t len, uint8_t type, Tlv &t) {
    for (uint32_t at = 7; at + 3 <= len;) {
        const uint32_t n = g16(m + at + 1);
        if (at + 3 + n > len) return false;
        if (m[at] == type) {t = {m + at + 3, n}; return true;}
        at += 3 + n;
    }
    return false;
}
struct Msg {uint8_t b[544]; uint32_t n;};
struct BigMsg {uint8_t b[kTxMax - 32]; uint32_t n;};
static BigMsg gSonyMsg;
void qmiBeginBig(BigMsg &m, uint32_t txn, uint32_t id) {m.b[0] = 2; p16(m.b + 1, txn); p16(m.b + 3, id); m.n = 7;}
void qmiTlvBig(BigMsg &m, uint8_t type, const void *v, uint32_t n) {
    if (m.n > sizeof m.b - 3 || n > sizeof m.b - 3 - m.n) return;
    m.b[m.n] = type; p16(m.b + m.n + 1, n); if ((size_t)( n) > __builtin_dynamic_object_size(m.b + m.n + 3, 1)) {return;} memcpy(m.b + m.n + 3, v, n); m.n += 3 + n;
}
void qmiTlvArr16Big(BigMsg &m, uint8_t type, const void *v, uint32_t n) {
    if (m.n > sizeof m.b - 5 || n > sizeof m.b - 5 - m.n) return;
    m.b[m.n] = type; p16(m.b + m.n + 1, 2 + n); p16(m.b + m.n + 3, n);
    if (n>__builtin_dynamic_object_size(m.b + m.n + 5, 1)) return;
    if (n) memcpy(m.b + m.n + 5, v, n);
    m.n += 5 + n;
}
void qmiSendBig(BigMsg &m, uint32_t sp, uint32_t dn, uint32_t dp) {p16(m.b + 5, m.n - 7); qrtrSend(QData, sp, dn, dp, m.b, m.n);}
void qmiBegin(Msg &m, uint32_t txn, uint32_t id) {m.b[0] = 2; p16(m.b + 1, txn); p16(m.b + 3, id); m.n = 7;}
void qmiTlv(Msg &m, uint8_t type, const void *v, uint32_t n) {
    if (m.n > sizeof m.b - 3 || n > sizeof m.b - 3 - m.n) return;
    m.b[m.n] = type; p16(m.b + m.n + 1, n); if ((size_t)( n) > __builtin_dynamic_object_size(m.b + m.n + 3, 1)) {return;} memcpy(m.b + m.n + 3, v, n); m.n += 3 + n;
}
void qmiResult(Msg &m, uint32_t result, uint32_t error) {uint8_t r[4]; p16(r, result); p16(r + 2, error); qmiTlv(m, 2, r, 4);}
void qmiSend(Msg &m, uint32_t sp, uint32_t dn, uint32_t dp) {p16(m.b + 5, m.n - 7); qrtrSend(QData, sp, dn, dp, m.b, m.n);}
constexpr uint32_t kQmiErrInternal = 0x0003, kQmiErrNotSupported = 0x005e;

// c121: validate the complete request, retaining only metadata. Never copy TLV 04.
static bool parse423(const uint8_t *p, unsigned len, unsigned &tid, uint8_t &secure) {
    if (len < 7 || p[0] || g16(p+5) != len-7) return false;
    unsigned id = g16(p+3);
    if (id != 0x20 && id != 0x21) return false;
    unsigned seen = 0;
    for (unsigned off = 7; off < len;) {
        if (len-off < 3) return false;
        unsigned type = p[off], n = g16(p+off+1);
        off += 3;
        if (n > len-off || type < 1 || type > 4 || (seen & (1u << type))) return false;
        seen |= 1u << type;
        if (type == 1 && n != 4) return false;
        if (type == 2) {if (n != 2) return false; tid = g16(p+off);}
        if (type == 3) {if (n != 1) return false; secure = p[off];}
        if (type == 4 && (n < 2 || n > 1026 || g16(p+off) != n-2)) return false;
        off += n;
    }
    return seen == 0x1e;
}
static bool queue423(Msg &m, unsigned row, uint32_t sn, uint32_t sp) {
    unsigned count = gTxCount;
    qmiSend(m, kPort423, sn, sp);
    bool queued = gTxCount != count;
    if (queued) gTxq[(gTxHead + count) % kTxSlots].expRow = row;
    expSent(row, m.b[0] == 4, queued ? ExpQueued : ExpFull);
    return queued;
}
static void service423(uint32_t sn, uint32_t sp, const uint8_t *p, uint32_t len) {
    unsigned row = expGet(exp121.requests);
    unsigned txn = len >= 3 ? g16(p+1) : 0, id = len >= 5 ? g16(p+3) : 0, tid = 0;
    uint8_t secure = 0;
    bool valid = parse423(p, len, tid, secure);
    if (row < ExpRows) {
        ExpRow &r = exp121.rows[row];
        r.ms = (unsigned)ipaMs(); r.id = id; r.len = len; r.txn = txn; r.tid = tid;
    }
    expPut(exp121.requests, row + 1);
    if (!valid) expInc(exp121.bad);
    // No safe correlation for a truncated transaction/message ID. Never answer a response.
    if (len < 5) {expInc(exp121.shortHeader); return;}
    if (p[0] != 0) return;
    Msg m;
    qmiBegin(m, txn, id);
    if (!valid || kTxSlots - gTxCount < 2) {
        // Do not accept work if the matching IND cannot be queued.
        if (valid) expSent(row, true, ExpFull);
        qmiResult(m, 1, valid ? kQmiErrInternal : 1u); // MALFORMED_MSG
        queue423(m, row, sn, sp);
        return;
    }
    qmiResult(m, 0, 0);
    uint8_t status[4] = {};
    qmiTlv(m, 0x10, status, 4); // accepted
    if (!queue423(m, row, sn, sp)) return;
    if (++exp121.nextInd > 0xffff) exp121.nextInd = 1;
    qmiBegin(m, exp121.nextInd, 0x20);
    m.b[0] = 4;
    p32(status, 5); // no license service
    qmiTlv(m, 1, status, 4);
    uint8_t v[2];
    p16(v, tid); qmiTlv(m, 2, v, 2);
    qmiTlv(m, 3, &secure, 1);
    p16(v, 0); qmiTlv(m, 4, v, 2);
    queue423(m, row, sn, sp);
}

// c122a: passive 0x5a (QMCT) server tracking + exp=3 single-shot 12B 0x0051 request on private port 0x400d.
static void note5a(uint32_t svc, uint32_t inst, uint32_t node, uint32_t port) {
    if (svc != 0x5a) return;
    if (node == kLocalNode || node == kBcastNode || !port || port >= kCtrlPort) {
        expInc(exp121.c.badAnn);
        return;
    }
    if (!expGet(exp121.c.seen)) {
        expPut(exp121.c.node, node);
        expPut(exp121.c.port, port);
        expPut(exp121.c.inst, inst);
        expPut(exp121.c.annMs, (unsigned)ipaMs());
    }
    expInc(exp121.c.seen);
}
static void expPump() {
    if (expMode() != 3 || !gIpcUp || !expGet(exp121.c.seen) || expGet(exp121.c.state) != C5aIdle) return;
    if (gTxCount == kTxSlots) {expInc(exp121.c.txFull); return;}
    static const uint8_t kReq5a[12] = {0x00, 0x01, 0x00, 0x51, 0x00, 0x05, 0x00, 0x01, 0x02, 0x00, 0x00, 0x00};
    unsigned before = gTxCount;
    qrtrSend(QData, kPort5a, expGet(exp121.c.node), expGet(exp121.c.port), kReq5a, sizeof kReq5a);
    if (gTxCount != before) {
        expPut(exp121.c.state, C5aQueued);
        expInc(exp121.c.txQueued);
    }
}
static void client5aRx(const uint8_t *p, uint32_t len) {
    auto &c = exp121.c;
    unsigned idx = expGet(c.rx);
    unsigned ms = (unsigned)ipaMs();
    unsigned flags = len >= 1 ? p[0] : 0xffu;
    unsigned txn = len >= 3 ? g16(p + 1) : 0u;
    unsigned id = len >= 5 ? g16(p + 3) : 0u;
    unsigned res = 0xffffu, err = 0xffffu;
    bool valid = len >= 7 && (flags == 2 || flags == 4) && g16(p + 5) == len - 7;
    bool hasRes = false;
    if (valid) {
        for (uint32_t off = 7; off < len;) {
            if (len - off < 3) {valid = false; break;}
            unsigned t = p[off], n = g16(p + off + 1);
            off += 3;
            if (n > len - off) {valid = false; break;}
            if (t == 0x02) {
                if (n != 4 || hasRes) {valid = false; break;}
                res = g16(p + off);
                err = g16(p + off + 2);
                hasRes = true;
            }
            off += n;
        }
        if (valid && flags == 2 && !hasRes) valid = false;
    }
    if (!valid) {
        res = 0xffffu;
        err = 0xffffu;
        expInc(c.rxBad);
    } else if (flags == 2) {
        expInc(c.resp);
        if (id == 0x0051) {
            if (!expGet(c.r51)) {
                expPut(c.r51Ms, ms);
                expPut(c.r51Txn, txn);
                expPut(c.r51Len, len);
                expPut(c.r51Res, res);
                expPut(c.r51Err, err);
            }
            expInc(c.r51);
        }
    } else {
        expInc(c.ind);
        if (id == 0x0052) expInc(c.ind52);
    }
    if (idx < ExpRows) {
        Exp5aRow &r = c.rows[idx];
        r.ms = ms; r.flags = flags; r.txn = txn; r.id = id; r.len = len;
        r.ok = valid ? 1u : 0u; r.res = res; r.err = err;
    }
    expPut(c.rx, idx + 1);
}

// ---- rmtfs (linaro rmtfs: 1 OPEN path / 2 CLOSE / 3 RW_IOVEC / 4 ALLOC_BUFF / 5 GET_DEV_ERROR; 512-byte sectors) ----
void rmtfs(uint32_t sn, uint32_t sp, const uint8_t *m, uint32_t len) {
    if (len < 7 || m[0] != 0) return;
    Msg r;
    qmiBegin(r, g16(m + 1), g16(m + 3));
    Tlv t = {};
    const uint32_t id = g16(m + 3);
    const uint32_t caller = (tlv(m, len, 1, t) && t.n >= 4) ? g32(t.v) : 0;
    switch (id) {
    case 1: {
        hcount(ROpen);
        int found = -1;
        if (tlv(m, len, 1, t)) {
            const char *p = reinterpret_cast<const char *>(t.v);
            uint32_t n = t.n;
            while (n && *p != '/') {++p; --n;}  // a length byte in front, if any
            while (n && !p[n - 1]) --n;
            hnote("o:", p, n);
            for (int i = 0; i < 4; ++i) if (strlen(gEfs[i].path) == n && !memcmp(gEfs[i].path, p, n)) found = i;
        }
        if (found < 0 || !gEfs[found].data) {hcount(RErr); qmiResult(r, 1, kQmiErrInternal);}
        else {uint8_t c[4]; p32(c, (uint32_t)found + 1); qmiResult(r, 0, 0); qmiTlv(r, 0x10, c, 4);}
        break;
    }
    case 2: qmiResult(r, 0, 0); break;
    case 4: {
        const uint32_t want = (tlv(m, len, 2, t) && t.n >= 4) ? g32(t.v) : 0;
        native_modem_hlos[RAlloc] = (int32_t)want;
        if (!gRmtMapped || want > kRmtSize) {hcount(RErr); qmiResult(r, 1, kQmiErrInternal);}
        else {uint8_t a[8]; p32(a, (uint32_t)kRmtBase); p32(a + 4, (uint32_t)(kRmtBase >> 32)); qmiResult(r, 0, 0); qmiTlv(r, 0x10, a, 8);}
        break;
    }
    case 3: {
        bool ok = caller >= 1 && caller <= 4 && gEfs[caller - 1].data && gRmtMapped;
        const Efs &e = gEfs[ok ? caller - 1 : 0];
        const uint8_t write = (tlv(m, len, 2, t) && t.n) ? t.v[0] : 0;
        const uint8_t *ent = nullptr;
        uint32_t count = 0;
        if (ok && tlv(m, len, 3, t)) {
            static const uint8_t widths[3] = {1, 4, 2};  // the array's length prefix: decided by the TLV's own length
            for (uint8_t w : widths) {
                if (t.n < w) continue;
                const uint32_t c = w == 1 ? t.v[0] : w == 2 ? g16(t.v) : g32(t.v);
                if (c && t.n == w + c * 12u) {ent = t.v + w; count = c; native_modem_hlos[RFmt] = w * 10 + native_modem_hlos[RFmt] % 10; break;}
            }
        }
        if (!ent) ok = false;
        for (uint32_t i = 0; ok && i < count; ++i) {
            const uint64_t sector = g32(ent + 12 * i), addr = g32(ent + 12 * i + 4), bytes = (uint64_t)g32(ent + 12 * i + 8) * 512;
            uint64_t off;
            int mode;
            if (addr >= kRmtBase && addr - kRmtBase + bytes <= kRmtSize) {off = addr - kRmtBase; mode = 1;}  // a physical address
            else if (addr + bytes <= kRmtSize) {off = addr; mode = 2;}                                      // an offset
            else {ok = false; break;}
            if (sector * 512 + bytes > e.size) {ok = false; break;}
            native_modem_hlos[RFmt] = native_modem_hlos[RFmt] / 10 * 10 + mode;
            uint8_t *shared = const_cast<uint8_t *>(gRmt.va) + off, *shadow = e.data + sector * 512;
            if (write) memcpy(shadow, shared, bytes);  // into the RAM shadow only: never back to UFS
            else ioCopy(shared, shadow, bytes);
            gRmtBytes += bytes;
        }
        __asm__ volatile("dsb sy" ::: "memory");
        native_modem_hlos[RKiB] = (int32_t)(gRmtBytes >> 10);
        hcount(write ? RWrite : RRead);
        if (ok) qmiResult(r, 0, 0);
        else {hcount(RErr); qmiResult(r, 1, kQmiErrInternal);}
        break;
    }
    case 5: {uint8_t z = 0; qmiResult(r, 0, 0); qmiTlv(r, 0x10, &z, 1); break;}
    default: hcount(RErr); qmiResult(r, 1, kQmiErrNotSupported); break;
    }
    qmiSend(r, kPortRmt, sn, sp);
}

// ---- pd-mapper (Linux drivers/soc/qcom/pdr_internal.h: GET_DOMAIN_LIST 0x21; entry = u8 length + name, u32 instance,
// u8 service_data_valid, u32 service_data; list length u8) ----
struct Dom {const char *name; uint32_t instance; const char *services;};
const Dom kDoms[] = {
    {"msm/modem/root_pd", 180, "tms/servreg gps/gps_service"},
    {"msm/adsp/root_pd", 74, "tms/servreg"},
    {"msm/adsp/audio_pd", 74, "tms/servreg avs/audio"},
    {"msm/adsp/sensor_pd", 74, "tms/servreg"},
    {"msm/cdsp/root_pd", 76, "tms/servreg"},
};
bool offers(const char *list, const char *name, uint32_t n) {
    for (const char *p = list; *p;) {
        const char *q = p;
        while (*q && *q != ' ') ++q;
        if ((uint32_t)(q - p) == n && !memcmp(p, name, n)) return true;
        p = *q ? q + 1 : q;
    }
    return false;
}
void pdmap(uint32_t sn, uint32_t sp, const uint8_t *m, uint32_t len) {
    if (len < 7 || m[0] != 0) return;
    hcount(PReq);
    Msg r;
    qmiBegin(r, g16(m + 1), g16(m + 3));
    Tlv t = {};
    if (g16(m + 3) != 0x21 || !tlv(m, len, 1, t)) {qmiResult(r, 1, kQmiErrNotSupported); qmiSend(r, kPortPd, sn, sp); return;}
    const char *name = reinterpret_cast<const char *>(t.v);
    uint32_t n = t.n;
    while (n && !name[n - 1]) --n;
    hnote("p:", name, n);
    const uint32_t offset = (tlv(m, len, 0x10, t) && t.n >= 4) ? g32(t.v) : 0;
    uint8_t list[1 + 5 * (1 + 32 + 9)];
    uint32_t total = 0, put = 0, at = 1;
    for (const Dom &d : kDoms) {
        if (!offers(d.services, name, n)) continue;
        if ((gMFlags & 4194304) && d.instance != 180) {rcount(KPdSkip); continue;}  // c11
        if (total++ < offset) continue;
        const uint32_t l = (uint32_t)strlen(d.name);
        if (at>sizeof list-10 || l>sizeof list-10-at) return;
        list[at++] = (uint8_t)l;
        memcpy(list + at, d.name, l); at += l;
        p32(list + at, d.instance); at += 4;
        list[at++] = 0;
        p32(list + at, 0); at += 4;
        ++put;
    }
    list[0] = (uint8_t)put;
    if (total) hcount(PHit);
    uint8_t v[2];
    qmiResult(r, 0, 0);
    p16(v, total); qmiTlv(r, 0x10, v, 2);
    p16(v, 1); qmiTlv(r, 0x11, v, 2);
    qmiTlv(r, 0x12, list, at);
    qmiSend(r, kPortPd, sn, sp);
}

// ---- tftp over QRTR (tqftpserv): RRQ 1 / WRQ 2 "name\0mode\0opt\0val\0..", DATA 3, ACK 4, ERROR 5, OACK 6; RAM files ----
constexpr unsigned kTfFiles = 6, kTfCap = 16384, kTfXfers = 3, kTfBlk = 512, kTfWin = 10;  // c9: wsize echoed up to 10; blksize stays <= 512 (one block + 36 B must fit kTxMax 576)
struct TfFile {char name[64]; uint32_t size; bool used; uint8_t data[kTfCap];};
TfFile gTf[kTfFiles];
// c8: fh = a firmware-partition file (read only); size = its end for this transfer (file size, or seek + rsize); seek = byte offset;
// win = blocks sent per ACK (wsize, at most kTfWin); blk = last block sent.
struct TfXfer {bool on, wr, last; uint32_t sn, sp; int file; uint32_t blk, bs; void *fh; uint64_t size, seek; uint32_t win;};
TfXfer gTfx[kTfXfers];
void tfEnd(TfXfer &x) {if (x.fh) pdx_modem_fclose(x.fh); x = {};}
// c8: every request as "#k r|w path [opts]" (at most 160 characters), no de-duplication; full -> TLogDrop.
void tfLog(char op, const uint8_t *m, uint32_t len) {
    char e[164];
    uint32_t k = (uint32_t)snprintf(e, sizeof e, "#%d %c ", (int)native_modem_hlos[TLog], op);
    hcount(TLog);
    for (uint32_t i = 2; i < len && k < 160; ++i) e[k++] = m[i] ? ((m[i] >= 33 && m[i] < 127) ? (char)m[i] : '.') : (i + 1 < len ? ',' : ' ');
    if (k > 160) k = 160;
    e[k++] = ';'; e[k++] = ' '; e[k] = 0;
    const size_t at = strlen(native_modem_hlos_tf);
    if (at >= sizeof native_modem_hlos_tf || k+1 > sizeof native_modem_hlos_tf-at) {hcount(TLogDrop); return;}
    memcpy(native_modem_hlos_tf + at, e, k + 1);
}
void tfSend(uint32_t sn, uint32_t sp, const uint8_t *b, uint32_t n) {qrtrSend(QData, kPortTftp, sn, sp, b, n);}
void tfError(uint32_t sn, uint32_t sp, uint32_t code, const char *msg) {
    uint8_t b[48];
    b[0] = 0; b[1] = 5; b[2] = 0; b[3] = (uint8_t)code;
    uint32_t n = 4;
    while (*msg && n < sizeof b - 1) b[n++] = (uint8_t)*msg++;
    b[n++] = 0;
    tfSend(sn, sp, b, n);
    hcount(TErr);
}
bool tfNext(const uint8_t *&q, const uint8_t *end, const char *&s, uint32_t &n) {
    if (q >= end) return false;
    s = reinterpret_cast<const char *>(q);
    n = 0;
    while (q + n < end && q[n]) ++n;
    q += n + 1;
    return true;
}
bool tfIs(const char *s, uint32_t n, const char *key) {
    if (strlen(key) != n) return false;
    for (uint32_t i = 0; i < n; ++i) if ((s[i] | 0x20) != key[i]) return false;
    return true;
}
uint32_t tfNum(const char *s, uint32_t n) {uint32_t v = 0; for (uint32_t i = 0; i < n && s[i] >= '0' && s[i] <= '9'; ++i) v = v * 10 + (uint32_t)(s[i] - '0'); return v;}
TfXfer &tfSlot(uint32_t sn, uint32_t sp) {
    for (TfXfer &x : gTfx) if (x.on && x.sn == sn && x.sp == sp) {rcount(KDup); tfEnd(x); return x;}  // c11: counted
    for (TfXfer &x : gTfx) if (!x.on) return x;
    tfEnd(gTfx[0]);
    return gTfx[0];
}
TfXfer *tfFindX(uint32_t sn, uint32_t sp) {for (TfXfer &x : gTfx) if (x.on && x.sn == sn && x.sp == sp) return &x; return nullptr;}
bool tfData(TfXfer &x) {  // DATA block x.blk of the file; false: read error (transfer ended)
    uint8_t b[4 + kTfBlk];
    const uint64_t off = x.seek + (uint64_t)(x.blk - 1) * x.bs;
    uint32_t n = off < x.size ? (uint32_t)(x.size - off < x.bs ? x.size - off : x.bs) : 0;
    b[0] = 0; b[1] = 3; b[2] = (uint8_t)(x.blk >> 8); b[3] = (uint8_t)x.blk;
    if (n>kTfBlk) {tfEnd(x);return false;}
    if (n && x.fh) {
        if (pdx_modem_fread(x.fh, off, b + 4, n)) {tfError(x.sn, x.sp, 0, "read error"); tfEnd(x); return false;}
        hcount(TRoBytes, (int32_t)n);
    } else if (n) memcpy(b + 4, gTf[x.file].data + off, n);
    x.last = n < x.bs;
    hcount(TBytesR, (int32_t)n);
    tfSend(x.sn, x.sp, b, 4 + n);
    return true;
}
void tfWindow(TfXfer &x, uint32_t acked) {  // after an ACK of block acked: the next window (block numbers wrap at 16 bits like tqftpserv)
    x.blk = acked;
    for (uint32_t i = 0; i < x.win; ++i) {
        x.blk++;
        if (!tfData(x)) return;
        if (x.last) return;
    }
}
void tfAck(uint32_t sn, uint32_t sp, uint32_t blk) {
    const uint8_t b[4] = {0, 4, (uint8_t)(blk >> 8), (uint8_t)blk};
    tfSend(sn, sp, b, 4);
}
void tftp(uint32_t sn, uint32_t sp, const uint8_t *m, uint32_t len) {
    if (len < 2) return;
    const uint32_t op = (uint32_t)m[0] << 8 | m[1];
    const uint8_t *end = m + len;
    if (op == 1 || op == 2) {
        hcount(TReq);
        uint32_t n = 0;
        while (2 + n < len && m[2 + n]) ++n;
        hnote(op == 1 ? "r:" : "w:", reinterpret_cast<const char *>(m + 2), n);
        tfLog(op == 1 ? 'r' : 'w', m, len);
        if (gMFlags & 1024) {tfError(sn, sp, 1, "file not found"); return;}
        const uint8_t *q = m + 2 + n + 1;
        const char *s;
        uint32_t sl;
        tfNext(q, end, s, sl);  // mode
        uint32_t bs = kTfBlk, ts = 0, rs = 0, sk = 0, ws = 1, to = 1000;
        bool oBs = false, oTs = false, oRs = false, oSk = false, oWs = false, oTo = false, oUn = false;
        const bool up = !(gMFlags & 1048576);  // c11: OACK like upstream tqftpserv
        const char *k, *v;
        uint32_t kl, vl;
        while (tfNext(q, end, k, kl) && tfNext(q, end, v, vl)) {
            if (tfIs(k, kl, "blksize")) {oBs = true; bs = tfNum(v, vl); if (bs < 8) bs = 8; if (bs > kTfBlk) bs = kTfBlk;}
            else if (tfIs(k, kl, "tsize")) {oTs = true; ts = tfNum(v, vl);}
            else if (tfIs(k, kl, "rsize")) {oRs = true; rs = tfNum(v, vl);}
            else if (tfIs(k, kl, "seek")) {oSk = true; sk = tfNum(v, vl);}
            else if (tfIs(k, kl, "wsize")) {oWs = true; ws = tfNum(v, vl); if (ws < 1) ws = 1; if (ws > kTfWin) ws = kTfWin;}
            else if (tfIs(k, kl, "timeoutms")) {oTo = true; to = tfNum(v, vl);}  // c11
            else if (tfIs(k, kl, "unlink")) oUn = true;                          // c11
        }
        // c8: /readonly/firmware/<path> = <path> on the firmware partition (tqftpserv translate.c: the firmware mount), read only.
        static const char kRo[] = "/readonly/firmware/";
        if (op == 1 && n > sizeof kRo - 1 && !memcmp(m + 2, kRo, sizeof kRo - 1)) {
            char path[160];
            const uint32_t pl = n - (uint32_t)(sizeof kRo - 1) < sizeof path - 1 ? n - (uint32_t)(sizeof kRo - 1) : (uint32_t)sizeof path - 1;
            memcpy(path, m + 2 + sizeof kRo - 1, pl); path[pl] = 0;
            uint64_t fsz = 0;
            void *fh = pdx_modem_fopen(path, &fsz);
            if (!fh) {hcount(TRoMiss); tfError(sn, sp, 1, "file not found"); return;}
            hcount(TRo);
            TfXfer &x = tfSlot(sn, sp);
            const uint64_t endAt = oRs && (uint64_t)sk + rs < fsz ? (uint64_t)sk + rs : fsz;
            x = TfXfer{true, false, false, sn, sp, -1, 0, bs, fh, endAt, sk, ws};
            if (oBs || oTs || oRs || oSk || oWs || (up && oTo)) {  // OACK with the options we took (tsize = the file's size)
                char b[160];
                uint32_t at = 0;
                b[at++] = 0; b[at++] = 6;
                if (oBs || up) at += (uint32_t)snprintf(b + at, 24, "blksize%c%u", 0, bs) + 1;  // c11: bs <= kTfBlk (kTxMax), the value used
                if (up) at += (uint32_t)snprintf(b + at, 24, "timeoutms%c%u", 0, to) + 1;
                if (oTs) at += (uint32_t)snprintf(b + at, 24, "tsize%c%llu", 0, (unsigned long long)fsz) + 1;
                if (oRs) at += (uint32_t)snprintf(b + at, 24, "rsize%c%u", 0, rs) + 1;
                if (oSk) at += (uint32_t)snprintf(b + at, 24, "seek%c%u", 0, sk) + 1;
                if (oWs || up) at += (uint32_t)snprintf(b + at, 24, "wsize%c%u", 0, ws) + 1;
                if (up) {rcount(KOack); if (oTo) rcount(KTo);}
                tfSend(sn, sp, reinterpret_cast<const uint8_t *>(b), at);
            } else tfWindow(x, 0);
            return;
        }
        int fi = -1;
        const uint32_t cl = n < sizeof gTf[0].name - 1 ? n : sizeof gTf[0].name - 1;
        for (int i = 0; i < (int)kTfFiles; ++i)
            if (gTf[i].used && strlen(gTf[i].name) == cl && !memcmp(gTf[i].name, m + 2, cl)) fi = i;
        if (op == 1 && fi < 0) {tfError(sn, sp, 1, "file not found"); return;}
        if (up && op == 2 && oUn) {  // c11: WRQ "unlink": the RAM file goes, the OACK still comes (no transfer follows)
            if (fi >= 0) {gTf[fi].used = false; gTf[fi].size = 0;}
            rcount(KUnlink);
            char b[96];
            uint32_t at = 0;
            b[at++] = 0; b[at++] = 6;
            at += (uint32_t)snprintf(b + at, 24, "blksize%c%u", 0, bs) + 1;
            at += (uint32_t)snprintf(b + at, 24, "timeoutms%c%u", 0, to) + 1;
            at += (uint32_t)snprintf(b + at, 24, "wsize%c%u", 0, ws) + 1;
            rcount(KOack); if (oTo) rcount(KTo);
            tfSend(sn, sp, reinterpret_cast<const uint8_t *>(b), at);
            return;
        }
        if (op == 2) {
            if (fi < 0) for (int i = 0; i < (int)kTfFiles; ++i) if (!gTf[i].used) {fi = i; break;}
            if (fi < 0) {tfError(sn, sp, 3, "disk full"); return;}
            memcpy(gTf[fi].name, m + 2, cl); gTf[fi].name[cl] = 0; gTf[fi].used = true; gTf[fi].size = 0;
            hcount(TWrOk);
        } else hcount(TRdOk);
        TfXfer &x = tfSlot(sn, sp);
        x = TfXfer{true, op == 2, false, sn, sp, fi, 0, bs, nullptr, op == 1 ? gTf[fi].size : 0, 0, up ? ws : 1};
        if (up && (oBs || oTs || oRs || oSk || oWs || oTo)) {  // c11: blksize/timeoutms/wsize always, tsize when asked
            char b[120];
            uint32_t at = 0;
            b[at++] = 0; b[at++] = 6;
            at += (uint32_t)snprintf(b + at, 24, "blksize%c%u", 0, bs) + 1;
            at += (uint32_t)snprintf(b + at, 24, "timeoutms%c%u", 0, to) + 1;
            if (oTs) at += (uint32_t)snprintf(b + at, 24, "tsize%c%u", 0, op == 1 ? gTf[fi].size : ts) + 1;
            at += (uint32_t)snprintf(b + at, 24, "wsize%c%u", 0, ws) + 1;
            rcount(KOack); if (oTo) rcount(KTo);
            tfSend(sn, sp, reinterpret_cast<const uint8_t *>(b), at);
        } else if (!up && (oBs || oTs)) {  // OACK: only the options we took
            uint8_t b[48];
            uint32_t at = 0;
            b[at++] = 0; b[at++] = 6;
            if (oBs) {at += (uint32_t)snprintf(reinterpret_cast<char *>(b + at), 24, "blksize%c%u", 0, bs) + 1;}
            if (oTs) {at += (uint32_t)snprintf(reinterpret_cast<char *>(b + at), 24, "tsize%c%u", 0, op == 1 ? gTf[fi].size : ts) + 1;}
            tfSend(sn, sp, b, at);
        } else if (op == 2) tfAck(sn, sp, 0);
        else tfWindow(x, 0);
        return;
    }
    TfXfer *x = tfFindX(sn, sp);
    if (op == 4 && len >= 4 && x && !x->wr) {  // ACK of an RRQ
        const uint32_t blk = (uint32_t)m[2] << 8 | m[3], sent = x->blk & 0xffff, back = (sent - blk) & 0xffff;
        // A repeated base ACK (including ACK 0) requests the entire lost window.
        if (back > x->win || back > x->blk) return;  // stale or before block zero
        if (back == 0 && x->last) {rcount(KEndOk); tfEnd(*x); return;}
        x->last = false;
        tfWindow(*x, x->blk - back);
    } else if (op == 3 && len >= 4 && x && x->wr) {  // DATA of a WRQ
        const uint32_t blk = (uint32_t)m[2] << 8 | m[3], n = len - 4;
        TfFile &f = gTf[x->file];
        if (blk == x->blk + 1) {
            const uint32_t off = (blk - 1) * x->bs;
            if (off > kTfCap || n > kTfCap-off) {tfError(sn, sp, 3, "disk full"); tfEnd(*x); return;}
            if ((size_t)( n) > __builtin_dynamic_object_size(f.data + off, 1)) {tfEnd(*x); return;} memcpy(f.data + off, m + 4, n);
            f.size = off + n;
            x->blk = blk;
            hcount(TBytesW, (int32_t)n);
            if (n < x->bs) {
                x->on = false;  // RAM write: no file handle
                rcount(KEndOk);
                char t[32];
                const uint32_t c = f.size < 28 ? f.size : 28;
                const int k = snprintf(t, sizeof t, "%u/", f.size);
                if (k<0 || (size_t)k>=sizeof t) return;
                memcpy(t + k, f.data, c < sizeof t - (uint32_t)k ? c : sizeof t - (uint32_t)k);
                hnote("d:", t, (size_t)k + (c < sizeof t - (uint32_t)k ? c : sizeof t - (uint32_t)k));
            }
        } else if (blk != x->blk) return;
        tfAck(sn, sp, blk);
    } else if (op == 5) {
        hcount(TInErr);
        tfLog('e', m, len);  // c9: the ERROR in full (code + text) in MODEM tf
        if (x) {rcount(KEndErr); tfEnd(*x);}
        hnote("e:", reinterpret_cast<const char *>(m + 4 < end ? m + 4 : end), len > 4 ? len - 4 : 0);
    } else hcount(TUnk);
}

// ---- c8: DHMS = memshare (Sony vendor_dlkm msm_memshare.ko handlers + heap_mem_ext_v01.ko element tables, read 2026-12-12):
// ALLOC_GENERIC 0x22 {01 num_bytes, 02 client_id, 03 proc_id, 04 sequence_id, 10 alloc_contiguous u8, 11 block_alignment}
//   -> {02 result, 10 sequence_id, 11 u8 n + n x {u64 phys, u32 num_bytes}};
// FREE_GENERIC 0x23 {01 u8 n + list, 10 client_id, 11 proc_id} -> {02}; QUERY_SIZE 0x24 {01 client_id, 10 proc_id} -> {02, 10 size}.
// Clients = the devicetree's qcom,memshare (all "modem"): 0 and 2 size 0, 1 0x500000, 5 0x1000000 (shared), 6 0x400000 (shared).
// Memory: a bump pool in the conventional low DRAM 0xc8000000-0xcc000000 (below 4 GiB like the devicetree's qmc_dma_region; the
// audio buffer at 0xd0000000, the modem metadata at 0xd0200000 and rmtfs at 0xd4a80000 lie above it), 1 MiB aligned, zeroed
// write-combined, hyp-assigned HLOS + MSS_MSA read-write. A client asking again gets its block back; a free keeps it (one start per boot).
// The pool is refused if the UFS host's firmware request lists (UTRLBA/UTMRLBA, which NativeUfs adopted) lie in it.
constexpr uint64_t kDhmsBase = 0xc8000000, kDhmsSize = 0x4000000;
struct DClient {uint32_t id, dtSize; uint64_t pa; uint32_t size;};
DClient gDc[] = {{0, 0, 0, 0}, {2, 0, 0, 0}, {1, 0x500000, 0, 0}, {5, 0x1000000, 0, 0}, {6, 0x400000, 0, 0}};
uint64_t gDhmsNext;
int gDhmsPool;  // 0 unchecked, 1 usable, -1 refused
int assignShared(uint64_t base, uint64_t size, int slot);
void dhmsCheckPool() {  // in hlosPrepare, right after the EFS reads (the UFS host is up)
    if (gDhmsPool) return;
    Window u = {};
    if (!mapWindow(u, 0x1d84000, 0x1000)) {gDhmsPool = -1; hnoteTo(native_modem_hlos_lk, sizeof native_modem_hlos_lk, "D:", "ufsmap", 6); return;}
    const uint64_t l1 = (uint64_t)rd(u, 0x54) << 32 | rd(u, 0x50), l2 = (uint64_t)rd(u, 0x74) << 32 | rd(u, 0x70);
    unmap(u);
    native_modem_hlos[DUfs] = (int32_t)(l1 >> 12);
    gDhmsPool = 1;
    const uint64_t lists[2] = {l1, l2};
    for (const uint64_t l : lists) if (l && l < kDhmsBase + kDhmsSize && l + 0x4000 > kDhmsBase) gDhmsPool = -1;
    if (gDhmsPool < 0) hnoteTo(native_modem_hlos_lk, sizeof native_modem_hlos_lk, "D:", "ufs-in-pool", 11);
}
bool dhmsGrab(DClient &c, uint32_t bytes) {
    if (gDhmsPool <= 0) return false;
    const uint64_t size = ((uint64_t)bytes + 0xfff) & ~0xfffull, at = (gDhmsNext + 0xfffff) & ~0xfffffull;
    if (!size || size > 0x2000000 || at + size > kDhmsSize) return false;
    gDhmsNext = at + size;  // never handed out twice, even after a failed assign
    Window w = {};
    if (!mapWindow(w, kDhmsBase + at, size, kIOMapWriteCombineCache)) return false;
    ioZero(const_cast<uint8_t *>(w.va), size);
    __asm__ volatile("dsb sy" ::: "memory");
    unmap(w);
    if (assignShared(kDhmsBase + at, size, DAsg)) return false;
    c.pa = kDhmsBase + at;
    c.size = (uint32_t)size;
    hcount(DKiB, (int32_t)(size >> 10));
    return true;
}
DClient *dclient(uint32_t id) {for (DClient &c : gDc) if (c.id == id) return &c; return nullptr;}
uint32_t tlvU32(const uint8_t *m, uint32_t len, uint8_t type, uint32_t dflt) {Tlv t = {}; return tlv(m, len, type, t) && t.n >= 4 ? g32(t.v) : dflt;}
void dhms(uint32_t sn, uint32_t sp, const uint8_t *m, uint32_t len) {
    if (len < 7 || m[0] != 0) return;
    hcount(DReq);
    const uint32_t id = g16(m + 3);
    Msg r;
    qmiBegin(r, g16(m + 1), id);
    char note[40];
    int k = 0;
    if (id == 0x22) {
        const uint32_t bytes = tlvU32(m, len, 1, 0), client = tlvU32(m, len, 2, ~0u), proc = tlvU32(m, len, 3, ~0u);
        Tlv t = {};
        const bool hasSeq = tlv(m, len, 4, t) && t.n >= 4;
        const uint32_t seq = hasSeq ? g32(t.v) : 0;
        DClient *c = dclient(client);
        if (c && !c->pa && bytes) dhmsGrab(*c, bytes);
        const bool ok = c && c->pa;
        k = snprintf(note, sizeof note, "a%u/%u/%x=%llx", client, proc, bytes, ok ? (unsigned long long)c->pa : 0ull);
        if (ok) {hcount(DAlloc); qmiResult(r, 0, 0);} else {hcount(DErr); qmiResult(r, 1, 0x0002 /* QMI_ERR_NO_MEMORY */);}
        uint8_t v[13];
        p32(v, seq);
        qmiTlv(r, 0x10, v, 4);
        if (ok) {v[0] = 1; p32(v + 1, (uint32_t)c->pa); p32(v + 5, (uint32_t)(c->pa >> 32)); p32(v + 9, c->size); qmiTlv(r, 0x11, v, 13);}
    } else if (id == 0x23) {
        hcount(DFree);
        k = snprintf(note, sizeof note, "f%u", tlvU32(m, len, 0x10, ~0u));
        qmiResult(r, 0, 0);
    } else if (id == 0x24) {
        hcount(DQuery);
        const uint32_t client = tlvU32(m, len, 1, ~0u);
        DClient *c = dclient(client);
        k = snprintf(note, sizeof note, "q%u/%u", client, tlvU32(m, len, 0x10, ~0u));
        if (c) {uint8_t v[4]; qmiResult(r, 0, 0); p32(v, c->size ? c->size : c->dtSize); qmiTlv(r, 0x10, v, 4);}
        else {hcount(DErr); qmiResult(r, 1, kQmiErrInternal);}
    } else {
        hcount(DErr);
        k = snprintf(note, sizeof note, "?%x/%u", id, len);
        qmiResult(r, 1, kQmiErrNotSupported);
    }
    hnoteTo(native_modem_hlos_lk, sizeof native_modem_hlos_lk, "D:", note, (size_t)(k > 0 ? k : 0));
    qmiSend(r, kPortDhms, sn, sp);
}
// ---- c8: SSREQ (QMI 0x35 v1 instance 16): no local definition of its messages; every request is answered with success and nothing
// done, and noted as "S:<msg id>/<length>:<first TLV bytes>".
void ssreq(uint32_t sn, uint32_t sp, const uint8_t *m, uint32_t len) {
    if (len < 7 || m[0] != 0) return;
    hcount(SReq);
    const uint32_t id = g16(m + 3);
    native_modem_hlos[SLast] = (int32_t)id;
    char note[40];
    int k = snprintf(note, sizeof note, "%x/%u:", id, len);
    for (uint32_t i = 7; i < len && i < 7 + 10 && k + 2 < (int)sizeof note; ++i) k += snprintf(note + k, sizeof note - (size_t)k, "%02x", m[i]);
    hnoteTo(native_modem_hlos_lk, sizeof native_modem_hlos_lk, "S:", note, (size_t)(k > 0 ? k : 0));
    Msg r;
    qmiBegin(r, g16(m + 1), id);
    qmiResult(r, 0, 0);
    qmiSend(r, kPortSsreq, sn, sp);
}

// ===== NM-R72 c9: IPA minimal stub (IPA v5.5, devicetree qcom,ipa@3e00000; upstream drivers/net/ipa + Sony ipam.ko ei tables) =====
// MODEM start flag bits: 8192 no IPA power-up (no BCM IP0/MC0/SH0 vote, hence no register read and no GSI firmware);
// 16384 no SHARED_MEM_SIZE read; 32768 no ipa_fws (PAS 15); 65536 no smp2p "ipa" entry; 131072 no QMI 0x31 server and no
// INIT_DRIVER; 262144 server only (no INIT_DRIVER). Counters in native_modem_ipa (enum I*), notes in native_modem_ipa_text.
//  - power: core_clk = rpmhcc 12 (RPMH_IPA_CLK, BCM "IP0"), interconnects ipa_to_llcc / llcc_to_ebi1 as MC0 + SH0 at maximum,
//    left on (appss_to_ipa = config NoC, kept alive by itself);
//  - c10a: v5.5 hardware_config (COMP_CFG bits 7|8, QSB, qtime), then SHARED_MEM_SIZE (ipa-reg 0x3e00000 + 0x140000,
//    +0x5c; c9 read +0x54 = IPA_ROUTE): mem_offset = 8 * bits 31:16, size = 8 * bits 15:0;
//  - GSI firmware: image/ipa_fws.mdt (relocatable, span 0x8568) at ipa_gsi_region 0x9b090000 + 0xa000 (UEFI: Reserved),
//    INIT_IMAGE (metadata low with flag 8) + MEM_SETUP + AUTH_AND_RESET on PAS 15 (upstream gsi loader "self");
//  - smp2p outbound "ipa" (bit 0 clock-enabled-valid, bit 1 clock-enabled): set when the modem's inbound "ipa" query bit rises;
//  - QMI 0x31: our server v1 instance 1 (INDICATION_REGISTER 0x20, DRIVER_INIT_COMPLETE 0x35 answered with success); the modem's
//    server 0x31 v1 instance 2 gets INIT_MODEM_DRIVER 0x21 from client port 0x4007 (v5.5 table, offsets + mem_offset);
//    INIT_COMPLETE indication 0x22 once the modem registered, answered INIT_DRIVER and said DRIVER_INIT_COMPLETE (upstream ipa_qmi).
enum {IStep, IVote, ISms, IMemOff, IPas, IPasX0, IP2pIn, IP2pChg, IP2pOut, ISrvNode, ISrvPort, IInitTx, IInitRes, IInitMs, IIndReg,
      IDrvCmpl, IIndTx, IReqOther, IRx, IFatalMs, ISpan, IDrvMs, IFlav, IHwVer, IVer, IComp0, IComp1, IRoute};
constexpr uint32_t kSvcIpa = 0x31, kPasIpa = 15;
constexpr uint64_t kIpaFwBase = 0x9b090000, kIpaFwSize = 0xa000, kIpaReg = 0x3f40000;
Image gIpaImage;
QcomRpmhResource gIp0, gIpaMc, gIpaSh;
bool gIpaClk, gIpaInitSent, gIpaModemReady, gIpaUcReady, gIpaIndWanted, gIpaIndSent;
bool netMode, netSealed, netWda, netRuntime;
unsigned cellStops,cellNas,cellTimeout,cellLate,cellLastTx,cellLastRx,cellLastTxn;
unsigned cellLossCount,cellEnd,cellStartError;
unsigned cellEnabled=0,cellLost,cellOwner,cellStarted,cellStage,cellErr,cellRetry,cellPair,cellWifi,cellSeen,cellSim,cellReg,cellDds,cellPhysical,cellPkt;
uint32_t netGw, netMask, netDns2, netAbort, netStopPending;
uint32_t gDataIp, gDataDns1;  // c25: WDS runtime IPv4 address / DNS1 (host order), for "MODEM data ping"
uint32_t gIpaMemOff, gIpaIndNode, gIpaIndPort;
int gP2pIpa = -1;
// ---- c18 (flags: 134217728 = c17 INIT_DRIVER behaviour; 268435456 = INIT on NEW_SERVER without waiting for INDICATION_REGISTER;
// 536870912 = no proactive smp2p "ipa" valid|enabled; 1073741824 = no SMEM 497 and no TLV 0x25). ipam.ko (runs/nm-r72/c18prep):
// ctrl_comm_dest_end_pt = ep_mapping(APPS_WAN_CONS) = 24 on v5.5 (hw index 21); TLV 0x18 only when the uC is loaded (not on first
// boot); 0x23 {FnR stats 0x2cd0, 0x340, idx 0x80..0xb3}; 0x24 {0, 0x2000}; 0x25 {PA of SMEM 497, 0x800} (dts platform-type 1).
uint32_t gIpaS497Pa, gIpaSrvNode, gIpaSrvPort, gIpaInitLen;
int32_t gIpaS497Rc = 1, gIpaInitAt = -1, gIpaIndRegAt = -1;
bool gIpaSrvKnown;
char gIpaReply[480];
void ipaMaybeInit();
void icount(int i, int32_t d = 1) {native_modem_ipa[i] = native_modem_ipa[i] + d;}
void istep(uint32_t bit) {native_modem_ipa[IStep] = (int32_t)((uint32_t)native_modem_ipa[IStep] | bit);}
int32_t ipaMs() {
    if (!gReadyAt) return -1;
    uint64_t ns = 0;
    absolutetime_to_nanoseconds(mach_absolute_time() - gReadyAt, &ns);
    return (int32_t)(ns / 1000000);
}
void inoteV(const char *tag, long long v) {
    char t[24];
    const int k = snprintf(t, sizeof t, "%lld", v);
    hnoteTo(native_modem_ipa_text, sizeof native_modem_ipa_text, tag, t, (size_t)(k > 0 ? (k < (int)sizeof t ? k : (int)sizeof t - 1) : 0));
}
void inoteAt(const char *tag, unsigned long long x, long long ms) {
    char t[40];
    const int k = snprintf(t, sizeof t, "%llx@%lld", x, ms);
    hnoteTo(native_modem_ipa_text, sizeof native_modem_ipa_text, tag, t, (size_t)(k > 0 ? (k < (int)sizeof t ? k : (int)sizeof t - 1) : 0));
}
// c29: full capture buffers for the modem's other 0x31 requests (filled by ipaQSave, read by "MODEM ipa q").
constexpr uint32_t kIpaQMax = 6, kIpaQBytes = 2048;
// c30: one cold generation per boot. EX stages 0 absent, 1 accepted,
// 2 installing, 3 waiting for client reply, 4 acknowledged, negative closed.
struct C30 {
    int cold, step, stage, sentAt;
    uint32_t n, wp, rp, op, ev[8][4], dataEv[2][4], pre, now, tuple, can, bad, rt[4], rt6[4], peer, port, result;
    uint8_t req[2048], ids[37];
    uint32_t act, rt8, hash8, dst, node24, port24;
    bool owned, flight, connected, armed, closed, tried, installed, fault;
} c30;
int cCold();
void cPump();
bool cArm();
int cStage() {return __atomic_load_n(&c30.stage,__ATOMIC_ACQUIRE);}
void cStage(int x) {__atomic_store_n(&c30.stage,x,__ATOMIC_RELEASE);}
void cClose() {__atomic_store_n(&netAbort,1u,__ATOMIC_RELEASE); __atomic_store_n(&c30.closed,true,__ATOMIC_RELEASE); c30.armed=false; c30.connected=false;}
bool cEX(uint32_t sn,uint32_t sp,const uint8_t *m,uint32_t len) {
    if (len>2048 || len<7 || g16(m+5)!=len-7 || c30.closed) return false;
    if (cStage()) return cStage()>0 && c30.peer==sn && c30.port==sp && c30.n==len && !memcmp(m+3,c30.req+3,len-3);
    const uint8_t *ex=nullptr;
    uint32_t seen=0;
    for (uint32_t o=7;o<len;) {
        if (len-o<3) return false;
        uint32_t tag=m[o], n=g16(m+o+1);
        o+=3;
        if (!n || n>len-o || (tag!=0x14 && tag!=0x15 && tag!=0x17) || (seen&(1u<<tag))) return false;
        seen|=1u<<tag;
        const uint8_t *v=m+o;
        if (tag==0x15) {
            if(n!=1558 || *v!=9) return false;
            ex=v+1;
        } else {
            if(n!=1u+4u*v[0] || v[0]>9) return false;
            uint32_t mask=0;
            for(uint32_t j=0;j<v[0];++j) {
                uint32_t x=g32(v+1+4*j);
                if(x>=9 || (mask&(1u<<x))) return false;
                mask|=1u<<x;
            }
            if(tag==0x14 && mask!=3) return false;
        }
        o+=n;
    }
    if(!ex || !(seen&(1u<<0x14))) return false;
    c30.ids[0]=9;
    for(unsigned i=0;i<9;++i) {
        const uint8_t *v=ex+173*i;
        uint8_t e[173]={};
        switch(i) {
        case 0:
            e[4]=0x2; e[5]=0x22; e[8]=0x1; e[9]=0x11;
            e[47]=0x1;
            e[48]=0x6;
            e[143]=0x1;
            e[145]=0xff; e[146]=0xff; e[147]=0xff; e[148]=0xff; e[149]=0xef; e[150]=0xcd; e[151]=0xab; e[152]=0x89; e[154]=0x3; e[158]=0x1; e[159]=0x3;
            e[168]=0x9; e[169]=0x2; e[172]=0x1;
            break;
        case 1:
            e[5]=0x2;
            e[143]=0x1;
            e[145]=0xff; e[146]=0xff; e[147]=0xff; e[148]=0xff; e[149]=0xef; e[150]=0xcd; e[151]=0xab; e[152]=0x89; e[158]=0x1; e[159]=0x4;
            e[168]=0xa; e[169]=0x2;
            break;
        case 2:
            e[4]=0x1; e[6]=0x1; e[7]=0x88;
            e[158]=0x1; e[159]=0x2;
            e[168]=0x13; e[169]=0x2;
            break;
        case 3:
            e[4]=0x20;
            e[21]=0x1; e[26]=0xf0; e[30]=0x40;
            e[158]=0x1; e[159]=0x1;
            e[168]=0x14; e[169]=0x2; e[172]=0x1;
            break;
        case 4:
            e[0]=0x1; e[4]=0x82; e[8]=0x1; e[9]=0x6;
            e[57]=0x1; e[58]=0xc; e[61]=0x2;
            e[65]=0x2;
            e[154]=0x3; e[158]=0x1; e[159]=0x3;
            e[168]=0x1a; e[169]=0x2;
            break;
        case 5:
            e[0]=0x1; e[4]=0x82; e[8]=0x1; e[9]=0x6;
            e[57]=0x1; e[58]=0xc; e[61]=0x1;
            e[65]=0x1;
            e[154]=0x3; e[158]=0x1; e[159]=0x3;
            e[168]=0x1b; e[169]=0x2;
            break;
        case 6:
            e[0]=0x1; e[4]=0x82; e[8]=0x1; e[9]=0x6;
            e[57]=0x1; e[58]=0xc; e[61]=0x4;
            e[65]=0x4;
            e[154]=0x3; e[158]=0x1; e[159]=0x3;
            e[168]=0x1c; e[169]=0x2;
            break;
        case 7:
            e[0]=0x1; e[4]=0x1; e[6]=0x1; e[7]=0x88;
            e[158]=0x1; e[159]=0x2;
            e[168]=0x22; e[169]=0x2;
            break;
        default:
            e[0]=1; e[4]=0x20; e[21]=1; e[26]=0xf0; e[30]=0x60;
            if(memcmp(v,e,154) || v[158]!=1 || v[163] || g32(v+164) || v[172]>1 || g32(v+154)>3 || g32(v+159)>10) return false;
            c30.act=g32(v+154); c30.rt8=g32(v+159); c30.hash8=v[172];
            break;
        }
        if(i<8 && memcmp(v,e,173)) return false;
        uint32_t id=g32(v+168);
        if(!id || id>=0x3ff) return false;
        for(unsigned j=0;j<i;++j) if(id==g32(c30.ids+1+j*4)) return false;
        p32(c30.ids+1+i*4,id);
    }
    memcpy(c30.req,m,len); c30.n=len; c30.peer=sn; c30.port=sp;
    cStage(1);
    return true;
}
uint8_t gIpaQBuf[kIpaQMax][kIpaQBytes];
uint32_t gIpaQLen[kIpaQMax], gIpaQId[kIpaQMax], gIpaQTxn[kIpaQMax], gIpaQSrc[kIpaQMax];
int32_t gIpaQMs[kIpaQMax];
volatile uint32_t gIpaQN, gIpaQDrop;
void ipaReset() {
    if(c30.tried) {cClose(); cStage(-9);}
    bzero(const_cast<int32_t *>(native_modem_ipa), sizeof native_modem_ipa);
    native_modem_ipa_text[0] = 0;
    gIpaInitSent = gIpaModemReady = gIpaUcReady = gIpaIndWanted = gIpaIndSent = false;
    gIpaSrvKnown = false; gIpaInitAt = gIpaIndRegAt = -1; gIpaInitLen = 0; gIpaReply[0] = 0;  // c18
    gIpaQN = gIpaQDrop = 0;  // c29
}
// c18: SMEM item 497 in the modem partition (ipam ipa3_attach_to_smmu: qcom_smem_alloc(1, 497, 0x2000)), zeroed, with the
// peripheral stats header at its start (ipam ipa3_peripheral_stats_init, platform-type 1: u16 @4 = 12, 12 x {u32 0x40000|id, u32 0}).
void ipaSmem497() {
    gIpaS497Rc = allocItemM(497, 0xb000);  // c19: qcom,ipa-q6-smem-size
    uint32_t sz = 0;
    volatile uint8_t *p = gIpaS497Rc ? nullptr : itemM(497, &sz);
    if (!p) {if (!gIpaS497Rc) gIpaS497Rc = -2; return;}
    gIpaS497Pa = (uint32_t)(kSmem + (uint64_t)(p - gSmemW.va));
    static const uint8_t ids[12] = {0, 1, 2, 7, 8, 9, 10, 11, 12, 13, 17, 19};
    for (uint32_t i = 0; i + 4 <= sz && i < 0xb000; i += 4) *reinterpret_cast<volatile uint32_t *>(p + i) = 0;
    *reinterpret_cast<volatile uint16_t *>(p + 4) = 12;
    for (uint32_t i = 0; i < 12; ++i) *reinterpret_cast<volatile uint32_t *>(p + 8 + 8 * i) = 0x40000u | ids[i];
}
int ipaVote() {
    struct CmdDbCopy {uint8_t *bytes = static_cast<uint8_t *>(IOMallocData(kCmdDbSize)); ~CmdDbCopy() {if (bytes) IOFreeData(bytes, kCmdDbSize);}} copy;
    if (!copy.bytes || !readCmdDb(copy.bytes)) return -2;
    if (qcom_cmd_db_find(copy.bytes, kCmdDbSize, "IP0", &gIp0)) return -3;
    if (qcom_cmd_db_find(copy.bytes, kCmdDbSize, "MC0", &gIpaMc) || qcom_cmd_db_find(copy.bytes, kCmdDbSize, "SH0", &gIpaSh)) return -4;
    if (const int e = rpmhUpM()) return e;
    uint32_t v = 1u << 30 | 1u << 29 | 0x3fffu;  // clk-rpmh BCM_TCS_CMD(commit, enable, 0, level): y = level, here the largest
    if (const int e = sony_rpmh_transfer(&gSonyRpmh, gIp0.address, true, &v)) return e;
    QcomRpmhResource *const mem[2] = {&gIpaMc, &gIpaSh};
    for (QcomRpmhResource *r : mem) {
        v = 1u << 30 | 1u << 29 | 0x3fffu << 14 | 0x3fffu;
        if (const int e = sony_rpmh_transfer(&gSonyRpmh, r->address, true, &v)) return e - 100;
    }
    return 0;
}
int ipaFwLoad() {
    Image &g = gIpaImage;
    int rc = openImage(g, "modem:ipa_fws");
    if (rc) {inoteV("fw:", rc); release(g); return rc;}
    native_modem_ipa[ISpan] = (int32_t)qcom_mdt_span(&g.mdt);
    if (qcom_mdt_span(&g.mdt) > kIpaFwSize) {release(g); return -27;}
    rc = authenticateHeader(g, kPasIpa, kIpaFwBase);
    mlog("iI"); mlogx("iP", gMetaPhys);
    if (!rc) rc = loadSegments(g, kIpaFwBase, kIpaFwSize);
    if (!rc) {
        const bool ok = scmOk(scm(QCOM_SCM_PAS_AUTH_AND_RESET, qcom_scm_args(1, 0, 0, 0), kPasIpa, 0, 0));
        mlog("iR");
        native_modem_ipa[IPasX0] = (int32_t)gLastScm.x0;
        if (!ok) rc = -3;
    }
    if (rc && rc != -1 && gMetaPhys) pasShutdown(kPasIpa, "sdI");
    release(g);
    return rc;
}
// c20: read-only IPA SRAM / GSI probes (needs gIpaClk).
constexpr uint64_t kIpaSram = 0x3f50000, kGsiBase = 0x3e04000;
uint32_t gSramX0[20], gSramX1[20];
uint16_t gSramN0[20], gSramN1[20];
bool gSramSnap;
bool ipaSramSum(uint32_t *x, uint16_t *nz) {
    Window w = {};
    if (!gIpaClk || !mapWindow(w, kIpaSram, 0x5000)) return false;
    for (int b = 0; b < 20; ++b) {
        uint32_t a = 0; uint16_t c = 0;
        for (uint32_t o = 0; o < 0x400; o += 4) {const uint32_t v = rd(w, (uint64_t)b * 0x400 + o); a ^= v; if (v) ++c;}
        x[b] = a; nz[b] = c;
    }
    unmap(w);
    return true;
}
// c21: AP-side SRAM init after ipa_fws, before the modem runs (ipam _ipa_init_sram_v3): zero 0x1280..0x4fff, then the v5.5 canaries
// (2 words each). 0..0x127f (UC descriptor RAM, uC handshake words, UC_INFO) is never written. mem_offset is 0 here (c20).
// Flag 2147483648 = skip (same-image A/B).
constexpr uint32_t kSramClr = 0x1280, kSramEnd = 0x5000, kCanary = 0xdeadbeefu;
constexpr uint16_t kCanaryAt[15] = {0x1280, 0x1300, 0x1380, 0x1400, 0x1480, 0x1520, 0x15c0, 0x1660, 0x1700, 0x1b38, 0x2710,
                                    0x2860, 0x2cc8, 0x3890, 0x4ee0};
int32_t gSramInit;  // 0 not run, 1 done, -1 skipped by flag, -2 map fail
uint32_t gSramInitNz, gSramInitCan;  // readback right after the writes: both 30 when done
bool isCanaryAt(uint32_t o) {for (const uint16_t a : kCanaryAt) if (o == a || o == a + 4u) return true; return false;}
void ipaSramInit() {
    gSramInit = 0; gSramInitNz = gSramInitCan = 0;
    if (gMFlags & 2147483648u) {gSramInit = -1; return;}
    Window w = {};
    if (!mapWindow(w, kIpaSram, kSramEnd)) {gSramInit = -2; return;}
    for (uint32_t o = kSramClr; o < kSramEnd; o += 4) wr(w, o, 0);
    for (const uint16_t a : kCanaryAt) {wr(w, a, kCanary); wr(w, a + 4u, kCanary);}
    for (uint32_t o = kSramClr; o < kSramEnd; o += 4) {
        const uint32_t v = rd(w, o);
        if (v) ++gSramInitNz;
        if (v == kCanary && isCanaryAt(o)) ++gSramInitCan;
    }
    unmap(w);
    gSramInit = 1;
}
int ipaGsiText(char *out, unsigned size, bool deep) {
    int n = 0;
#define put(...) do {if ((unsigned)n < size) n += snprintf(out + n, size - (unsigned)n, __VA_ARGS__);} while (0)
    if (!gIpaClk) {put("gsi: no ipa clock\n"); return n;}
    Window g = {};
    if (!mapWindow(g, kGsiBase, 0x50000)) {put("gsi: map fail\n"); return n;}
    put("gsi st ee0=%x hwp 40=%x 44=%x 50=%x irq80=%x err200=%x\n", rd(g, 0x25000), rd(g, 0x25040), rd(g, 0x25044), rd(g, 0x25050),
        rd(g, 0x25080), rd(g, 0x25200));
    if (deep) {
        for (uint32_t ee = 0; ee < 3; ++ee) {
            const uint64_t eo = 0x12000ull * ee;
            put("ee%u st=%x irq80=%x err200=%x ch:", ee, rd(g, eo + 0x25000), rd(g, eo + 0x25080), rd(g, eo + 0x25200));
            for (uint32_t k = 0; k < 24; ++k) {const uint32_t v = rd(g, eo + 0x14000 + 0x80 * k); if (v) put(" %u:%x", k, v);}  // c22
            put(" ev:");
            for (uint32_t k = 0; k < 24; ++k) {const uint32_t v = rd(g, eo + 0x1c000 + 0x80 * k); if (v) put(" %u:%x", k, v);}  // c22
            put("\n");
        }
    }
    unmap(g);
    Window s = {};
    if (mapWindow(s, kIpaSram, 0x100)) {
        put("uc:");
        for (uint32_t o = 0; o < 0x24; o += 4) put(" %x", rd(s, o));
        put("\n");
        unmap(s);
    }
    Window f = {};  // c21: init readback, the uC handshake words, and whatever is neither zero nor an intact canary
    if (mapWindow(f, kIpaSram, kSramEnd)) {
        uint32_t can = 0, other = 0;
        for (const uint16_t a : kCanaryAt) can += (rd(f, a) == kCanary) + (rd(f, a + 4u) == kCanary);
        put("c21 init=%d nz=%u can=%u (want 30/30) can_now=%u\nuch:", (int)gSramInit, gSramInitNz, gSramInitCan, can);
        for (uint32_t o = 0x1000; o < 0x1080; o += 4) put(" %x", rd(f, o));
        put("\nnzw:");
        for (uint32_t o = kSramClr; o < kSramEnd; o += 4) {
            const uint32_t v = rd(f, o);
            if (!v || (v == kCanary && isCanaryAt(o))) continue;
            if (other++ < 48) put(" %x:%x", o, v);
        }
        put("\nother=%u\n", other);
        unmap(f);
    }
    const bool ok = ipaSramSum(gSramX1, gSramN1);
    put("sram snap=%d now=%d (blk:nz0/nz1 xor0/xor1, 0x400 each)\n", (int)gSramSnap, (int)ok);
    for (int b = 0; b < 20; ++b) {
        put(" %x:%u/%u", b, gSramN0[b], gSramN1[b]);
        if (gSramX0[b] != gSramX1[b]) put("*%x/%x", gSramX0[b], gSramX1[b]);
        if (b % 5 == 4) put("\n");
    }
#undef put
    return n;
}
// ===== NM-R72 c22 (段A, runs/nm-r72/c22prep): after ipa_fws and the SRAM init, before the modem runs.
// Step 0 records what is there (SMMU global faults and stream matches, the resource-group limits, GSI PERIPH_BASE), then the apps
// SMMU passes the IPA's own streams through (dts ipa_smmu_ap 0x4a0, ipa_smmu_uc 0x4a2; the firmware leaves USFCFG=1, so an
// unmatched stream faults) and the v5.5 resource-group limits are written (ipam ipa3_rsrc_{src,dst}_grp_config row 21).
// "MODEM c22 mask N" before "start": 1 no SMMU writes, 2 no resource-group writes (same-image A/B; all 32 start flags are used).
// IPA_BCR is not a v5.5 register (ipahal: gone since v4.5) and is never written; "MODEM c22 bcr" reads the old offset on demand.
constexpr uint64_t kIpaSmmu = 0x15000000, kIpaSmmuLen = 0xd0000;
constexpr uint16_t kIpaSid[2] = {0x4a0, 0x4a2};
constexpr uint32_t kRsrcSrc[5][4] = {{0x0a040903, 0, 0x3f003f01, 0}, {0x0c0c0909, 0, 0x00000a0a, 0}, {0x18180909, 0, 0x00001414, 0},
                                     {0x3f003f00, 0x3f003f00, 0x3f003f01, 0}, {0x10101616, 0, 0x00001010, 0}};
constexpr uint32_t kRsrcDst[3][4] = {{0x05050606, 0, 0, 0x00002727}, {0x03000300, 0, 0, 0}, {0x3f003f00, 0, 0, 0}};
struct SmmuGlobal {uint32_t scr0, gfsr, gfar0, gfar1, syn0, syn1;};
struct C22 {
    int32_t run;                         // 0 not run, 1 done
    int32_t mapped, locked;
    SmmuGlobal before, after;
    uint32_t idr0, valid, nsmr;          // valid = stream-match groups in use before our writes; the first 32 are kept
    uint32_t smrAt[32], smr[32], s2cr[32];
    int32_t slot[2], bank[2];
    const char *err[2];
    uint32_t src0[5][4], dst0[3][4], src1[5][4], dst1[3][4];  // before / readback after
    uint32_t periphLo, periphHi;
} gC22;
uint32_t gC22Mask;
uint32_t ipaSmmuRd(void *c, unsigned o) {return *reinterpret_cast<volatile uint32_t *>(static_cast<volatile uint8_t *>(c) + o);}
void ipaSmmuWr(void *c, unsigned o, uint32_t v) {*reinterpret_cast<volatile uint32_t *>(static_cast<volatile uint8_t *>(c) + o) = v; __asm__ volatile("dsb sy" ::: "memory");}
SmmuGlobal smmuGlobal(const Window &s) {return {rd(s, 0), rd(s, 0x48), rd(s, 0x40), rd(s, 0x44), rd(s, 0x50), rd(s, 0x54)};}
void rsrcRead(const Window &w, uint32_t (&src)[5][4], uint32_t (&dst)[3][4]) {
    for (uint32_t n = 0; n < 5; ++n) for (uint32_t i = 0; i < 4; ++i) src[n][i] = rd(w, 0x500 + 0x20 * n + 4 * i);
    for (uint32_t n = 0; n < 3; ++n) for (uint32_t i = 0; i < 4; ++i) dst[n][i] = rd(w, 0x600 + 0x20 * n + 4 * i);
}
void ipaC22() {
    bzero(&gC22, sizeof gC22);
    gC22.slot[0] = gC22.slot[1] = gC22.bank[0] = gC22.bank[1] = -1;
    Window g = {};
    if (mapWindow(g, kGsiBase, 0x1000)) {gC22.periphLo = rd(g, 0x18); gC22.periphHi = rd(g, 0x1c); unmap(g);}
    Window s = {};
    if (mapWindow(s, kIpaSmmu, kIpaSmmuLen)) {
        gC22.mapped = 1;
        AppsSmmuLock guard;
        gC22.locked = guard.ready();
        gC22.before = smmuGlobal(s);
        gC22.idr0 = rd(s, 0x20);
        uint32_t count = gC22.idr0 & 255;
        if (count > 128) count = 128;
        for (uint32_t i = 0; i < count; ++i) {
            const uint32_t smr = rd(s, 0x800 + 4 * i);
            if (!(smr & 0x80000000u)) continue;
            ++gC22.valid;
            if (gC22.nsmr < 32) {gC22.smrAt[gC22.nsmr] = i; gC22.smr[gC22.nsmr] = smr; gC22.s2cr[gC22.nsmr] = rd(s, 0xc00 + 4 * i); ++gC22.nsmr;}
        }
        if (guard.ready() && !(gC22Mask & 1)) {
            struct smmu_io io = {const_cast<uint8_t *>(s.va), ipaSmmuRd, ipaSmmuWr};
            for (int i = 0; i < 2; ++i) {
                const struct smmu_plan p = smmu_plan_bypass(&io, kIpaSid[i], 0, 1ull << 36);
                gC22.err[i] = p.error ? p.error : smmu_configure_bypass(&io, &p, kIpaSid[i]);
                gC22.slot[i] = (int32_t)p.slot;
                gC22.bank[i] = (int32_t)p.bank;
                if (gC22.err[i]) break;
            }
        }
        gC22.after = smmuGlobal(s);
        unmap(s);
    }
    Window w = {};
    if (mapWindow(w, kIpaReg, 0x1000)) {
        rsrcRead(w, gC22.src0, gC22.dst0);
        if (!(gC22Mask & 2)) {
            for (uint32_t n = 0; n < 5; ++n) for (uint32_t i = 0; i < 4; ++i) wr(w, 0x500 + 0x20 * n + 4 * i, kRsrcSrc[n][i]);
            for (uint32_t n = 0; n < 3; ++n) for (uint32_t i = 0; i < 4; ++i) wr(w, 0x600 + 0x20 * n + 4 * i, kRsrcDst[n][i]);
        }
        rsrcRead(w, gC22.src1, gC22.dst1);
        unmap(w);
    }
    gC22.run = 1;
}
int ipaC22Cmd(const char *arg, char *out, unsigned size) {
    int n = 0;
#define put(...) do {if ((unsigned)n < size) n += snprintf(out + n, size - (unsigned)n, __VA_ARGS__);} while (0)
    while (*arg == ' ') ++arg;
    if (!strncmp(arg, "mask", 4)) {
        arg += 4;
        while (*arg == ' ') ++arg;
        uint32_t m = 0;
        while (*arg >= '0' && *arg <= '9') m = m * 10 + (uint32_t)(*arg++ - '0');
        gC22Mask = m;
        put("c22 mask=%u (1 no smmu writes, 2 no rsrc writes)\n", gC22Mask);
        return n;
    }
    if (!strncmp(arg, "bcr", 3)) {  // offset of IPA_BCR before v4.5; on v5.5 it names no register, the value is only kept for the record
        Window w = {};
        if (!gIpaClk || !mapWindow(w, kIpaReg, 0x1000)) {put("c22 bcr: no ipa clock\n"); return n;}
        put("c22 bcr@1c0=%x\n", rd(w, 0x1c0));
        unmap(w);
        return n;
    }
    if (!strncmp(arg, "live", 4)) {
        if (!gIpaClk) {put("c22 live: no ipa clock\n"); return n;}
        Window s = {};
        if (mapWindow(s, kIpaSmmu, 0x1000)) {
            const SmmuGlobal x = smmuGlobal(s);
            put("smmu gfsr=%x gfar=%x_%x syn=%x/%x (sid=%x)\n", x.gfsr, x.gfar1, x.gfar0, x.syn0, x.syn1, x.syn1 & 0xffff);
            unmap(s);
        }
        Window g = {};
        if (mapWindow(g, kGsiBase, 0x50000)) {  // EE1 (modem): read only
            constexpr uint8_t ch[6] = {1, 3, 4, 5, 6, 7}, ev[3] = {3, 4, 7};
            for (const uint8_t k : ch) {
                const uint64_t o = 0x12000ull + 0x80 * k;
                put("ch%u:", k);
                for (uint32_t i = 0; i < 9; ++i) put(" %x", rd(g, o + 0x14000 + 4 * i));
                put(" | rp=%x wp=%x\n", rd(g, o + 0x14040), rd(g, o + 0x14044));
            }
            for (const uint8_t k : ev) {
                const uint64_t o = 0x12000ull + 0x80 * k;
                put("ev%u:", k);
                for (uint32_t i = 0; i < 8; ++i) put(" %x", rd(g, o + 0x1c000 + 4 * i));
                put("\n");
            }
            unmap(g);
        }
        Window w = {};
        if (mapWindow(w, kIpaReg, 0x2000)) {
            put("pipe13 ctrl=%x scnd=%x mode=%x rsrc=%x seq=%x status=%x\n", rd(w, 0x1680), rd(w, 0x1684), rd(w, 0x16a0),
                rd(w, 0x16b8), rd(w, 0x16bc), rd(w, 0x16e8));
            put("state=%x aos=%x fetch=%x dfetch=%x acl=%x tsp=%x aggr=%x/%x\n", rd(w, 0xd4), rd(w, 0xd8), rd(w, 0xc4), rd(w, 0xcc),
                rd(w, 0xd0), rd(w, 0x11c), rd(w, 0x120), rd(w, 0x124));
            unmap(w);
        }
        return n;
    }
    put("c22 run=%d mask=%u smmu map=%d lock=%d idr0=%x periph=%x_%x\n", (int)gC22.run, gC22Mask, (int)gC22.mapped, (int)gC22.locked,
        gC22.idr0, gC22.periphHi, gC22.periphLo);
    if (!gC22.run) return n;
    const SmmuGlobal *const gs[2] = {&gC22.before, &gC22.after};
    for (int i = 0; i < 2; ++i)
        put("%s scr0=%x gfsr=%x gfar=%x_%x syn=%x/%x\n", i ? "after " : "before", gs[i]->scr0, gs[i]->gfsr, gs[i]->gfar1, gs[i]->gfar0,
            gs[i]->syn0, gs[i]->syn1);
    put("smr valid=%u (i:smr/s2cr):", gC22.valid);
    for (uint32_t i = 0; i < gC22.nsmr; ++i) put(" %u:%x/%x", gC22.smrAt[i], gC22.smr[i], gC22.s2cr[i]);
    put("\n");
    for (int i = 0; i < 2; ++i)
        put("sid %x slot=%d bank=%d %s\n", kIpaSid[i], (int)gC22.slot[i], (int)gC22.bank[i],
            gC22.err[i] ? gC22.err[i] : gC22.slot[i] < 0 ? "not tried" : "ok");
    for (int n5 = 0; n5 < 5; ++n5)
        put("src%d was %x %x %x %x now %x %x %x %x\n", n5, gC22.src0[n5][0], gC22.src0[n5][1], gC22.src0[n5][2], gC22.src0[n5][3],
            gC22.src1[n5][0], gC22.src1[n5][1], gC22.src1[n5][2], gC22.src1[n5][3]);
    for (int n3 = 0; n3 < 3; ++n3)
        put("dst%d was %x %x %x %x now %x %x %x %x\n", n3, gC22.dst0[n3][0], gC22.dst0[n3][1], gC22.dst0[n3][2], gC22.dst0[n3][3],
            gC22.dst1[n3][0], gC22.dst1[n3][1], gC22.dst1[n3][2], gC22.dst1[n3][3]);
#undef put
    return n;
}
// In modemStart after the rails, before the modem's own images (Android: the IPA driver and ipa_fws come up in early boot).
void ipaPrepare() {
    const uint32_t f = gMFlags;
    if (f & 8192) return;
    const int v = ipaVote();
    native_modem_ipa[IVote] = v;
    if (v) {inoteV("vote:", v); return;}
    gIpaClk = true;
    istep(1);
    if (!(f & (134217728u | 1073741824u))) ipaSmem497();  // c18
    if (!(f & (134217728u | 536870912u)) && gP2pIpa >= 0) {  // c18: clock valid | enabled before any query
        qcom_smp2p_update(&gP2pM, gP2pIpa, 3u, 3u);
        native_modem_ipa[IP2pOut] = 3;
    }
    IODelay(200);
    if (!(f & 16384)) {
        Window w = {};
        if (mapWindow(w, kIpaReg, 0x1000)) {
            native_modem_ipa[IFlav] = (int32_t)rd(w, 0x00);    // FLAVOR_0
            native_modem_ipa[IHwVer] = (int32_t)rd(w, 0x40);   // COMP_HW_VERSION
            native_modem_ipa[IVer] = (int32_t)rd(w, 0x44);     // IPA_VERSION
            native_modem_ipa[IRoute] = (int32_t)rd(w, 0x54);   // ROUTE (what c9 read)
            const uint32_t comp = rd(w, 0x48);
            native_modem_ipa[IComp0] = (int32_t)comp;
            wr(w, 0x48, comp | 1u << 7 | 1u << 8);             // GSI_MULTI_INORDER_RD_DIS | _WR_DIS
            wr(w, 0x70, 0);                                    // QSB_MAX_WRITES: unlimited
            wr(w, 0x74, 12u | 8u << 4);                        // QSB_MAX_READS: QMB0 12, QMB1 8
            wr(w, 0x4b0, 0);                                   // TIMERS_XO_CLK_DIV_CFG off
            wr(w, 0x4ac, 14u << 8 | 24u << 16);                // QTIME_TIMESTAMP_CFG: TAG lsb 14, NAT lsb 24
            wr(w, 0x4b4, 3u | 4u << 3 | 5u << 6 | 5u << 9);    // PULSE_GRAN 100us / 1ms / 10ms / 10ms
            wr(w, 0x4b0, 191u);                                // XO div 192
            wr(w, 0x4b0, 1u << 31 | 191u);                     //  + enable
            native_modem_ipa[IComp1] = (int32_t)rd(w, 0x48);
            const uint32_t sms = rd(w, 0x5c);                  // SHARED_MEM_SIZE (v5.5)
            unmap(w);
            native_modem_ipa[ISms] = (int32_t)sms;
            gIpaMemOff = 8u * (sms >> 16);
            native_modem_ipa[IMemOff] = (int32_t)gIpaMemOff;
            istep(2);
        } else inoteV("reg:", -12);
    }
    if (!(f & 32768)) {
        const int rc = ipaFwLoad();
        native_modem_ipa[IPas] = rc;
        if (!rc) istep(4);
    }
    ipaSramInit();  // c21
    ipaC22();       // c22: SMMU pass-through for the IPA streams, resource-group limits
    if(!c30.tried && !(f&32768)) {c30.tried=true; c30.cold=cCold();}
}
// After the modem's slave-kernel entry, on every smp2p event: the modem's clock query answered with valid | enabled.
void ipaSmp2p() {
    uint32_t value = 0, changed = 0;
    if (qcom_smp2p_service(&gP2pM, "ipa", &value, &changed)) kickMSmp2p();
    native_modem_ipa[IP2pIn] = (int32_t)value;
    if (!changed) return;
    icount(IP2pChg);
    inoteAt("p2p:", value, ipaMs());
    if (value & changed) {
        const uint32_t out = 1u | (gIpaClk ? 2u : 0u);
        if (qcom_smp2p_update(&gP2pM, gP2pIpa, 3u, out)) kickMSmp2p();
        native_modem_ipa[IP2pOut] = (int32_t)out;
    }
}
void ipaHex(const char *tag, const uint8_t *m, uint32_t len) {  // "<tag><msg id>/<length>:<first TLV bytes>"
    char t[44];
    int k = snprintf(t, sizeof t, "%x/%u:", len >= 5 ? g16(m + 3) : 0, len);
    for (uint32_t i = 7; i < len && i < 7 + 12 && k + 2 < (int)sizeof t; ++i) k += snprintf(t + k, sizeof t - (size_t)k, "%02x", m[i]);
    hnoteTo(native_modem_ipa_text, sizeof native_modem_ipa_text, tag, t, (size_t)(k > 0 ? k : 0));
}
// c29: full capture of the modem's other requests to our 0x31 server (expected 0x23 INSTALL_FILTER_RULE / 0x27), read by "MODEM ipa q".
void ipaQSave(uint32_t sn, uint32_t sp, const uint8_t *m, uint32_t len) {
    const uint32_t i = gIpaQN;
    if (i >= kIpaQMax) {++gIpaQDrop; return;}
    memcpy(gIpaQBuf[i], m, len < kIpaQBytes ? len : kIpaQBytes);
    gIpaQLen[i] = len; gIpaQId[i] = g16(m + 3); gIpaQTxn[i] = g16(m + 1); gIpaQSrc[i] = sn << 16 | (sp & 0xffff); gIpaQMs[i] = ipaMs();
    __atomic_store_n(&gIpaQN, i + 1, __ATOMIC_RELEASE);
}
void ipaIndicate() {  // upstream ipa_qmi_ready + ipa_qmi_indication
    if (!gIpaIndWanted || gIpaIndSent || !gIpaModemReady || !gIpaUcReady) return;
    Msg m;
    qmiBegin(m, 0, 0x22);
    m.b[0] = 4;  // indication
    qmiResult(m, 0, 0);
    qmiSend(m, kPortIpa, gIpaIndNode, gIpaIndPort);
    gIpaIndSent = true;
    icount(IIndTx);
    istep(128);
}
// Requests from the modem to our 0x31 server.
void ipaSrv(uint32_t sn, uint32_t sp, const uint8_t *m, uint32_t len) {
    icount(IRx);
    if (len < 7 || m[0] != 0) {ipaHex("?", m, len); return;}
    const uint32_t id = g16(m + 3);
    ipaHex("Q:", m, len);
    if (id == 0x20) {icount(IIndReg); gIpaIndWanted = true; gIpaIndNode = sn; gIpaIndPort = sp; if (gIpaIndRegAt < 0) gIpaIndRegAt = ipaMs();}
    else if (id == 0x35) {icount(IDrvCmpl); gIpaUcReady = true; native_modem_ipa[IDrvMs] = ipaMs();}
    else {icount(IReqOther); ipaQSave(sn, sp, m, len);}  // c29
    Msg r;
    qmiBegin(r, g16(m + 1), id);
    if(id==0x23) {
        if(cEX(sn,sp,m,len)) {qmiResult(r,0,0); qmiTlv(r,0x11,c30.ids,sizeof c30.ids);}
        else {cClose(); cStage(-1); qmiResult(r,1,kQmiErrNotSupported);}
    } else qmiResult(r,0,0);
    qmiSend(r, kPortIpa, sn, sp);
    ipaIndicate();
    if (id == 0x20) ipaMaybeInit();  // c18
}
// Responses and indications to our client port (the INIT_DRIVER transaction).
void ipaCli(uint32_t sn, uint32_t sp, const uint8_t *m, uint32_t len) {
    icount(IRx);
    if (len < 7) {ipaHex("?", m, len); return;}
    const uint32_t id = g16(m + 3);
    ipaHex(m[0] == 2 ? "R:" : "N:", m, len);
    {   // c18: every reply / indication on the INIT_DRIVER client: TLV list + hex of up to 64 payload bytes
        size_t at = strlen(gIpaReply);
        int k = snprintf(gIpaReply + at, sizeof gIpaReply - at, "[%d] %c id=%x len=%u tlv=", (int)ipaMs(), m[0] == 2 ? 'R' : 'N', id, len);
        at += k > 0 ? (size_t)k : 0;
        for (uint32_t p = 7; p + 3 <= len && at + 12 < sizeof gIpaReply;) {
            const uint32_t n = g16(m + p + 1);
            k = snprintf(gIpaReply + at, sizeof gIpaReply - at, "%x/%u,", m[p], n);
            at += k > 0 ? (size_t)k : 0;
            p += 3 + n;
        }
        for (uint32_t p = 7; p < len && p < 7 + 64 && at + 4 < sizeof gIpaReply; ++p) at += (size_t)snprintf(gIpaReply + at, sizeof gIpaReply - at, "%02x", m[p]);
        if (at + 2 < sizeof gIpaReply) {gIpaReply[at++] = '\n'; gIpaReply[at] = 0;}
    }
    if(id==0x24 && cStage()==3 && m[0]==2 && g16(m+1)==2 && sn==c30.node24 && sp==c30.port24) {
        c30.result=len==14 && g16(m+5)==7 && m[7]==2 && g16(m+8)==4 ? g32(m+10) : ~0u;
        cStage(c30.result || ipaMs()-c30.sentAt>10000 ? -4 : 4);
    }
    if (m[0]==2 && id==0x21 && gIpaInitSent && sn==gIpaSrvNode && sp==gIpaSrvPort && g16(m+1)==1 && g16(m+5)==len-7) {
        Tlv t = {};
        const uint32_t res = tlv(m, len, 2, t) && t.n >= 4 ? (g16(t.v) << 16 | g16(t.v + 2)) : 0xffffffffu;
        native_modem_ipa[IInitRes] = (int32_t)res;
        native_modem_ipa[IInitMs] = ipaMs();
        gIpaModemReady = true;
        istep(64);
        ipaIndicate();
    }
}
// ---- c11: Sony AP services (ta_qmi_service 0xe3 TA / 0xe4 MiscTA, mlog_qmi_service 0xe6; c11prep/qmi-msgtab.txt). Responses carry
// only the mandatory TLV 0x01 u32 status (0 = ok). Every request goes to native_modem_r11_req ("svc.id@ms/len:hex32"), e6 01 text to
// native_modem_r11_mlog ("[ms] t1/t2 t5 t3:t4: t6"), the last one also to native_modem_r11_mlast.
void r11Append(char *buf, size_t cap, const char *s, size_t n, int drop) {
    const size_t at = strlen(buf);
    if (at + n + 1 >= cap) {rcount(drop); return;}
    memcpy(buf + at, s, n);
    buf[at + n] = 0;
}
// A printable copy of a QMI string / array value: a u16 or u8 length prefix that matches is dropped, a final NUL too.
void r11Clean(char *dst, size_t cap, const uint8_t *v, uint32_t n) {
    if (n >= 2 && g16(v) == n - 2) {v += 2; n -= 2;} else if (n >= 1 && v[0] == n - 1) {v += 1; n -= 1;}
    while (n && !v[n - 1]) --n;
    size_t k = 0;
    for (uint32_t i = 0; i < n && k + 1 < cap; ++i) dst[k++] = (v[i] >= 32 && v[i] < 127) ? (char)v[i] : '.';
    dst[k] = 0;
}
void sonyMlog(const uint8_t *m, uint32_t len, int32_t ms) {
    static char s3[100], s5[40], s6[360], e[560];
    rcount(KMlog);
    Tlv t = {};
    const uint32_t a1 = tlv(m, len, 1, t) && t.n >= 4 ? g32(t.v) : 0, a2 = tlv(m, len, 2, t) && t.n >= 4 ? g32(t.v) : 0;
    const uint32_t ln = tlv(m, len, 4, t) && t.n >= 4 ? g32(t.v) : 0;
    s3[0] = s5[0] = s6[0] = 0;
    if (tlv(m, len, 3, t)) r11Clean(s3, sizeof s3, t.v, t.n);
    if (tlv(m, len, 5, t)) r11Clean(s5, sizeof s5, t.v, t.n);
    if (tlv(m, len, 6, t)) r11Clean(s6, sizeof s6, t.v, t.n);
    int k = snprintf(e, sizeof e, "[%d] %u/%u %s %s:%u: %s\n", (int)ms, a1, a2, s5, s3, ln, s6);
    if (k <= 0) return;
    if (k >= (int)sizeof e) {k = (int)sizeof e - 1; e[k - 1] = '\n';}
    // Preserve long fields separately, keeping sq compatible and bounded.
    static char full[kIpcIntent+160];
    unsigned used=snprintf(full,sizeof full,"[%d] %u/%u line=%u ",ms,a1,a2,ln);
    const unsigned fields[]={5,3,6};
    for(unsigned field:fields){
        if(tlv(m,len,field,t)){
            r11Clean(full+used,sizeof full-used,t.v,t.n);
            used+=strlen(full+used);
        }
        full[used++]=field==6?'\n':' ';
    }
    lossLine(full,used);
    r11Append(native_modem_r11_mlog, sizeof native_modem_r11_mlog, e, (size_t)k, KMlogDrop);
    strlcpy(native_modem_r11_mlast, e, sizeof native_modem_r11_mlast);
}
// ---- c16: e4 (MiscTA) tracker + full TA.img backfill (flag 33554432; status=5 UNIT_NOT_FOUND for absent units, 67108864 -> status=1) ----
#include "ModemTaData.inc"
enum {KE4Hit = 26, KProvSent = 27, KE4Miss = 28, KE4Wr = 29};
struct E4U {uint16_t id; uint32_t unit, n; int32_t first, last;};
constexpr unsigned kE4N = 32;
E4U gE4u[kE4N];
unsigned gE4used, gE4over;
uint8_t gTa9c7[256];
uint32_t gTa9c7Len;
void taReset() {
    gTa9c7Len = sizeof kTa09c7 <= sizeof gTa9c7 ? (uint32_t)sizeof kTa09c7 : (uint32_t)sizeof gTa9c7;
    memcpy(gTa9c7, kTa09c7, gTa9c7Len);
}
void e4Note(uint32_t id, uint32_t unit, int32_t ms) {
    for (unsigned i = 0; i < gE4used; ++i) if (gE4u[i].id == id && gE4u[i].unit == unit) {++gE4u[i].n; gE4u[i].last = ms; return;}
    if (gE4used >= kE4N) {++gE4over; return;}
    gE4u[gE4used++] = E4U{(uint16_t)id, unit, 1, ms, ms};
}
struct TaU {uint32_t unit, n; const uint8_t *d;};
const TaU kTaU[] = {  // c17: 108 units
    {0x07d2, (uint32_t)sizeof kTa07d2, kTa07d2},
    {0x07d3, (uint32_t)sizeof kTa07d3, kTa07d3},
    {0x07da, (uint32_t)sizeof kTa07da, kTa07da},
    {0x07e0, (uint32_t)sizeof kTa07e0, kTa07e0},
    {0x07e5, (uint32_t)sizeof kTa07e5, kTa07e5},
    {0x07ea, (uint32_t)sizeof kTa07ea, kTa07ea},
    {0x07eb, (uint32_t)sizeof kTa07eb, kTa07eb},
    {0x07ec, (uint32_t)sizeof kTa07ec, kTa07ec},
    {0x07ed, (uint32_t)sizeof kTa07ed, kTa07ed},
    {0x07ee, (uint32_t)sizeof kTa07ee, kTa07ee},
    {0x07ef, (uint32_t)sizeof kTa07ef, kTa07ef},
    {0x07f0, (uint32_t)sizeof kTa07f0, kTa07f0},
    {0x07f1, (uint32_t)sizeof kTa07f1, kTa07f1},
    {0x07f2, (uint32_t)sizeof kTa07f2, kTa07f2},
    {0x07f7, (uint32_t)sizeof kTa07f7, kTa07f7},
    {0x07f9, (uint32_t)sizeof kTa07f9, kTa07f9},
    {0x0805, (uint32_t)sizeof kTa0805, kTa0805},
    {0x0807, (uint32_t)sizeof kTa0807, kTa0807},
    {0x084f, (uint32_t)sizeof kTa084f, kTa084f},
    {0x0851, (uint32_t)sizeof kTa0851, kTa0851},
    {0x087a, (uint32_t)sizeof kTa087a, kTa087a},
    {0x087b, (uint32_t)sizeof kTa087b, kTa087b},
    {0x089a, (uint32_t)sizeof kTa089a, kTa089a},
    {0x089f, (uint32_t)sizeof kTa089f, kTa089f},
    {0x08a1, (uint32_t)sizeof kTa08a1, kTa08a1},
    {0x08a2, (uint32_t)sizeof kTa08a2, kTa08a2},
    {0x08b3, (uint32_t)sizeof kTa08b3, kTa08b3},
    {0x08b4, (uint32_t)sizeof kTa08b4, kTa08b4},
    {0x08b5, (uint32_t)sizeof kTa08b5, kTa08b5},
    {0x08b8, (uint32_t)sizeof kTa08b8, kTa08b8},
    {0x08b9, (uint32_t)sizeof kTa08b9, kTa08b9},
    {0x08bc, (uint32_t)sizeof kTa08bc, kTa08bc},
    {0x08be, (uint32_t)sizeof kTa08be, kTa08be},
    {0x08fd, (uint32_t)sizeof kTa08fd, kTa08fd},
    {0x0906, (uint32_t)sizeof kTa0906, kTa0906},
    {0x0907, (uint32_t)sizeof kTa0907, kTa0907},
    {0x090e, (uint32_t)sizeof kTa090e, kTa090e},
    {0x090f, (uint32_t)sizeof kTa090f, kTa090f},
    {0x091a, (uint32_t)sizeof kTa091a, kTa091a},
    {0x09a0, (uint32_t)sizeof kTa09a0, kTa09a0},
    {0x09a1, (uint32_t)sizeof kTa09a1, kTa09a1},
    {0x09a2, (uint32_t)sizeof kTa09a2, kTa09a2},
    {0x09a9, (uint32_t)sizeof kTa09a9, kTa09a9},
    {0x09ba, (uint32_t)sizeof kTa09ba, kTa09ba},
    {0x09bd, (uint32_t)sizeof kTa09bd, kTa09bd},
    {0x09c7, (uint32_t)sizeof kTa09c7, kTa09c7},
    {0x09f6, (uint32_t)sizeof kTa09f6, kTa09f6},
    {0x09fb, (uint32_t)sizeof kTa09fb, kTa09fb},
    {0x09fc, (uint32_t)sizeof kTa09fc, kTa09fc},
    {0x0a00, (uint32_t)sizeof kTa0a00, kTa0a00},
    {0x0a08, (uint32_t)sizeof kTa0a08, kTa0a08},
    {0x0af1, (uint32_t)sizeof kTa0af1, kTa0af1},
    {0x0af6, (uint32_t)sizeof kTa0af6, kTa0af6},
    {0x125c, (uint32_t)sizeof kTa125c, kTa125c},
    {0x125d, (uint32_t)sizeof kTa125d, kTa125d},
    {0x125e, (uint32_t)sizeof kTa125e, kTa125e},
    {0x125f, (uint32_t)sizeof kTa125f, kTa125f},
    {0x1260, (uint32_t)sizeof kTa1260, kTa1260},
    {0x1261, (uint32_t)sizeof kTa1261, kTa1261},
    {0x1262, (uint32_t)sizeof kTa1262, kTa1262},
    {0x1263, (uint32_t)sizeof kTa1263, kTa1263},
    {0x1264, (uint32_t)sizeof kTa1264, kTa1264},
    {0x1265, (uint32_t)sizeof kTa1265, kTa1265},
    {0x1266, (uint32_t)sizeof kTa1266, kTa1266},
    {0x1267, (uint32_t)sizeof kTa1267, kTa1267},
    {0x1268, (uint32_t)sizeof kTa1268, kTa1268},
    {0x1269, (uint32_t)sizeof kTa1269, kTa1269},
    {0x126a, (uint32_t)sizeof kTa126a, kTa126a},
    {0x126b, (uint32_t)sizeof kTa126b, kTa126b},
    {0x126c, (uint32_t)sizeof kTa126c, kTa126c},
    {0x127a, (uint32_t)sizeof kTa127a, kTa127a},
    {0x127b, (uint32_t)sizeof kTa127b, kTa127b},
    {0x127c, (uint32_t)sizeof kTa127c, kTa127c},
    {0x127d, (uint32_t)sizeof kTa127d, kTa127d},
    {0x12f2, (uint32_t)sizeof kTa12f2, kTa12f2},
    {0x131c, (uint32_t)sizeof kTa131c, kTa131c},
    {0x1324, (uint32_t)sizeof kTa1324, kTa1324},
    {0x1325, (uint32_t)sizeof kTa1325, kTa1325},
    {0x1326, (uint32_t)sizeof kTa1326, kTa1326},
    {0x1328, (uint32_t)sizeof kTa1328, kTa1328},
    {0x1329, (uint32_t)sizeof kTa1329, kTa1329},
    {0x132c, (uint32_t)sizeof kTa132c, kTa132c},
    {0x132d, (uint32_t)sizeof kTa132d, kTa132d},
    {0x1332, (uint32_t)sizeof kTa1332, kTa1332},
    {0x1333, (uint32_t)sizeof kTa1333, kTa1333},
    {0x1334, (uint32_t)sizeof kTa1334, kTa1334},
    {0x1335, (uint32_t)sizeof kTa1335, kTa1335},
    {0x1336, (uint32_t)sizeof kTa1336, kTa1336},
    {0x133c, (uint32_t)sizeof kTa133c, kTa133c},
    {0x1351, (uint32_t)sizeof kTa1351, kTa1351},
    {0x1352, (uint32_t)sizeof kTa1352, kTa1352},
    {0x1353, (uint32_t)sizeof kTa1353, kTa1353},
    {0x1354, (uint32_t)sizeof kTa1354, kTa1354},
    {0x1355, (uint32_t)sizeof kTa1355, kTa1355},
    {0x1356, (uint32_t)sizeof kTa1356, kTa1356},
    {0x135d, (uint32_t)sizeof kTa135d, kTa135d},
    {0x1363, (uint32_t)sizeof kTa1363, kTa1363},
    {0x1364, (uint32_t)sizeof kTa1364, kTa1364},
    {0x1365, (uint32_t)sizeof kTa1365, kTa1365},
    {0x1366, (uint32_t)sizeof kTa1366, kTa1366},
    {0x1369, (uint32_t)sizeof kTa1369, kTa1369},
    {0x136a, (uint32_t)sizeof kTa136a, kTa136a},
    {0x137e, (uint32_t)sizeof kTa137e, kTa137e},
    {0x2710, (uint32_t)sizeof kTa2710, kTa2710},
    {0x271b, (uint32_t)sizeof kTa271b, kTa271b},
    {0x271c, (uint32_t)sizeof kTa271c, kTa271c},
    {0x272a, (uint32_t)sizeof kTa272a, kTa272a},
    {0x2774, (uint32_t)sizeof kTa2774, kTa2774},
};
bool taLookup(uint32_t unit, const uint8_t *&d, uint32_t &n) {
    if (unit == 0x09c7 && gTa9c7Len) {d = gTa9c7; n = gTa9c7Len; return true;}
    for (const TaU &u : kTaU) if (u.unit == unit) {d = u.d; n = u.n; return true;}
    return false;
}
unsigned e4Text(char *out, unsigned size) {
    char s9[72];
    uint32_t sn = gTa9c7Len < 64 ? gTa9c7Len : 64;
    for (uint32_t i = 0; i < sn; ++i) s9[i] = (gTa9c7[i] >= 32 && gTa9c7[i] < 127) ? (char)gTa9c7[i] : '.';
    s9[sn] = 0;
    int n = snprintf(out, size, "e4 used=%u over=%u hit=%d miss=%d wr=%d 9c7[%u]=%s\n", gE4used, gE4over,
                     (int)native_modem_r11[KE4Hit], (int)native_modem_r11[KE4Miss], (int)native_modem_r11[KE4Wr], gTa9c7Len, s9);
    for (unsigned i = 0; i < gE4used && n > 0 && (unsigned)n < size; ++i)
        n += snprintf(out + n, size - (unsigned)n, "e4.%x unit=%x n=%u first=%d last=%d\n", gE4u[i].id, gE4u[i].unit, gE4u[i].n, (int)gE4u[i].first, (int)gE4u[i].last);
    return n < 0 ? 0 : ((unsigned)n < size ? (unsigned)n : size - 1);
}
void sonySrv(uint32_t svc, uint32_t port, uint32_t sn, uint32_t sp, const uint8_t *m, uint32_t len) {
    const int32_t ms = ipaMs();
    rcount(svc == 0xe3 ? KE3 : svc == 0xe4 ? KE4 : KE6);
    const uint32_t id = len >= 5 ? g16(m + 3) : 0xffff;
    native_modem_r11[KLastSvc] = (int32_t)svc;
    native_modem_r11[KLastId] = (int32_t)id;
    native_modem_r11[KLastMs] = ms;
    {
        char e[128];
        int k = snprintf(e, sizeof e, "%x.%x@%d/%u:", svc, id, (int)ms, len);
        for (uint32_t i = 0; i < len && i < 32 && k > 0 && k + 4 < (int)sizeof e; ++i) k += snprintf(e + k, sizeof e - (size_t)k, "%02x", m[i]);
        if (k > 0 && k + 1 < (int)sizeof e) {e[k++] = '\n'; r11Append(native_modem_r11_req, sizeof native_modem_r11_req, e, (size_t)k, KReqDrop);}
    }
    if (len < 7 || m[0] != 0) {rcount(KOther); return;}  // only requests are answered
    uint32_t e4unit = 0xffffffffu;  // c15
    {Tlv t1 = {}; if (svc == 0xe4 && tlv(m, len, 1, t1) && t1.n >= 4) {e4unit = g32(t1.v); e4Note(id, e4unit, ms);}}
    BigMsg &r = gSonyMsg;
    qmiBeginBig(r, g16(m + 1), id);
    const uint8_t z[4] = {0, 0, 0, 0};
    bool readish = false;
    uint32_t extra = 4;  // the 0x10 TLV with flag 8388608: u32 0, or an empty u16-counted array
    if (svc == 0xe3) {
        if (id == 3 || id == 9) readish = true;
        else if (id == 4 || id == 5) {readish = true; extra = 2;}
        else if (id < 1 || id > 9) rcount(KOther);
    } else if (svc == 0xe4) {
        if (id == 1) readish = true;
        else if (id == 2) {readish = true; extra = 2;}
        else if ((id == 3 || id == 4) && (gMFlags & 33554432) && e4unit == 0x09c7) {
            Tlv t2 = {};
            if (tlv(m, len, 2, t2) && t2.n >= 2) {
                uint32_t wn = g16(t2.v);
                if (wn > t2.n - 2) wn = t2.n - 2;
                if (wn > sizeof gTa9c7) wn = sizeof gTa9c7;
                if (wn) memcpy(gTa9c7, t2.v + 2, wn);
                gTa9c7Len = wn;
                rcount(KE4Wr);
            }
        } else if (id < 1 || id > 5) rcount(KOther);
    } else {
        if (id == 1) sonyMlog(m, len, ms);
        else if (id == 2) {qmiTlvBig(r, 1, z, 4); qmiTlvBig(r, 2, z, 4); qmiSendBig(r, port, sn, sp); return;}  // log_filter 0, 0
        else rcount(KOther);
    }
    const uint8_t *td = nullptr;
    uint32_t tn = 0;
    const bool taOn = svc == 0xe4 && (id == 1 || id == 2) && (gMFlags & 33554432) && e4unit != 0xffffffffu;
    if (taOn && taLookup(e4unit, td, tn)) {  // c16: status 0 + size (id 1: u32) / data (id 2: u16 count + raw bytes)
        qmiTlvBig(r, 1, z, 4);
        if (id == 1) {uint8_t s[4]; p32(s, tn); qmiTlvBig(r, 0x10, s, 4);}
        else qmiTlvArr16Big(r, 0x10, td, tn);
        rcount(KE4Hit);
    } else if (taOn) {  // genuinely absent in TA.img -> MISCTA_ERR_UNIT_NOT_FOUND (5), or 1 with flag 67108864
        uint8_t s[4];
        p32(s, (gMFlags & 67108864) ? 1u : 5u);
        qmiTlvBig(r, 1, s, 4);
        rcount(KE4Miss);
    } else if (readish && !(gMFlags & 8388608)) {uint8_t s[4]; p32(s, 1); qmiTlvBig(r, 1, s, 4);}
    else {
        qmiTlvBig(r, 1, z, 4);
        if (readish) qmiTlvBig(r, 0x10, z, extra);
    }
    qmiSendBig(r, port, sn, sp);
}
// ---- c11: the last 64 modem QRTR messages with ms since READY. kind 1 ctrl {cmd, svc, ins}; 2 data {dst port, bytes 0..3, 4..7
// big-endian = wire order}; 3 GLINK intent request {count, last size, granted}; 4 oversize drop {count, last, max}; 5 data into no intent.
struct Ev {int32_t ms; uint16_t kind, len; uint32_t a, b, c;};
constexpr unsigned kRing = 64;
Ev gRing[kRing];
uint32_t gRingN, gSeenIreq, gSeenOver, gSeenNoint;
void ring(uint32_t kind, uint32_t len, uint32_t a, uint32_t b, uint32_t c) {
    if (gMFlags & 2097152) return;
    const int32_t ms = ipaMs();
    gRing[gRingN % kRing] = Ev{ms, (uint16_t)kind, (uint16_t)(len > 0xffff ? 0xffff : len), a, b, c};
    if (!gRingN) native_modem_r11[KRingFirst] = ms;
    native_modem_r11[KRingLast] = ms;
    native_modem_r11[KRingN] = (int32_t)++gRingN;
}
uint32_t be32(const uint8_t *p, uint32_t n, uint32_t at) {
    uint32_t v = 0;
    for (uint32_t i = 0; i < 4; ++i) v = v << 8 | (at + i < n ? p[at + i] : 0);
    return v;
}
void putBounds(Msg &m, uint8_t type, uint32_t a, uint32_t b) {uint8_t v[8]; p32(v, a); p32(v + 4, b); qmiTlv(m, type, v, 8);}
void putU32(Msg &m, uint8_t type, uint32_t a) {uint8_t v[4]; p32(v, a); qmiTlv(m, type, v, 4);}
// IPA v5.5 shared memory (ipam.ko .rodata = upstream ipa_data-v5.5.c): offsets from the start of IPA SRAM, plus mem_offset.
void ipaSendInit(uint32_t node, uint32_t port) {
    const uint32_t o = gIpaMemOff;
    const bool leg = gMFlags & 134217728u;  // c18: c17 body
    Msg m;
    qmiBegin(m, 1, 0x21);
    m.b[0] = 0;  // request
    putU32(m, 0x10, 3);                                       // platform_type MSM_ANDROID
    putBounds(m, 0x11, o + 0x1708, o + 0x1708 + 0x240 - 1);   // MODEM_HEADER
    putBounds(m, 0x12, o + 0x1528, 10);                       // V4_ROUTE, last modem index
    putBounds(m, 0x13, o + 0x1668, 10);                       // V6_ROUTE
    putU32(m, 0x14, o + 0x1308);                              // V4_FILTER
    putU32(m, 0x15, o + 0x1408);                              // V6_FILTER
    putBounds(m, 0x16, o + 0x3898, 0xd48);                    // MODEM {start, size}
    putU32(m, 0x17, leg ? 23 : 24);                           // ctrl_comm_dest_end_pt = ep_mapping(APPS_WAN_CONS), v5.5: 24
    if (leg) {const uint8_t z = 0; qmiTlv(m, 0x18, &z, 1);}   // is_ssr_bootup: ipam sends it only when set
    putBounds(m, 0x19, o + 0x1b40, o + 0x1b40 + 0xb20 - 1);   // MODEM_PROC_CTX
    putBounds(m, 0x1b, o + 0x1488, 10);                       // V4_ROUTE_HASHED
    putBounds(m, 0x1c, o + 0x15c8, 10);                       // V6_ROUTE_HASHED
    putU32(m, 0x1d, o + 0x1288);                              // V4_FILTER_HASHED
    putU32(m, 0x1e, o + 0x1388);                              // V6_FILTER_HASHED
    putU32(m, 0x1f, o + 0x2868); putU32(m, 0x20, 0x60);       // STATS_QUOTA_MODEM
    putU32(m, 0x21, o + 0x3870); putU32(m, 0x22, 0x20);       // STATS_DROP
    if (!leg) {  // c18
        uint8_t v[10];
        p32(v, o + 0x2cd0); p32(v + 4, 0x340); v[8] = 0x80; v[9] = 0xb3;
        qmiTlv(m, 0x23, v, 10);                                   // hw_fiter_stats_info
        putBounds(m, 0x24, 0, 0xb000);                            // smem_info {start 0, size} (c19: dts 0xb000)
        if (gIpaS497Pa) putBounds(m, 0x25, gIpaS497Pa, 0x800);    // per_stats_smem_info
    }
    gIpaInitLen = m.n;
    gIpaInitAt = ipaMs();
    gSramSnap = ipaSramSum(gSramX0, gSramN0);  // c20
    qmiSend(m, kPortIpaC, node, port);
    gIpaInitSent = true;
    icount(IInitTx);
    istep(32);
    inoteAt("init:", m.n, ipaMs());
}
// A NEW_SERVER from the modem: 0x31 instance 2 (instance field 0x201) is its IPA QMI service.
void ipaServerSeen(uint32_t svc, uint32_t ins, uint32_t node, uint32_t port) {
    if (svc != kSvcIpa || ins != 0x201) return;
    native_modem_ipa[ISrvNode] = (int32_t)node;
    native_modem_ipa[ISrvPort] = (int32_t)port;
    gIpaSrvNode = node; gIpaSrvPort = port; gIpaSrvKnown = true;  // c18
    ipaMaybeInit();
}
void ipaMaybeInit() {  // c18: INIT_DRIVER once the modem server is known and (default) the modem sent INDICATION_REGISTER
    if (c30.cold!=1 || c30.closed || !gIpaSrvKnown || (gMFlags & (131072 | 262144)) || gIpaInitSent) return;
    if (!(gMFlags & (134217728u | 268435456u)) && !gIpaIndWanted) return;
    ipaSendInit(gIpaSrvNode, gIpaSrvPort);
}

// ---- c14: AP-side QMI client (read-only queries + manual ONLINE). Requests leave from hlosService on the DSP thread; the USB thread
// only sets gQmiMask. Every response is parsed into native_modem_qmi ("[ms] name txn= res= err= len= tlv=type/len,... + fields"). ----
constexpr uint32_t kPortQc = 0x400b;
enum {KQSent = 22, KQRx, KQTo, KQInd};
struct QReq {uint8_t svc; uint16_t id; const char *name;};
// The pump sends the lowest set bit first, so the index order is the send order of each pdn segment. 0..7 are the qmi/online/prov masks.
enum {QDpm = 8, QWda, QDsdBind, QWdsBind, QBindMux, QIpFam,   // c23 "pdn setup"
      QDataOn, QDsdSys, QDds, QDefProf, QProfList, QProfGet,  // "pdn data" = DataOn+DsdSys, "pdn q" = DsdSys..ProfGet
      QStop, QStart, QPkt, QRuntime,                          // "pdn stop" = Stop+Pkt, "pdn dial" = Start+Pkt+Runtime
      QDdsSw, QProfGet2,                                      // c24: "pdn dds" = DdsSw (then Dds); "pdn q" adds ProfGet2
      QPktStats, QIpaStats, QIpaApnStats, QWdaGet};           // c33: read-only WDS+IPA stats; c34: WDA_GET_DATA_FORMAT
const QReq kQ[] = {{2, 0x2e, "dms.set_opmode"}, {2, 0x2d, "dms.opmode"}, {2, 0x25, "dms.ids"}, {0xb, 0x2f, "uim.card"},
                   {0xb, 0x47, "uim.slots"}, {3, 0x24, "nas.serving"}, {3, 0x4f, "nas.signal"}, {0xb, 0x38, "uim.prov"},
                   {0x2f, 0x20, "dpm.open_port"}, {0x1a, 0x20, "wda.set_format"}, {0x2a, 0x27, "dsd.bind_sub"},
                   {1, 0xaf, "wds.bind_sub"}, {1, 0xa2, "wds.bind_mux"}, {1, 0x4d, "wds.set_ipfam"},
                   {0x2a, 0x34, "dsd.notify_data"}, {0x2a, 0x24, "dsd.sys_status"}, {0x2a, 0x4f, "dsd.dds"},
                   {1, 0x49, "wds.def_profile"}, {1, 0x2a, "wds.profile_list"}, {1, 0x2b, "wds.profile_get"},
                   {1, 0x21, "wds.stop"}, {1, 0x20, "wds.start"}, {1, 0x22, "wds.pkt_status"}, {1, 0x2d, "wds.runtime"},
                   {0x2a, 0x4e, "dsd.switch_dds"}, {1, 0x2b, "wds.profile_get2"},
                   {1, 0x24, "wds.pkt_stats"}, {0x31, 0x30, "ipa.data_stats"}, {0x31, 0x31, "ipa.apn_stats"},
                   {0x1a, 0x21, "wda.get_format"}, {0xb,0x42,"uim.isdr"}};
constexpr unsigned kQN = sizeof kQ / sizeof kQ[0];
static_assert(kQN == QWdaGet + 2 && kQN==31, "kQ order");
struct QPeer {uint32_t svc, node, port, ins; bool on;};
QPeer gQp[8] = {{2, 0, 0, 0, false}, {3, 0, 0, 0, false}, {0xb, 0, 0, 0, false}, {1, 0, 0, 0, false}, {0x1a, 0, 0, 0, false},
                {0x2f, 0, 0, 0, false}, {0x2a, 0, 0, 0, false}, {0x31, 0, 0, 0, false}};  // c18: +WDS/WDA/DPM; c23: +DSD; c33: +IPA(0x201)
uint32_t gQmiAgg = 5, gQmiProfile, gQmiHandle;  // c23: WDA aggregation (setup 5|9), START profile (0: APN 3gnet), packet data handle
uint32_t gQmiDdsType = 1;                       // c24: DSD switch type, 0 permanent 1 temporary
uint32_t gQmiWdaDlN = 63, gQmiWdaDlSz = 64844, gQmiWdaUl;  // c34: WDA DL/UL max override
char gQmiApn[32];                               // c34: custom APN for "pdn dial a:<apn>"
uint32_t gQmiNode, gQmiPort;                    // c23: where the pending request went
volatile uint32_t gQmiMask;
volatile bool gQmiFresh;
volatile int gQmiCur = -1;
int32_t gQmiAt;
uint32_t gQmiTxn, gQlen;
void qadd(const char *s) {
    size_t n = strlen(s);
    if (gQlen >= sizeof native_modem_qmi) return;
    if (n >= sizeof native_modem_qmi-gQlen) n = sizeof native_modem_qmi - 1 - gQlen;
    if ((size_t)( n) > __builtin_dynamic_object_size(native_modem_qmi + gQlen, 1)) {return;} memcpy(native_modem_qmi + gQlen, s, n);
    gQlen += (uint32_t)n;
    native_modem_qmi[gQlen] = 0;
}
#define QF(...) do {char qb_[200]; snprintf(qb_, sizeof qb_, __VA_ARGS__); qadd(qb_);} while (0)
void qStr(const Tlv &t) {
    char s[40];
    const uint32_t n = t.n < 32 ? t.n : 32;
    for (uint32_t i = 0; i < n; ++i) s[i] = t.v[i] >= 32 && t.v[i] < 127 ? (char)t.v[i] : '.';
    s[n] = 0;
    qadd(s);
}
uint8_t gUimAid[16];  // c15: first USIM (app type 2) AID + 1-based slot from the last uim.card
uint32_t gUimAidLen, gUimSlot, gProvPhase;
int32_t gProvAt;
void qServerSeen(uint32_t svc, uint32_t ins, uint32_t node, uint32_t port) {
    if (svc == kSvcIpa && ins != 0x201) return;  // c33: match only modem IPA server (instance 2)
    for (QPeer &q : gQp) if (q.svc == svc && !q.on) {q.node = node; q.port = port; q.ins = ins; q.on = true;}
}
#include "PdxBridge76.h"
static Bridge76 br76;
static IOLock *lk73;
static Bridge76::Target115 used115[8];
static bool data115(unsigned s){return s==1||s==0x1a||s==0x2f||s==0x2a;}
static unsigned qr115(char *out,unsigned size){
    if(!lk73)return 0;
    unsigned n=0;
    for(unsigned j=0;j<8&&n<size;++j){
        if(!data115(gQp[j].svc))continue;
        IOLockLock(lk73);
        const auto a=gQp[j];const auto u=used115[j];const auto b=br76.target115(a.svc);
        IOLockUnlock(lk73);
        int w=snprintf(out+n,size-n,"q115 s=%x first=%u/%u/%u/%u used=%u/%u/%u/%u live=%u/%u/%u/%u same=%u match=%u\n",
          a.svc,(unsigned)a.on,a.node,a.port,a.ins,u.valid,u.node,u.port,u.ins,b.valid,b.node,b.port,b.ins,
          (unsigned)(a.on&&u.valid&&a.node==u.node&&a.port==u.port&&a.ins==u.ins),
          (unsigned)(u.valid&&b.valid&&u.node==b.node&&u.port==b.port&&u.ins==b.ins));
        if(w<0||(unsigned)w>=size-n)return size-1;
        n+=(unsigned)w;
    }
    return n;
}
uint32_t dMs(uint64_t since);
#include "PdxIsdr.inc"
#include "PdxDds123.inc"
void qParse(unsigned i, const uint8_t *m, uint32_t len) {
    Tlv t = {};
    uint32_t res = 0xffff, err = 0xffff;
    if (tlv(m, len, 2, t) && t.n >= 4) {res = g16(t.v); err = g16(t.v + 2);}
    ga5.finish((res<<16)|err);
    if(i==QStart) {
        cellStartError=res?err:0;
        if(res && netMode && cellOwner)
            __atomic_fetch_and(&gQmiMask,~((1u<<QPkt)|(1u<<QRuntime)),__ATOMIC_ACQ_REL);
    }
    if(i==QEs){esReply(m,len,res,err);return;}
    if(i==3) cellSim=0;
    if(i==4){__atomic_store_n(&cellPhysical,0u,__ATOMIC_RELEASE);__atomic_store_n(&es.valid,false,__ATOMIC_RELEASE);__atomic_store_n(&es.slot,false,__ATOMIC_RELEASE);bzero(es.eid,sizeof es.eid);}
    if(i==5) cellReg=0;
    answer123(i,m,len,res,err);
    if(i==QDds) cellDds=!res && tlv(m,len,0x10,t) && t.n>=4 && g32(t.v)==1;
    if(i==QPkt) cellPkt=!res && tlv(m,len,1,t) && t.n ? t.v[0]:0;
    if(!res) __atomic_fetch_or(&cellSeen,1u<<i,__ATOMIC_RELEASE);
    QF("[%d] %s txn=%u res=%x err=%x len=%u tlv=", (int)ipaMs(), kQ[i].name, g16(m + 1), res, err, len);
    for (uint32_t at = 7; at + 3 <= len;) {
        const uint32_t n = g16(m + at + 1);
        if (at + 3 + n > len) {qadd("!"); break;}
        QF("%x/%u,", m[at], n);
        at += 3 + n;
    }
    if (i == 1) {  // DMS get_operating_mode: 0 online 1 low-power 2 factory 3 offline 4 reset 5 shutdown 6 persistent LPM 7 mode-only LPM
        if (tlv(m, len, 1, t) && t.n >= 1) QF("\n  mode=%u", t.v[0]);
        if (tlv(m, len, 0x10, t) && t.n >= 2) QF(" offline_reason=%x", g16(t.v));
        if (tlv(m, len, 0x11, t) && t.n >= 1) QF(" hw_restricted=%u", t.v[0]);
    } else if (i == 2) {  // DMS get_ids: strings
        static const struct {uint8_t type; const char *n;} f[] = {{0x10, "esn"}, {0x11, "imei"}, {0x12, "meid"}, {0x13, "imei_svn"}};
        for (const auto &x : f) if (tlv(m, len, x.type, t)) {QF("\n  %s present=1", x.n);}
    } else if (i == 3) {  // UIM get_card_status TLV 0x10 (card_state 0 absent 1 present 2 error)
        if (tlv(m, len, 0x10, t) && t.n >= 9) {
            gUimAidLen = 0;
            const uint8_t *p = t.v, *e = t.v + t.n;
            const uint32_t ns = p[8];
            QF("\n  gw1=%u 1x1=%u gw2=%u 1x2=%u slots=%u", g16(p), g16(p + 2), g16(p + 4), g16(p + 6), ns);
            p += 9;
            for (uint32_t s = 0; s < ns && p + 6 <= e; ++s) {
                const uint32_t na = p[5];
                const bool firstCard=!res && s==0 && p[0]==1;
                QF("\n  slot%u card=%u upin=%u err=%u apps=%u", s + 1, p[0], p[1], p[4], na);
                p += 6;
                for (uint32_t a = 0; a < na && p + 7 <= e; ++a) {
                    const uint32_t aidl = p[6];
                    if (p + 7 + aidl + 7 > e) break;
                    const uint8_t *q = p + 7 + aidl;
                    QF(" [app type=%u state=%u perso=%u pin1=%u/%u aid=", p[0], p[1], p[2], q[1], q[2]);
                    for (uint32_t k = 0; k < aidl && k < 16; ++k) QF("%02x", p[7 + k]);
                    qadd("]");
                    if(firstCard && p[0]==2 && p[1]==7) cellSim=1;
                    if (p[0] == 2 && aidl && aidl <= 16 && !gUimAidLen) {gUimSlot = s + 1; gUimAidLen = aidl; memcpy(gUimAid, p + 7, aidl);}
                    p = q + 7;
                }
            }
        }
    } else if (i == 4) {  // UIM get_slots_status: 0x10 {u32 card_status 0 unknown 1 absent 2 present, u32 slot_state 0 inactive 1 active, u8 logical, u8 iccid_len, iccid}
        if (tlv(m, len, 0x10, t) && t.n >= 1) {
            const uint8_t *p = t.v + 1, *e = t.v + t.n;
            for (uint32_t s = 0; s < t.v[0] && p + 10 <= e; ++s) {
                const uint32_t il = p[9];
                QF("\n  phys%u card=%u slot=%u logical=%u iccid_len=%u", s + 1, g32(p), g32(p + 4), p[8], il);
                p += 10 + il;
            }
        }
        if (tlv(m, len, 0x11, t) && t.n >= 1) {  // 0x11 {u32 protocol, u8 valid_apps, u8 atr_len, atr, u8 is_euicc}
            const uint8_t *p = t.v + 1, *e = t.v + t.n;
            for (uint32_t s = 0; s < t.v[0] && p + 7 <= e; ++s) {
                const uint32_t al = p[5];
                if (p + 6 + al + 1 > e) break;
                if(!res && !s && !p[6+al]) __atomic_store_n(&cellPhysical,1,__ATOMIC_RELEASE);
                if(!res && s==1 && al && p[6+al]==1)__atomic_store_n(&es.slot,true,__ATOMIC_RELEASE);
                QF("\n  info%u proto=%u apps=%u atr_len=%u euicc=%u", s + 1, g32(p), p[4], al, p[6 + al]);
                p += 7 + al;
            }
        }
        if(!res && tlv(m,len,0x12,t) && t.n>=1){
            unsigned at=1;
            for(unsigned j=0;j<t.v[0] && at<t.n;j++){
                unsigned l=t.v[at++]; if(l>t.n-at)break;
                if(j==1 && l==16){
                    memcpy(es.eid,t.v+at,16);__atomic_store_n(&es.valid,true,__ATOMIC_RELEASE);
                    qadd("\n  slot2 eid=masked");
                }
                at+=l;
            }
        }
    } else if (i == 5) {  // NAS get_serving_system: reg 0 none 1 registered 2 searching 3 denied 4 unknown
        if (tlv(m, len, 1, t) && t.n >= 5) {
            cellReg=!res && t.v[0]==1 && t.v[2]==1;
            QF("\n  reg=%u cs=%u ps=%u net=%u ifs=%u:", t.v[0], t.v[1], t.v[2], t.v[3], t.v[4]);
            for (uint32_t k = 0; k < t.v[4] && 5 + k < t.n; ++k) QF("%u,", t.v[5 + k]);
        }
        if (tlv(m, len, 0x10, t) && t.n >= 1) QF(" roam=%u", t.v[0]);  // c15: 0x10 roaming, 0x11 data capability, 0x12 current PLMN
        if (tlv(m, len, 0x11, t) && t.n >= 1) {QF(" datacap:"); for (uint32_t k = 0; k < t.v[0] && 1 + k < t.n; ++k) QF("%u,", t.v[1 + k]);}
        if (tlv(m, len, 0x12, t) && t.n >= 5) QF(" plmn=%u-%u desc=%u", g16(t.v), g16(t.v + 2), t.v[4]);
        if (tlv(m, len, 0x21, t) && t.n >= 5) QF(" srv=%u/%u/%u", t.v[0], t.v[1], t.v[4]);
    } else if (i == 6) {  // NAS get_signal_info: 0x12 GSM, 0x13 WCDMA, 0x14 LTE, 0x17 5G, 0x18 5G rsrq
        if (tlv(m, len, 0x12, t) && t.n >= 1) QF("\n  gsm rssi=%d", (int)(int8_t)t.v[0]);
        if (tlv(m, len, 0x13, t) && t.n >= 3) QF("\n  wcdma rssi=%d ecio=%d", (int)(int8_t)t.v[0], (int)(int16_t)g16(t.v + 1));
        if (tlv(m, len, 0x14, t) && t.n >= 6) QF("\n  lte rssi=%d rsrq=%d rsrp=%d snr=%d", (int)(int8_t)t.v[0], (int)(int8_t)t.v[1], (int)(int16_t)g16(t.v + 2), (int)(int16_t)g16(t.v + 4));
        if (tlv(m, len, 0x17, t) && t.n >= 4) QF("\n  nr rsrp=%d snr=%d", (int)(int16_t)g16(t.v), (int)(int16_t)g16(t.v + 2));
        if (tlv(m, len, 0x18, t) && t.n >= 1) QF(" nr_rsrq=%d", (int)(int8_t)t.v[0]);
    } else if (i == QWda || i == QWdaGet) {  // c18/c34/c136 WDA: what the modem accepted / reports
        if(netMode) {
            auto field=[&](unsigned ty,unsigned v){return tlv(m,len,ty,t) && t.n==4 && g32(t.v)==v;};
            auto rdU32=[&](unsigned ty,uint32_t &outV)->bool{if(tlv(m,len,ty,t)&&t.n==4){outV=g32(t.v);return true;}return false;};
            uint32_t t15DlN=0,t16Cap=0,t17UlN=0,t18UlSz=0;
            const bool h15=rdU32(0x15,t15DlN), h16=rdU32(0x16,t16Cap), h17=rdU32(0x17,t17UlN), h18=rdU32(0x18,t18UlSz);
            const bool ok=fast5gWdaValidate136(fast5g136,!res,field(0x11,2),field(0x12,5),field(0x13,5),
                                               h15,t15DlN,h16,t16Cap,h17,t17UlN,h18,t18UlSz);
            netWda=ok && (i==QWda || netWda);
        }
        qadd("\n ");
        for (uint8_t ty = 0x10; ty <= 0x1c; ++ty) if (tlv(m, len, ty, t) && t.n >= 1) QF(" %x=%u", ty, t.n >= 4 ? g32(t.v) : t.v[0]);
    } else if (i == QDsdSys) {  // c23 DSD system status 0x10: u8 count, {u32 technology, u32 rat, u64 so_mask}[]
        if (tlv(m, len, 0x10, t) && t.n >= 1) {
            QF("\n  sys n=%u", t.v[0]);
            for (uint32_t k = 0; k < t.v[0] && 1 + 16 * (k + 1) <= t.n; ++k) {
                const uint8_t *p = t.v + 1 + 16 * k;
                QF("\n  {tech=%u rat=%u so=%llx}", g32(p), g32(p + 4), (unsigned long long)g32(p + 8) | (unsigned long long)g32(p + 12) << 32);
            }
        }
    } else if (i == QDds) {  // c23 DSD current DDS: 0x10 dds (1 -> slot 0, 2 -> slot 1), 0x11 switch type
        if (tlv(m, len, 0x10, t) && t.n >= 4) QF("\n  dds=%u", g32(t.v));
        if (tlv(m, len, 0x11, t) && t.n >= 4) QF(" type=%u", g32(t.v));
    } else if (i == QDefProf) {
        if (tlv(m, len, 1, t) && t.n >= 1) QF("\n  index=%u", t.v[0]);
    } else if (i == QProfList) {  // c23 WDS profile list 0x01: u8 count, {u8 type, u8 index, u8 name_len, name}[]
        if (tlv(m, len, 1, t) && t.n >= 1) {
            QF("\n  profiles=%u", t.v[0]);
            uint32_t at = 1;
            for (uint32_t k = 0; k < t.v[0] && at + 3 <= t.n && at + 3 + t.v[at + 2] <= t.n; ++k) {
                QF(" {%u,%u,", t.v[at], t.v[at + 1]);
                qStr(Tlv{t.v + at + 3, t.v[at + 2]});
                qadd("}");
                at += 3 + t.v[at + 2];
            }
        }
    } else if (i == QProfGet || i == QProfGet2) {  // c23 WDS profile settings: 0x10 name, 0x11 PDP type, 0x14 APN
        if (tlv(m, len, 0x10, t)) {qadd("\n  name="); qStr(t);}
        if (tlv(m, len, 0x11, t) && t.n >= 1) QF("\n  pdp=%u", t.v[0]);
        if (tlv(m, len, 0x14, t)) {qadd("\n  apn="); qStr(t);}
    } else if (i == QStart) {  // WDS START: 0x01 handle, 0x10 call end reason, 0x11 verbose {type, reason}
        if (tlv(m, len, 1, t) && t.n >= 4) {QF("\n  handle=%x", g32(t.v)); if (g32(t.v)) gQmiHandle = g32(t.v);}
        if (tlv(m, len, 0x10, t) && t.n >= 2) QF("\n  end=%u", g16(t.v));
        if (tlv(m, len, 0x11, t) && t.n >= 4) QF(" verbose=%u/%u", g16(t.v), g16(t.v + 2));
    } else if (i == QStop) {
        if (!res) {gQmiHandle = 0; netRuntime=false;}
    } else if (i == QPkt) {  // WDS PKT_STATUS: 1 disconnected 2 connected 3 suspended 4 authenticating
        if (tlv(m, len, 1, t) && t.n >= 1) QF("\n  status=%u", t.v[0]);
        if(netMode && !res && !gQmiHandle && tlv(m,len,1,t) && t.n && t.v[0]==1)
            __atomic_store_n(&netStopPending,0u,__ATOMIC_RELEASE);
        c30.connected=!res && tlv(m,len,1,t) && t.n>=1 && t.v[0]==2; if(c30.armed && !c30.connected && !__atomic_load_n(&cellEnabled,__ATOMIC_ACQUIRE)) cClose();
    } else if (i == QRuntime) {
        if(netMode) {
            auto read4=[&](unsigned ty){return tlv(m,len,ty,t) && t.n==4 ? g32(t.v) : 0u;};
            gDataIp=gDataDns1=0;
            netGw=read4(0x20); netMask=read4(0x21); netDns2=read4(0x16);
            netRuntime=!res && read4(0x29)==1400 && tlv(m,len,0x14,t) && t.n==5 && !memcmp(t.v,"3GNET",5);
        }
        static const struct {uint8_t type; const char *n;} f4[] = {{0x1e, "ip"}, {0x20, "gw"}, {0x21, "mask"}, {0x15, "dns1"}, {0x16, "dns2"}};
        for (const auto &x : f4) if (tlv(m, len, x.type, t) && t.n >= 4) {const uint32_t a = g32(t.v); if (x.type == 0x1e) gDataIp = a; if (x.type == 0x15) gDataDns1 = a; QF("\n  %s=%u.%u.%u.%u", x.n, a >> 24, a >> 16 & 255, a >> 8 & 255, a & 255);}
        if (tlv(m, len, 0x29, t) && t.n >= 4) QF("\n  mtu=%u", g32(t.v));
        if (tlv(m, len, 0x14, t)) {qadd("\n  apn="); qStr(t);}
    } else if (i == QPktStats || i == QIpaStats || i == QIpaApnStats) {  // c33: read-only WDS/IPA stats
        auto g64 = [](const uint8_t *p) -> uint64_t {return g32(p) | (uint64_t)g32(p + 4) << 32;};
        if (i == QPktStats) {
            static const struct {uint8_t ty; bool w64; const char *nm;} fs[] = {
                {0x10, false, "tx_ok"}, {0x11, false, "rx_ok"}, {0x12, false, "tx_err"}, {0x13, false, "rx_err"},
                {0x14, false, "tx_ovf"}, {0x15, false, "rx_ovf"}, {0x1d, false, "tx_drop"}, {0x1e, false, "rx_drop"},
                {0x19, true, "tx_b"}, {0x1a, true, "rx_b"}, {0x1b, true, "ltx_b"}, {0x1c, true, "lrx_b"}};
            qadd("\n ");
            for (const auto &f : fs) if (tlv(m, len, f.ty, t) && t.n >= (f.w64 ? 8u : 4u))
                QF(" %s=%llu", f.nm, (unsigned long long)(f.w64 ? g64(t.v) : g32(t.v)));
        } else if (i == QIpaStats) {
            if (tlv(m, len, 0x10, t) && t.n >= 4) QF("\n  type=%u", g32(t.v));
            static const struct {uint8_t ty; const char *nm;} ls[2] = {{0x11, "ul"}, {0x12, "dl"}};
            for (const auto &l : ls) if (tlv(m, len, l.ty, t) && t.n >= 1) {
                const uint32_t cnt = t.v[0], esz = cnt ? (t.n - 1) / cnt : 0;
                QF("\n  %s n=%u(esz=%u)", l.nm, cnt, esz);
                if (esz == 36) for (uint32_t k = 0; k < cnt && 1 + 36 * (k + 1) <= t.n; ++k) {
                    const uint8_t *p = t.v + 1 + 36 * k;
                    const uint32_t pid = g32(p);
                    const uint64_t v4p = g64(p + 4), v4b = g64(p + 12), v6p = g64(p + 20), v6b = g64(p + 28);
                    if (v4p || v4b || v6p || v6b || pid == 2 || pid == 12 || pid == 18 || pid == 22 || pid == 24)
                        QF(" [p%u v4=%llu/%llu v6=%llu/%llu]", pid, (unsigned long long)v4p, (unsigned long long)v4b,
                           (unsigned long long)v6p, (unsigned long long)v6b);
                }
            }
        } else if (tlv(m, len, 0x10, t) && t.n >= 1) {
            const uint32_t cnt = t.v[0], esz = cnt ? (t.n - 1) / cnt : 0;
            QF("\n  apn n=%u(esz=%u)", cnt, esz);
            if (esz == 36) for (uint32_t k = 0; k < cnt && 1 + 36 * (k + 1) <= t.n; ++k) {
                const uint8_t *p = t.v + 1 + 36 * k;
                QF(" [mux%u ul=%llu/%llu dl=%llu/%llu]", g32(p), (unsigned long long)g64(p + 4),
                   (unsigned long long)g64(p + 12), (unsigned long long)g64(p + 20), (unsigned long long)g64(p + 28));
            }
        }
    }
    if (i >= QDpm && tlv(m, len, 0xe0, t) && t.n >= 2) QF("\n  ext_err=%u", g16(t.v));
    if (i >= QDpm && (len > 7)) {  // c18/c34: raw payload (first 96 bytes) for full WDA/error visibility
        qadd("\n  hex=");
        for (uint32_t p = 7; p < len && p < 7 + 96; ++p) QF("%02x", m[p]);
    }
    qadd("\n");
}
// Responses and indications to our client port.
void qcCli(uint32_t sn, uint32_t sp, const uint8_t *m, uint32_t len) {
    if (len < 7) return;
    uint32_t svc = 0;  // c23: message ids repeat across services, name the sender's
    for (const QPeer &q : gQp) if (q.on && q.node == sn && q.port == sp) svc = q.svc;
    ev79.note(0,svc,kPortQc,m,len);
    if (m[0] != 2) {  // c18: + TLV list and first 24 payload bytes
        if(netMode && svc==1 && g16(m+3)==0x22 && c30.armed && gQmiHandle) {
            Tlv st={};
            if(tlv(m,len,1,st) && st.n && st.v[0]==1 && __atomic_load_n(&cellEnabled,__ATOMIC_ACQUIRE)) {
                Tlv reason={};
                cellEnd=tlv(m,len,0x10,reason) && reason.n>=2 ? g16(reason.v) : 0;
                ++cellLossCount;
                __atomic_store_n(&cellLost,1u,__ATOMIC_RELEASE);
            }
            else if(!st.n || (st.v[0]!=2 && !__atomic_load_n(&cellEnabled,__ATOMIC_ACQUIRE))) __atomic_store_n(&netAbort,1u,__ATOMIC_RELEASE);
        }
        rcount(KQInd);
        QF("[%d] ind svc=%x id=%x len=%u tlv=", (int)ipaMs(), svc, g16(m + 3), len);
        for (uint32_t at = 7; at + 3 <= len && at + 3 + g16(m + at + 1) <= len; at += 3 + g16(m + at + 1)) QF("%x/%u,", m[at], g16(m + at + 1));
        // Keep only service, message, TLV types and lengths.
        qadd("\n");
        return;
    }
    rcount(KQRx);
    if (gQmiCur >= 0 && g16(m + 1) == gQmiTxn && sn == gQmiNode && sp == gQmiPort && g16(m + 3) == (gQmiCur==(int)QEs?esId():kQ[gQmiCur].id)) {
        if(gQmiCur==1)depthNote(4,gQmiTxn); // matching DMS opmode reply
        qParse((unsigned)gQmiCur, m, len);
        __atomic_store_n(&gQmiCur,-1,__ATOMIC_RELEASE);
    } else {
        ++cellLate;
        if(svc==2 && g16(m+3)==0x2d)depthNote(5,g16(m+1)); // late DMS reply
        Tlv t = {};  // c23: a START answer after its timeout still carries the handle "pdn stop" needs
        if (svc == 1 && g16(m + 3) == 0x20 && tlv(m, len, 1, t) && t.n >= 4 && g32(t.v)) gQmiHandle = g32(t.v);
        QF("[%d] stray svc=%x id=%x txn=%u len=%u from %u:%u\n", (int)ipaMs(), svc, g16(m + 3), g16(m + 1), len, sn, sp);
    }
}
// c23: "setup [5|9] | q | dial [p<N>] | data | stop" (c24: | dds [0|1]) -> the kQ bits of that segment; 0: not a pdn subcommand.
uint32_t qmiPdnMask(const char *a, uint32_t &agg, uint32_t &prof, uint32_t &ddsType) {
    const auto bits = [](unsigned from, unsigned to) -> uint32_t {return ((2u << to) - 1) & ~((1u << from) - 1);};
    while (*a == ' ') ++a;
    agg = 5; prof = 0; ddsType = 1;
    if (!strncmp(a, "setup", 5)) {
        gQmiWdaDlN = 63; gQmiWdaDlSz = 64844; gQmiWdaUl = 0;
        if (!strncmp(a + 5, " 9", 3)) agg = 9;
        else if (!strncmp(a + 5, " 5s", 4)) {gQmiWdaDlN = 1; gQmiWdaDlSz = 2048; gQmiWdaUl = 1;}
        else if (a[5] && strncmp(a + 5, " 5", 3)) return 0;
        return bits(QDpm, QIpFam);
    }
    if (!strncmp(a, "wdaget", 7)) return 1u << QWdaGet;
    if (!strncmp(a, "wda1", 5)) {
#ifdef PDX_FAST5G136_STATE_DEFINED
        fast5gWdaParams136(fast5g136, gQmiWdaDlN, gQmiWdaDlSz, gQmiWdaUl);
        fast5g136.wdaReqN = gQmiWdaDlN; fast5g136.wdaReqSz = gQmiWdaDlSz;
#else
        gQmiWdaDlN = 1; gQmiWdaDlSz = 2048; gQmiWdaUl = 1;
#endif
        return 1u << QWda | 1u << QWdaGet;
    }
    if (!strncmp(a, "port", 5)) {  // c123/c136: modem-side port; negotiates DL QMAP aggregation when fast5g enabled
#ifdef PDX_FAST5G136_STATE_DEFINED
        fast5gWdaParams136(fast5g136, gQmiWdaDlN, gQmiWdaDlSz, gQmiWdaUl);
        fast5g136.wdaReqN = gQmiWdaDlN; fast5g136.wdaReqSz = gQmiWdaDlSz;
#else
        gQmiWdaDlN = 1; gQmiWdaDlSz = 2048; gQmiWdaUl = 1;
#endif
        return 1u << QDpm | 1u << QWda | 1u << QDsdBind;
    }
    if (!strncmp(a, "alive", 6)) return 1u << QDds;  // c123: read-only liveness probe
    if (!strncmp(a, "q", 2)) return bits(QDsdSys, QProfGet) | 1u << QProfGet2;
    if (!strncmp(a, "dds", 3)) {
        if (!strncmp(a + 3, " 0", 3)) ddsType = 0;
        else if (a[3] && strncmp(a + 3, " 1", 3)) return 0;
        return 1u << QDdsSw;
    }
    if (!strncmp(a, "data", 5)) return 1u << QDataOn | 1u << QDsdSys;
    if (!strncmp(a, "stats", 6)) return 1u << QPktStats | 1u << QIpaStats | 1u << QIpaApnStats;
    if (!strncmp(a, "stop", 5)) {return 1u << QStop | 1u << QPkt;}
    if (strncmp(a, "dial", 4)) return 0;
    gQmiApn[0] = 0;
    a += 4;
    if (*a) {  // " p" = profile 1, " p<N>" = profile N (1..16), " a:<apn>" = custom APN
        if (a[0] == ' ' && a[1] == 'a' && a[2] == ':' && a[3]) {
            uint32_t k = 0;
            for (a += 3; *a && *a != ' ' && k + 1 < sizeof gQmiApn; ++a) gQmiApn[k++] = *a;
            gQmiApn[k] = 0;
            if (*a || !k) return 0;
        } else {
            if (a[0] != ' ' || a[1] != 'p') return 0;
            a += 2;
            prof = *a ? 0u : 1u;
            while (*a >= '0' && *a <= '9' && prof <= 16) prof = prof * 10 + (uint32_t)(*a++ - '0');
            if (*a || !prof || prof > 16) return 0;
        }
    }
    return 1u << QStart | 1u << QPkt | 1u << QRuntime;
}
// Worker-only cancellation fences late answers via the existing txn check.
static void esDeadline84(){
    if(!esPhase84()||dMs(0)-es.started<11500u)return;
    if(__atomic_load_n(&gQmiCur,__ATOMIC_ACQUIRE)==(int)QEs){
        ga5.finish(~0u,true);
        __atomic_store_n(&gQmiCur,-1,__ATOMIC_RELEASE);
    }
    __atomic_fetch_and(&gQmiMask,~(1u<<QEs),__ATOMIC_ACQ_REL);
    esFailed84(0xfffdu,false);
}
void qmiPump() {
    esDeadline84();
    const int32_t now = ipaMs();
    if (gQmiCur >= 0) {
        if (now - gQmiAt < (kQ[gQmiCur].svc == 1 && kQ[gQmiCur].id == 0x20 ? 60000 : (netMode && gQmiCur==QStop ? 10000 : 3000))) return;  // c18: START_NETWORK up to 60 s
        rcount(KQTo);
        lossNote(lossTimeout);
        depthNote(3,gQmiTxn);
        ga5.finish(~0u,true);
        cellTimeout=gQmiCur+1;cellLastTxn=gQmiTxn;cellLastTx=cellWireTxn;cellLastRx=gRingN;
        if(netMode && cellOwner && (gQmiCur==QStart || gQmiCur==QPkt))
            __atomic_fetch_and(&gQmiMask,~((1u<<QPkt)|(1u<<QRuntime)),__ATOMIC_ACQ_REL);
        QF("[%d] %s TIMEOUT\n", (int)now, kQ[gQmiCur].name);
        if(gQmiCur==(int)QEs)esFailed84(0xfffeu,true);
        __atomic_store_n(&gQmiCur,-1,__ATOMIC_RELEASE);
    }
    if (gProvPhase == 1 && gQmiCur < 0 && !gQmiMask) {gProvAt = now; __atomic_store_n(&gProvPhase,2,__ATOMIC_RELEASE);}  // c15: prov answered -> wait 2.5 s -> card/serving/signal
    else if (gProvPhase == 2 && now - gProvAt >= 2500) {__atomic_fetch_or(&gQmiMask, 0x68u, __ATOMIC_ACQ_REL); __atomic_store_n(&gProvPhase,3,__ATOMIC_RELEASE);}
    else if (gProvPhase == 3 && gQmiCur < 0 && !gQmiMask) __atomic_store_n(&gProvPhase,0,__ATOMIC_RELEASE);
    for (;;) {
        const uint32_t mask = __atomic_load_n(&gQmiMask,__ATOMIC_ACQUIRE);
        if (!mask) return;
        const unsigned i = (unsigned)__builtin_ctz(mask);
        // Publish the in-flight request before dropping the final mask bit.
        struct Dequeue {
            unsigned bit;
            ~Dequeue(){__atomic_fetch_and(&gQmiMask,~bit,__ATOMIC_RELEASE);}
        } dequeue={1u<<i};
        if (i >= kQN) continue;
        sent123(i);
        if (gQmiFresh) {gQmiFresh = false; gQlen = 0; native_modem_qmi[0] = 0;}
        const QPeer *pe = nullptr;
        QPeer live115={};
        if(data115(kQ[i].svc)){
            if(lk73){
                IOLockLock(lk73);
                for(unsigned j=0;j<8;++j)if(gQp[j].svc==kQ[i].svc){
                    const auto v=br76.target115(kQ[i].svc);
                    used115[j]=v;
                    if(v.valid){live115={kQ[i].svc,v.node,v.port,v.ins,true};pe=&live115;}
                    break;
                }
                IOLockUnlock(lk73);
            }
        }else for (const QPeer &q : gQp) if (q.svc == kQ[i].svc && q.on) pe = &q;
        if (!pe) {if(i==QEs)esFailed84(0xfffcu,false);Ga5Trace::put(ga5.miss,i+1);Ga5Trace::put(ga5.missAt,lossClock());QF("%s: service %x not announced by the modem\n", kQ[i].name, (unsigned)kQ[i].svc); continue;}
        if (i == 7 && (!gUimAidLen || gUimAidLen > sizeof gUimAid)) {QF("uim.prov: no USIM AID known (run MODEM qmi first)\n"); __atomic_store_n(&gProvPhase,0,__ATOMIC_RELEASE); continue;}
        Msg r;
        gQmiTxn = gQmiTxn % 0xfff0 + 1;
        qmiBegin(r, gQmiTxn, i==QEs?esId():kQ[i].id);
        if(i==QEs)esBuild(r);
        r.b[0] = 0;  // request
        if (i == 0) {const uint8_t mode = 0; qmiTlv(r, 1, &mode, 1);}  // DMS_SET_OPERATING_MODE: ONLINE
        if (i == 7) {  // c15 UIM_CHANGE_PROVISIONING_SESSION: 0x01 {session_type 0 PRI_GW_PROV, activate 1}, 0x10 {slot, aid_len, aid}
            const uint8_t sc[2] = {0, 1};
            uint8_t ap[2 + 16];
            if (gUimAidLen>sizeof ap-2) continue;
            ap[0] = (uint8_t)gUimSlot; ap[1] = (uint8_t)gUimAidLen; memcpy(ap + 2, gUimAid, gUimAidLen);
            qmiTlv(r, 1, sc, 2);
            qmiTlv(r, 0x10, ap, 2 + gUimAidLen);
            rcount(KProvSent);
        }
        if (i >= QDpm) {  // c18 B0 (TLV layouts from vendor libqmiservices IDL, c23prep/*-idl.txt); ep {EMBEDDED 4, iface 1}
            uint8_t v[17] = {};
            if (i == QWda) {  // WDA SET_DATA_FORMAT: QoS 0, raw IP, UL/DL QMAP (5) or QMAPv5 (9), DL dgrams/size, endpoint
                v[0] = 0; qmiTlv(r, 0x10, v, 1);
                p32(v, 2); qmiTlv(r, 0x11, v, 4);
                p32(v, gQmiAgg); qmiTlv(r, 0x12, v, 4); qmiTlv(r, 0x13, v, 4);
                p32(v, gQmiWdaDlN); qmiTlv(r, 0x15, v, 4);
                p32(v, gQmiWdaDlSz); qmiTlv(r, 0x16, v, 4);
                p32(v, 4); p32(v + 4, 1); qmiTlv(r, 0x17, v, 8);
                if (gQmiWdaUl) {
                    p32(v, 1); qmiTlv(r, 0x1b, v, 4);
                    p32(v, 2048); qmiTlv(r, 0x1c, v, 4);
                }
            } else if (i == QWdaGet) {  // c34 WDA GET_DATA_FORMAT: endpoint {4, 1}
                p32(v, 4); p32(v + 4, 1); qmiTlv(r, 0x10, v, 8);
            } else if (i == QDpm) {  // DPM OPEN_PORT: 0x11 hardware data ports [1] {ep_type, iface, consumer pipe WAN_PROD 2, producer WAN_CONS 24}
                v[0] = 1; p32(v + 1, 4); p32(v + 5, 1); p32(v + 9, 2); p32(v + 13, 24); qmiTlv(r, 0x11, v, 17);
            } else if (i == QDsdBind || i == QWdsBind) {  // BIND_SUBSCRIPTION: primary (instance 0 + 1)
                p32(v, 1); qmiTlv(r, 1, v, 4);
            } else if (i == QBindMux) {  // WDS BIND_MUX_DATA_PORT: ep, mux id 1
                p32(v, 4); p32(v + 4, 1); qmiTlv(r, 0x10, v, 8);
                v[0] = 1; qmiTlv(r, 0x11, v, 1);
            } else if (i == QIpFam) {  // WDS SET_CLIENT_IP_FAMILY_PREF: IPv4
                v[0] = 4; qmiTlv(r, 1, v, 1);
            } else if (i == QDataOn) {  // DSD NOTIFY_DATA_SETTINGS: 0x10 mobile data on (writes modem state)
                v[0] = 1; qmiTlv(r, 0x10, v, 1);
            } else if (i == QDefProf) {  // WDS GET_DEFAULT_PROFILE_NUM: {type 3GPP 0, family 0}
                qmiTlv(r, 1, v, 2);
            } else if (i == QProfList) {  // WDS GET_PROFILE_LIST: 3GPP
                qmiTlv(r, 0x10, v, 1);
            } else if (i == QProfGet) {  // WDS GET_PROFILE_SETTINGS: {type 3GPP 0, index 1}
                v[1] = 1; qmiTlv(r, 1, v, 2);
            } else if (i == QProfGet2) {  // c24: profile 2
                v[1] = 2; qmiTlv(r, 1, v, 2);
            } else if (i == QDdsSw) {  // c24/c132 DSD SWITCH_DDS (qcril@0x171744): 0x01 dds (1|2), 0x10 switch type
                p32(v, dds123.targetSlot == 2u ? 2u : 1u); qmiTlv(r, 1, v, 4);
                p32(v, gQmiDdsType); qmiTlv(r, 0x10, v, 4);
            } else if (i == QStop) {  // WDS STOP_NETWORK_INTERFACE
                p32(v, gQmiHandle); qmiTlv(r, 1, v, 4);
            } else if (i == QStart) {  // WDS START_NETWORK_INTERFACE: custom APN / 3gnet / 3GPP profile N; IPv4
                c30.armed=cArm();
                if(netMode && cellOwner && !c30.armed){
                    __atomic_fetch_and(&gQmiMask,~((1u<<QPkt)|(1u<<QRuntime)),__ATOMIC_ACQ_REL);
                    continue;
                }
                if (gQmiApn[0]) qmiTlv(r, 0x14, gQmiApn, (uint32_t)strlen(gQmiApn));
                else if (gQmiProfile) {v[0] = (uint8_t)gQmiProfile; qmiTlv(r, 0x31, v, 1);}
                else qmiTlv(r, 0x14, "3gnet", 5);
                v[0] = 4; qmiTlv(r, 0x19, v, 1);
            } else if (i == QRuntime) {  // WDS GET_RUNTIME_SETTINGS: APN | DNS | IP | gateway | MTU | IP family
                p32(v, 0xa318); qmiTlv(r, 0x10, v, 4);
            } else if (i == QPktStats) {  // c33 WDS GET_PKT_STATISTICS: all 10 counters
                p32(v, 0x3ff); qmiTlv(r, 1, v, 4);
            } else if (i == QIpaStats) {  // c33 IPA GET_DATA_STATS: stats_type=PIPE(1), reset=0
                p32(v, 1); qmiTlv(r, 1, v, 4);
                v[0] = 0; qmiTlv(r, 0x10, v, 1);
            } else if (i == QIpaApnStats) {  // c33 IPA GET_APN_DATA_STATS: mux_id_list=[1]
                v[0] = 1; p32(v + 1, 1); qmiTlv(r, 0x10, v, 5);
            }
        }
        gQmiNode = pe->node; gQmiPort = pe->port;
        if(i==4&&!__atomic_load_n(&ev79.slot,__ATOMIC_RELAXED))__atomic_store_n(&ev79.slot,dMs(0),__ATOMIC_RELAXED);
        ev79.note(1,kQ[i].svc,kPortQc,r.b,r.n);
        ga5.begin(i,i==QEs?esPhase84():0u);
        qmiSend(r, kPortQc, pe->node, pe->port);
        __atomic_store_n(&gQmiCur,(int)i,__ATOMIC_RELEASE);
        gQmiAt = now;
        rcount(KQSent);
        return;
    }
}

#include "PdxRoute76.inc"
#include "ModemDial123.inc"
void qrtrRx(const uint8_t *b, uint32_t len) {
    hcount(HRx);
    br76.fc101[5]=(unsigned)native_modem_hlos[HTxDrop];br76.fc101[6]=(unsigned)lossTxAgain;br76.fc101[7]=(unsigned)lossNoCredit;
    uint32_t type, sn, sp, dn, dp, size, confirm, hl;
    if (len >= 32 && g32(b) == 1) {
        type = g32(b + 4); sn = g32(b + 8); sp = g32(b + 12); confirm = g32(b + 16); size = g32(b + 20); dn = g32(b + 24); dp = g32(b + 28);
        hl = 32;
    } else if (len >= 16 && b[0] == 3) {
        type = b[1]; confirm = b[2] & 1; size = g32(b + 4);
        sn = g16(b + 8); sp = g16(b + 10); dn = g16(b + 12); dp = g16(b + 14); hl = 16 + b[3];
        if (sn == 0xffff) sn = kBcastNode;
        if (sp == 0xffff) sp = kCtrlPort;
        if (dn == 0xffff) dn = kBcastNode;
        if (dp == 0xffff) dp = kCtrlPort;
    } else {hcount(HUnk); return;}
    if (hl>len || size>len-hl) {hcount(HUnk); return;}
    const uint8_t *p = b + hl;
    lossNote(lossRx);
    ga5.traffic(false,type,dp,lossClock());
    if(type==QData && dp-0x4000u<12){
#if PDX_DEV_DIAG
        unsigned ix=dp-0x4000u;++lossRq[ix];lossLast[ix]=lossRx.at;
#endif
        lag120.request(dp, ipaMs());  // c120
    }
    native_modem_hlos[HNode] = (int32_t)sn;
    if (type == QData) ring(2, size, dp, be32(p, size, 0), be32(p, size, 4));  // c11
    else ring(1, size, size >= 4 ? g32(p) : type, size >= 8 ? g32(p + 4) : 0, size >= 12 ? g32(p + 8) : 0);
    if (type == QData) {
        if (confirm) {  // flow control: the sender waits for this before its next packet
            uint8_t c[20] = {};
            ++br76.fc101[0];if(cbq_range85(dp)){++br76.fc101[1];br76.fcPort101=dp;br76.fcMs101=dMs(0);}
            const uint32_t before101=gTxCount;
            p32(c, QResumeTx); p32(c + 4, kLocalNode); p32(c + 8, dp);
            qrtrSend(QResumeTx, dp, sn, sp, c, sizeof c);
            if(gTxCount>before101)++br76.fc101[2];else ++br76.fc101[3];
        }
        if(cbq_range85(dp)) receive76(dp,sn,sp,p,size);
        else if (dp == kPort423 && expMode() == 2) service423(sn, sp, p, size);
        else if (dp == kPort5a && expMode() == 3) client5aRx(p, size);
        else if (dp == kPortRmt) rmtfs(sn, sp, p, size);
        else if (dp == kPortPd) pdmap(sn, sp, p, size);
        else if (dp == kPortTftp) tftp(sn, sp, p, size);
        else if (dp == kPortDhms) dhms(sn, sp, p, size);
        else if (dp == kPortSsreq) ssreq(sn, sp, p, size);
        else if (dp == kPortIpa) ipaSrv(sn, sp, p, size);
        else if (dp == kPortIpaC) ipaCli(sn, sp, p, size);
        else if (dp == kPortQc) qcCli(sn, sp, p, size);  // c14
        else if (dp == kPortE3 && !(gMFlags & 524288)) sonySrv(0xe3, dp, sn, sp, p, size);  // c11
        else if (dp == kPortE4 && !(gMFlags & 524288)) sonySrv(0xe4, dp, sn, sp, p, size);
        else if (dp == kPortE6 && !(gMFlags & 524288)) sonySrv(0xe6, dp, sn, sp, p, size);
        else if (!pdxGnssBridgeRx(dp, sn, sp, p, size)) hcount(HUnk);  // NM-M3 GNSS
        lag120.end();
        return;
    }
    if (type == QResumeTx) ++br76.fc101[4];
    if (type == QResumeTx || type == QPing || type == QExit) return;
    hcount(HCtl);
    const uint32_t cmd = size >= 4 ? g32(p) : type;
    hcount(HCmd + (cmd >= 1 && cmd <= 11 ? (int)cmd : 0));
    if (cmd == QDelClient && size >= 12) lag120.peerGone(g32(p + 4), g32(p + 8));
    if (cmd == QHello) {
        hcount(HHello);
        if (!gAnnounced) {
            gAnnounced = true;
            if (!gHelloSent) {gHelloSent = true; ctrl(QHello, sn, 0, 0, 0, 0);}
            announce(sn);
        }
    } else if (cmd == QNewServer && size >= 20) {
        server76(true,p);
        hcount(HSrv);
        native_modem_hlos[HLast] = (int32_t)g32(p + 4);
        char hex[24];
        const int k = snprintf(hex, sizeof hex, "%x.%x", g32(p + 4), g32(p + 8));
        hnoteTo(native_modem_hlos_srv, sizeof native_modem_hlos_srv, "", hex, (size_t)(k > 0 ? k : 0));
        ipaServerSeen(g32(p + 4), g32(p + 8), g32(p + 12), g32(p + 16));  // c9
        qServerSeen(g32(p + 4), g32(p + 8), g32(p + 12), g32(p + 16));  // c14
        note5a(g32(p + 4), g32(p + 8), g32(p + 12), g32(p + 16));  // c122a
        pdxGnssBridgeServer(true, g32(p + 4), g32(p + 12), g32(p + 16));
    } else if(cmd==QDelServer && size>=20){server76(false,p);
        pdxGnssBridgeServer(false, g32(p + 4), g32(p + 12), g32(p + 16));
    } else if (cmd == QNewLookup && size >= 12) {
        hcount(HLook);
        char hex[24];
        const int k = snprintf(hex, sizeof hex, "%x.%x", g32(p + 4), g32(p + 8));
        hnoteTo(native_modem_hlos_lk, sizeof native_modem_hlos_lk, "", hex, (size_t)(k > 0 ? k : 0));
        if (!(gMFlags & 1024)) lookup(sn, g32(p + 4));
    }
}

void ipcState(void *, QcomGlinkChannel *, int up) {
    gIpcUp = up != 0;
    if (!up) pdxGnssBridgeDown();
    native_modem_hlos[HChan] = up;
    if (up && !gHelloSent) {gHelloSent = true; ctrl(QHello, kBcastNode, 0, 0, 0, 0);}
}
void ipcReceive(void *, QcomGlinkChannel *, const uint8_t *data, uint32_t length) {qrtrRx(data, length);}
const QcomGlinkClient kIpcClient = {ipcState, ipcReceive};

// After every GLINK poll of the modem edge.
static unsigned ccAutoWaitMs126();
static bool ccAutoDue126();
static void ccAutoPump126();
static void ccRearmPump86();
uint32_t lagWait(uint32_t ms) {
    const unsigned t = ccTimer123(), a = ccAutoWaitMs126();
    const unsigned q = (__atomic_load_n(&gQmiMask, __ATOMIC_ACQUIRE) || gQmiCur >= 0) ? 100u : 0u;
    if (t && ms > t) ms = t;
    if (a && ms > a) ms = a;
    if (q && ms > q) ms = q;
    if (stallSince && gTxCount && gIpcUp && ms > 100u) ms = 100u;
    return lag120.wait(ms, ipaMs());
}
bool lagDue() {
    const bool stalled=stallSince && gTxCount && gIpcUp;
    if(stalled)native_modem_stall[0]=native_modem_stall[0]+1;
    return stalled || lag120.due(ipaMs()) || ccTimer123() != 0 || ccAutoDue126() || __atomic_load_n(&gQmiMask, __ATOMIC_ACQUIRE) || gQmiCur >= 0;
}
void lagPump() {  // c120: held replies that are due join the TX queue
    for (int i; (i = lag120.next(ipaMs())) >= 0;) {
        if (gTxCount == kTxSlots) {++lag120.full; return;}
        Lag120::Slot &x = lag120.s[i];
        TxSlot &t = gTxq[(gTxHead + gTxCount) % kTxSlots];
        if (x.len>sizeof t.data || x.len>sizeof x.data) {++lag120.full;return;}
        memcpy(t.data, x.data, x.len);
        t.len = x.len; t.lag = (uint32_t)i + 1; x.q = ipaMs(); x.st = 2;
        ++gTxCount;
    }
}
// NM-M3 GNSS: worker-thread side of /dev/pdxgnss. Four slots stay free for the telephony/rmtfs replies.
bool gnssRoom() {return gIpcUp && gTxCount + 4 < kTxSlots;}
void gnssData(uint32_t sp, uint32_t node, uint32_t port, const uint8_t *p, uint32_t n) {qrtrSend(QData, sp, node, port, p, n);}
void gnssDel(uint32_t sp, uint32_t node) {
    uint8_t b[20] = {};
    p32(b, QDelClient); p32(b + 4, kLocalNode); p32(b + 8, sp);
    qrtrSend(QDelClient, sp, node, kCtrlPort, b, sizeof b);
}
void gnssWake() {wake(kEvMGlink);}
const PdxGnssBridgeOps kGnssOps = {gnssRoom, gnssData, gnssDel, gnssWake};
void hlosService() {
    Ga5Trace::put(ga5.worker,lossClock());
    qmiPump();  // c14
    cPump();
    ccPump123();  // c123
    ccAutoPump126();  // c126
    ccRearmPump86();
    if(__atomic_load_n(&br76.kickC3,__ATOMIC_ACQUIRE))dispatchReopenC3();
    if(lk73){
        IOLockLock(lk73);
        // Observe the startup guards under the existing bridge lock, before work93.
        const auto &x=br76;
        const unsigned nowG=Ga5Trace::get(ga5.worker);
        if(!x.arm93&&!x.auto93Tried&&nowG>=55000u&&nowG<=141000u){
            const auto &a=x.tape.latest92;
            const unsigned mask=(!x.auto93En||x.sahOpens93!=1?1u:0u)|
                (!cellPhysical||!x.active89||!x.card89||!x.firstCard91||!x.firstEF91?2u:0u)|
                (!x.modeSeen89||x.mode89||!x.firstMode91||nowG<x.firstMode91||nowG-x.firstMode91<250?4u:0u)|
                (x.count||x.slot89[1]?8u:0u)|(!x.tape.ready||x.tape.states[0]!=1?16u:0u)|
                (a.primary!=1||a.secondary!=1||!a.eligible||a.apps!=1||a.kind!=2||a.state!=1||
                 x.tape.gwCount!=2||x.tape.aidLen90<7||x.tape.aidLen90>16?32u:0u)|
                (x.stopped91||x.resetRequest92||x.absent90||x.firstReset91||native_modem_ipa[IFatalMs]?64u:0u)|
                (nowG<56000u||nowG>=x.limit87()?128u:0u)|(!x.lateSafe87(nowG)?256u:0u)|
                // 512 = the real const predicate; a mismatch with bits 1..256 flags a stale mirror.
                (x.canArm93(nowG,native_modem_ipa[IFatalMs]!=0)?512u:0u);
            ga5.change(ga5.armBlock,ga5.armAt,mask,nowG);
        }
#if __has_include("PdxQrtrGa5.h")
        if(x.count){
            const auto &q=x.jobs[x.head].r;
            const auto *f=qrtrGa5.find(q.node,q.port);
            if(f&&f->pending>=QrtrGa5::high){
                Ga5Trace::put(ga5.flowAt,nowG);
                Ga5Trace::put(ga5.flowService,q.service);
            }
        }
#endif
        if(es.valid&&!br76.lpa133.eidValid)br76.lpa133.seedEid(es.eid);
        IOLockUnlock(lk73);
    }
    pump76();
    lagPump();
    expPump();  // c122a
    hFlush();
    if (pdxGnssBridgePump()) hFlush();
#if __has_include("PdxQrtrGa5.h")
    Ga5Trace::put(ga5.flowWait,gTxCount?gTxCount-runnableGa5():0u);
#endif
    if(drainMask76){drainMask76=0;drainRemote76();}
    Ga5Trace::put(ga5.workerExit,lossClock());
    if (!(gMFlags & 16777216)) {  // c11: GLINK receive-side events of the modem edge into the ring (seen after the poll)
        if (gGlinkM.ireq != gSeenIreq) {gSeenIreq = gGlinkM.ireq; ring(3, 0, gSeenIreq, gGlinkM.ireq_last, gGlinkM.ireq_grant);}
        if (gGlinkM.oversize != gSeenOver) {gSeenOver = gGlinkM.oversize; ring(4, 0, gSeenOver, gGlinkM.oversize_last, gGlinkM.oversize_max);}
        if (gGlinkM.drop_noint != gSeenNoint) {gSeenNoint = gGlinkM.drop_noint; ring(5, 0, gSeenNoint, 0, 0);}
    }
    if (gReadyAt) {
        uint64_t ns = 0;
        absolutetime_to_nanoseconds(mach_absolute_time() - gReadyAt, &ns);
        native_modem_hlos[HUp] = (int32_t)(ns / 1000000);
    }
}

// qcom_scm_assign_mem from HLOS to HLOS + MSS_MSA, both read-write (Linux rmtfs_mem: the region stays the kernel's too).
int assignShared(uint64_t base, uint64_t size, int slot) {
    IOBufferMemoryDescriptor *buf = IOBufferMemoryDescriptor::inTaskWithPhysicalMask(kernel_task,
        (IOOptionBits)kIODirectionInOut | (IOOptionBits)kIOMemoryPhysicallyContiguous, 0x1000, 0xfffffffffffff000ull);
    if (!buf || buf->prepare() != kIOReturnSuccess) {if (buf) buf->release(); return -12;}
    uint8_t *va = static_cast<uint8_t *>(buf->getBytesNoCopy());
    bzero(va, 0x1000);
    const uint64_t pa = buf->getPhysicalSegment(0, nullptr, kIOMemoryMapperNone);
    reinterpret_cast<uint32_t *>(va)[0] = 3;                 // source VMIDs: HLOS
    reinterpret_cast<uint64_t *>(va + 64)[0] = base;         // the region
    reinterpret_cast<uint64_t *>(va + 64)[1] = size;
    uint32_t *dst = reinterpret_cast<uint32_t *>(va + 128);  // two 24-byte entries {vmid, perm, ctx u64, ctx_size, unused}
    dst[0] = 3; dst[1] = 6;
    dst[6] = 15; dst[7] = 6;
    uint64_t *ext = reinterpret_cast<uint64_t *>(va + 192);
    ext[0] = 4; ext[1] = pa + 128; ext[2] = 48; ext[3] = 0;
    cleanToPoc(va, 0x1000);
    const uint32_t arginfo = 7u | 1u << 4 | 0u << 6 | 1u << 8 | 0u << 10 | 1u << 12;
    const ScmResult r = scmSvc(0x0c, 0x16, arginfo, pa + 64, 16, pa, pa + 192);
    mlog("asR");
    native_modem_hlos[slot] = (int32_t)r.x0;
    buf->complete();
    buf->release();
    return scmOk(r) ? 0 : -3;
}

// Before the modem's images: EFS shadows, the shared buffer mapped and zeroed, then assigned. Failures are recorded, not fatal:
// the modem then shows what it does without them.
void hlosPrepare() {
    bzero(const_cast<int32_t *>(native_modem_hlos), sizeof native_modem_hlos);
    native_modem_hlos_text[0] = 0;
    native_modem_hlos_srv[0] = 0;
    native_modem_hlos_lk[0] = 0;
    native_modem_hlos_tf[0] = 0;
    bzero(const_cast<int32_t *>(native_modem_r11), sizeof native_modem_r11);  // c11
    native_modem_r11_req[0] = native_modem_r11_mlog[0] = native_modem_r11_mlast[0] = 0;
    bzero(used115,sizeof used115);
    for (QPeer &q : gQp) q.node = q.port = q.ins = 0, q.on = false;  // c14
    __atomic_store_n(&gProvPhase,0,__ATOMIC_RELEASE); gUimAidLen = 0; gE4used = gE4over = 0; taReset();  // c15/c16
    __atomic_store_n(&gQmiMask,0u,__ATOMIC_RELEASE); __atomic_store_n(&gQmiCur,-1,__ATOMIC_RELEASE);
    if(esPhase84())esFailed84(0xfffbu,false);
    gQlen = 0; native_modem_qmi[0] = 0;
    gQmiAgg = 5; gQmiProfile = gQmiHandle = 0;  // c23
    gQmiWdaDlN = 63; gQmiWdaDlSz = 64844; gQmiWdaUl = 0; gQmiApn[0] = 0;  // c34
    gRingN = 0;
    gSeenIreq = gGlinkM.ireq; gSeenOver = gGlinkM.oversize; gSeenNoint = gGlinkM.drop_noint;
    for (TfXfer &x : gTfx) tfEnd(x);
    bzero(gTf, sizeof gTf);
    if (!(gMFlags & 2048)) {strlcpy(gTf[0].name, "/readwrite/ota_firewall/ruleset", sizeof gTf[0].name); gTf[0].used = true;}  // c8: empty
    uint64_t kib = 0;
    for (Efs &e : gEfs) {
        if (!e.data) {
            const int rc = pdx_efs_load(e.part, &e.data, &e.size);
            if (rc) {char v[8]; const int k = snprintf(v, sizeof v, "%d", rc); hnote(e.part, v, (size_t)(k > 0 ? k : 0)); hcount(RErr);}
        }
        kib += e.size >> 10;
    }
    native_modem_hlos[HEfs] = (int32_t)kib;
    dhmsCheckPool();
    if (!gRmtMapped) {
        if (!mapWindow(gRmt, kRmtBase, kRmtSize, kIOMapWriteCombineCache)) {hnote("map", "-12", 3); hcount(RErr); return;}
        gRmtMapped = true;
        ioZero(const_cast<uint8_t *>(gRmt.va), kRmtSize);
        __asm__ volatile("dsb sy" ::: "memory");
    }
    if (!gRmtAssigned) {
        if (assignShared(kRmtBase, kRmtSize, RAsg)) {hcount(RErr); return;}
        gRmtAssigned = true;
    }
}

// ===== NM-R72 c25 (M6 段3, runs/nm-r72/c25prep/C25-PLAN.md): AP data path on GSI EE0, polled, no interrupts.
// TX: APPS_WAN_PROD pipe 2 / ch 11 / EV0, ENDP_INIT_MODE = DMA to Q6_WAN_CONS pipe 22 (no filter/route/header tables, so no
// APPS_CMD_PROD); RX: APPS_WAN_CONS pipe 24 / ch 1 / EV1, QMAP v1 header (ipam handle3_ingress/egress_format, v5.5 offsets from
// ipahal_reg_objs[24]). Rings and buffers: one 64 KiB physically contiguous block below 4 GiB (SMMU bypass window), CPU side cached
// with dc civac around every hand-over. EE1 (modem) is only read. "MODEM data init|ping [a.b.c.d] [n]|route24|stat|stop".
constexpr uint32_t kDPipeTx = 2, kDPipeRx = 24, kDPipeDst = 22, kDChTx = 11, kDChRx = 1, kDEvTx = 0, kDEvRx = 1;
constexpr uint32_t kDRingN = 64, kDRingB = kDRingN * 16, kDRxN = 8, kDRxB = 2048, kDBlk = 0x10000;
constexpr uint32_t kDOffEv0 = 0x0000, kDOffEv1 = 0x1000, kDOffTx = 0x2000, kDOffRx = 0x3000, kDOffTxBuf = 0x4000, kDOffRxBuf = 0x8000;
struct DataPath {
    IOBufferMemoryDescriptor *buf;
    uint8_t *va;
    uint64_t pa;
    bool up, routeSet;
    int32_t initRc, initStep;
    uint32_t txWp, rxWp, ev0Rp, ev1Rp, rxSlot[kDRingN];
    uint32_t txQ, txEv, rxPosted, rxEv, rxBytes, evOther, code[8], echo, rtt, seq, sent, lastId;
    uint32_t route0, endpWas[2][4], chSt[2], evSt[2];
    uint8_t first[64], lastRx[64];
    uint32_t firstLen, lastRxLen, rxMatch;
    uint64_t txAt;
    uint32_t allocTry, allocFail[2], errWas;  // c27: mask try 1=<64 GiB 2=any; fail 1=alloc null 2=prepare; boot ERROR_LOG
    bool errSaved, txOnly;  // c28: txOnly = "data init tx" (EV0/ch11/pipe2 only; pipe24/ch1/EV1 never touched)
} gD;
// GSI EE0 offsets (C22-PREP §2, gsim gsireg_construct_*_v3_0)
constexpr uint32_t gCh(uint32_t k, uint32_t i) {return 0x14000 + 0x80 * k + 4 * i;}
constexpr uint32_t gEv(uint32_t k, uint32_t i) {return 0x1c000 + 0x80 * k + 4 * i;}
constexpr uint32_t kGChCmd = 0x25008, kGEvCmd = 0x25010, kGErrLog = 0x25240;
uint32_t dState(uint32_t v) {return v >> 20 & 0xf;}
bool dWaitState(const Window &g, uint32_t reg, uint32_t want) {
    for (int i = 0; i < 200; ++i) {if (dState(rd(g, reg)) == want) return true; IODelay(500);}
    return false;
}
void dClean(uint32_t off, uint32_t len) {cleanToPoc(gD.va + off, len);}
uint32_t dLd32(uint32_t off) {return *reinterpret_cast<volatile uint32_t *>(gD.va + off);}
static const uint32_t kC30V4Hash[] = {
    0x00032202, 0x00382401, 0x00000611, 0x00000000,
    0xffffffff, 0x89abcdef, 0x00000000, 0x00000000,
    0x00010020, 0x00085004, 0x00000000, 0x00000000,
    0xf0000000, 0x40000000,
    0x00000000, 0x00000000
};
static const uint32_t kC30V4NHash[] = {
    0x00040200, 0x00082802, 0xffffffff, 0x89abcdef,
    0x00020001, 0x00084c03, 0x00000000, 0x00000000,
    0x00000000, 0x00000000
};
static const uint32_t kC30V6Prefix[] = {
    0x00030082, 0x00386801, 0x00000c06, 0, 0x00020000, 0x00020000,
    0x00030082, 0x00386c02, 0x00000c06, 0, 0x00010000, 0x00010000,
    0x00030082, 0x00387003, 0x00000c06, 0, 0x00040000, 0x00040000,
    0x00020001, 0x00088804, 0, 0
};
struct CMap {
    Window g,w,s,t;
    bool open() {
        return gIpaClk && mapWindow(g,kGsiBase,0x26000) && mapWindow(w,kIpaReg,0xa000)
            && mapWindow(s,kIpaSram,kSramEnd) && mapWindow(t,kIpaSmmu,0x1000);
    }
    bool ok() const {return !rd(g,kGErrLog) && !rd(g,0x25200) && !smmuGlobal(t).gfsr && !native_modem_ipa[IFatalMs];}
    ~CMap(){unmap(t);unmap(s);unmap(w);unmap(g);}
};
uint64_t cRead(const Window &s,uint32_t o) {return rd(s,o)|((uint64_t)rd(s,o+4)<<32);}
uint64_t *cBuf(uint32_t off) {return reinterpret_cast<uint64_t *>(gD.va+off);}
bool cGuard(const Window &s,bool post) {
    uint32_t n=0;
    for(unsigned i=0;i<15;i++) {
        if(post && i==10) continue; // 2710 lies in the valid proc_ctx DMA span
        uint32_t a=kCanaryAt[i];
        n+=(rd(s,a)==kCanary)+(rd(s,a+4)==kCanary);
    }
    c30.can=n;
    return n==(post?28u:30u);
}
void cTre(uint32_t op,uint64_t x,uint64_t y,uint64_t z=0,bool more=false) {
    uint32_t off=0x7000+128*c30.wp;
    uint64_t *p=cBuf(off), *t=cBuf(0x5000+16*c30.wp);
    p[0]=x;p[1]=y;p[2]=z;
    t[0]=gD.pa+off;t[1]=op|((uint64_t)(more?0x30001:0x30600)<<32);
    dClean(off,128); dClean(0x5000+16*c30.wp,16); ++c30.wp; c30.op=op;
}
bool cKick(CMap &m) {
    const Window &g=m.g;
    if(c30.flight || c30.rp>=8 || !m.ok() || dState(rd(g,0x14600))!=2 || dState(rd(g,0x1c100))!=1) return false;
    c30.flight=true;
    uint64_t end=gD.pa+0x5000+16*c30.wp;
    asm volatile("dsb sy" ::: "memory");
    wr(g,0x24064,end>>32); wr(g,0x24060,(uint32_t)end);
    uint32_t o=0x6000+16*c30.rp;
    for(unsigned i=0;i<1000;i++) {
        dClean(o,16);
        uint32_t *e=c30.ev[c30.rp];
        for(unsigned k=0;k<4;k++) e[k]=dLd32(o+4*k);
        if((e[3]>>16)&255) {
            if((e[3]>>16)!=0xc23 || (e[2]>>24)!=2 || e[0]!=(uint32_t)(end-16) || e[1]!=(end-16)>>32) return false;
            bzero(gD.va+o,16); dClean(o,16);
            wr(g,0x24814,(gD.pa+o)>>32); wr(g,0x24810,(uint32_t)(gD.pa+o));
            ++c30.rp; c30.flight=false;
            return m.ok();
        }
        if(rd(g,kGErrLog) || rd(g,0x25200)) break;
        IODelay(100);
    }
    return false;
}
int cCold() {
    if(!gIpaClk || native_modem_ipa[IPas] || gIpaMemOff || gSramInit!=1 || gSramInitNz!=30 || gSramInitCan!=30 ||
        !gC22.run || gC22Mask || gC22.slot[0]<0 || gC22.slot[1]<0 || gC22.err[0] || gC22.err[1] || gC22.after.gfsr ||
        memcmp(gC22.src1,kRsrcSrc,sizeof kRsrcSrc) || memcmp(gC22.dst1,kRsrcDst,sizeof kRsrcDst) || gIpaInitSent || gD.buf) return -1;
    CMap m={};
    if(!m.open() || !cGuard(m.s,false)) return -2;
    const Window &g=m.g,&w=m.w,&s=m.s;
    // polled: EE0 interrupt masks off, IRQ (not MSI) type
    wr(g, 0x25088, 0); wr(g, 0x25094, 0); wr(g, 0x250a0, 0); wr(g, 0x250ac, 0); wr(g, 0x25204, 0); wr(g, 0x25210, 0); wr(g, 0x25220, 1);
    gD.errWas=rd(g,kGErrLog); gD.errSaved=true;
    wr(g,kGErrLog,0); wr(g,kGErrLog+4,~0u); wr(g,0x25208,rd(g,0x25200));
    if(!m.ok() || dState(rd(g,0x14600)) || dState(rd(g,0x1c100))) return -3;
    if (!gD.buf) {
        // kernel pages all sit >= 4 GiB; SMMU bypass covers 1ull<<36. 4 KiB alignment is enough (each 1 KiB ring owns a 4 KiB page).
        const uint64_t masks[2] = {0x0000000ffffff000ull, 0xfffffffffffff000ull};
        for (uint32_t t = 0; t < 2 && !gD.buf; ++t) {
            gD.allocTry = t + 1;
            IOBufferMemoryDescriptor *b = IOBufferMemoryDescriptor::inTaskWithPhysicalMask(kernel_task,
                (IOOptionBits)kIODirectionInOut | (IOOptionBits)kIOMemoryPhysicallyContiguous, kDBlk, masks[t]);
            if (!b) {gD.allocFail[t] = 1; continue;}
            if (b->prepare() != kIOReturnSuccess) {gD.allocFail[t] = 2; b->release(); continue;}
            gD.buf = b;
        }
        if (!gD.buf) return -12;
        gD.va = static_cast<uint8_t *>(gD.buf->getBytesNoCopy());
        gD.pa = gD.buf->getPhysicalSegment(0, nullptr, kIOMemoryMapperNone);
    }
    if (!gD.va || !gD.pa || gD.pa >> 36 || (gD.pa & 0xfff) || ((gD.pa + kDBlk - 1) >> 32) != (gD.pa >> 32)) return -13;
    bzero(gD.va, kDBlk);
    cleanToPoc(gD.va, kDBlk);
    uint64_t B=gD.pa,E=B+0xe000;
    for(unsigned i=0;i<19;i++) cBuf(0xe100)[i]=E;
    for(unsigned i=0;i<9;i++) cBuf(0xe200)[i]=i?E:0x94e6;
    dClean(0xe100,0x180);
    for(unsigned i=0;i<19;i++) if(cBuf(0xe100)[i]!=E) return -14;
    c30.step=1;
    wr(g,kGEvCmd,2);
    if(!dWaitState(g,0x1c100,1)) return -4;
    wr(g,0x1c100,0x10000082); wr(g,0x1c104,0x1000); wr(g,0x1c108,(uint32_t)(B+0x6000)); wr(g,0x1c10c,B>>32);
    wr(g,0x1c120,0x10010);
    for(unsigned i=9;i<=13;++i) wr(g,gEv(2,i),0);
    wr(g,0x24814,B>>32); wr(g,0x24810,(uint32_t)(B+0x6ff0));
    c30.step=2;
    wr(g,kGChCmd,12);
    if(!dWaitState(g,0x14600,1)) return -5;
    c30.owned=true;
    wr(g,0x14600,0x10000082); wr(g,0x14604,0x02001000); wr(g,0x14608,(uint32_t)(B+0x5000)); wr(g,0x1460c,B>>32);
    wr(g,0x14648,0x0100040f);
    for(unsigned i=0;i<4;++i) wr(g,0x1464c+i*4,0);
    wr(w,0x1700,0); wr(w,0x1708,0); wr(w,0x170c,0); wr(w,0x1710,0); wr(w,0x1714,1);
    wr(w,0x1720,0x113); wr(w,0x1724,0); wr(w,0x1734,0); wr(w,0x1738,0); wr(w,0x173c,0); wr(w,0x1740,0);
    wr(g,kGChCmd,0x0100000c);
    if(!dWaitState(g,0x14600,2)) return -6;
    c30.step=3;
    cTre(9,B+0xc000,0x1708420);
    if(!cKick(m) || !cGuard(s,false)) return -7;
    for(unsigned i=0x1708;i<0x1b28;i+=4) if(rd(s,i)) return -8;
    c30.step=4;
    cTre(19,0x1b400d200000ull,B+0xd000);
    if(!cKick(m) || !cGuard(s,true)) return -9;
    for(unsigned i=0x1b40;i<0x2860;i+=4) if(rd(s,i)) return -10;
    wr(w,0x478,0x1b40);
    if(rd(w,0x478)!=0x1b40) return -11;
    const uint64_t init[]={0x0015280981488098ull,0x00166809815c8098ull,0x0013080481288048ull,0x0014080481388048ull};
    for(unsigned i=0;i<4;i++) {
        c30.step=5+i;
        uint64_t pa=B+(i<2?0xe100:0xe200);
        cTre(i<2?7+i:1+i,pa,init[i],pa);
        if(!cKick(m) || !cGuard(s,true)) return -20-i;
        for(unsigned h=0;h<2;h++) {
            unsigned off=(init[i]>>(h?40:12))&0xffff;
            for(unsigned k=0;k<(i<2?19u:9u);k++)
                if(cRead(s,off+8*k)!=(i>=2 && !k?0x94e6:E)) {c30.bad=off+8*k;return -30-i;}
        }
    }
    return m.ok()?1:-40;
}
unsigned cCandidate(const Window &s,unsigned base,unsigned index,bool rt);
bool cSlots(CMap &m,unsigned done,bool allowModemEp2=false) {
    if(!m.ok() || !cGuard(m.s,true)) return false;
    dClean(0xe000,128);
    for(unsigned k=0;k<16;k++) if(cBuf(0xe000)[k]) return false;
    for(unsigned i=0;i<4;i++) {
        unsigned a=0x1288+0x80*i;
        uint64_t want=gD.pa+(i>=done || (i==2 && !c30.hash8)?0xe000:0xf000+0x400*i);
        uint64_t ep2=cRead(m.s,a+16);
        bool ep2Ok=ep2==want || (allowModemEp2 && cCandidate(m.s,a,2,false)==2);
        if(cRead(m.s,a)!=0x94e6 || !ep2Ok) {c30.bad=a;return false;}
        // Keep ep2 exact pre-dial; post-dial allow modem-cfg-emb-pipe-flt takeover.
        for(unsigned k=1;k<=8;k++) if(k!=2 && !cCandidate(m.s,a,k,false)) {
            c30.bad=a+8*k; return false;
        }
    }
    return true;
}
bool cChannels(CMap &m) {
    return dState(rd(m.g,gCh(11,0)))==2 && dState(rd(m.g,gCh(1,0)))==2 && dState(rd(m.g,gCh(12,0)))==2 &&
        dState(rd(m.g,gEv(0,0)))==1 && dState(rd(m.g,gEv(1,0)))==1 && dState(rd(m.g,gEv(2,0)))==1 && !c30.flight;
}
bool cCommit() {
    CMap m={};
    if(!m.open() || !cChannels(m) || !cSlots(m,0) || gD.txQ || c30.rp!=6 || c30.wp!=6) return false;
    memcpy(cBuf(0xf000),kC30V4Hash,sizeof kC30V4Hash);
    memcpy(cBuf(0xf400),kC30V4NHash,sizeof kC30V4NHash);
    memcpy(cBuf(0xfc00),kC30V6Prefix,sizeof kC30V6Prefix);
    uint32_t tail[]={0x20u|(c30.rt8<<16),5u|(g32(c30.ids+33)<<10)|(c30.act<<20),0,0,0xf0000000,0x60000000,0,0};
    memcpy(cBuf(c30.hash8?0xf800:0xfc00+sizeof kC30V6Prefix),tail,sizeof tail);
    for(unsigned i=0;i<4;i++) *cBuf(0xe300+128*i)=gD.pa+(i==2 && !c30.hash8?0xe000:0xf000+0x400*i);
    dClean(0xf000,0x1000); dClean(0xe300,512);
    for(unsigned i=0;i<4;i+=2) {
        if(c30.closed || !cSlots(m,i)) return false;
        cTre(12,0x1004040000ull,0x10,0,true);
        for(unsigned k=i;k<i+2;k++) cTre(19,((0x1298ull+128*k)<<32)|0x80000,gD.pa+0xe300+128*k,0,k==i);
        if(!cKick(m) || !cSlots(m,i+2)) return false;
    }
    return true;
}
void cPump() {
    if(cStage()==3 && ipaMs()-c30.sentAt>10000) cStage(-3);
    if(cStage()!=1 || c30.closed || !__atomic_load_n(&gD.up,__ATOMIC_ACQUIRE) || gD.txOnly || !gIpaSrvKnown ||
        !gIpaModemReady || native_modem_ipa[IInitRes] || !gIpaUcReady || c30.cold!=1) return;
    cStage(2);
    if(!cCommit() || c30.closed) {cStage(-2); return;}
    c30.installed=true;
    Msg m; qmiBegin(m,2,0x24); m.b[0]=0;
    putU32(m,1,2); uint8_t z[2]={};
    qmiTlv(m,2,z,2); qmiTlv(m,3,z,1); qmiTlv(m,0x17,c30.ids,sizeof c30.ids);
    c30.node24=gIpaSrvNode; c30.port24=gIpaSrvPort; c30.sentAt=ipaMs();
    cStage(3); qmiSend(m,kPortIpaC,c30.node24,c30.port24);
}
bool cArm() {
    CMap m={};
    c30.connected=false; gDataIp=0;
    __atomic_store_n(&gDataIp6Valid,0u,__ATOMIC_RELEASE); bzero(gDataIp6,sizeof gDataIp6); gDataIp6Prefix=0;
    if(c30.closed || c30.armed || gQmiHandle || cStage()!=4 || !m.open() || !cSlots(m,4,true)) return false;
    c30.pre=rd(m.s,0x1720);
    return true;
}
// 0 invalid, 1 legal empty, 2 candidate. Never dereference modem DDR.
unsigned cCandidate(const Window &s,unsigned base,unsigned index,bool rt) {
    uint64_t v=cRead(s,base+index*8);
    if(v==gD.pa+0xe000) return 1;
    if(!v || v==0x10001 || (v&126)) return 0;
    if(!(v&1)) return v>>36 || (v>=gD.pa && v<gD.pa+kDBlk)?0:2;
    if(v>>46) return 0;
    uint64_t off=base+((v>>4)&~7ull);
    if(off<0x3898 || off+8>0x45e0) return 0;
    uint64_t h=cRead(s,(unsigned)off);
    if(!h) return 1;
    if(h==~0ull || (rt && ((h>>16)&255)>=32)) return 0;
    return 2;
}
int cGateMapped(CMap &m,bool multi) {
    if(c30.closed || !gD.up || gD.txOnly || !gIpaClk || c30.cold!=1 || cStage()!=4 || !c30.installed ||
        !gIpaModemReady || native_modem_ipa[IInitRes] || !gIpaUcReady || c30.fault || gD.evOther ||
        (!multi && (gD.rxPosted<=gD.rxEv || gD.txQ!=gD.txEv))) return 1;
    const bool cc=ccUp124();
    const bool secV4=cc&&imsEnabled129()&&(__atomic_load_n(&gMuxV4Mask129,__ATOMIC_ACQUIRE)!=0);
    const bool wantV4=cc?(gDataIp!=0||secV4):true;
    const bool wantV6=cc&&(__atomic_load_n(&gDataIp6Valid,__ATOMIC_ACQUIRE)!=0||(imsEnabled129()&&__atomic_load_n(&gMuxV6Mask129,__ATOMIC_ACQUIRE)!=0));
    if(!c30.armed || (!cc && (!gDataIp || !c30.connected || !gQmiHandle)) ||
       (cc && !wantV4 && !wantV6) || (!secV4 && wantV4 && (!gDataIp || (gDataIp>>24)>=224))) return 2;
    if(!cChannels(m) || !cSlots(m,4,true)) return 3;
    const Window &w=m.w,&s=m.s;
    if(rd(w,0x1120)!=0x110 || rd(w,0x113c)!=4 || rd(w,0x1108)!=0x200 || rd(w,0x1110)!=0x44 ||
       rd(w,0x1114)!=1 || (rd(w,0x115c)&127)) return 4;
    c30.now=rd(s,0x1720);
    if(!c30.now || c30.now==~0u) return 5;
    if(wantV4) {
        uint32_t *r=c30.rt;
        r[0]=cCandidate(s,0x1488,1,true); r[1]=cCandidate(s,0x1528,1,true);
        r[2]=cCandidate(s,0x1288,7,false); r[3]=cCandidate(s,0x1308,7,false);
        if(!r[0] || !r[1] || (r[0]!=2 && r[1]!=2)) return 6;
        if(!r[2] || !r[3] || (r[2]!=2 && r[3]!=2)) return 7;
    }
    if(wantV6) {
        uint32_t *r6=c30.rt6;
        r6[0]=cCandidate(s,0x15c8,1,true); r6[1]=cCandidate(s,0x1668,1,true);
        r6[2]=cCandidate(s,0x1388,7,false); r6[3]=cCandidate(s,0x1408,7,false);
        if(!r6[0] || !r6[1] || (r6[0]!=2 && r6[1]!=2)) return 6;
        if(!r6[2] || !r6[3] || (r6[2]!=2 && r6[3]!=2)) return 7;
    }
    return m.ok() && !c30.closed && cStage()==4?0:8;
}
int cGate() {CMap m={}; return m.open()?cGateMapped(m,false):3;}
void dTre(uint32_t ringOff, uint32_t idx, uint64_t bufPa, uint16_t len) {  // __gsi_populate_tre: u64 buf, u16 len, u16 0, u16 flags, u8 type, u8 0
    uint8_t *t = gD.va + ringOff + 16 * idx;
    *reinterpret_cast<volatile uint64_t *>(t) = bufPa;
    *reinterpret_cast<volatile uint32_t *>(t + 8) = len;
    *reinterpret_cast<volatile uint32_t *>(t + 12) = fast5gEnabled136(fast5g136) ? 0x00020300u : 0x00020200u;  // c136: IEOB|IEOT for GSI IRQ, type 2 (DATA)
    cleanToPoc(t, 16);
}
void dRxPost(const Window &g, uint32_t bufIdx) {
    const uint32_t i = gD.rxWp % kDRingN;
    gD.rxSlot[i] = bufIdx;
    dTre(kDOffRx, i, gD.pa + kDOffRxBuf + kDRxB * bufIdx, kDRxB);
    gD.rxWp = (gD.rxWp + 1) % kDRingN;
    ++gD.rxPosted;
    wr(g, 0x24004 + 8 * kDChRx, (uint32_t)((gD.pa + kDOffRx) >> 32));          // CH DB_1 (high)
    wr(g, 0x24000 + 8 * kDChRx, (uint32_t)(gD.pa + kDOffRx + 16 * gD.rxWp));  // CH DB_0: next free TRE
}
uint16_t dCsum(const uint8_t *p, uint32_t n) {
    uint32_t s = 0;
    for (uint32_t i = 0; i + 1 < n; i += 2) s += (uint32_t)p[i] << 8 | p[i + 1];
    if (n & 1) s += (uint32_t)p[n - 1] << 8;
    while (s >> 16) s = (s & 0xffff) + (s >> 16);
    return (uint16_t)~s;
}
uint16_t dL4Csum(uint32_t src, uint32_t dst, uint8_t proto, const uint8_t *p, uint32_t n) {
    uint32_t s = (src >> 16) + (src & 0xffff) + (dst >> 16) + (dst & 0xffff) + proto + n;
    for (uint32_t i = 0; i + 1 < n; i += 2) s += (uint32_t)p[i] << 8 | p[i + 1];
    if (n & 1) s += (uint32_t)p[n - 1] << 8;
    while (s >> 16) s = (s & 0xffff) + (s >> 16);
    return (uint16_t)~s;
}
uint32_t dMs(uint64_t since) {uint64_t ns = 0; absolutetime_to_nanoseconds(mach_absolute_time() - since, &ns); return (uint32_t)(ns / 1000000);}
// One pass over both event rings. kind: 1=ICMP echo reply, 2=UDP/53 DNS reply, 3=TCP SYN-ACK/RST.
bool dPoll(const Window &g, uint32_t want, uint32_t kind = 1, uint16_t wantPort = 0) {
    bool hit = false;
    for (int r = 0; r < 2; ++r) {
        const uint32_t ringOff = r ? kDOffEv1 : kDOffEv0;
        uint32_t &rp = r ? gD.ev1Rp : gD.ev0Rp;
        for (int guard = 0; guard < (int)kDRingN; ++guard) {
            const uint32_t eo = ringOff + 16 * rp;
            dClean(eo, 16);
            const uint32_t w2 = dLd32(eo + 8), w3 = dLd32(eo + 12);
            const uint8_t type = (uint8_t)(w3 >> 16), chid = (uint8_t)(w3 >> 24), code = (uint8_t)(w2 >> 24);
            if (!type) break;
            const uint64_t tre = (uint64_t)dLd32(eo + 4) << 32 | dLd32(eo);
            const uint32_t len = w2 & 0xffff;
            ++gD.code[code & 7];
            for(unsigned j=0;j<4;j++) c30.dataEv[r][j]=dLd32(eo+4*j);
            if((!r && code!=2) || (r && (len>kDRxB || tre<gD.pa+kDOffRx || tre>=gD.pa+kDOffRx+kDRingB || (tre&15)))) {
                c30.fault=true; return false;
            }
            if (type != 0x22) ++gD.evOther;
            else if (!r && chid == kDChTx) ++gD.txEv;
            else if (r && chid == kDChRx) {
                ++gD.rxEv; gD.rxBytes += len;
                const uint32_t ti = (uint32_t)((tre - (gD.pa + kDOffRx)) / 16) % kDRingN, bi = gD.rxSlot[ti] % kDRxN;
                const uint32_t bo = kDOffRxBuf + kDRxB * bi;
                dClean(bo, kDRxB);
                const uint8_t *p = gD.va + bo;
                if (len) {
                    const uint32_t cp = len < 64 ? len : 64;
                    if (!gD.firstLen) {gD.firstLen = len; memcpy(gD.first, p, cp);}
                    gD.lastRxLen = len; memcpy(gD.lastRx, p, cp);
                }
                unsigned off=0, avail=len;
                if(len>=5 && !(p[0]&0x80) && p[1]==1 && (p[4]>>4)==4) {
                    unsigned sz=(p[2]<<8)|p[3],pad=p[0]&63;
                    off=4; avail=sz<=len-4 && sz>=pad?sz-pad:0;
                }
                const uint8_t *ip=p+off;
                if(want && avail>=28 && (ip[0]>>4)==4 && !(ip[6]&0x3f) && !ip[7]) {
                    unsigned h=(ip[0]&15)*4, total=(ip[2]<<8)|ip[3];
                    bool ipOk = h>=20 && total<=avail && !dCsum(ip,h);
                    for(unsigned j=0;j<4;j++) ipOk = ipOk && ip[12+j]==(uint8_t)(c30.dst>>(24-8*j)) && ip[16+j]==(uint8_t)(gDataIp>>(24-8*j));
                    if (ipOk && kind == 1 && ip[9] == 1 && total == h + 64 && !dCsum(ip + h, total - h)) {
                        const uint8_t *ic=ip+h;
                        if (!ic[0] && !ic[1] && ic[4]==0x50 && ic[5]==0x44 && (unsigned)(ic[6]*256+ic[7])==want) {
                            ++gD.echo; ++gD.rxMatch; gD.rtt=dMs(gD.txAt); hit=true;
                        }
                    } else if (ipOk && kind == 2 && ip[9] == 17 && total >= h + 20) {
                        const uint8_t *u = ip + h;
                        if (u[0]==0 && u[1]==53 && u[2]==0x50 && u[3]==0x44 && (unsigned)(u[8]*256+u[9])==want && (u[10]&0x80)) {
                            ++gD.rxMatch; gD.rtt=dMs(gD.txAt); hit=true;
                        }
                    } else if (ipOk && kind == 3 && ip[9] == 6 && total >= h + 20) {
                        const uint8_t *tc = ip + h;
                        const uint16_t sp = (uint16_t)(tc[0] << 8 | tc[1]);
                        if (sp == wantPort && tc[2]==0x50 && tc[3]==0x44 && (tc[13] & 0x16)) {
                            ++gD.rxMatch; gD.rtt=dMs(gD.txAt); hit=true;
                        }
                    }
                }
                for (uint32_t i = 0; i < kDRxB; i += 4) *reinterpret_cast<volatile uint32_t *>(gD.va + bo + i) = 0;
                dClean(bo, kDRxB);
                dRxPost(g, bi);
            } else ++gD.evOther;
            for (uint32_t i = 0; i < 16; i += 4) *reinterpret_cast<volatile uint32_t *>(gD.va + eo + i) = 0;
            dClean(eo, 16);
            wr(g, 0x24804 + 8 * (r ? kDEvRx : kDEvTx), (uint32_t)((gD.pa + eo) >> 32));  // EV DB_1 (high)
            wr(g, 0x24800 + 8 * (r ? kDEvRx : kDEvTx), (uint32_t)(gD.pa + eo));  // EV DB_0: last element handed back
            rp = (rp + 1) % kDRingN;
        }
    }
    return hit;
}
// IPA v5.5 endpoint registers (base kIpaReg, + 0x80 * pipe); C25-PLAN §2.
void dEndp(const Window &w) {
    const uint32_t t = 0x80 * kDPipeTx, x = 0x80 * kDPipeRx;
    gD.endpWas[0][0] = rd(w, 0x1000 + t); gD.endpWas[0][1] = rd(w, 0x1020 + t); gD.endpWas[0][2] = rd(w, 0x103c + t); gD.endpWas[0][3] = rd(w, 0x1038 + t);
    gD.endpWas[1][0] = rd(w, 0x1000 + x); gD.endpWas[1][1] = rd(w, 0x1010 + x); gD.endpWas[1][2] = rd(w, 0x1024 + x); gD.endpWas[1][3] = rd(w, 0x1038 + x);
    // c30 BASIC + QMAP v1, leave RT tuple settings alone.
    c30.tuple=rd(w,0x115c); wr(w,0x115c,c30.tuple&~127u);
    wr(w, 0x1000 + t, 0);           // CTRL (no delay)
    wr(w,0x1008+t,0x200);
    wr(w, 0x100c + t, 0);           // NAT
    wr(w, 0x1010 + t, 0x44);        // HDR len 4, metadata valid @0
    wr(w, 0x1014 + t, 0x1);         // HDR_EXT big endian
    wr(w,0x1020+t,0x110);
    wr(w, 0x1024 + t, 0);           // AGGR bypass
    wr(w, 0x1034 + t, 0);           // DEAGGR
    wr(w, 0x1038 + t, 0);           // RSRC_GRP 0
    wr(w,0x103c+t,4);
    wr(w, 0x1040 + t, 0);           // STATUS off
    if (gD.txOnly) return;          // c28: tx-only leaves every pipe 24 register untouched
    // RX pipe 24: QMAP v1
    wr(w, 0x1000 + x, 0);
    wr(w, 0x1008 + x, 0);
    wr(w, 0x1010 + x, 0x002800c4);  // len 4, metadata @1, pkt size @2
    wr(w, 0x1014 + x, 0x80b);       // BE, pad valid, payload inc pad, align 2
    wr(w, 0x1018 + x, 0xff000000);  // HDR_METADATA_MASK (mux id)
    const uint32_t aggr24 = fast5gPipe24AggrReg136(fast5g136);
    wr(w, 0x1024 + x, aggr24);      // c136: QMAP v1 GENERIC DL AGGR when fast5g+16KiB pool active, else 0 bypass
    fast5g136.hwAggrReg = aggr24;
    fast5g136.hwAggrActive = aggr24 ? 1u : 0u;
    wr(w, 0x102c + x, 0);           // HOL_BLOCK_EN off
    wr(w, 0x1038 + x, 1);           // RSRC_GRP 1
    wr(w, 0x1040 + x, 0);           // STATUS off
}
bool netAlloc();
void netPost(const Window &);
void netPostRxNoDb136(const Window &);
void netRingDb136(const Window &, unsigned);
void gsiIrqAttach136(const Window &);
void gsiIrqMask136(const Window &);
int dInit() {
    if (gD.up) return 1;
    if (!gIpaClk) return -1;
    if(c30.cold!=1 || c30.closed || !gD.va || !gD.errSaved || !gIpaModemReady || native_modem_ipa[IInitRes] || !gIpaUcReady) return -50;
    if(netMode && !netAlloc()) return -51;
    gD.txWp = gD.rxWp = gD.ev0Rp = gD.ev1Rp = 0;
    Window w = {}, g = {};
    if (!mapWindow(w, kIpaReg, 0xa000)) return -2;
    dEndp(w);
    unmap(w);
    if (!mapWindow(g, kGsiBase, 0x26000)) return -3;
    gD.initStep = 1;

    int rc = 0;
    const int nPath = gD.txOnly ? 1 : 2;  // c28: tx-only = EV0 + ch11 only
    for (int e = 0; e < nPath && !rc; ++e) {
        const uint32_t ev = e ? kDEvRx : kDEvTx, off = e ? kDOffEv1 : kDOffEv0;
        if (dState(rd(g, gEv(ev, 0))) != 0) {rc = -20 - e; break;}  // must be free
        wr(g, kGEvCmd, 0u << 24 | ev);  // ALLOC
        if (!dWaitState(g, gEv(ev, 0), 1)) {rc = -22 - e; break;}
        wr(g, gEv(ev, 0), 0x10000082u | ev << 8);
        wr(g, gEv(ev, 1), kDRingB);
        wr(g, gEv(ev, 2), (uint32_t)(gD.pa + off));
        wr(g, gEv(ev, 3), (uint32_t)((gD.pa + off) >> 32));
        wr(g, gEv(ev, 8), 0x00010000);
        for (uint32_t i = 9; i <= 13; ++i) wr(g, gEv(ev, i), 0);
        wr(g, 0x24804 + 8 * ev, (uint32_t)((gD.pa + off) >> 32));
        wr(g, 0x24800 + 8 * ev, (uint32_t)(gD.pa + off + kDRingB - 16));  // whole ring to the hardware
        gD.evSt[e] = rd(g, gEv(ev, 0));
    }
    gD.initStep = 2;
    for (int c = 0; c < nPath && !rc; ++c) {
        const uint32_t ch = c ? kDChRx : kDChTx, ev = c ? kDEvRx : kDEvTx, off = c ? kDOffRx : kDOffTx;
        if (dState(rd(g, gCh(ch, 0))) != 0) {rc = -30 - c; break;}
        wr(g, kGChCmd, 0u << 24 | ch);  // ALLOC
        if (!dWaitState(g, gCh(ch, 0), 1)) {rc = -32 - c; break;}
        const uint32_t c0 = 0x10000002u | ch << 12 | (c ? 0u : 1u << 7);  // TX 0x1000B082, RX 0x10001002
        wr(g, gCh(ch, 0), c0);
        wr(g, gCh(ch, 1), kDRingB | ev << 24);
        wr(g, gCh(ch, 2), (uint32_t)(gD.pa + off));
        wr(g, gCh(ch, 3), (uint32_t)((gD.pa + off) >> 32));
        wr(g, 0x14048 + 0x80 * ch, 0x01030801);  // c28 QOS (was 0x00030a00)
        wr(g, 0x1404c + 0x80 * ch, 0); wr(g, 0x14050 + 0x80 * ch, 0);  // SCRATCH_0/1
        wr(g, 0x14054 + 0x80 * ch, 0); wr(g, 0x14058 + 0x80 * ch, 0);  // c28 SCRATCH_2/3 = 0 (CNTXT_4..7 read-only, not written)
        if ((rd(g, gCh(ch, 0)) & 0xff0fffffu) != (c0 & 0xff0fffffu) || rd(g, gCh(ch, 2)) != (uint32_t)(gD.pa + off)) {rc = -34 - c; break;}
        wr(g, kGChCmd, 1u << 24 | ch);  // START
        if (!dWaitState(g, gCh(ch, 0), 2)) {rc = -36 - c; break;}
        wr(g, 0x24004 + 8 * ch, (uint32_t)((gD.pa + off) >> 32));
        gD.chSt[c] = rd(g, gCh(ch, 0));
    }
    gD.initStep = 3;
    if (!rc) {
        if(netMode) {
            if (fast5gEnabled136(fast5g136)) {
                const unsigned pre = (fast5g136.hwRxSlotB >= kFast5gRxSlotB136) ? kFast5gRxPrePost136 : kFast5gLegacyPre136;
                fast5g136.hwRxPre = pre;
                for (unsigned b = 0; b < pre; ++b) netPostRxNoDb136(g);
                netRingDb136(g, 1);
                if (fast5gIrqEnabled136(fast5g136)) gsiIrqAttach136(g);
            } else {
                fast5g136.hwRxPre = kFast5gLegacyPre136;
                for (unsigned b = 0; b < kFast5gLegacyPre136; ++b) netPost(g);
            }
        }
        else if (!gD.txOnly) for (uint32_t b = 0; b < kDRxN; ++b) dRxPost(g, b);
        __atomic_store_n(&gD.up,true,__ATOMIC_RELEASE);
    }
    unmap(g);
    return rc;
}
int dTxPoll(const char *tag, uint32_t dst, uint16_t seq, uint32_t kind, uint16_t port, const uint8_t *frame, uint32_t flen, char *out, unsigned size) {
    int n = 0;
#define put(...) do {if ((unsigned)n < size) n += snprintf(out + n, size - (unsigned)n, __VA_ARGS__);} while (0)
    Window g = {};
    if (!mapWindow(g, kGsiBase, 0x26000)) {put("ul-gated reason=map gen=1\n"); return n;}
    c30.dst = dst;
    for (uint32_t i = 0; i < flen; ++i) gD.va[kDOffTxBuf + i] = frame[i];
    dClean(kDOffTxBuf, 128);
    if (cGate()) {put("ul-gated recheck gen=1 stage=%d\n", cStage()); unmap(g); return n;}
    const uint32_t rxWas = gD.rxEv;
    const uint32_t i = gD.txWp % kDRingN;
    dTre(kDOffTx, i, gD.pa + kDOffTxBuf, (uint16_t)flen);
    gD.txWp = (gD.txWp + 1) % kDRingN;
    ++gD.txQ;
    gD.txAt = mach_absolute_time();
    wr(g, 0x24004 + 8 * kDChTx, (uint32_t)((gD.pa + kDOffTx) >> 32));
    wr(g, 0x24000 + 8 * kDChTx, (uint32_t)(gD.pa + kDOffTx + 16 * gD.txWp));
    bool hit = false;
    for (int t = 0; t < 400 && !hit; ++t) {hit = dPoll(g, seq, kind, port); if (!hit) IOSleep(5);}
    put("%s seq=%u dst=%u.%u.%u.%u", tag, seq, dst >> 24, dst >> 16 & 255, dst >> 8 & 255, dst & 255);
    if (port) put(":%u", port);
    put(" %s rtt=%ums txEv=%u rxEv=%u rxB=%u\n", hit ? "REPLY" : "timeout", hit ? gD.rtt : 0, gD.txEv, gD.rxEv, gD.rxBytes);
    if (gD.rxEv != rxWas && gD.lastRxLen) {
        put("rx last len=%u:", gD.lastRxLen);
        const uint32_t lim = gD.lastRxLen < 64 ? gD.lastRxLen : 64;
        for (uint32_t k = 0; k < lim; ++k) put("%02x", gD.lastRx[k]);
        put("\n");
    }
    if (hit) IOSleep(200);
    unmap(g);
#undef put
    return n;
}
int dPing(uint32_t dst, uint32_t count, char *out, unsigned size) {
    int n = 0;
#define put(...) do {if ((unsigned)n < size) n += snprintf(out + n, size - (unsigned)n, __VA_ARGS__);} while (0)
    const int gate=cGate();
    if(gate || count!=1) {
        put("ul-gated reason=%d gen=1 cold=%d stage=%d pdn=%d ip=%x 1720=%x/%x rt=%u/%u ep12=%u/%u bad=%x count=%u\n",
            gate,c30.cold,cStage(),c30.connected,shownIp124(gDataIp),c30.pre,c30.now,c30.rt[0],c30.rt[1],c30.rt[2],c30.rt[3],c30.bad,count);
        return n;
    }
    uint8_t f[88] = {};
    const uint16_t seq = (uint16_t)++gD.seq, ipLen = 84;
    f[0] = 0; f[1] = 1; f[2] = 0; f[3] = (uint8_t)ipLen;
    uint8_t *ip = f + 4;
    ip[0] = 0x45; ip[2] = 0; ip[3] = (uint8_t)ipLen; ip[4] = 0x50; ip[5] = (uint8_t)seq; ip[6] = 0x40; ip[8] = 64; ip[9] = 1;
    for (int i = 0; i < 4; ++i) {ip[12 + i] = (uint8_t)(gDataIp >> (24 - 8 * i)); ip[16 + i] = (uint8_t)(dst >> (24 - 8 * i));}
    const uint16_t hc = dCsum(ip, 20); ip[10] = (uint8_t)(hc >> 8); ip[11] = (uint8_t)hc;
    uint8_t *ic = ip + 20;
    ic[0] = 8; ic[4] = 0x50; ic[5] = 0x44; ic[6] = (uint8_t)(seq >> 8); ic[7] = (uint8_t)seq;
    for (int i = 0; i < 56; ++i) ic[8 + i] = (uint8_t)(0x10 + i);
    const uint16_t cc = dCsum(ic, 64); ic[2] = (uint8_t)(cc >> 8); ic[3] = (uint8_t)cc;
#undef put
    return dTxPoll("ping", dst, seq, 1, 0, f, sizeof f, out, size);
}
int netProbe(const uint8_t *,unsigned,char *,unsigned);
int dDns(uint32_t dst, char *out, unsigned size) {
    const int gate = cGate();
    if (gate) return snprintf(out, size, "ul-gated reason=%d stage=%d pdn=%d ip=%x\n", gate, cStage(), c30.connected, shownIp124(gDataIp));
    uint8_t f[60] = {};  // QMAP(4) + IPv4(20) + UDP(8) + DNS www.qq.com(28) = 60B (ipLen=56, 4B-aligned)
    const uint16_t seq = (uint16_t)++gD.seq, ipLen = 56;
    f[0] = 0; f[1] = 1; f[2] = 0; f[3] = (uint8_t)ipLen;
    uint8_t *ip = f + 4;
    ip[0] = 0x45; ip[2] = 0; ip[3] = (uint8_t)ipLen; ip[4] = 0x51; ip[5] = (uint8_t)seq; ip[6] = 0x40; ip[8] = 64; ip[9] = 17;
    for (int i = 0; i < 4; ++i) {ip[12 + i] = (uint8_t)(gDataIp >> (24 - 8 * i)); ip[16 + i] = (uint8_t)(dst >> (24 - 8 * i));}
    const uint16_t hc = dCsum(ip, 20); ip[10] = (uint8_t)(hc >> 8); ip[11] = (uint8_t)hc;
    uint8_t *u = ip + 20;
    u[0] = 0x50; u[1] = 0x44; u[2] = 0; u[3] = 53; u[4] = 0; u[5] = 36;
    static const uint8_t q[] = {0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0,
                                3, 'w', 'w', 'w', 2, 'q', 'q', 3, 'c', 'o', 'm', 0, 0, 1, 0, 1};
    u[8] = (uint8_t)(seq >> 8); u[9] = (uint8_t)seq;
    memcpy(u + 10, q, sizeof q);
    uint16_t uc = dL4Csum(gDataIp, dst, 17, u, 36);
    if (!uc) uc = 0xffff;
    u[6] = (uint8_t)(uc >> 8); u[7] = (uint8_t)uc;
    if(netMode) return netProbe(f,seq,out,size);
    return dTxPoll("dns", dst, seq, 2, 53, f, sizeof f, out, size);
}
int dSyn(uint32_t dst, uint16_t port, char *out, unsigned size) {
    const int gate = cGate();
    if (gate) return snprintf(out, size, "ul-gated reason=%d stage=%d pdn=%d ip=%x\n", gate, cStage(), c30.connected, shownIp124(gDataIp));
    uint8_t f[44] = {};  // QMAP(4) + IPv4(20) + TCP(20) = 44B (ipLen=40, 4B-aligned)
    const uint16_t seq = (uint16_t)++gD.seq, ipLen = 40;
    f[0] = 0; f[1] = 1; f[2] = 0; f[3] = (uint8_t)ipLen;
    uint8_t *ip = f + 4;
    ip[0] = 0x45; ip[2] = 0; ip[3] = (uint8_t)ipLen; ip[4] = 0x52; ip[5] = (uint8_t)seq; ip[6] = 0x40; ip[8] = 64; ip[9] = 6;
    for (int i = 0; i < 4; ++i) {ip[12 + i] = (uint8_t)(gDataIp >> (24 - 8 * i)); ip[16 + i] = (uint8_t)(dst >> (24 - 8 * i));}
    const uint16_t hc = dCsum(ip, 20); ip[10] = (uint8_t)(hc >> 8); ip[11] = (uint8_t)hc;
    uint8_t *tc = ip + 20;
    tc[0] = 0x50; tc[1] = 0x44; tc[2] = (uint8_t)(port >> 8); tc[3] = (uint8_t)port;
    tc[4] = 0x50; tc[5] = 0x44; tc[6] = (uint8_t)(seq >> 8); tc[7] = (uint8_t)seq;
    tc[12] = 0x50; tc[13] = 0x02; tc[14] = 0xff; tc[15] = 0xff;
    const uint16_t cc = dL4Csum(gDataIp, dst, 6, tc, 20);
    tc[16] = (uint8_t)(cc >> 8); tc[17] = (uint8_t)cc;
    return dTxPoll("syn", dst, seq, 3, port, f, sizeof f, out, size);
}
int dStat(char *out, unsigned size) {
    int n = 0;
#define put(...) do {if ((unsigned)n < size) n += snprintf(out + n, size - (unsigned)n, __VA_ARGS__);} while (0)
    const uint32_t ip124=shownIp124(gDataIp);
    put("data up=%d init=%d step=%d pa=%llx ip=%u.%u.%u.%u dns1=%u.%u.%u.%u\n", (int)gD.up, gD.initRc, gD.initStep, (unsigned long long)gD.pa,
        ip124 >> 24, ip124 >> 16 & 255, ip124 >> 8 & 255, ip124 & 255, gDataDns1 >> 24, gDataDns1 >> 16 & 255, gDataDns1 >> 8 & 255, gDataDns1 & 255);
    put("cnt txQ=%u txEv=%u rxPosted=%u rxEv=%u rxB=%u echo=%u rtt=%u evOther=%u code=%u/%u/%u/%u/%u wp tx=%u rx=%u rp ev0=%u ev1=%u\n",
        gD.txQ, gD.txEv, gD.rxPosted, gD.rxEv, gD.rxBytes, gD.echo, gD.rtt, gD.evOther, gD.code[0], gD.code[1], gD.code[2], gD.code[3], gD.code[4],
        gD.txWp, gD.rxWp, gD.ev0Rp, gD.ev1Rp);
    put("c30 gen=1 cold=%d step=%d op=%u wp=%u rp=%u flight=%u can=%u bad=%x init21=%u/%x uc=%u stage=%d ex=%u installed=%u ack=%x closed=%u tuple=%x pdn=%u armed=%u fault=%u\n",
        c30.cold,c30.step,c30.op,c30.wp,c30.rp,c30.flight,c30.can,c30.bad,gIpaModemReady,native_modem_ipa[IInitRes],gIpaUcReady,cStage(),c30.n,c30.installed,c30.result,c30.closed,c30.tuple,c30.connected,c30.armed,c30.fault);
    for(unsigned i=0;i<2;i++) {const uint32_t *e=c30.dataEv[i];put("last%u %x %x %x %x\n",i,e[0],e[1],e[2],e[3]);}
    if (!gIpaClk) {put("no ipa clock\n"); return n;}
    Window g = {};
    if (mapWindow(g, kGsiBase, 0x50000)) {  // EE1 reads below reach 0x2e000
        const uint32_t el = rd(g, kGErrLog);
        put("gsi st=%x errlog=%x(ee=%u type=%u idx=%u) glob=%x gsiirq=%x mode=%s\n", rd(g, 0x25000), el, el >> 28, el >> 24 & 0xf, el >> 19 & 0x1f,
            rd(g, 0x25200), rd(g, 0x2520c), gD.txOnly ? "tx" : "full");
        put("ee1ch7 c0=%x rp=%x wp=%x\n", rd(g, 0x12000 + gCh(7, 0)), rd(g, 0x12000 + gCh(7, 4)), rd(g, 0x12000 + gCh(7, 6)));  // ep22 (Q6_WAN_CONS)
        put("ee1ch0 c0=%x rp=%x wp=%x\n",rd(g,0x12000+gCh(0,0)),rd(g,0x12000+gCh(0,4)),rd(g,0x12000+gCh(0,6)));
        put("cmd ch12=%x ev2=%x rp=%x wp=%x boot=%x\n",rd(g,0x14600),rd(g,0x1c100),rd(g,0x14610),rd(g,0x14618),gD.errWas);
        const uint32_t chs[2] = {kDChTx, kDChRx}, evs[2] = {kDEvTx, kDEvRx};
        for (int c = 0; c < 2; ++c) {
            put("ch%u", chs[c]);
            for (uint32_t i = 0; i < 8; ++i) put(" %x", rd(g, gCh(chs[c], i)));
            put(" refetch=%x/%x qos=%x\n", rd(g, gCh(chs[c], 16)), rd(g, gCh(chs[c], 17)), rd(g, 0x14048 + 0x80 * chs[c]));
            put("ev%u", evs[c]);
            for (uint32_t i = 0; i < 8; ++i) put(" %x", rd(g, gEv(evs[c], i)));
            put("\n");
        }
        put("ee1 ch0=%x ch1=%x ch7=%x ev:", rd(g, 0x12000 + gCh(0, 0)), rd(g, 0x12000 + gCh(1, 0)), rd(g, 0x12000 + gCh(7, 0)));
        for (uint32_t k = 0; k < 12; ++k) {const uint32_t v = rd(g, 0x12000 + gEv(k, 0)); if (v) put(" %u:%x", k, v);}
        put("\n");
        unmap(g);
    }
    Window w = {};
    if (mapWindow(w, kIpaReg, 0xa000)) {
        const uint32_t ps[4] = {kDPipeTx, kDPipeRx, kDPipeDst, 12};  // c28: + ep12 (modem DL prod); MODE/SEQ only for p<=10
        for (const uint32_t p : ps) {
            const uint32_t b = 0x1000 + 0x80 * p;
            put("ep%u ctrl=%x cfg=%x hdr=%x ext=%x", p, rd(w, b), rd(w, b + 8), rd(w, b + 0x10), rd(w, b + 0x14));
            if (p <= 10) put(" mode=%x", rd(w, b + 0x20)); else put(" mode=-");  // MODE/SEQ valid only for n in [0,10]
            put(" aggr=%x rsrc=%x", rd(w, b + 0x24), rd(w, b + 0x38));
            if (p <= 10) put(" seq=%x", rd(w, b + 0x3c)); else put(" seq=-");
            put(" st=%x tlv=%x aos=%x\n", rd(w, b + 0x40), rd(w, 0x9000 + 4 * p), rd(w, 0x9400 + 4 * p));
        }
        put("route=%x(was %x set=%d) aggr_act=%x comp=%x endp_was tx=%x/%x/%x/%x rx=%x/%x/%x/%x\n", rd(w, 0x54), gD.route0, (int)gD.routeSet,
            rd(w, 0x120), rd(w, 0x48), gD.endpWas[0][0], gD.endpWas[0][1], gD.endpWas[0][2], gD.endpWas[0][3], gD.endpWas[1][0], gD.endpWas[1][1],
            gD.endpWas[1][2], gD.endpWas[1][3]);
        unmap(w);
    }
    Window m = {};  // c29: SRAM table-header / modem hdr / proc_ctx / modem-area summary (full dump: MODEM ipa s 0..3)
    if (mapWindow(m, kIpaSram, 0x5000)) {
        put("canary=%u 1720=%x rt1=%llx/%llx ep12=%llx/%llx\n",cGuard(m,(c30.rp>=2 || c30.step>=4))?c30.can:0,rd(m,0x1720),
            (unsigned long long)cRead(m,0x1490),(unsigned long long)cRead(m,0x1530),(unsigned long long)cRead(m,0x12c0),(unsigned long long)cRead(m,0x1340));
        static const uint32_t rg[4][2] = {{0x1288, 0x480}, {0x1708, 0x240}, {0x1b40, 0xb20}, {0x3898, 0xd48}};
        put("sram");
        for (const auto &r : rg) {
            uint32_t nz = 0, x = 0;
            for (uint32_t o = 0; o < r[1]; o += 4) {const uint32_t v = rd(m, r[0] + o); if (v) {++nz; x ^= v + o;}}
            put(" %x:nz=%u/x=%x", r[0], nz, x);
        }
        put("\n");
        unmap(m);
    }
    Window s = {};
    if (mapWindow(s, kIpaSmmu, 0x1000)) {const SmmuGlobal x = smmuGlobal(s); put("smmu gfsr=%x gfar=%x_%x syn=%x/%x\n", x.gfsr, x.gfar1, x.gfar0, x.syn0, x.syn1); unmap(s);}
    if (gD.firstLen) {
        put("rx0 len=%u:", gD.firstLen);
        for (uint32_t i = 0; i < 64; ++i) put("%02x", gD.first[i]);
        put("\n");
    }
#undef put
    return n;
}
void dRoute(bool on) {
    Window w = {};
    if (!gIpaClk || !mapWindow(w, kIpaReg, 0x1000)) return;
    if (on && gD.txOnly) {unmap(w); return;}  // c28: no route to pipe 24 in tx-only mode
    if (on && !gD.routeSet) {gD.route0 = rd(w, 0x54); wr(w, 0x54, (gD.route0 & ~0xffffu) | kDPipeRx << 8 | kDPipeRx); gD.routeSet = true;}
    else if (!on && gD.routeSet) {wr(w, 0x54, gD.route0); gD.routeSet = false;}
    unmap(w);
}
// c36: vendor gsim treats 4 as retryable (-12). Only re-issue STOP
// after observing 4; no other channel commands while still in state 2.
struct StopTrace {
    unsigned before[3], after[3], attempts[3], pending, bad;
} stopTrace;
bool stopHealthy(CMap &m) {
    return gIpaClk && c30.owned && !c30.flight && cStage()!=2 && m.ok() &&
        dState(rd(m.g,gCh(11,0)))!=15 && dState(rd(m.g,gCh(1,0)))!=15 &&
        dState(rd(m.g,gCh(12,0)))!=15;
}
void stopNetChannels(){
    StopTrace &t=stopTrace;
    t={};
    CMap m={};
    if(!m.open() || !stopHealthy(m)){t.bad=8; c30.fault=true;return;}
    gsiIrqMask136(m.g);
    if (fast5g136.hwAggrActive && (rd(m.w, kFast5gIpaAggrActive) & kFast5gPipeRxBit)) {
        wr(m.w, kFast5gIpaAggrForceCls, kFast5gPipeRxBit);
        __atomic_fetch_add(&fast5g136.aggrForceClose, 1u, __ATOMIC_RELAXED);
        IODelay(200);
    }
    const unsigned channels[3]={11,1,12};
    for(unsigned i=0;i<3;++i){
        const unsigned ch=channels[i], reg=gCh(ch,0);
        unsigned &state=t.after[i];
        state=t.before[i]=dState(rd(m.g,reg));
        // For a failed init, never send a command to a channel we did not start.
        if(i<2 && !gD.up && !gD.chSt[i]) {
            if(state==2 || state==4) t.bad|=1u<<i;
            continue;
        }
        for(unsigned n=0;n<10 && (state==2 || state==4);++n){
            if(state==4) IOSleep(2);
            if(!stopHealthy(m)){t.bad|=8;break;}
            state=dState(rd(m.g,reg));
            if(state==3) break;
            if(state!=(n?4u:t.before[i])) {t.bad|=1u<<i;break;}
            wr(m.g,kGChCmd,(2u<<24)|ch);
            ++t.attempts[i];
            for(unsigned poll=0;poll<100;++poll){
                IOSleep(1);
                if(!stopHealthy(m)){t.bad|=8;break;}
                state=dState(rd(m.g,reg));
                if(state!=2) break;
            }
            if(t.bad || state!=4) break;
        }
        if(state==4 && !t.bad) t.pending|=1u<<i;
        else if(state!=3) t.bad|=1u<<i;
        // A clean STOP_IN_PROC response is not a fatal event. Retire CMD too.
        if(t.bad) break;
    }
    if(!t.bad && stopHealthy(m)){
        t.pending=0;
        for(unsigned i=0;i<3;++i){
            unsigned state=t.after[i]=dState(rd(m.g,gCh(channels[i],0)));
            if(state==4) t.pending|=1u<<i;
            else if(state!=3 && (gD.up || i==2 || gD.chSt[i])) t.bad|=1u<<i;
        }
    }else t.bad|=8;
    if(t.bad || t.pending) c30.fault=true;
    else __atomic_store_n(&gD.up,false,__ATOMIC_RELEASE);
}
void dStop() {  // STOP only (no RESET / DEALLOC), the route register put back
    cClose();
    dRoute(false);
    if(netMode){stopNetChannels();return;}
    if(!gIpaClk || !c30.owned || cStage()==2) return;
    Window g = {};
    if (!mapWindow(g, kGsiBase, 0x26000)) return;
    const uint32_t chs[3]={kDChTx,kDChRx,12};
    for (const uint32_t ch : chs) {
        if(ch==12?c30.flight:!gD.initStep) continue;
        if (gD.txOnly && ch == kDChRx) continue;  // c28: ch1 never allocated in tx-only mode
        if (dState(rd(g, gCh(ch, 0))) != 2) continue;
        wr(g, kGChCmd, 2u << 24 | ch);
        dWaitState(g, gCh(ch, 0), 3);
    }
    unmap(g);
    gD.up = false;  // channels stay allocated: a second "data init" reports -30/-31 instead of re-allocating
}
uint32_t dParseIp(const char *s) {
    uint32_t a = 0, part = 0, dots = 0; bool any = false;
    for (; *s == ' '; ++s) {}
    for (; (*s >= '0' && *s <= '9') || *s == '.'; ++s) {
        if (*s == '.') {a = a << 8 | (part & 255); part = 0; ++dots;}
        else {part = part * 10 + (uint32_t)(*s - '0'); any = true;}
    }
    return any && dots == 3 ? (a << 8 | (part & 255)) : 0;
}
#include "PdxTxRetry.h"
static PdxTxRetry txRetry;   // pdx_cell worker only
#include "ModemNet.inc"
#include "ModemCc124.inc"
int dataCmd(const char *arg, char *out, unsigned size) {
    int n = 0;
#define put(...) do {if ((unsigned)n < size) n += snprintf(out + n, size - (unsigned)n, __VA_ARGS__);} while (0)
    for (; *arg == ' '; ++arg) {}
    if (!strncmp(arg,"net ",4)) return netCmd(arg+4,out,size);
    if (ccAutoActive126() && strcmp(arg, "stat") && strncmp(arg, "net ", 4))
        return snprintf(out, size, "cc auto busy: MODEM cc auto 0 first\n");
    if (!strcmp(arg,"init net") && !netMode && !gD.initStep && !gD.up && !gQmiHandle) netMode=true;
    else if(netMode) {
        if(!strcmp(arg,"stop")) {
            if(ccBusy123()) return snprintf(out,size,"stop gated: cc busy\n");
            if(gQmiMask || gQmiCur>=0) {wake(kEvMGlink);return snprintf(out,size,"stop gated: QMI pending\n");}
            if(!netDown() || netLive() || gQmiHandle || nload(netStopPending) || c30.fault) return snprintf(out,size,"stop gated: pending/pdn/fault\n");
        } else if(strcmp(arg,"stat")) return snprintf(out,size,"net mode locked\n");
        else if(netLive()) return netCmd("stat",out,size);
    } else if (!strcmp(arg,"init net")) return snprintf(out,size,"need fresh boot\n");
    if (!strncmp(arg, "init", 4)) {
        const char *m = arg + 4;
        for (; *m == ' '; ++m) {}
        if (!gD.up) gD.txOnly = !strncmp(m, "tx", 2);  // c28: "data init tx" = EV0/ch11/pipe2 only
        gD.initRc = dInit();
        put("data init rc=%d step=%d mode=%s\n", gD.initRc, gD.initStep, gD.txOnly ? "tx" : "full");
        put("init alloc try=%u fail=%u/%u pa=%llx errlog_boot=%x saved=%d\n", gD.allocTry, gD.allocFail[0], gD.allocFail[1],
            (unsigned long long)gD.pa, gD.errWas, (int)gD.errSaved);
        put("init st ch11=%x ch1=%x ev0=%x ev1=%x\n", gD.chSt[0], gD.chSt[1], gD.evSt[0], gD.evSt[1]);
        n += dStat(out + n, size > (unsigned)n ? size - (unsigned)n : 0);
    } else if (!strncmp(arg, "ping", 4)) {
        const char *p = arg + 4;
        uint32_t dst = dParseIp(p);
        if (!dst) dst = gDataDns1 ? gDataDns1 : 0x08080808u;  // 8.8.8.8
        for (; *p == ' '; ++p) {}
        for (; *p && *p != ' '; ++p) {}
        uint32_t cnt = 0;
        for (; *p == ' '; ++p) {}
        for (; *p >= '0' && *p <= '9'; ++p) cnt = cnt * 10 + (uint32_t)(*p - '0');
        if(!cnt) cnt=1;
        n += dPing(dst, cnt, out + n, size > (unsigned)n ? size - (unsigned)n : 0);
    } else if (!strncmp(arg, "dns", 3)) {
        uint32_t dst = dParseIp(arg + 3);
        if (!dst) dst = gDataDns1 ? gDataDns1 : 0xdd0c01e3u;
        n += dDns(dst, out + n, size > (unsigned)n ? size - (unsigned)n : 0);
    } else if (!strncmp(arg, "syn", 3)) {
        const char *p = arg + 3;
        uint32_t dst = dParseIp(p);
        if (!dst) dst = 0x01010101u;  // 1.1.1.1
        for (; *p == ' '; ++p) {}
        for (; *p && *p != ' '; ++p) {}
        uint32_t port = 0;
        for (; *p == ' '; ++p) {}
        for (; *p >= '0' && *p <= '9'; ++p) port = port * 10 + (uint32_t)(*p - '0');
        if (!port || port > 65535) port = 443;
        n += dSyn(dst, (uint16_t)port, out + n, size > (unsigned)n ? size - (unsigned)n : 0);
    } else if (!strncmp(arg, "poll", 4)) {
        Window g = {};
        if (gD.up && mapWindow(g, kGsiBase, 0x26000)) {dPoll(g, 0); unmap(g);}
        put("poll txEv=%u rxEv=%u rxB=%u match=%u lastLen=%u", gD.txEv, gD.rxEv, gD.rxBytes, gD.rxMatch, gD.lastRxLen);
        if (gD.lastRxLen) {
            put(" hex=");
            const uint32_t lim = gD.lastRxLen < 64 ? gD.lastRxLen : 64;
            for (uint32_t k = 0; k < lim; ++k) put("%02x", gD.lastRx[k]);
        }
        put("\n");
    } else if(!strncmp(arg,"route0",6) || !strncmp(arg,"route24",7)) {
        bool on=arg[5]=='2';
        if(on && cGate()) {put("ul-gated route24\n");return n;}
        dRoute(on);
        Window w={};
        if(gIpaClk && mapWindow(w,kIpaReg,0x1000)) {put("route=%x was=%x set=%u\n",rd(w,0x54),gD.route0,gD.routeSet);unmap(w);}

    } else if (!strncmp(arg, "stop", 4)) {
        dStop();
        put("data stop up=%d\n", (int)gD.up);
        if(netMode){
            const auto &t=stopTrace;
            put("stop ch11/1/12 before=%u/%u/%u attempts=%u/%u/%u after=%u/%u/%u pending=%x bad=%x\n",
                t.before[0],t.before[1],t.before[2],t.attempts[0],t.attempts[1],t.attempts[2],
                t.after[0],t.after[1],t.after[2],t.pending,t.bad);
        }
        n += dStat(out + n, size > (unsigned)n ? size - (unsigned)n : 0);
    } else if (!strncmp(arg, "stat", 4)) {
        n += dStat(out, size);
    } else put("usage: MODEM data init [tx] | ping [a.b.c.d] [n] | route24 | stat | stop\n");
#undef put
    return n;
}
// c29: "MODEM ipa q" (captured other 0x31 requests), "ipa q <i>" (full hex), "ipa s <0..3> [start]" (SRAM 0x1288-0x1707 raw /
// non-zero words of modem hdr 0x1708, modem proc_ctx 0x1b40, modem area 0x3898), plus pipe 2 MODE/HDR/SEQ and IPA_ROUTE.
int ipaQCmd(const char *a, char *out, unsigned size) {
    int n = 0;
#define put(...) do {if ((unsigned)n < size) n += snprintf(out + n, size - (unsigned)n, __VA_ARGS__);} while (0)
    for (; *a == ' '; ++a) {}
    const char op = *a;
    if (*a) ++a;
    for (; *a == ' '; ++a) {}
    const bool hasArg = *a >= '0' && *a <= '9';
    uint32_t idx = 0;
    for (; *a >= '0' && *a <= '9'; ++a) idx = idx * 10 + (uint32_t)(*a - '0');
    for (; *a == ' '; ++a) {}
    uint32_t start = 0;
    for (; (*a >= '0' && *a <= '9') || (*a >= 'a' && *a <= 'f'); ++a) start = start * 16 + (uint32_t)(*a <= '9' ? *a - '0' : *a - 'a' + 10);
    const uint32_t cnt = __atomic_load_n(&gIpaQN, __ATOMIC_ACQUIRE);
    if (op == 'q' && !hasArg) {
        put("ipaq n=%u drop=%u other=%d now=%d\n", cnt, gIpaQDrop, (int)native_modem_ipa[IReqOther], (int)ipaMs());
        for (uint32_t i = 0; i < cnt; ++i) {
            put("[%u] @%dms id=%x txn=%u src=%u:%u len=%u head=", i, (int)gIpaQMs[i], gIpaQId[i], gIpaQTxn[i], gIpaQSrc[i] >> 16, gIpaQSrc[i] & 0xffff, gIpaQLen[i]);
            for (uint32_t k = 0; k < gIpaQLen[i] && k < 32 && k < kIpaQBytes; ++k) put("%02x", gIpaQBuf[i][k]);
            put("\n");
        }
    } else if(op=='q' && idx==99) {
        for(unsigned i=0;i<8;i++) {const uint32_t *e=c30.ev[i];put("cmd%u %08x %08x %08x %08x\n",i,e[0],e[1],e[2],e[3]);}
        put("EX=%u peer=%x/%x #8=%x act=%u rt=%u hash=%u 24=%x/%x at=%d result=%x\n",c30.n,c30.peer,c30.port,g32(c30.ids+33),c30.act,c30.rt8,c30.hash8,c30.node24,c30.port24,c30.sentAt,c30.result);
    } else if (op == 'q') {
        if (idx >= cnt) {put("ipaq %u: none (n=%u)\n", idx, cnt); return n;}
        const uint32_t len = gIpaQLen[idx] < kIpaQBytes ? gIpaQLen[idx] : kIpaQBytes;
        put("ipaq [%u] @%dms id=%x txn=%u src=%u:%u len=%u kept=%u\n", idx, (int)gIpaQMs[idx], gIpaQId[idx], gIpaQTxn[idx], gIpaQSrc[idx] >> 16,
            gIpaQSrc[idx] & 0xffff, gIpaQLen[idx], len);
        uint32_t o=start;
        for (;o<len && (unsigned)n+160<size;o+=64) {
            put("%04x:", o);
            for (uint32_t k = o; k < len && k < o + 64; ++k) put("%02x", gIpaQBuf[idx][k]);
            put("\n");
        }
        put("end=%x trunc=%u\n",o<len?o:0,gIpaQLen[idx]>len);
    } else if (op == 's') {
        if (!gIpaClk) {put("no ipa clock\n"); return n;}
        if (idx == 4) {  // c33: read-only SRAM stats (quota 2868+60, hw_flt 2cd0+340, drop 3870+20) + SMEM 497
            Window m = {};
            if (!mapWindow(m, kIpaSram, 0x5000)) {put("sram map failed\n"); return n;}
            put("stats ms=%d\nquota:", (int)ipaMs());
            for (uint32_t o = 0x2868; o < 0x28c8; o += 4) {const uint32_t v = rd(m, o); if (v) put(" %x:%x", o, v);}
            put("\nhflt:");
            uint32_t shown = 0;
            for (uint32_t o = 0x2cd0; o < 0x3010; o += 4) {const uint32_t v = rd(m, o); if (v && shown++ < 48) put(" %x:%x", o, v);}
            put(" (nz=%u)\ndrop:", shown);
            for (uint32_t o = 0x3870; o < 0x3890; o += 4) put(" %x", rd(m, o));
            put("\n");
            unmap(m);
            uint32_t sz = 0;
            volatile uint8_t *p = itemM(497, &sz);
            put("smem497 pa=%x sz=%u:", gIpaS497Pa, sz);
            if (p) {
                uint32_t lim = sz < 0x800 ? sz : 0x800, s4 = 0;
                for (uint32_t o = 0; o + 4 <= lim && (unsigned)n + 32 < size; o += 4) {
                    const uint32_t v = *reinterpret_cast<volatile uint32_t *>(p + o);
                    if (v && s4++ < 48) put(" %x:%x", o, v);
                }
            }
            put("\n");
            return n;
        }
        if (idx == 5) {  // c34: read-only SMEM 497 hex dump from offset `start` (up to 256 B)
            uint32_t sz = 0;
            volatile uint8_t *p = itemM(497, &sz);
            uint32_t o = start & ~3u;
            put("smem497 pa=%x sz=%x off=%x ms=%d\n", gIpaS497Pa, sz, o, (int)ipaMs());
            if (!p || o >= sz) {put("out of range\n"); return n;}
            const uint32_t end = o + 0x100 < sz ? o + 0x100 : (sz & ~3u);
            for (; o < end && (unsigned)n + 100 < size; o += 32) {
                put("%04x:", o);
                for (uint32_t k = 0; k < 32 && o + k < end; k += 4)
                    put(" %08x", *reinterpret_cast<volatile uint32_t *>(p + o + k));
                put("\n");
            }
            put("end=%x\n", o < sz ? o : 0);
            return n;
        }
        if (idx == 6) {  // c33: read-only full EE1 ch/ev + IPA global state + all ep 0..35 tlv/aos
            Window g = {};
            if (mapWindow(g, kGsiBase, 0x50000)) {
                put("ee1 ms=%d\n", (int)ipaMs());
                for (uint32_t k = 0; k < 24; ++k) {
                    const uint32_t c0 = rd(g, 0x12000 + gCh(k, 0));
                    if (c0) put("ee1ch%u c0=%x rp=%x wp=%x\n", k, c0, rd(g, 0x12000 + gCh(k, 4)), rd(g, 0x12000 + gCh(k, 6)));
                }
                for (uint32_t k = 0; k < 24; ++k) {
                    const uint32_t e0 = rd(g, 0x12000 + gEv(k, 0));
                    if (e0) put("ee1ev%u c0=%x rp=%x wp=%x\n", k, e0, rd(g, 0x12000 + gEv(k, 4)), rd(g, 0x12000 + gEv(k, 6)));
                }
                unmap(g);
            }
            Window w = {};
            if (mapWindow(w, kIpaReg, 0xa000)) {
                put("ipa st=%x aos=%x fetch=%x dfetch=%x acl=%x aggr=%x route=%x\nep_ta:", rd(w, 0xd4), rd(w, 0xd8),
                    rd(w, 0xc4), rd(w, 0xcc), rd(w, 0xd0), rd(w, 0x120), rd(w, 0x54));
                for (uint32_t p = 0; p < 36; ++p) {
                    const uint32_t t = rd(w, 0x9000 + 4 * p), a = rd(w, 0x9400 + 4 * p);
                    if (t || a) put(" %u:%x/%x", p, t, a);
                }
                put("\n");
                unmap(w);
            }
            return n;
        }
        Window w = {};
        if (mapWindow(w, kIpaReg, 0x2000)) {
            const uint32_t b = 0x1000 + 0x80 * kDPipeTx;
            put("pipe%u mode=%x hdr=%x hdrext=%x meta_m=%x seq=%x ctrl=%x route=%x\n", kDPipeTx, rd(w, b + 0x20), rd(w, b + 0x10), rd(w, b + 0x14),
                rd(w, b + 0x18), rd(w, b + 0x3c), rd(w, b), rd(w, 0x54));
            unmap(w);
        }
        static const uint32_t rg[4][2] = {{0x1288, 0x480}, {0x1708, 0x240}, {0x1b40, 0xb20}, {0x3898, 0xd48}};
        if (idx > 3) {put("usage: MODEM ipa s <0..4|6> [start hex]\n"); return n;}
        Window m = {};
        if (!mapWindow(m, kIpaSram, 0x5000)) {put("sram map failed\n"); return n;}
        const uint32_t base = rg[idx][0], len = rg[idx][1];
        uint32_t nz = 0, x = 0;
        for (uint32_t o = 0; o < len; o += 4) {const uint32_t v = rd(m, base + o); if (v) {++nz; x ^= v + o;}}
        put("sram %x+%x nz=%u x=%x ms=%d\n", base, len, nz, x, (int)ipaMs());
        if (idx == 0) {
            uint32_t o=start>=base && start<base+len?(start-base)&~3u:0;
            for(;o<len && (unsigned)n+110<size;o+=32) {
                put("%04x:", base + o);
                for (uint32_t k = 0; k < 32 && o + k < len; k += 4) put(" %08x", rd(m, base + o + k));
                put("\n");
            }
            put("end=%x\n",o<len?base+o:0);
        } else {
            uint32_t o = start >= base && start < base + len ? (start - base) & ~3u : 0, col = 0;
            for (; o < len; o += 4) {
                if ((unsigned)n + 40 >= size) break;
                const uint32_t v = rd(m, base + o);

                put("%x:%x%s", base + o, v, ++col % 8 ? " " : "\n");
            }
            put("%send=%x\n", col % 8 ? "\n" : "", o < len ? base + o : 0);
        }
        unmap(m);
    } else put("usage: MODEM ipa q [i] | s <0..3> [start hex]\n");
#undef put
    return n;
}
