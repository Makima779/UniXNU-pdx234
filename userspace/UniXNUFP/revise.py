from pathlib import Path
import os
k=Path(os.environ['K'])
b=k/'c6r2/before'
p=k/'pdxpower'
def sub(s,old,new):
 assert s.count(old)==1,old
 return s.replace(old,new)
m='unixnu_fp_dylib.m'
s=(Path('../c6/src')/m).read_text()
s=sub(s,'/* 24A446 SBLockScreenManager 0x224bc9e2c. */','''/* 24A446 SpringBoardUI NSStringFromUnlockSource: 12 is Siri.
                     * Mesa goes through CoverSheet's native Touch ID policy checks. */
                    const int mesaSource = 1023;''')
s=sub(s,'long long, id))objc_msgSend)(lsm,unlockSel,12LL,opts)','int, id))objc_msgSend)(lsm,unlockSel,mesaSource,opts)')
s=sub(s,'([policy respondsToSelector:allow] && !((BOOL(*)(id,SEL))objc_msgSend)(policy,allow))','![policy respondsToSelector:allow] || !((BOOL(*)(id,SEL))objc_msgSend)(policy,allow)')
s=sub(s,'if (gScreenOffState && i==0)', 'if (gScreenOffState)')
(Path('src')/m).write_text(s)
h='PdxFpBridgeCore.h'
s=sub((b/h).read_text(),'static inline bool fpRetryFrame(','''// Probe latency is already spent between frames. Never pay it twice.
static inline uint32_t fpRemainingDelayUs(uint64_t elapsedUs, uint32_t targetUs) {
    return elapsedUs < targetUs ? targetUs - static_cast<uint32_t>(elapsedUs) : 0U;
}
static inline bool fpRetryFrame(''')
(p/h).write_text(s)
f='PdxFpF1Probe.cpp'
s=(b/f).read_text()
i=s.index('    for (uint32_t ms=0;ms<kFpFrameDelayMs;')
j=s.index('    const bool verify=s->verifyActive;',i)
s=s[:i]+'''    const uint64_t start=nowNs();
    auto waitSpacing=[&]() -> bool {
        uint32_t left=fpRemainingDelayUs((nowNs()-start)/1000ULL,kFpFrameDelayMs*1000U);
        while (left>0U) {
            if (pdx_fp_capture_cancelled()) return false;
            const uint32_t slice=left>5000U?5000U:left;
            IOSleep((slice+999U)/1000U);
            left-=slice;
        }
        return !pdx_fp_capture_cancelled();
    };
    if (fpReadGpio40LvlSafe()) {
        if (!waitSpacing()) return false;
        if (fpReadGpio40LvlSafe()) return true;
    }
'''+s[j:]
s=sub(s,'    return retry;\n}\n\nstatic void traceVer6','    return retry && waitSpacing();\n}\n\nstatic void traceVer6')
i=s.index('    // Let a narrow contact settle;')
j=s.index('    (void)fpReadSingleWCounter(0xF3U, &wcPre, &wcPreOk);',i)
end=s.index('\n',j)
s=s[:i]+s[j:end]+'''
    // Include preflight latency in the initial settling time.
    const auto settle6=pdx_fp_bridge::fpRemainingDelayUs((nowNs()-begin6)/1000ULL+age6,22000U);
    if (!fromImmediate && !(matchFlags & PDX_FP_MATCH_FLAG_PRESENCE_ONLY) && settle6)
        IOSleep((settle6+999U)/1000U);
'''+s[s.index('\n',s.index('IOSleep((22000U-',i))+1:j]+s[end:]
(p/f).write_text(s)
t=Path('tests/test_fp_bridge.cpp')
s=sub((Path('../c6')/t).read_text(),'    EXPECT_EQ(kFpFrameDelayMs, 30U);','''    EXPECT_EQ(kFpFrameDelayMs, 30U);
    EXPECT_EQ(fpRemainingDelayUs(0,30000),30000U);
    EXPECT_EQ(fpRemainingDelayUs(12000,30000),18000U);
    EXPECT_EQ(fpRemainingDelayUs(30000,30000),0U);
    EXPECT_EQ(fpRemainingDelayUs(51436,30000),0U);
    EXPECT_EQ(fpRemainingDelayUs(0x100000001ULL,22000),0U);''')
t.write_text(s)
