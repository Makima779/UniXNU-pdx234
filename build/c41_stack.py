"""Replay C41r5 source edits only into the private build directory."""
from pathlib import Path
import re


def edit(s, old, new, count=1):
    if s.count(old) != count:
        raise ValueError(f"C41r5 source mismatch: {old!r} count={s.count(old)} expected={count}")
    return s.replace(old, new)


def xnu_source(src):
    s = src.read_text()
    if src.name == 'kernel_tests.c':
        s = edit(s, 'uint64_t numbers[CONF_ITERATIONS];',
                 '''uint64_t *numbers = kalloc_data(CONF_ITERATIONS * sizeof(uint64_t), Z_WAITOK | Z_ZERO);
	if (!numbers) {
		T_FAIL("RandomULong sample allocation failed");
		return KERN_RESOURCE_SHORTAGE;
	}''')
        mark = 'T_PASS("Test did not find any duplicates as expected.");'
        return edit(s, mark, mark + '\n\tkfree_data(numbers, CONF_ITERATIONS * sizeof(uint64_t));')
    if src.name == 'kern_stackshot.c':
        start = s.index('\tstackshot_ctx = (struct stackshot_context) {')
        end = s.index('\n\t};', start) + 4
        fields = re.findall(r'^\s*\.(sc_\w+)\s*=\s*(.+),$', s[start:end], re.M)
        if len(fields) != 13:
            raise ValueError('unexpected stackshot initializer')
        # Select once. Keep panic and normal contexts distinct. No allocator or stack copy.
        init = '\tstruct stackshot_context *ctx = &stackshot_ctx;\n\tbzero(ctx, sizeof(*ctx));'
        state = dict(fields)
        if state['sc_state'] != 'SS_SETUP' or state['sc_cpus_working'] != '0':
            raise ValueError('unexpected stackshot starting state')
        for k, v in fields:
            if k not in ('sc_state', 'sc_cpus_working'):
                init += f'\n\tctx->{k} = {v};'
        init += '\n\tos_atomic_store(&ctx->sc_cpus_working, 0, relaxed);'
        init += '\n\tos_atomic_store(&ctx->sc_state, SS_SETUP, release);'
        return s[:start] + init + s[end:]
    if src.name == 'exception.c':
        s = edit(s, '#include <kern/host.h>', '#include <kern/host.h>\n#include <kern/debug.h>\n#include <machine/machine_routines.h>')
        mark = 'thread_state_t          new_state = NULL;'
        s = edit(s, mark, mark + '\n\tthread_state_t          old_state = NULL;\n\tbool entered_mach = false;')
        # The exception RPC already sleeps. Reject non-sleepable contexts before
        # acquiring the action mutex or a port reference.
        mark = '\texcp = &excp[exception];'
        s = edit(s, mark, '''	if (panic_active() || ml_at_interrupt_context() ||
	    !ml_get_interrupts_enabled() || get_preemption_level() != 0) {
		return KERN_FAILURE;
	}

''' + mark)
        mark = '\tthread->options |= TH_IN_MACH_EXCEPTION;'
        s = edit(s, mark, '\tentered_mach = !(thread->options & TH_IN_MACH_EXCEPTION);\n' + mark)
        s = edit(s, '\tthread->options &= ~TH_IN_MACH_EXCEPTION;',
                 '\tif (entered_mach) {\n\t\tthread->options &= ~TH_IN_MACH_EXCEPTION;\n\t}')
        s = edit(s, '\t\tthread_state_data_t old_state;\n', '', 3)
        mark = '\t\tkr = thread_getstatus_to_user(thread, flavor,'
        s = edit(s, mark, '''		old_state = (thread_state_t)kalloc_data(sizeof(thread_state_data_t), Z_WAITOK | Z_ZERO);
		if (!old_state) {
			kr = KERN_RESOURCE_SHORTAGE;
			goto out_release_right;
		}
''' + mark, 3)
        mark = '\tif (new_state) {'
        return edit(s, mark, '''	if (old_state) {
		kfree_data(old_state, sizeof(thread_state_data_t));
	}
''' + mark)
    if src.name == 'vm32_user.c':
        s = edit(s, '#include <kern/host.h>', '#include <kern/host.h>\n#include <kern/kalloc.h>')
        start = s.index('mach_vm_read_entry_t    mdata_list;')
        end = s.index('return result;', start)
        body = s[start:end].replace('mach_vm_read_entry_t    mdata_list;', '''mach_vm_read_entry_t *entries = kalloc_data(sizeof(mach_vm_read_entry_t), Z_WAITOK | Z_ZERO);
	if (!entries) {
		return KERN_RESOURCE_SHORTAGE;
	}''')
        return s[:start] + body.replace('mdata_list', '(*entries)') + 'kfree_data(entries, sizeof(mach_vm_read_entry_t));\n\t' + s[end:]
    if src.name == 'OSUnserializeXML.cpp':
        hdr = 'libkern/c++/OSUnserializeXMLSharedImplementation.h'
        impl = (src.parent.parent / hdr).read_text()
        decl = 'yylex(YYSTYPE *lvalp, parser_state_t *state);'
        impl = edit(impl, decl, decl[:-1] + ' __attribute__((noinline));')
        # Move BOTH simultaneously live arrays into the existing, per-parse
        # typed allocation. Preserve Bison's initial-base identity and growth.
        for define in ('#define TAG_MAX_LENGTH          32', '#define TAG_MAX_ATTRIBUTES      32'):
            impl = edit(impl, define + '\n', '')
            impl = edit(impl, 'typedef struct parser_state {', define + '\ntypedef struct parser_state {')
        depth = '#ifndef YYINITDEPTH\n# define YYINITDEPTH 200\n#endif'
        impl = edit(impl, 'typedef struct parser_state {', depth + '\ntypedef struct parser_state {')
        impl = edit(impl, '} parser_state_t;', '''	short initial_states[YYINITDEPTH];
	YYSTYPE initial_values[YYINITDEPTH];
	char lex_attrs[TAG_MAX_ATTRIBUTES][TAG_MAX_LENGTH];
	char lex_values[TAG_MAX_ATTRIBUTES][TAG_MAX_LENGTH];
} parser_state_t;''')
        impl = edit(impl, 'yytype_int16 yyssa[YYINITDEPTH];', 'yytype_int16 *yyssa = STATE->initial_states;')
        impl = edit(impl, 'YYSTYPE yyvsa[YYINITDEPTH];', 'YYSTYPE *yyvsa = STATE->initial_values;')
        for name, member in [('attributes','lex_attrs'), ('values','lex_values')]:
            impl = edit(impl, f'char {name}[TAG_MAX_ATTRIBUTES][TAG_MAX_LENGTH];',
                        f'char (*{name})[TAG_MAX_LENGTH] = state->{member};')
        mark = 'state->tags = OSDictionary::withCapacity(128);'
        impl = edit(impl, mark, mark + '''
	if (!state->tags) {
		free_type(parser_state_t, state);
		return nullptr;
	}''')
        return edit(s, '#include <' + hdr + '>', impl)
    if src.name in ('video_console.c', 'mkext.c'):
        video = src.name == 'video_console.c'
        start = s.index('\nvc_display_lzss_icon(' if video else '\ndecompress_lzss(')
        end = s.index('\n}', start)
        f = s[start:end]
        ring = '''	/* ring buffer of size N, with extra F-1 bytes to aid string comparison */
	''' + ('uint8_t' if video else 'u_int8_t') + ' text_buf[N + F - 1];'
        if video:
            f = edit(f, ring + '\n', '')
            # Claim before touching the display, even on non-iOS targets.
            mark = '\tvc_clean_boot_graphics();'
            f = edit(f, mark, '''	/* Boot/panic safe: bounded independent normal-RAM slots, never spin. */
	static uint8_t boot_ring[2][N];
	static unsigned busy[2];
	unsigned slot = 0;
	if (__atomic_exchange_n(&busy[0], 1u, __ATOMIC_ACQUIRE)) {
		slot = 1;
		if (__atomic_exchange_n(&busy[1], 1u, __ATOMIC_ACQUIRE)) return 1;
	}
	uint8_t *text_buf = boot_ring[slot];
''' + mark)
            f = edit(f, '\tr = N - F;', '\tfor (; i < N; i++) text_buf[i] = 0;\n\tr = N - F;')
            f = edit(f, 'return rval;', 'goto release_ring;', 2)
            f = edit(f, '\treturn 0;', '''release_ring:
	__atomic_store_n(&busy[slot], 0u, __ATOMIC_RELEASE);
	return rval;''')
        else:
            f = edit(f, ring, '\tif (!dstlen) return 0;')
            f = edit(f, "\tfor (i = 0; i < N - F; i++) {\n\t\ttext_buf[i] = ' ';\n\t}\n", '')
            f = edit(f, 'text_buf[r++] = c;', 'r++;', 2)
            f = edit(f, 'c = text_buf[(i + k) & (N - 1)];', '''/* Distance 1..N, recomputed on each byte for overlap and wrap. */
				unsigned slot = (i + k) & (N - 1);
				unsigned back = ((r - slot - 1u) & (N - 1)) + 1u;
				c = (size_t)(dst - dststart) >= back ? *(dst - back) : (slot < N - F ? ' ' : 0);''')
        return s[:start] + f + s[end:]
    raise ValueError(src)


def stack_units(updates, objs, out, asserts, load, write):
    import c41_hwm
    for group, names in (
        ('osfmk', ('kernel_tests.o', 'kern_stackshot.o', 'exception.o', 'vm32_user.o', 'video_console.o', 'stack.o', 'cpu.o')),
        ('libkern', ('OSUnserializeXML.cpo', 'mkext.o')),
    ):
        for name in names:
            obj = objs / group / 'DEVELOPMENT' / name
            record = Path(str(obj) + '.json')
            src = Path(load(record)['file'])
            target = write(out / ('stack-' + src.name), c41_hwm.xnu(src, xnu_source))
            found = [i for i, item in enumerate(updates) if item[0] == obj]
            if found:
                i, = found
                updates[i] = (obj, record, target, *updates[i][3:])
            else:
                updates.append((obj, record, target, {}, ['-O2'], ['-I', str(asserts)]))


def stack_storage(s, mainline, out, write):
    hdr = (mainline / 'drivers/RamBlock/PersistOverlay.h').read_text()
    hdr = edit(hdr, 'uint8_t *bits, bool reset = false)', 'uint8_t *bits, uint8_t *block, bool reset = false)')
    hdr = edit(hdr, '    uint8_t block[kBlock];\n    if (!pages || !ops.read', '    if (!pages || !block || !ops.read')
    import c41_hwm
    hdr = c41_hwm.header + c41_hwm.enter(hdr, 'template <class Ops> Open open (', 'OVERLAY')
    write(out / 'PersistOverlayStack.h', hdr)
    s = '// SHW1 overlay scratch instrumented\n' + s
    direct = (mainline / 'drivers/RamBlock/DirectDisk.h').read_text()
    write(out / 'DirectDiskStack.h', edit(direct, '#include "PersistOverlay.h"', '#include "PersistOverlayStack.h"'))
    s = edit(s, '#include "DirectDisk.h"', '#include "DirectDiskStack.h"')
    s = edit(s, '#include "PersistOverlay.h"', '#include "PersistOverlayStack.h"')
    return edit(s, ', overlayBits, ', ', overlayBits, stage, ', 2)


def stack_gpu(name, s):
    if name == 'GpuPowerProbe.cpp':
        s = edit(s, 'int ucRound(', '''// One full ABI request per call, allocated before acquiring driver resources.
struct ProbeSubmitScratch {
    NativeAdrenoAbiSubmit *ptr;
    ProbeSubmitScratch() : ptr(static_cast<NativeAdrenoAbiSubmit *>(IOMallocZero(sizeof(NativeAdrenoAbiSubmit)))) {}
    ProbeSubmitScratch(const ProbeSubmitScratch &) = delete;
    ProbeSubmitScratch &operator=(const ProbeSubmitScratch &) = delete;
    ~ProbeSubmitScratch() { if (ptr) IOFree(ptr, sizeof(NativeAdrenoAbiSubmit)); }
    NativeAdrenoAbiSubmit &reset() {
        __builtin_memset(ptr, 0, sizeof(*ptr)); // ordinary kernel RAM
        return *ptr;
    }
};

int ucRound(''')
        for func, mark in [('ucRound', '    NativeAdrenoAbiBoAlloc alloc{4096, 12, 0};'),
                           ('wrapperRound', '    IOUserClient *uc = nullptr;')]:
            start = s.index('int ' + func + '(')
            end = s.index('\n}', start)
            s = s[:start] + edit(s[start:end], mark, '''    ProbeSubmitScratch request;
    if (!request.ptr) { step(kIOReturnNoMemory); return -1; }
''' + mark) + s[end:]
        s = edit(s, 'void ucStress() {', '''void ucStress() {
    ProbeSubmitScratch request;
    if (!request.ptr) { setRow(7, "K nomem"); return; }''')
        s = edit(s, 'NativeAdrenoAbiSubmit submit{};', 'NativeAdrenoAbiSubmit &submit = request.reset();', 4)
        # The global test client owns the entire test, including its handles.
        s = edit(s, 'void userClientTest() {', '''void userClientTest() {
    static unsigned running;
    if (__atomic_exchange_n(&running, 1u, __ATOMIC_ACQUIRE)) return;
    struct ExitTest {
        ~ExitTest() { __atomic_store_n(&running, 0u, __ATOMIC_RELEASE); }
    } exitTest;''')
        # Free any partial pair before reusing the same IOVA in the next round.
        i,j = s.index('int ucRound('),s.index('void ucStress() {')
        f = s[i:j]
        mark = '    NativeAdrenoAbiBoAllocReply ib{}, tgt{};'
        f = edit(f, mark, mark + '''
    auto abortRound = [&]() {
        const uint64_t pair[] = {ib.handle, tgt.handle};
        for (auto h : pair) {
            if (h) {
                NativeAdrenoAbiBoFree drop{h};
                step(ucCall(NativeAdrenoMethodBoFree, &drop, nullptr));
            }
        }
        return -1;
    };''')
        f = edit(f, '))) return -1;', '))) return abortRound();', 3)
        for err in ('NotFound', 'InternalError'):
            f = edit(f, 'step(kIOReturn'+err+'); return -1;', 'step(kIOReturn'+err+'); return abortRound();')
        s = s[:i]+f+s[j:]
        s = edit(s, '    const IOReturn closed = gClient.close();', '''    IOReturn closed = gClient.close();
    if (closed == kIOReturnBusy) {
        // Do not mask the diagnostic, or force unmap before retirement.
        const NativeAdrenoRingClock clock{nullptr, ringNow, ringIdle};
        const IOReturn drained = gClient.releaseAll(&clock, 2000000);
        if (drained) closed = drained;
    }''')
    elif name == 'NativeAdrenoPublish.cpp':
        s = mailbox(s)
    import c41_hwm
    return c41_hwm.gpu(name,s)


def mailbox(s):
    # A single permanent worker is started under g.lock. Neither a page nor
    # a completion may be carried over from a closed connection to its successor.
    start = s.index('void nativeAdrenoMailboxPoller(void *,wait_result_t)\n{')
    end = s.index('\n}', start)
    f = s[start:end]
    start_loop = f.index('    uint32_t last=0;')
    f = f[:start_loop] + '''    alignas(16) static uint8_t input[0x700], output[0x700];
    uint64_t seen = 0;
    uint32_t last = 0;
    for (;;) {
        IOLockLock(g.lock);
        while (!gMailboxMapped) IOLockSleep(g.lock,&gMailboxMapped,THREAD_UNINT);
        IOLockUnlock(g.lock);
        IOSleep(1);
        IOLockLock(g.lock);
        if (!gMailboxMapped || !gMailboxOwner || !gMailboxWords) {
            IOLockUnlock(g.lock);
            continue;
        }
        if (seen != gMailboxEpoch) { seen = gMailboxEpoch; last = 0; }
        const uint32_t request = gMailboxWords[1];
        if (request == last || request == gMailboxWords[2]) {
            IOLockUnlock(g.lock);
            continue;
        }
        __asm__ volatile("dmb sy" ::: "memory");
        last = request;
        const uint32_t method=gMailboxWords[3], in_size=gMailboxWords[5], out_size=gMailboxWords[6];
        AGXDeviceUserClient *owner = gMailboxOwner;
        owner->retain();
        const bool valid = in_size <= sizeof(input) && out_size <= sizeof(output);
        if (valid) {
            __builtin_memset(input, 0, sizeof(input));
            __builtin_memset(output, 0, sizeof(output));
            memcpy(input,const_cast<uint32_t *>(gMailboxWords)+0x10,in_size);
        }
        IOLockUnlock(g.lock);
        IOReturn status = valid ? runCore(owner,method,input,in_size,output,out_size,nullptr) : kIOReturnBadArgument;
        IOLockLock(g.lock);
        native_adreno_metal_diag.mb_calls=native_adreno_metal_diag.mb_calls+1;
        if (seen == gMailboxEpoch && owner == gMailboxOwner && gMailboxMapped &&
            gMailboxWords && request == gMailboxWords[1]) {
            if (!status && valid) memcpy(const_cast<uint32_t *>(gMailboxWords)+0x200,output,out_size);
            gMailboxWords[4]=uint32_t(status);
            __asm__ volatile("dmb sy" ::: "memory");
            gMailboxWords[2]=request;
            __asm__ volatile("dmb sy" ::: "memory");
        }
        IOLockUnlock(g.lock);
        owner->release();
    }'''
    s = s[:start]+f+s[end:]
    s = edit(s, 'bool gMailboxMapped=false;', 'bool gMailboxMapped=false;\nstatic uint64_t gMailboxEpoch=0;')
    s = edit(s, '        retain();gMailboxOwner=this;gMailboxMapped=false;',
             '        retain();gMailboxOwner=this;gMailboxMapped=false;++gMailboxEpoch;')
    s = edit(s, '    if(gMailboxOwner==this) {mailbox=gMailboxOwner;gMailboxOwner=nullptr;gMailboxMapped=false;}', '''    IOBufferMemoryDescriptor *oldPage=nullptr;
    if (gMailboxOwner==this) {
        mailbox=gMailboxOwner;gMailboxOwner=nullptr;gMailboxMapped=false;
        oldPage=gMailbox;gMailbox=nullptr;gMailboxWords=nullptr;
        ++gMailboxEpoch;
    }''')
    s = edit(s, '    if(mailbox)mailbox->release();',
             '    if(oldPage)oldPage->release();\n    if(mailbox)mailbox->release();')
    s = edit(s, '            if(gMailbox) {gMailboxWords=static_cast<volatile uint32_t *>(gMailbox->getBytesNoCopy());memset(const_cast<uint32_t *>(gMailboxWords),0,PAGE_SIZE);}',
             '            if(gMailbox)gMailboxWords=static_cast<volatile uint32_t *>(gMailbox->getBytesNoCopy());')
    i = s.index('    if(type==NativeAdrenoMailboxType) {')
    j = s.index('\n    }', i)
    s = s[:i]+'''    if(type==NativeAdrenoMailboxType) {
        IOLockLock(g.lock);
        if(live_ && gMailbox && gMailboxWords && gPollerStarted && gMailboxOwner==this) {
            gMailbox->retain();
            *memory=gMailbox;
            *options=kIOMapAnywhere;
            native_adreno_metal_diag.mb_maps=native_adreno_metal_diag.mb_maps+1;
            gMailboxMapped=true;
            IOLockWakeup(g.lock,&gMailboxMapped,false);
            IOLockUnlock(g.lock);
            return kIOReturnSuccess;
        }
        IOLockUnlock(g.lock);
        return kIOReturnNotReady;''' + s[j:]
    mark = '    if(method==NativeAdrenoMethodWaitFence && connection->live_ && input'
    return edit(s, mark, '''    bool waitLive=false;
    if(method==NativeAdrenoMethodWaitFence) {
        IOLockLock(g.lock);
        waitLive=connection->live_;
        IOLockUnlock(g.lock);
    }
    if(method==NativeAdrenoMethodWaitFence && waitLive && input''')
