"""Build-only transformations for the isolated C41 stack high-water monitor."""
from pathlib import Path
from c41_stack import edit
import re,hashlib,os

enabled = os.environ.get("PDX_DEV_DIAG", "1") != "0"

header=Path(__file__).with_name('pdx_stack_hwm.h').read_text()
impl=Path(__file__).with_name('pdx_stack_hwm.inc').read_text()


if not enabled:
    header = impl = ""

def enter(s, prefix, site):
    if not enabled: return s
    if s.count(prefix)!=1:
        raise ValueError(f'unexpected SHW1 entry {prefix!r} count={s.count(prefix)}')
    i=s.index('{',s.index(prefix))+1
    return s[:i]+'\n    PDX_HWM(HW_'+site+');'+s[i:]


def xnu(src, source):
    n=src.name
    s=source(src) if n not in ('stack.c','cpu.c') else src.read_text()
    if not enabled: return s
    if n=='stack.c':
        s=edit(s,'\t\tstack += ptoa(2);','\t\tstack += ptoa(2);\n\t\tpdx_hwm_range(stack, kernel_stack_size, HW_THREAD, 1);')
        s=edit(s,'\t\t\tstack -= ptoa(2);','\t\t\tpdx_hwm_range(stack, kernel_stack_size, HW_THREAD, 0);\n\t\t\tstack -= ptoa(2);')
        s+='\n'+impl
    elif n=='cpu.c':
        mark='cpu_data_ptr->excepstackptr = (void *)cpu_data_ptr->excepstack_top;'
        s=edit(s,mark,mark+'''
	pdx_hwm_range(irq_stack + PAGE_SIZE, INTSTACK_SIZE, HW_INT, 1);
	pdx_hwm_range(exc_stack + PAGE_SIZE, EXCEPSTACK_SIZE, HW_EXC, 1);''')
    elif n=='OSUnserializeXML.cpp':
        mark='/* The look-ahead symbol.  */'
        s=edit(s,mark,'PDX_HWM(HW_XML);\n\t'+mark)
        mark='yylex(YYSTYPE *lvalp, parser_state_t *state)\n{'
        s=edit(s,mark,mark+'\n\tif (state->parseBufferIndex == 0) PDX_HWM(HW_LEX);')
    else:
        for label,site in {
          'kernel_tests.c':[('RandomULong_test()', 'RANDOM')],
          'exception.c':[('exception_deliver(', 'DELIVER'),('exception_triage_thread(', 'TRIAGE')],
          'kern_stackshot.c':[('kdp_snapshot_preflight_internal(', 'PREFLIGHT')],
          'mkext.c':[('decompress_lzss(', 'LZSS')],
          'vm32_user.c':[('vm32_vm_read_list(', 'VM32')],
          'video_console.c':[('vc_display_lzss_icon(', 'ICON')],
        }[n]:
            s=enter(s,'\n'+label,site)
        if n=='kern_stackshot.c':
            mark='bool is_panic = ((args.flags & STACKSHOT_FROM_PANIC) != 0);'
            s=edit(s,mark,mark+'\n\tif (is_panic) PDX_HWM(HW_PANIC_SHOT);')
    return header+s


def diagnostics(s):
    for sym,site in [('panic(','PANIC'),('panic_trap_to_debugger(','TRAP'),('handle_debugger_trap(','DEBUG')]:
        s=enter(s,'\n'+sym,site)
    return header+s


def exception_entries(s):
    if not enabled: return s
    for sym,site in [('sleh_synchronous_sp1','SP1'),('sleh_invalid_stack','INVALID'),
                     ('sleh_serror','SERROR'),('handle_kernel_abort','KABORT')]:
        s=enter(s,'\n'+sym+'(',site)
    mark='\tconst bool is_user = PSR64_IS_USER(get_saved_state_cpsr(state));'
    i=s.index('\nsleh_interrupt_handler_prologue(')
    s=s[:i]+edit(s[i:],mark,mark+'''
	PDX_HWM(HW_IRQ);
	if (!is_user) pdx_hwm(HW_INTERRUPTED, get_saved_state_sp(state));''')
    i=s.index('\nsleh_synchronous(')
    j=s.index('\n}',i)
    mark='\tbool is_user = PSR64_IS_USER(get_saved_state_cpsr(state));'
    s=s[:i]+edit(s[i:j],mark,mark+'''
	if (class != ESR_EC_SVC_64) {
		PDX_HWM(HW_SYNC);
		if (!is_user) pdx_hwm(HW_SYNC_SAVED, get_saved_state_sp(state));
	}''')+s[j:]
    return header+s


def gpu(name,s):
    entries={
      'GpuPowerProbe.cpp':[('void gpuStart() {','GPU'),('int wrapperRound(','WRAPPER'),
                           ('int ucRound(','ROUND'),('void ucStress() {','STRESS'),
                           ('IOReturn ucCall(','UCALL')],
      'NativeAdrenoPublish.cpp':[('void nativeAdrenoMailboxPoller(void *,wait_result_t)\n{','MAILBOX'),
                                 ('static IOReturn runCore(AGXDeviceUserClient *connection,','CORE')]
    }
    if name not in entries:return s
    for sym,site in entries[name]:s=enter(s,sym,site)
    return header+s


def ufs(s):
    for sym,site in [('hostRead4k','READ4K'),('hostWrite4k','WRITE4K')]:
        s=enter(s,'static IOReturn '+sym+' (',site)
    return s


def with_ufs(s,hdr):
    # Source stamp includes the generated dependency for incremental rebuilds.
    return header+'// SHW1 '+hashlib.sha256(hdr.read_bytes()).hexdigest()+'\n'+s


def bootlog(s):
    if not enabled: return s
    s=enter(s,'void boot_log_panic_flush(void) {','FLUSH')
    mark='  struct boot_log_header h = *live;'
    return header+edit(s,mark,'  n = pdx_hwm_footer(boot_log_panic_buffer,n,cap);\n'+mark)


def reader(s):
    if not enabled: return s
    names=re.findall(r'\bHW_([A-Z0-9_]+)',header.split('enum pdx_hwm_site {')[1].split('HW_COUNT')[0])
    assert len(names)==32
    mark='    if (recvd == 0 || !strcmp(cmd, "STATUS") || !strcmp(cmd, "PING")) {'
    s=edit(s,mark,'''    if (!strcmp(cmd, "STACKHW")) {
        pdx_send_stack_water(cli);
        sock_close(cli);
        return;
    }

'''+mark)
    i=s.index('\n}',s.index('static void pdx_sock_send_all('))+2
    return header+s[:i]+'''
/* Reporting is confined to the normal control thread. No addresses or reset. */
__attribute__((noinline)) static void pdx_send_stack_water(pdx_socket_t cli) {
    static const char labels[HW_COUNT+1][16]={'''+','.join('"'+name+'"' for name in names+['CAP'])+'''};
    char line[112];
    for (unsigned i=0;i<=HW_COUNT;i++) {
        int n=snprintf(line,sizeof(line),"SHW1 %s t=%u i=%u e=%u miss=%u\\n",
            labels[i],pdx_hwm_read(i,0),pdx_hwm_read(i,1),pdx_hwm_read(i,2),pdx_hwm_read(i,3));
        if (n<=0 || (unsigned)n>=sizeof(line)) return;
        pdx_sock_send_all(cli,line,(size_t)n);
    }
}
'''+s[i:]
