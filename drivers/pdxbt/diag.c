// No firmware data, addresses, HCI payloads or device identifiers.
#include <sys/param.h>
#include <sys/systm.h>
#include <sys/sysctl.h>
#include <sys/errno.h>
extern unsigned pdx_bt_stat(unsigned);
extern unsigned pdx_bt_clock(unsigned);
static int diag SYSCTL_HANDLER_ARGS
{
#pragma unused(oidp,arg1,arg2)
    if(req->newptr) return EPERM;
    char b[512];
    // Same order as Stats followed by the four event counters.
    static const char fields[]=
        " phase=%u\0 error=%u\0 soc=0x%x\0 rom=0x%x\0 board=0x%x\0 baud=%u\0"
        " segments=%u\0 cc=%u\0 vse=%u\0 progress=%u\0 reset=%u\0 rx=%u\0"
        " tx=%u\0 healthy=%u\0 cleanup=%u\0 refs=%u\0 build_len=%u\0 wrapper=%u\0"
        " lib=%d\0 bin=%d\0 irq=%u\0 wake=%u\0 retries=%u\0 gated=%u";
    const char *field=fields;
    int n=snprintf(b,sizeof b,"mode=%u",(unsigned)PDX_BT_MODE);
    if(n<0||(size_t)n>=sizeof b) return EOVERFLOW;
    for(unsigned i=0;i<24;++i,field+=strlen(field)+1){
        unsigned value=pdx_bt_stat(i);
        size_t left=sizeof b-(size_t)n;
        int count=(i==18 || i==19) ? snprintf(b+n,left,field,(int)value)
                                    : snprintf(b+n,left,field,value);
        if(count<0 || (size_t)count>=left) return EOVERFLOW;
        n+=count;
    }
    return SYSCTL_OUT(req,b,(size_t)n+1);
}
static int clockDiag SYSCTL_HANDLER_ARGS
{
#pragma unused(oidp,arg1,arg2)
    if(req->newptr) return EPERM;
    char b[320];
    // Values sampled by the last clock vote. This handler touches no hardware.
    snprintf(b,sizeof b,"vote=%x core=%x core2x=%x mahb=%x sahb=%x s6=%x polls=%u rcg0=%x/%x rcg1=%x/%x rx=%u:%08x/%08x/%08x/%08x/%08x/%08x",
        pdx_bt_clock(0),pdx_bt_clock(1),pdx_bt_clock(2),pdx_bt_clock(3),pdx_bt_clock(4),pdx_bt_clock(5),pdx_bt_clock(6),
        pdx_bt_clock(7),pdx_bt_clock(8),pdx_bt_clock(9),pdx_bt_clock(10),
        pdx_bt_clock(11),pdx_bt_clock(12),pdx_bt_clock(13),pdx_bt_clock(14),pdx_bt_clock(15),pdx_bt_clock(16),pdx_bt_clock(17));
    return SYSCTL_OUT(req,b,strlen(b)+1);
}
SYSCTL_PROC(_kern,OID_AUTO,pdx_bt_clk,CTLTYPE_STRING|CTLFLAG_RD|CTLFLAG_LOCKED,NULL,0,clockDiag,"A","PDX234 Bluetooth clock sample");
SYSCTL_PROC(_kern,OID_AUTO,pdx_bt,CTLTYPE_STRING|CTLFLAG_RD|CTLFLAG_LOCKED,NULL,0,diag,"A","PDX234 Bluetooth diagnostics");
