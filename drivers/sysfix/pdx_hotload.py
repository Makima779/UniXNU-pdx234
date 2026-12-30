"""Build steps of PDX_DEV_HOTLOAD (default 0). With 0 nothing here changes a command line, a source or the link list."""
import os
from pathlib import Path

def enabled() -> bool:
    mode = os.environ.get('PDX_DEV_HOTLOAD', '0')
    if mode not in ('0', '1'):
        raise ValueError('PDX_DEV_HOTLOAD must be 0 or 1')
    return mode == '1'

def _once(text: str, old: str, new: str, label: str) -> str:
    if text.count(old) != 1:
        raise RuntimeError(f'{label}: expected one match, found {text.count(old)}')
    return text.replace(old, new)

def add_usb_command(path: Path) -> None:
    """HOTCDH in the generated port 27027 server."""
    if not enabled():
        return
    text = path.read_text()
    text = _once(text, '#include <string.h>\n', '#include <string.h>\nextern int pdx_hot_ctl(const char *args, char *out, unsigned cap);\n', 'HOTCDH declaration')
    path.write_text(_once(text, '    if (!strcmp(cmd, "BENCH_SWIPE")) {', '''    if (!strncmp(cmd, "HOTCDH", 6) && (!cmd[6] || cmd[6] == ' ')) {   /* PDX_DEV_HOTLOAD */
        static char hot_buf[768];
        int hot_n = pdx_hot_ctl(cmd + 6, hot_buf, sizeof(hot_buf));
        pdx_sock_send_all(cli, hot_buf, (size_t)hot_n);
        sock_close(cli);
        return;
    }

    if (!strcmp(cmd, "BENCH_SWIPE")) {''', 'HOTCDH command'))

def link(new_files: list, out: Path, xnu_obj: Path, load_record, build_cmd, run_cmd, inspect) -> None:
    """Replaces kern_trustcache.o by one that asks the table after a miss, and adds the table."""
    if not enabled():
        return
    here = Path(__file__).resolve().parent
    anchor = bytes.fromhex(inspect(here.parent / 'pdxvpu/bin/pdx-hotd')['cdhash'])
    record = load_record(xnu_obj / 'bsd/DEVELOPMENT/kern_trustcache.o.json')
    source = Path(record['file'])
    if not source.is_absolute():
        source = Path(record['directory']) / source
    text = source.read_text()
    text = _once(text, '\nkern_return_t\nquery_trust_cache(\n', '\nextern int pdx_hot_lookup(const uint8_t *cdhash, uint8_t *anchor);\n\nkern_return_t\nquery_trust_cache(\n', 'trust cache declaration')
    text = _once(text, '\tret = xnu_query_trust_cache(query_type, cdhash, query_token);\n', '''\tret = xnu_query_trust_cache(query_type, cdhash, query_token);
\tif (ret == KERN_NOT_FOUND) {
\t\tuint8_t anchor[kTCEntryHashSize];
\t\tif (pdx_hot_lookup(cdhash, anchor)) {
\t\t\tret = xnu_query_trust_cache(query_type, anchor, query_token);
\t\t}
\t}
''', 'trust cache query')
    changed = out / 'src/kern_trustcache.c'
    changed.write_text(text)
    flags = ['-Wno-shadow-header', '-mgeneral-regs-only', '-fstack-usage']
    for src, name, more in ((changed, 'kern_trustcache', []),
                            (here / 'PdxHotCdh.c', 'PdxHotCdh', ['-DPDX_HOT_ANCHOR=' + ','.join(f'0x{b:02x}' for b in anchor)])):
        run_cmd(build_cmd(record, src, out / f'obj/{name}.o', [], {}, flags + more), Path(record['directory']), out / f'logs/compile-{name}.log')
    old = [i for i, p in enumerate(new_files) if Path(p).name == 'kern_trustcache.o']
    if len(old) != 1:
        raise RuntimeError(f'kern_trustcache.o: expected one, found {len(old)}')
    new_files[old[0]] = str(out / 'obj/kern_trustcache.o')
    new_files.append(str(out / 'obj/PdxHotCdh.o'))
    print(f'PDX_DEV_HOTLOAD=1: 16 slots, anchor {anchor.hex()}', flush=True)
