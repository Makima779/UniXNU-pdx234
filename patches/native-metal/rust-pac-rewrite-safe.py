#!/usr/bin/env python3
"""Route Rust indirect function calls/tail-calls through arm64e PAC-stripping trampolines,
while preserving intra-function LLVM switch jump tables (`adr xR; ...; add xR, xR, ...; br xR`).

  rust-pac-rewrite-safe.py IMAGE MAP ARCHIVE_NAME

Why intra-function jump tables MUST NOT be routed through `_nmb_pac_call_xN`:
  `_nmb_pac_call_xN` does `mov x16, xN; xpaci x16; br x16`, clobbering AAPCS64 IP0 (`x16`).
  Across function calls (`blr`) and tail calls (`br` to external fn ptrs), `x16` is ABI-volatile.
  Across intra-function switch jump tables (`adr + add + br`), LLVM legally keeps live local
  values in `x16` (e.g. `CommandPlan::prepare_batch_impl` keeps `PlannedOp` fields at +0x3c such
  as `DispatchCompute::local_size[0]` in `x16` across the `match op` jump table!). Routing a
  jump-table `br` through `_nmb_pac_call_xN` overwrites `x16` with the jump target address,
  silently corrupting `local_size[0]` (and other fields) into a Mach-O code pointer!
  Jump-table targets are computed by PC-relative `adr + offset`, so they are never PAC-signed
  and execute natively with plain `br xN` on arm64e without clobbering any register.
"""
import re
import struct
import sys
from pathlib import Path

if len(sys.argv) != 4:
    sys.exit(__doc__)
image, link_map, archive = Path(sys.argv[1]), Path(sys.argv[2]).read_text(errors='replace'), sys.argv[3]
data = bytearray(image.read_bytes())

files, text, symbols, part = set(), None, [], None
for line in link_map.splitlines():
    if line.startswith('# Object files:'): part = 'files'; continue
    if line.startswith('# Sections:'): part = 'sections'; continue
    if line.startswith('# Symbols:'): part = 'symbols'; continue
    if line.startswith('# Dead Stripped'): part = None; continue
    if line.startswith('#') or not line.strip(): continue
    if part == 'files':
        m = re.match(r'\[\s*(\d+)\]\s+(.*)$', line)
        if m and archive in m.group(2): files.add(int(m.group(1)))
    elif part == 'sections':
        f = line.split()
        if len(f) >= 4 and f[2] == '__TEXT' and f[3] == '__text': text = (int(f[0], 16), int(f[1], 16))
    elif part == 'symbols':
        m = re.match(r'(0x[0-9A-Fa-f]+)\s+(0x[0-9A-Fa-f]+)\s+\[\s*(\d+)\]\s+(.*)$', line)
        if m: symbols.append((int(m.group(1), 16), int(m.group(2), 16), int(m.group(3)), m.group(4)))
if not files or not text:
    sys.exit('the map names no object of %s or no __TEXT,__text' % archive)
tramp = {}
for address, size, index, name in symbols:
    m = re.fullmatch(r'_nmb_pac_call_x(\d+)', name)
    if m: tramp[int(m.group(1))] = address
if sorted(tramp) != list(range(30)):
    sys.exit('trampolines missing: %s' % sorted(set(range(30)) - set(tramp)))

# __TEXT segment: virtual address to file offset.
ncmds = struct.unpack_from('<I', data, 16)[0]
at, segment = 32, None
for _ in range(ncmds):
    cmd, size = struct.unpack_from('<II', data, at)
    if cmd == 0x19 and data[at + 8:at + 24].rstrip(b'\0') == b'__TEXT':
        vmaddr, vmsize, fileoff = struct.unpack_from('<QQQ', data, at + 24)
        segment = (vmaddr, vmsize, fileoff)
    at += size
if segment is None:
    sys.exit('__TEXT segment not found')
vmaddr, vmsize, fileoff = segment
lo, hi = text[0], text[0] + text[1]


def decode_adr_target(w: int, pc: int, reg: int):
    """If `w` is `ADR X<reg>, imm`, return target PC; else None."""
    if (w & 0x9F00001F) != (0x10000000 | reg):
        return None
    immlo = (w >> 29) & 0x3
    immhi = (w >> 5) & 0x7FFFF
    imm = (immhi << 2) | immlo
    if imm & (1 << 20):
        imm -= (1 << 21)
    return pc + imm


def is_add_self(w: int, reg: int) -> bool:
    """True if `w` is `ADD X<reg>, X<reg>, Xm{, shift/extend}` (64-bit shifted/extended reg)."""
    # Shifted register:  10001011 ss0 mmmmm iiiiii nnnnn ddddd -> (w & 0xFF2003FF) == 0x8B000000 | (reg<<5) | reg
    # Extended register: 10001011 001 mmmmm ooo iii nnnnn ddddd -> (w & 0xFFE003FF) == 0x8B200000 | (reg<<5) | reg
    return (w & 0xFF0003FF) == (0x8B000000 | (reg << 5) | reg)


def is_intra_fn_jump_table_br(pc: int, reg: int, sym_start: int, sym_end: int) -> bool:
    """Return True iff `br x<reg>` at `pc` is a local PC-relative switch jump table:
    preceded within 12 insns (inside [sym_start, pc)) by `ADR x<reg>, tgt` (tgt in [sym_start, sym_end))
    followed by `ADD x<reg>, x<reg>, xM...` with no intervening load/clobber of x<reg>."""
    # Walk backwards from pc - 4 to max(sym_start, pc - 48)
    saw_add = False
    start = max(sym_start, pc - 48)
    cur = pc - 4
    while cur >= start:
        w = struct.unpack_from('<I', data, cur - vmaddr + fileoff)[0]
        if not saw_add:
            if is_add_self(w, reg):
                saw_add = True
                cur -= 4
                continue
        else:
            tgt = decode_adr_target(w, cur, reg)
            if tgt is not None and sym_start <= tgt < sym_end:
                return True
        # Stop if a branch/call instruction intervenes
        if (w & 0x7C000000) == 0x14000000 or (w & 0xFE000000) == 0xD6000000:
            break
        cur -= 4
    return False


counts = {'blr': 0, 'br': 0, 'jt_br_kept': 0, 'x30': 0}
for address, size, index, name in symbols:
    if index not in files or not lo <= address < hi:
        continue
    sym_end = min(address + size, hi)
    for pc in range(address, sym_end, 4):
        off = pc - vmaddr + fileoff
        word = struct.unpack_from('<I', data, off)[0]
        kind = {0xD63F0000: 'blr', 0xD61F0000: 'br'}.get(word & 0xFFFFFC1F)
        if not kind:
            continue
        reg = (word >> 5) & 31
        if reg == 30:
            counts['x30'] += 1
            continue
        if kind == 'br' and is_intra_fn_jump_table_br(pc, reg, address, sym_end):
            counts['jt_br_kept'] += 1
            continue
        delta = (tramp[reg] - pc) >> 2
        if not -(1 << 25) <= delta < (1 << 25):
            sys.exit('trampoline out of branch range at %#x' % pc)
        struct.pack_into('<I', data, off, (0x94000000 if kind == 'blr' else 0x14000000) | (delta & 0x3FFFFFF))
        counts[kind] += 1

image.write_bytes(data)
print(
    'PASS: Rust indirect branches routed through the PAC trampolines: '
    '%d blr, %d br (tail-call), %d br (jump-table kept), %d x30 left (%d objects)'
    % (counts['blr'], counts['br'], counts['jt_br_kept'], counts['x30'], len(files))
)
