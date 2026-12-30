#!/usr/bin/env python3
"""Repack ${PDX_CLEAN_ROOT}/out/dual-package/stage with the current kernel into boot-pdx234-clean.img."""
import argparse
import hashlib
import lzma
import os
import re
import shutil
import struct
import subprocess
import zlib
from pathlib import Path

CLEAN = Path(os.environ.get('PDX_CLEAN_ROOT', '${PDX_CLEAN_ROOT}'))


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sync_adt_memory_map(adt_path: Path, root_policies: bool, trust_cache: bool, memory_size: int = None, dram_base: int = None, dram_size: int = None, data_seed: bool = False, ephemeral_storage: bool = True, gpu_addon: bool = False, outside_ranges: list = None) -> bytes:
    raw = adt_path.read_bytes()

    def parse(buf, off=0):
        np, nc = struct.unpack_from('<II', buf, off)
        off += 8
        props = []
        for _ in range(np):
            rk, sz = struct.unpack_from('<32sI', buf, off)
            off += 36
            val = buf[off:off + sz]
            off += sz + ((-sz) % 4)
            props.append([rk.split(b'\x00', 1)[0].decode(), val])
        children = []
        for _ in range(nc):
            c, off = parse(buf, off)
            children.append(c)
        return [props, children], off

    def dump(node):
        props, children = node
        out = bytearray(struct.pack('<II', len(props), len(children)))
        for k, val in props:
            out += struct.pack('<32sI', k.encode(), len(val)) + val + bytes(-len(val) % 4)
        for c in children:
            out += dump(c)
        return bytes(out)

    tree, end = parse(raw)
    if end != len(raw):
        raise ValueError(f'ADT trailing bytes in {adt_path}')
    chosen = next(c for c in tree[1] if dict(c[0]).get('name') == b'chosen\x00')
    mmap = next(c for c in chosen[1] if dict(c[0]).get('name') == b'memory-map\x00')
    mmap[0] = [p for p in mmap[0] if p[0] not in ('RootPolicies', 'TrustCache', 'PackedRAMDisk', 'RAMDisk', 'GpuAddon')]
    if data_seed:
        mmap[0].append(['PackedRAMDisk', bytes(16)])
    if trust_cache:
        mmap[0].append(['TrustCache', bytes(16)])
    if root_policies:
        mmap[0].append(['RootPolicies', bytes(16)])
    if gpu_addon:
        mmap[0].append(['GpuAddon', bytes(16)])
    chosen[0] = [p for p in chosen[0] if p[0] != 'ephemeral-storage']
    if data_seed and ephemeral_storage:
        chosen[0].append(['ephemeral-storage', struct.pack('<I', 1)])
    tree[1] = [c for c in tree[1] if dict(c[0]).get('name') != b'filesystems\x00']
    if data_seed:
        tree[1].append([[['name', b'filesystems\x00'], ['DoNotUseSEP', struct.pack('<I', 1)]], []])
    if dram_base is not None:
        chosen[0] = [p for p in chosen[0] if p[0] != 'dram-base']
        chosen[0].append(['dram-base', struct.pack('<Q', dram_base)])
    if dram_size is not None:
        chosen[0] = [p for p in chosen[0] if p[0] != 'dram-size']
        chosen[0].append(['dram-size', struct.pack('<Q', dram_size)])
    if memory_size is not None:
        if memory_size < 0x10000000 or memory_size & 0x1fffff:
            raise ValueError(f'Invalid darwinboot-memory-size: {hex(memory_size)}')
        chosen[0] = [p for p in chosen[0] if p[0] != 'darwinboot-memory-size']
        chosen[0].append(['darwinboot-memory-size', struct.pack('<Q', memory_size)])
        defaults = next(c for c in tree[1] if dict(c[0]).get('name') == b'defaults\x00')
        defaults[0] = [p for p in defaults[0] if p[0] != 'kern.maxvnodes']
        defaults[0].append(['kern.maxvnodes', struct.pack('<I', memory_size // 65536 + 1024)])
    chosen[0] = [p for p in chosen[0] if p[0] != 'darwinboot-memory-outside']
    if outside_ranges:
        blob = bytearray()
        for base, size in outside_ranges:
            if (base | size) & 0xfff or size == 0:
                raise ValueError(f'Invalid outside range: {hex(base)}+{hex(size)}')
            if dram_base is not None and (memory_size is not None or dram_size is not None):
                win_size = memory_size if memory_size is not None else dram_size
                if not (base + size <= dram_base or base >= dram_base + win_size):
                    raise ValueError(f'Outside range {hex(base)}+{hex(size)} overlaps kernel window {hex(dram_base)}+{hex(win_size)}')
            blob += struct.pack('<QQ', base, size)
        chosen[0].append(['darwinboot-memory-outside', bytes(blob)])
    product = next(c for c in tree[1] if dict(c[0]).get('name') == b'product\x00')
    product[0] = [p for p in product[0] if p[0] != 'artwork-display-gamut']
    product[0].append(['artwork-display-gamut', b'sRGB\x00'])
    updated = dump(tree)
    if updated != raw:
        adt_path.write_bytes(updated)
    return updated


def run(*cmd):
    subprocess.run([str(x) for x in cmd], check=True)


def sync_adt_wifi(adt_path: Path) -> bytes:
    """Inject /arm-io/wlan (qcom,wcn7850 + local-mac-address) and /chosen/mac-address-wifi0 into PDX234 ADT."""
    import importlib.util
    spec = importlib.util.spec_from_file_location(
        'radio_adt', f'{CLEAN}/src/UniXNU-pdx234-public/ci/platform069/radio_adt.py'
    )
    radt = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(radt)

    mac = bytes([0x02, 0x53, 0x4f, 0x4e, 0x59, 0x01])
    raw = adt_path.read_bytes()
    root = radt.parse_adt(raw)

    # First inject /arm-io/wlan if missing
    arm_io = radt.at_path(root, '/device-tree/arm-io')
    if not any(c['name'] == 'wlan' for c in arm_io['children']):
        wlan_node = radt._encode_node('wlan', [
            ('compatible', b'qcom,wcn7850\0'),
            ('local-mac-address', mac),
        ])
        updated = bytearray(raw[:arm_io['end']])
        updated += wlan_node
        updated += raw[arm_io['end']:]
        cnt_off = arm_io['child_count_offset']
        cnt = struct.unpack_from('<I', raw, cnt_off)[0]
        struct.pack_into('<I', updated, cnt_off, cnt + 1)
        raw = bytes(updated)
        root = radt.parse_adt(raw)

    # Next inject /chosen/mac-address-wifi0 if missing
    chosen = radt.at_path(root, '/device-tree/chosen')
    if 'mac-address-wifi0' not in chosen['properties']:
        key_b = b'mac-address-wifi0'
        prop = struct.pack('<32sI', key_b, len(mac)) + mac + bytes(-len(mac) % 4)
        # Insert property right after existing properties (before first child or at chosen['end'])
        insert_at = chosen['children'][0]['start'] if chosen['children'] else chosen['end']
        updated = bytearray(raw[:insert_at])
        updated += prop
        updated += raw[insert_at:]
        prop_cnt_off = chosen['start']
        prop_cnt = struct.unpack_from('<I', raw, prop_cnt_off)[0]
        struct.pack_into('<I', updated, prop_cnt_off, prop_cnt + 1)
        raw = bytes(updated)
        root = radt.parse_adt(raw)

    # Strict round-trip verification
    wlan = radt.at_path(root, '/device-tree/arm-io/wlan')
    chosen = radt.at_path(root, '/device-tree/chosen')
    assert wlan['properties'].get('compatible') == b'qcom,wcn7850\0'
    assert wlan['properties'].get('local-mac-address') == mac
    assert chosen['properties'].get('mac-address-wifi0') == mac
    adt_path.write_bytes(raw)
    print(f'Synced ADT Wi-Fi: /arm-io/wlan + /chosen/mac-address-wifi0 ({len(raw)} bytes)')
    return raw


def sync_adt_smp(adt_path: Path, sony_dtb: Path) -> bytes:
    """Expand single-core PDX234 ADT /cpus into 8 EEEPPPPP cores and /psci (matching prepare-d27-smp-adt.py)."""
    raw = adt_path.read_bytes()

    def parse(buf, off=0):
        np, nc = struct.unpack_from('<II', buf, off)
        off += 8
        props = []
        for _ in range(np):
            rk, sz = struct.unpack_from('<32sI', buf, off)
            off += 36
            val = buf[off:off + sz]
            off += sz + ((-sz) % 4)
            props.append([rk.split(b'\x00', 1)[0].decode(), val])
        children = []
        for _ in range(nc):
            c, off = parse(buf, off)
            children.append(c)
        return [props, children], off

    def dump(node):
        props, children = node
        out = bytearray(struct.pack('<II', len(props), len(children)))
        for k, val in props:
            out += struct.pack('<32sI', k.encode(), len(val)) + val + bytes(-len(val) % 4)
        for c in children:
            out += dump(c)
        return bytes(out)

    tree, end = parse(raw)
    if end != len(raw):
        raise ValueError(f'ADT trailing bytes in {adt_path}')
    cpus_node = next(c for c in tree[1] if dict(c[0]).get('name') == b'cpus\x00')
    psci_exists = any(dict(c[0]).get('name') == b'psci\x00' for c in tree[1])
    if len(cpus_node[1]) == 8 and psci_exists:
        return raw
    if len(cpus_node[1]) != 1 or psci_exists:
        raise ValueError(f'Unexpected ADT cpu/psci state: cpus={len(cpus_node[1])} psci={psci_exists}')
    boot_props = dict(cpus_node[1][0][0])
    if struct.unpack('<I', boot_props['reg'])[0] != 0:
        raise ValueError('Unexpected boot CPU affinity')
    compatibles = ['arm,cortex-a510'] * 3 + ['arm,cortex-a715'] * 2 + ['arm,cortex-a710'] * 2 + ['arm,cortex-x3']
    new_cpus = []
    for index, compat in enumerate(compatibles):
        affinity = index * 0x100
        reg_text = subprocess.check_output(
            ['fdtget', '-t', 'x', str(sony_dtb), f'/cpus/cpu@{affinity:x}', 'reg'],
            text=True,
        )
        if [int(v, 16) for v in reg_text.split()] != [0, affinity]:
            raise ValueError(f'Sony DTB affinity mismatch for cpu@{affinity:x}: {reg_text!r}')
        cprops = [[k, v] for k, v in cpus_node[1][0][0]]
        updates = {
            'name': f'cpu{index}\x00'.encode(),
            'reg': struct.pack('<I', affinity),
            'state': b'running\x00' if index == 0 else b'waiting\x00',
            'compatible': (compat + '\x00').encode(),
            'cluster-type': struct.pack('<I', ord('E' if index < 3 else 'P')),
        }
        updated_props = []
        seen = set()
        for k, v in cprops:
            seen.add(k)
            updated_props.append([k, updates.get(k, v)])
        for k, v in updates.items():
            if k not in seen:
                updated_props.append([k, v])
        new_cpus.append([updated_props, []])
    cpus_node[1] = new_cpus
    tree[1].append([
        [['name', b'psci\x00'], ['compatible', b'arm,psci-1.0\x00'], ['method', b'smc\x00']],
        [],
    ])
    updated = dump(tree)
    adt_path.write_bytes(updated)
    return updated


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--kernel', type=Path, default=CLEAN / 'out/run125b-te-baseline/stage3/kernel.macho')
    p.add_argument('--vroot', type=Path, default=None, help='Optional kernel.macho.vroot to stage alongside kernel.macho')
    p.add_argument('--trustcache', type=Path, default=None, help='Optional kernel.macho.trustcache to stage alongside kernel.macho')
    p.add_argument('--gpuaddon', type=Path, default=None, help='Optional NGPUADD2 kernel.macho.gpuaddon to stage alongside kernel.macho and publish /chosen/memory-map/GpuAddon')
    p.add_argument('--data-seed', type=Path, default=CLEAN / 'out/d27-data-seed/scratch-data-skip-setup-zh.img', help='Packed DBRDISK1 Data seed to stage as Payloads/scratch-data.img')
    p.add_argument('--ephemeral-storage', action=argparse.BooleanOptionalAction, default=True, help='Publish chosen/ephemeral-storage=1 when staging --data-seed')
    p.add_argument('--uefi-fd', type=Path, default=CLEAN / 'out/uefi-pdx234-high/SILICIUM_UEFI.fd', help='UEFI FD to embed via Pdx234ComboInputs.h')
    p.add_argument('--dram-base', type=lambda v: int(v, 0), default=None, help='Optional chosen/dram-base in bytes (e.g. 0x980000000)')
    p.add_argument('--dram-size', type=lambda v: int(v, 0), default=None, help='Optional chosen/dram-size in bytes (e.g. 0x180000000)')
    p.add_argument('--memory-size', type=lambda v: int(v, 0), default=None, help='Optional chosen/darwinboot-memory-size in bytes (e.g. 0x130000000)')
    p.add_argument('--outside-memory', action='append', default=[], help='Optional chosen/darwinboot-memory-outside base:size pair (e.g. 0x8c0000000:0x60000000)')
    p.add_argument('--kernel-args', default=None, help='Optional kernel args string to write into EFI/UniXNU/unixnu.toml')
    p.add_argument('--smp', action='store_true', help='Expand ADT /cpus to 8 EEEPPPPP cores and add /psci using --sony-dtb')
    p.add_argument('--sony-dtb', type=Path, default=CLEAN / 'inputs/dtb/live.dtb', help='Sony DTB to validate 8-core affinities')
    p.add_argument('--dual-dir', type=Path, default=CLEAN / 'out/dual-package')
    p.add_argument('--out-img', type=Path, default=CLEAN / 'out/boot-pdx234-clean.img')
    args = p.parse_args()

    # Hardening: refuse to package stale or mismatched payloads.
    import hashlib
    def _sha(path):
        h = hashlib.sha256()
        with open(path, 'rb') as f:
            for chunk in iter(lambda: f.read(1 << 20), b''):
                h.update(chunk)
        return h.hexdigest()
    if not args.kernel.is_file():
        raise SystemExit(f'ABORT: stage3 kernel not found: {args.kernel}')
    kernel_sha = _sha(args.kernel)
    with args.kernel.open('rb') as kernel_file:
        header = kernel_file.read(32)
    if len(header) != 32 or struct.unpack_from('<I', header)[0] != 0xFEEDFACF or struct.unpack_from('<I', header, 12)[0] != 0xC:
        raise SystemExit(f'ABORT: --kernel is not a 64-bit MH_FILESET image: {args.kernel}')
    if args.data_seed is not None and args.data_seed.name != 'scratch-data-skip-setup-zh.img':
        raise SystemExit(f'ABORT: --data-seed must be scratch-data-skip-setup-zh.img (got {args.data_seed.name})')
    expected_seed = CLEAN / 'out/d27-data-seed/scratch-data-skip-setup-zh.img'
    if not expected_seed.is_file():
        raise SystemExit(f'ABORT: expected data seed {expected_seed} not found')

    stage = args.dual_dir / 'stage'

    stage_kernel = stage / 'EFI/UniXNU/Payloads/kernel.macho'
    kernel_bytes = args.kernel.read_bytes()
    shutil.copyfile(args.kernel, stage_kernel)
    shutil.copyfile(args.kernel, args.dual_dir / 'kernel.macho')

    vroot_bytes = None
    stage_vroot = stage / 'EFI/UniXNU/Payloads/kernel.macho.vroot'
    if args.vroot is not None:
        vroot_bytes = args.vroot.read_bytes()
        shutil.copyfile(args.vroot, stage_vroot)
    elif stage_vroot.exists():
        stage_vroot.unlink()

    trust_bytes = None
    stage_trust = stage / 'EFI/UniXNU/Payloads/kernel.macho.trustcache'
    if args.trustcache is not None:
        trust_bytes = args.trustcache.read_bytes()
        shutil.copyfile(args.trustcache, stage_trust)
    elif stage_trust.exists():
        stage_trust.unlink()

    addon_bytes = None
    stage_addon = stage / 'EFI/UniXNU/Payloads/kernel.macho.gpuaddon'
    if args.gpuaddon is not None:
        addon_bytes = args.gpuaddon.read_bytes()
        if len(addon_bytes) < 24 or addon_bytes[:8] != b'NGPUADD2' or struct.unpack_from('<Q', addon_bytes, 16)[0] != len(addon_bytes):
            raise ValueError(f'Invalid NGPUADD2 gpuaddon image: {args.gpuaddon}')
        shutil.copyfile(args.gpuaddon, stage_addon)
    elif stage_addon.exists():
        stage_addon.unlink()

    data_bytes = None
    stage_data = stage / 'EFI/UniXNU/Payloads/scratch-data.img'
    if args.data_seed is not None:
        data_bytes = args.data_seed.read_bytes()
        shutil.copyfile(args.data_seed, stage_data)
    elif stage_data.exists():
        stage_data.unlink()

    outside_ranges = []
    for spec in args.outside_memory:
        b_s, sz_s = spec.split(':', 1)
        outside_ranges.append((int(b_s, 0), int(sz_s, 0)))

    adt_path = stage / 'EFI/UniXNU/Payloads/kernel.macho.adt'
    adt_bytes = sync_adt_memory_map(adt_path, args.vroot is not None, args.trustcache is not None, args.memory_size, args.dram_base, args.dram_size, args.data_seed is not None, args.ephemeral_storage, args.gpuaddon is not None, outside_ranges or None)
    if args.smp:
        adt_bytes = sync_adt_smp(adt_path, args.sony_dtb)
    adt_bytes = sync_adt_wifi(adt_path)
    shutil.copyfile(adt_path, args.dual_dir / 'kernel.macho.adt')

    toml_path = stage / 'EFI/UniXNU/unixnu.toml'
    toml_text = toml_path.read_text()
    if args.kernel_args is not None:
        toml_text, n_sub = re.subn(r'^args = ".*"$', f'args = "{args.kernel_args}"', toml_text, count=1, flags=re.M)
        if n_sub != 1:
            raise ValueError(f'Expected 1 args line in {toml_path}, got {n_sub}')
    toml_text = re.sub(r'^initrd = ".*"\n', '', toml_text, flags=re.M)
    if args.data_seed is not None:
        marker = 'path = "Payloads/kernel.macho"\n'
        if toml_text.count(marker) != 1:
            raise ValueError(f'Expected 1 kernel path marker in {toml_path}')
        toml_text = toml_text.replace(marker, marker + 'initrd = "Payloads/scratch-data.img"\n', 1)
    toml_path.write_text(toml_text)
    # NM-DAILY-G: daily images drop the two development switches; everything else in the baseline config stays as it is.
    for word in (' native-ufs-diagnostics=1', ' log=1'):
        if len(re.findall(re.escape(word) + r'(?=[ "])', toml_text)) != 1:
            raise ValueError(f'Expected one{word} in {toml_path}')
        toml_text = re.sub(re.escape(word) + r'(?=[ "])', '', toml_text)
    # The stage directory is shared with development builds, so the daily text only goes into this image.
    toml_bytes = toml_text.encode()
    daily_toml = args.dual_dir / '.daily-unixnu.toml'
    daily_toml.write_bytes(toml_bytes)
    os.utime(daily_toml, (315532800, 315532800))

    for item in stage.rglob('*'):
        os.utime(item, (315532800, 315532800))

    total_stage_bytes = sum(f.stat().st_size for f in stage.rglob('*') if f.is_file())
    fat_mib = max(88, (total_stage_bytes + 4 * 1024 * 1024 - 1) // (1024 * 1024))

    fat_path = args.dual_dir / 'payload.fat'
    if fat_path.exists():
        fat_path.unlink()
    run('mformat', '-C', '-T', fat_mib * 2048, '-h', 64, '-s', 32, '-N', '534f4e59', '-v', 'PDX234XNU', '-i', fat_path, '::')
    run('mcopy', '-i', fat_path, '-s', '-m', stage / 'EFI', '::/')
    run('mcopy', '-i', fat_path, '-m', '-o', daily_toml, '::/EFI/UniXNU/unixnu.toml')

    rt_k = args.dual_dir / '.rt-kernel'
    rt_a = args.dual_dir / '.rt-adt'
    rt_v = args.dual_dir / '.rt-vroot'
    rt_t = args.dual_dir / '.rt-toml'
    run('mcopy', '-i', fat_path, '-o', '::/EFI/UniXNU/Payloads/kernel.macho', rt_k)
    if sha(rt_k.read_bytes()) != sha(kernel_bytes):
        raise ValueError('FAT kernel roundtrip mismatch')
    rt_k.unlink()

    adt_bytes = (stage / 'EFI/UniXNU/Payloads/kernel.macho.adt').read_bytes()
    run('mcopy', '-i', fat_path, '-o', '::/EFI/UniXNU/Payloads/kernel.macho.adt', rt_a)
    if rt_a.read_bytes() != adt_bytes:
        raise ValueError('FAT ADT roundtrip mismatch')
    rt_a.unlink()

    if vroot_bytes is not None:
        run('mcopy', '-i', fat_path, '-o', '::/EFI/UniXNU/Payloads/kernel.macho.vroot', rt_v)
        if rt_v.read_bytes() != vroot_bytes:
            raise ValueError('FAT vroot roundtrip mismatch')
        rt_v.unlink()

    if trust_bytes is not None:
        rt_tc = args.dual_dir / '.rt-trustcache'
        run('mcopy', '-i', fat_path, '-o', '::/EFI/UniXNU/Payloads/kernel.macho.trustcache', rt_tc)
        if rt_tc.read_bytes() != trust_bytes:
            raise ValueError('FAT trustcache roundtrip mismatch')
        rt_tc.unlink()

    if addon_bytes is not None:
        rt_ga = args.dual_dir / '.rt-gpuaddon'
        run('mcopy', '-i', fat_path, '-o', '::/EFI/UniXNU/Payloads/kernel.macho.gpuaddon', rt_ga)
        if rt_ga.read_bytes() != addon_bytes:
            raise ValueError('FAT gpuaddon roundtrip mismatch')
        rt_ga.unlink()

    if data_bytes is not None:
        rt_ds = args.dual_dir / '.rt-data'
        run('mcopy', '-i', fat_path, '-o', '::/EFI/UniXNU/Payloads/scratch-data.img', rt_ds)
        if rt_ds.read_bytes() != data_bytes:
            raise ValueError('FAT scratch-data roundtrip mismatch')
        rt_ds.unlink()

    run('mcopy', '-i', fat_path, '-o', '::/EFI/UniXNU/unixnu.toml', rt_t)
    if rt_t.read_bytes() != toml_bytes:
        raise ValueError('FAT toml roundtrip mismatch')
    rt_t.unlink()

    fat_raw = fat_path.read_bytes()
    compressed = bytearray(lzma.compress(fat_raw, format=lzma.FORMAT_ALONE, preset=6))
    compressed[5:13] = struct.pack('<Q', len(fat_raw))
    if lzma.decompress(compressed, format=lzma.FORMAT_ALONE) != fat_raw:
        raise ValueError('LZMA roundtrip mismatch')

    bundle_header = struct.pack('<8s4IQ', b'PDXFAT02', 32, len(compressed), len(fat_raw), zlib.crc32(fat_raw), 0)
    bundle_bytes = bundle_header + bytes(compressed)
    (args.dual_dir / 'payload.bundle').write_bytes(bundle_bytes)

    uefi_fd = args.uefi_fd.resolve()
    combo_hdr = args.dual_dir / 'Pdx234ComboInputs.h'
    hdr_text = combo_hdr.read_text()
    new_hdr, n_fd = re.subn(r'^#define UEFI_FD_INPUT_PATH ".*"$', f'#define UEFI_FD_INPUT_PATH "{uefi_fd}"', hdr_text, count=1, flags=re.M)
    if n_fd != 1:
        raise ValueError(f'Expected 1 UEFI_FD_INPUT_PATH line in {combo_hdr}, got {n_fd}')
    combo_hdr.write_text(new_hdr)

    shim_src = CLEAN / 'src/uefi-pdx234/BootShim/Pdx234Combo.S'
    run('clang', '--target=aarch64-none-elf', '-I', args.dual_dir, '-c', shim_src, '-o', args.dual_dir / 'combo.o')
    run('ld.lld', '--image-base=0', '-Ttext=0', '-e', '_Head', args.dual_dir / 'combo.o', '-o', args.dual_dir / 'combo.elf')
    run('llvm-objcopy', '-O', 'binary', args.dual_dir / 'combo.elf', args.dual_dir / 'combo.Image')

    combo = (args.dual_dir / 'combo.Image').read_bytes()
    android = (CLEAN / 'inputs/handset/Android.original.Image').read_bytes()
    fd = uefi_fd.read_bytes()
    mem_bytes, _ = struct.unpack_from('<QQ', android, 16)
    fd_off = 0x200000 + mem_bytes
    if combo[0x200000:0x200000 + len(android)] != android:
        raise ValueError('Android image mismatch inside combo.Image')
    if combo[fd_off:fd_off + len(fd)] != fd:
        raise ValueError('UEFI FD mismatch inside combo.Image')
    meta = struct.unpack('<8sIIQQQIIQQQQ', combo[-80:])
    if meta[:3] != (b'PXCBHOF1', 2, 80) or combo[meta[-2]:meta[-2] + meta[-1]] != bundle_bytes:
        raise ValueError('PXCBHOF1 metadata or payload.bundle mismatch')

    header = bytearray((CLEAN / 'inputs/handset/boot_a.header4096.bin').read_bytes())
    struct.pack_into('<II', header, 8, len(combo), 0)
    struct.pack_into('<I', header, 1580, 0)
    image = bytes(header) + combo + bytes(-len(combo) % 4096)
    if len(image) > 128 * 1024 * 1024:
        raise ValueError('boot image exceeds 128 MiB')
    args.out_img.write_bytes(image)
    print(f'out_img={args.out_img} bytes={len(image)} sha256={sha(image)}')
    print(f'kernel_sha256={sha(kernel_bytes)} fat_bytes={len(fat_raw)} bundle_bytes={len(bundle_bytes)} combo_bytes={len(combo)}')


if __name__ == '__main__':
    main()
