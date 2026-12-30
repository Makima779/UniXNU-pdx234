"""Makes patches/02 and 03 from private copies of the three scripts in ${PDX_HOME}\\bin. The originals are only read."""
import difflib, subprocess, sys
from pathlib import Path
top=Path(__file__).resolve().parents[1]; bin_=Path(r'tools'); new=top/'patched-bin'; new.mkdir(exist_ok=True)
def make(patch,changes):
    out=[]
    for name,pairs in changes.items():
        raw=(bin_/name).read_bytes().decode('utf-8'); crlf='\r\n' in raw; text=raw
        for a,b in pairs:
            if crlf:a,b=a.replace('\n','\r\n'),b.replace('\n','\r\n')
            assert text.count(a)==1,(name,text.count(a),a); text=text.replace(a,b)
        (new/name).write_bytes(text.encode('utf-8'))
        for line in difflib.unified_diff(raw.splitlines(True),text.splitlines(True),'a/bin/'+name,'b/bin/'+name):out.append(line if line.endswith('\n') else line+'\n\\ No newline at end of file\n')
    (top/'patches'/patch).write_bytes(''.join(out).encode('utf-8'))
make('02-shot-py-27028-fallback.patch',{'shot.py':[
('--grid 叠加每','''--via auto（默认）：先走 27027 SHOT；回 "SHOT busy" 或 SHOT 不可用时改走 27028（pdx-hotd v3 的 SCREEN_SHOT）。
--via 27027 保持旧行为；--via 27028 只用新通道。27028 失败时 auto 继续按旧方式重试 27027。
--grid 叠加每'''),
('import argparse\nimport struct\n','import argparse\nimport os\nimport struct\n'),
('TOUCH_SCALE = 1.5\n','''TOUCH_SCALE = 1.5
VIAS = ("auto", "27027", "27028")


def grab28(step=2, timeout=20.0):
    """27028 截屏。密钥默认经 27027 读取；PDX_HOTD_TCP / PDX_HOTD_KEY_FILE 只供本地测试。"""
    where = os.environ.get("PDX_HOTD28_HOST", r"${PDX_RUNS_DIR}/nm-hotd28-gsc2-offline\\host")
    if where not in sys.path:
        sys.path.insert(0, where)
    import hotlib
    key = os.environ.get("PDX_HOTD_KEY_FILE")
    w, h, st, data, hello = hotlib.Hotd(os.environ.get("PDX_HOTD_TCP"), key_file=key, auto_key=not key,
                                        timeout=timeout).shot(step)
    if hello.get("blank"):
        raise RuntimeError("27028 返回全黑：屏幕已息屏，或 pdx-hotd 缺 com.apple.QuartzCore.global-capture 权限")
    return w, h, st, data
'''),
('def grab(step=2, tries=20, timeout=20.0):\n    last = ""\n','''def grab(step=2, tries=20, timeout=20.0, via="auto"):
    if via not in VIAS:
        raise ValueError("via")
    if via == "27028":
        return grab28(step, timeout)
    last = ""
    other = via == "auto"  # 27028 只试一次
'''),
('            s.close()\n            if last.startswith("SHOT busy"):\n','''            s.close()
            if other:
                other = False
                try:
                    return grab28(step, timeout)
                except Exception as e:  # noqa: BLE001 旧内核或旧 hotd：回到原来的行为
                    print(f"27028 不可用：{e}", file=sys.stderr)
            if last.startswith("SHOT busy"):
'''),
('def shoot(out, step=2, grid=False):\n    w, h, st, data = grab(step)\n','def shoot(out, step=2, grid=False, via="auto"):\n    w, h, st, data = grab(step, via=via)\n'),
('    a = ap.parse_args()\n','    ap.add_argument("--via", choices=VIAS, default="auto")\n    a = ap.parse_args()\n'),
('shoot(a.out, a.step, a.grid)','shoot(a.out, a.step, a.grid, a.via)')]})
make('03-pack-data-seed-passthrough.patch',{'build_and_pack.sh':[
('--addon-entries <N> [--skip-build]\n# ','--addon-entries <N> [--data-seed <img>] [--skip-build]\n# '),
('ADDON_ENTRIES=""\n','ADDON_ENTRIES=""\nDATA_SEED=()  # 空 = pack_and_verify.py 的默认种子\n'),
('    --addon-entries) ADDON_ENTRIES="$2"; shift 2 ;;\n','''    --addon-entries) ADDON_ENTRIES="$2"; shift 2 ;;
    --data-seed)
      [ $# -ge 2 ] && [ -f "$2" ] || usage "数据种子不存在: ${2:-}"
      [ "$(basename "$2")" = scratch-data-skip-setup-zh.img ] || usage "数据种子文件名必须是 scratch-data-skip-setup-zh.img: $2"
      DATA_SEED=(--data-seed "$2"); shift 2 ;;
'''),
('  --addon-entries "$ADDON_ENTRIES"\n','  --addon-entries "$ADDON_ENTRIES" \\\n  "${DATA_SEED[@]}"\n')],
'run_cycle_brief.py':[
('        cmd_parts.extend(["--addon-entries", str(args.addon_entries)])\n','''        cmd_parts.extend(["--addon-entries", str(args.addon_entries)])
    if getattr(args, "data_seed", None):
        cmd_parts.extend(["--data-seed", args.data_seed])
'''),
('    sp.add_argument("--pack-trust",','    sp.add_argument("--data-seed", default=None, help="WSL 数据种子路径，如 48 GiB 种子 ${PDX_RUNS_DIR}/nm-persist-dpu4-g/seed48/scratch-data-skip-setup-zh.img；默认用 pack_and_verify.py 的 R32 种子")\n    sp.add_argument("--pack-trust",')]})
