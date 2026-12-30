"""掉拍分阶段（离线）：python -X utf8 frm_phase.py <frames.json> [...]
阶段：起手 t<80ms；收尾 = 手指抬起(t>D)后延续到窗口末的连续掉拍段（转入空闲 30Hz）；中段 = 其余。
输出每文件一行：总帧 / 各阶段 帧数、1拍、≥2拍、最差ms。"""
import collections, json, sys
D = {"pages": 220, "drag": 700}
for path in sys.argv[1:]:
    allf = json.load(open(path, encoding="utf-8"))
    pre = "drag" if "drag" in path else "pages"
    byg = collections.defaultdict(list)
    for f in allf:
        if f.get("win") == "scroll" and "pv" in f:
            byg[f["g"]].append(f)
    st = {k: [0, 0, 0, 0.0] for k in ("起手", "中段", "收尾")}
    for fs in byg.values():
        fs.sort(key=lambda f: f["v"])
        tail = len(fs)
        while tail > 0 and fs[tail - 1].get("miss", 0) >= 1 and fs[tail - 1]["t"] > D[pre]:
            tail -= 1
        for i, f in enumerate(fs):
            k = "起手" if f["t"] < 80 else ("收尾" if i >= tail else "中段")
            m = f.get("miss", 0); s = st[k]
            s[0] += 1; s[1] += m == 1; s[2] += m >= 2
            s[3] = max(s[3], (f["v"] - f["pv"]) / 1000)
    n = sum(s[0] for s in st.values())
    print(path.replace("\\", "/").split("/runs/")[-1][:48], f"帧{n}", " ".join(
        f"{k}:{s[0]}帧 1拍{s[1]} ≥2拍{s[2]} 最差{s[3]:.0f}" for k, s in st.items()))
