"""Рисунки статьи: чёрно-белые, TIFF 600 dpi для редакции и PNG 300 dpi для рукописи."""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
from PIL import Image  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "figures"
OUT.mkdir(exist_ok=True)
FONT = "Liberation Serif"


def dot_to_images(dot: str, name: str):
    src = OUT / f"{name}.dot"
    src.write_text(dot, encoding="utf-8")
    for dpi, ext in ((600, "tif_src.png"), (300, "png")):
        subprocess.run(["dot", "-Tpng", f"-Gdpi={dpi}", str(src), "-o", str(OUT / f"{name}.{ext}")], check=True)
    im = Image.open(OUT / f"{name}.tif_src.png").convert("L")
    im.save(OUT / f"{name}.tif", dpi=(600, 600), compression="tiff_lzw")
    (OUT / f"{name}.tif_src.png").unlink()


# ------------------------------------------------------------------ рис. 1: детальный граф конвейера Home Assistant OS
R = json.load(open(ROOT / "results/corpus.json", encoding="utf-8"))
d = next(x for x in R if x["name"] == "home-assistant/operating-system")
g = d["detailed"]
dep = {c for c, e in d["evidence"].items() if e["dependent"]}
ids = {n["id"]: n for n in g["nodes"]}


def key(suffix):
    return next(i for i in ids if i.endswith(suffix))


lines = ['digraph G {', f'  graph [rankdir=TB, fontname="{FONT}", nodesep=0.25, ranksep=0.45, pad=0.05, newrank=true];',
         f'  node [fontname="{FONT}", fontsize=12, penwidth=1.0, margin="0.07,0.04", height=0.32];',
         '  edge [arrowsize=0.6];']
for i, n in ids.items():
    if i == "SRC":
        lines.append(f'  "{i}" [shape=box, style="rounded", label="исходный код\\n(ревизия запуска)"];')
    elif i == "INU":
        lines.append(f'  "{i}" [shape=box, style="dashed", label="незакреплённые\\nвнешние входы"];')
    elif i == "INP":
        lines.append(f'  "{i}" [shape=box, style="dashed", label="закреплённые\\nвнешние входы"];')
    elif i == "REL":
        lines.append(f'  "{i}" [shape=cylinder, label="хранилище\\nвыпусков"];')
    elif i == "DEV":
        lines.append(f'  "{i}" [shape=box3d, label="устройство"];')
    elif i.startswith("A:"):
        lab = n["label"].replace("артефакт ", "").replace("${{ matrix.board.id }}", "<плата>")
        lines.append(f'  "{i}" [shape=cylinder, label="{lab}"];')
    else:
        evs = ", ".join(c + ("*" if c in dep else "") for c in n.get("evidence") or [])
        extra = [evs] if evs else []
        if n.get("device_sign"):     # секреты ключа RAUC: prepare проверяет сертификат, build подписывает пакеты
            extra.append("ключ RAUC" if n["label"] == "prepare" else "подпись RAUC")
        lines.append(f'  "{i}" [shape=box, label="{n["label"]}' + (f'\\n({"; ".join(extra)})' if extra else "") + '"];')
for e in g["edges"]:
    pw = "1.6" if e["class"] == 3 else "1.0"   # критические связи толще, у остальных подписан класс
    lab = "" if e["class"] == 3 else f', label=" {e["class"]} ", fontname="{FONT} Italic", fontsize=12'
    lines.append(f'  "{e["u"]}" -> "{e["v"]}" [penwidth={pw}{lab}];')
P, K, B, S, G, I = (key(":prepare"), key(":signing-key"), key(":build"), key("sha256sums-${{ matrix.board.id }}"),
                    key(":sign"), key("build-index"))
for row in (["INU", "SRC"], [P, K, B, S, G], [I, "REL", "DEV"]):     # три ряда: входы, задачи, выпуск
    lines.append("  {rank=same; " + " ".join(f'"{x}";' for x in row) + "}")
lines += ['  "INU" -> "SRC" [style=invis];', f'  "{I}" -> "REL" [style=invis];', "}"]
dot_to_images("\n".join(lines), "fig1_haos")


# ------------------------------------------------------------------ рис. 2: свидетельства по типу выпуска
S = json.load(open(ROOT / "results/summary.json", encoding="utf-8"))
EV = ["s13", "s21", "s22", "s23", "s31", "s41", "s42", "s43"]   # s24 входит в O
LAB = {"s13": "s13\nанализ", "s21": "s21\nшаг\nсборки", "s22": "s22\nпроисх.", "s23": "s23\nсравн.\nсборок",
       "s24": "s24\nнезав.\nпересб.", "s31": "s31\nсверка", "s41": "s41\nSBOM",
       "s42": "s42\nподпись\nпакета", "s43": "s43\nтесты"}
TYPES = [("device", "устройства (12)", "0.25"), ("host", "ПК (5)", "0.65"), ("source", "исходный код (3)", "white")]
sys.path.insert(0, str(ROOT))
from scripts.summarize import CHANNEL, RELEASE_TYPE  # noqa: E402,F401
Rc = {d["name"]: d for d in json.load(open(ROOT / "results/corpus.json", encoding="utf-8")) if d.get("category") == "publish"}
plt.rcParams.update({"font.family": FONT, "font.size": 11})
fig, ax = plt.subplots(figsize=(6.7, 3.0))
wd = 0.27
for k, (t, lab, col) in enumerate(TYPES):
    xs, tot, dep = [], [], []
    for i, c in enumerate(EV):
        rows = [d for n, d in Rc.items() if RELEASE_TYPE[n] == t and c in d["evidence"]]
        xs.append(i + (k - 1) * wd)
        tot.append(len(rows))
        dep.append(sum(bool(d["evidence"][c]["dependent"]) for d in rows))
    ax.bar(xs, [a - b for a, b in zip(tot, dep)], width=wd, color=col, edgecolor="black", linewidth=0.6, label=lab)
    ax.bar(xs, dep, bottom=[a - b for a, b in zip(tot, dep)], width=wd, color=col, edgecolor="black", hatch="////",
           linewidth=0.6)
    for x, v in zip(xs, tot):
        if v:
            ax.text(x, v + 0.15, str(v), ha="center", va="bottom", fontsize=10, style="italic")
ax.bar([0], [0], color="white", edgecolor="black", hatch="////", linewidth=0.6, label="зависимые")
ax.set_xticks(range(len(EV)))
ax.set_xticklabels([LAB[c] for c in EV], fontsize=10)
ax.set_ylabel("Число конвейеров")
ax.set_ylim(0, 8.5)
ax.spines["top"].set_visible(False)
ax.spines["right"].set_visible(False)
ax.legend(frameon=False, fontsize=10, loc="upper left", ncol=2)
fig.tight_layout()
fig.savefig(OUT / "fig2_evidence.png", dpi=300)
fig.savefig(OUT / "fig2_evidence_src.png", dpi=600)
Image.open(OUT / "fig2_evidence_src.png").convert("L").save(OUT / "fig2_evidence.tif", dpi=(600, 600), compression="tiff_lzw")
(OUT / "fig2_evidence_src.png").unlink()
print("ok", sorted(p.name for p in OUT.iterdir()))
