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


# ------------------------------------------------------------------ рис. 1: схема метода
FIG1 = r"""digraph G {
  graph [rankdir=TB, fontname="%(f)s", fontsize=12, nodesep=0.3, ranksep=0.16, pad=0.06];
  node  [shape=box, fontname="%(f)s", fontsize=12, penwidth=1.0, margin="0.12,0.06", width=4.6];
  edge  [fontname="%(fi)s", fontsize=11, arrowsize=0.7, penwidth=1.0];
  D  [label="Описание конвейера: файлы .github/workflows, составные действия"];
  M  [label="1. Модель конвейера: рабочие процессы, задачи, шаги, события, права, потоки данных"];
  L  [label="2. Линия происхождения выпуска: обратное замыкание от задач публикации"];
  H  [label="3. Детальный граф: исток, внешние входы, задачи, хранилища, выпуск, устройство;\nпризнаки Ц и К и класс каждого ребра (табл. 2)"];
  P  [label="4. Свёртка в профиль v1–v5: классы рёбер e12, e23, e34, e45;\nпорождаемые и зависимые свидетельства (табл. 1)"];
  R  [label="5. Верхняя оценка R⁺, блокирующее условие и решение для лучшего выпуска;\nнаименьшие дополнения конвейера до допуска"];
  D -> M -> L -> H -> P -> R;
}""" % {"f": FONT, "fi": FONT + " Italic"}
dot_to_images(FIG1, "fig1_method")


# ------------------------------------------------------------------ рис. 2: детальный граф конвейера Home Assistant OS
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
        lines.append(f'  "{i}" [shape=box, label="{n["label"]}' + (f'\\n({evs})' if evs else "") + '"];')
for e in g["edges"]:
    pw = "2.4" if e["class"] == 3 else "1.0"   # критические связи толстыми линиями
    lab = "" if e["class"] == 3 else f', label=" {e["class"]} ", fontname="{FONT} Italic", fontsize=12'
    lines.append(f'  "{e["u"]}" -> "{e["v"]}" [penwidth={pw}{lab}];')
P, K, B, S, G, I = (key(":prepare"), key(":signing-key"), key(":build"), key("sha256sums-${{ matrix.board.id }}"),
                    key(":sign"), key("build-index"))
for row in (["INU", "SRC"], [P, K, B, S, G], [I, "REL", "DEV"]):     # три ряда: входы, задачи, выпуск
    lines.append("  {rank=same; " + " ".join(f'"{x}";' for x in row) + "}")
lines += ['  "INU" -> "SRC" [style=invis];', f'  "{I}" -> "REL" [style=invis];', "}"]
dot_to_images("\n".join(lines), "fig2_haos")


# ------------------------------------------------------------------ рис. 3: свидетельства в конвейерах выпуска
S = json.load(open(ROOT / "results/summary.json", encoding="utf-8"))
EV = ["s13", "s21", "s22", "s23", "s24", "s31", "s32", "s41", "s42", "s43", "s51"]
LAB = {"s13": "s13\nстат.\nанализ", "s21": "s21\nаттест.\nшага", "s22": "s22\nпроисх.", "s23": "s23\nповтор.\nсборка",
       "s24": "s24\nнезав.\nпересб.", "s31": "s31\nсверка\nхранил.", "s32": "s32\nправа\nзаписи", "s41": "s41\nSBOM",
       "s42": "s42\nподпись\nпакета", "s43": "s43\nтесты", "s51": "s51\nподпись\nобраза"}
ind = [S["evidence_counts"][c]["produced"] - S["evidence_counts"][c]["dependent"] for c in EV]
dep = [S["evidence_counts"][c]["dependent"] for c in EV]
plt.rcParams.update({"font.family": FONT, "font.size": 11})
fig, ax = plt.subplots(figsize=(6.7, 3.2))
x = range(len(EV))
b1 = ax.bar(x, ind, color="0.35", edgecolor="black", linewidth=0.6, label="независимые")
b2 = ax.bar(x, dep, bottom=ind, color="white", edgecolor="black", hatch="////", linewidth=0.6, label="зависимые")
for i, (a, b) in enumerate(zip(ind, dep)):
    ax.text(i, a + b + 0.25, str(a + b), ha="center", va="bottom", fontsize=11, style="italic")
ax.set_xticks(list(x))
ax.set_xticklabels([LAB[c] for c in EV], fontsize=10)
ax.set_ylabel("Число конвейеров")
ax.set_ylim(0, max(i + d for i, d in zip(ind, dep)) + 2)
ax.spines["top"].set_visible(False)
ax.spines["right"].set_visible(False)
ax.legend(frameon=False, fontsize=11, loc="upper center", bbox_to_anchor=(0.4, 1.02))
fig.tight_layout()
fig.savefig(OUT / "fig3_evidence.png", dpi=300)
fig.savefig(OUT / "fig3_evidence_src.png", dpi=600)
Image.open(OUT / "fig3_evidence_src.png").convert("L").save(OUT / "fig3_evidence.tif", dpi=(600, 600), compression="tiff_lzw")
(OUT / "fig3_evidence_src.png").unlink()
print("ok", sorted(p.name for p in OUT.iterdir()))
