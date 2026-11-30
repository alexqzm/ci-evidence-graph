"""Таблица 3 статьи: свидетельства, метки стадий и наименьшие дополнения публикующих конвейеров."""
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from scripts.summarize import CHANNEL, RELEASE_TYPE  # noqa: E402

R = {r["name"]: r for r in json.load(open(ROOT / "results/corpus.json", encoding="utf-8")) if r.get("category") == "publish"}
M = json.load(open(ROOT / "review/manual_review.json", encoding="utf-8"))["corpus"]
fp = {(n, c) for c, m in M["evidence"].items() for n, v in m.items() if v[0] == "fp"}
miss = sorted((x[0], x[1]) for x in M["misses"])
SHORT = {"PX4/PX4-Autopilot": "PX4", "betaflight/betaflight": "Betaflight", "iNavFlight/inav": "INAV",
         "EdgeTX/edgetx": "EdgeTX", "ExpressLRS/ExpressLRS": "ExpressLRS", "adafruit/circuitpython": "CircuitPython",
         "arendst/Tasmota": "Tasmota", "home-assistant/operating-system": "Home Assistant OS",
         "meshtastic/firmware": "Meshtastic", "flipperdevices/flipperzero-firmware": "Flipper Zero",
         "OpenIPC/firmware": "OpenIPC", "project-chip/connectedhomeip": "connectedhomeip",
         "mavlink/qgroundcontrol": "QGroundControl", "ArduPilot/MissionPlanner": "Mission Planner",
         "ArduPilot/MAVProxy": "MAVProxy", "esphome/esphome": "ESPHome", "LinuxCNC/linuxcnc": "LinuxCNC",
         "zephyrproject-rtos/zephyr": "Zephyr", "openthread/openthread": "OpenThread", "openwrt/openwrt": "OpenWrt"}
TY = {"device": "у", "host": "П", "source": "и"}
CH = {"official": "о", "dev": "р", "unused": "н"}


def f(x):
    return ("%g" % x).replace(".", ",")


order = [n for t in ("device", "host", "source") for c in ("official", "dev", "unused")
         for n in R if RELEASE_TYPE[n] == t and CHANNEL[n] == c]
out = ["| Проект | Тип, канал | Свидетельства конвейера | $\\ell(v_1)$; $\\ell(v_2)$; $\\ell(v_4)$ | $\\mathrm{\\Delta}_{\\min}$ |",
       "|:------------------|:----------|:-----------------------------|:--------------|:----------|"]
for n in order:
    d = R[n]
    ev = []
    for c in sorted(d["evidence"]):
        e = d["evidence"][c]
        s = c + ("†" if (n, c) in fp else "") + ("\\*" if e["dependent"] else "") + \
            ("°" if e.get("outside_lineage") else "") + ("‡" if e.get("implicit") else "")
        ev.append(s)
    ev += ["+" + c for nn, c in miss if nn == n]
    p = d["profile"]["all"]
    lab = p["labels"]
    out.append(f"| {SHORT[n]} | {TY[RELEASE_TYPE[n]]}, {CH[CHANNEL[n]]} | {', '.join(ev) or '---'} | "
               f"{f(lab['v1'])}; {f(lab['v2'])}; {f(lab['v4'])} | {p['min_add']['N']['size']}; {p['min_add']['B']['size']} "
               f"({p['alt']['min_add']['N']['size']}; {p['alt']['min_add']['B']['size']}) |")
(ROOT / "results/table3.md").write_text("\n".join(out) + "\n", encoding="utf-8")
print("\n".join(out))
