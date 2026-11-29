"""Согласие двух разметчиков: review/annotation_sheet.csv (разметчик 1) и заполненный вторым разметчиком
review/annotation_blind.csv (столбец «разметчик 2»). Выводит долю совпадений и каппу Коэна."""
import csv
import sys

full = {r["id"]: r for r in csv.DictReader(open("review/annotation_sheet.csv", encoding="utf-8"))}
blind = [r for r in csv.DictReader(open(sys.argv[1] if len(sys.argv) > 1 else "review/annotation_blind.csv",
                                        encoding="utf-8")) if r["разметчик 2 (tp/fp)"].strip()]
if not blind:
    sys.exit("второй разметчик ещё не заполнил лист review/annotation_blind.csv")
a = [full[r["id"]]["разметчик 1 (tp/fp)"].strip() for r in blind]
b = [r["разметчик 2 (tp/fp)"].strip() for r in blind]
n = len(blind)
po = sum(x == y for x, y in zip(a, b)) / n
pe = sum((a.count(c) / n) * (b.count(c) / n) for c in ("tp", "fp"))
kappa = (po - pe) / (1 - pe) if pe < 1 else 1.0
print(f"размечено {n}, доля совпадений {po:.3f}, каппа Коэна {kappa:.3f}")
