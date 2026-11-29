# ci-evidence-graph

Анализатор строит по описанию конвейера сборки GitHub Actions профиль политики графа доказательств целостности для метода SCII ([scii-gate](https://github.com/alexqzm/scii-gate)):

- линию происхождения выпуска — задачи публикации и все задачи, результаты которых им передаются;
- детальный граф задач, хранилищ артефактов и внешних входов с признаками Ц и К и классом каждой связи;
- перечень свидетельств, которые конвейер способен порождать, с отметкой свидетельств, зависящих от незакреплённого стороннего кода;
- верхнюю оценку индекса R⁺ для любого выпуска конвейера и наименьшие дополнения конвейера, при которых допуск возможен.

Контроль засчитывается только при его явном присутствии в описании, поэтому извлечённый профиль не допускает выпуск, который отклонил бы истинный профиль. Каждое значение профиля сопровождается задачей описания и причиной, по которым оно получено.

Репозиторий сопровождает статью «Автоматическое построение графа доказательств целостности по описанию конвейера сборки» и пересчитывает все её числа.

## Состав

| Каталог | Содержимое |
|---|---|
| `cigraph/` | анализатор: `workflow.py` — модель описания (процессы, задачи, шаги, события, права, подстановка вызываемых процессов и составных действий); `rules.py` — каталог правил свидетельств; `analyze.py` — линия происхождения, детальный граф, свидетельства и классы рёбер; `scii.py` — индекс SCII и правило допуска; `cli.py` — командная строка |
| `tests/` | 18 модульных тестов |
| `corpus/` | списки проектов корпуса (`projects.tsv`) и контрольной выборки (`holdout.tsv`); снимки `data/snapshot.tsv` и `holdout_data/snapshot.tsv`: проект, группа, коммит, дата коммита, ветка, число файлов процессов |
| `results/` | результаты анализа корпуса и контрольной выборки, `summary.json` — все числа статьи |
| `validation/` | результаты для конвейеров с известным устройством: scii-gate (коммит 78def9d) и rbpo-pipeline (коммит 3c99544) с расширением каталога правил и без него |
| `review/` | `manual_review.json` — вердикты ручной проверки срабатываний правил и найденные пропуски; листы проверки `corpus_review.txt` и `holdout_review.txt` |
| `figures/` | рисунки статьи: TIFF 600 dpi, PNG и исходники Graphviz |
| `scripts/` | получение и восстановление снимка, сводка, листы проверки, рисунки, сверка чисел статьи |

Описания конвейеров проектов корпуса в репозиторий не входят: снимок задан хешами коммитов и восстанавливается сценарием `restore_snapshot.sh`.

## Установка

Нужен Python 3.10 или новее (проверено на 3.13) и PyYAML. Для тестов нужен pytest, для рисунков — matplotlib, Pillow и Graphviz.

```bash
pip install -e ".[test,figures]"
```

## Анализ своего репозитория

```bash
python -m cigraph.cli путь/к/репозиторию --name владелец/репозиторий --out result.json
```

В `result.json` записаны линия происхождения, детальный граф, найденные свидетельства с задачами и причинами зависимости, классы рёбер профиля, R⁺ и решение политики стенда для наилучшего выпуска. Флаг `--org-ext` включает правила для собственных команд набора rbpo-pipeline.

## Воспроизведение результатов статьи

```bash
# 1. Описания конвейеров на зафиксированных коммитах (нужен доступ к github.com)
scripts/restore_snapshot.sh corpus/data/snapshot.tsv corpus/data
scripts/restore_snapshot.sh corpus/holdout_data/snapshot.tsv corpus/holdout_data

# 2. Анализ корпуса и контрольной выборки
python -m cigraph.cli --corpus corpus/data/snapshot.tsv corpus/data/repos --out results/corpus.json
python -m cigraph.cli --corpus corpus/holdout_data/snapshot.tsv corpus/holdout_data/repos --out results/holdout.json

# 3. Конвейеры с известным устройством
git clone https://github.com/alexqzm/scii-gate validation/scii-gate
git -C validation/scii-gate checkout 78def9d816bcbd9b1368ed1ab10b0d4042d6c491
git clone https://github.com/alexqzm/rbpo-pipeline validation/rbpo-pipeline
git -C validation/rbpo-pipeline checkout 3c99544ef25505f711ce6e5f6dbaf2fed58a719c
python -m cigraph.cli validation/scii-gate --name scii-gate --out validation/scii-gate.json
python -m cigraph.cli validation/rbpo-pipeline --name rbpo-pipeline --org-ext --out validation/rbpo-pipeline.json
python -m cigraph.cli validation/rbpo-pipeline --name rbpo-pipeline --out validation/rbpo-pipeline_generic.json

# 4. Сводка, сверка чисел статьи, рисунки, тесты
python scripts/summarize.py
python scripts/check_numbers.py            # путь к тексту статьи в Markdown — необязательный аргумент
python scripts/make_figures.py
python -m pytest tests
```

Повторный запуск даёт те же результаты, кроме времени анализа. `check_numbers.py` пересчитывает 54 числа статьи из `results/` и `validation/` и сообщает о расхождениях.

Сценарий `fetch_corpus.sh` создаёт новый снимок с вершины ветки по умолчанию; им получен снимок от 29.11.2026.

## Ручная проверка

Каждое срабатывание правила на уровне «тип свидетельства в проекте» сверено с текстом описания: 33 срабатывания на корпусе и 10 на контрольной выборке. Пропуски искались по ключевым словам в задачах линий происхождения. Вердикты, комментарии и найденные пропуски записаны в `review/manual_review.json`; листы `review/*.txt` получены сценарием `scripts/review.py`.

## Ограничения

Анализ статический: команды внутри сценариев проекта, условия отдельных шагов и значения выражений не анализируются. Правила распознают признаки синтаксически и не различают объект проверки. Поддерживается только GitHub Actions.

## Лицензия

Apache-2.0, см. `LICENSE`.

## Цитирование

См. `CITATION.cff`.
