# ci-evidence-graph

Анализатор извлекает из описания конвейера сборки GitHub Actions параметры профиля политики графа доказательств целостности для метода SCII ([scii-gate](https://github.com/alexqzm/scii-gate)):

- линию происхождения выпуска --- задачи публикации и все задачи, результаты которых им передаются, с моделью доверия событий (`pull_request_target`, `issue_comment`, `workflow_run` от недоверенного источника);
- детальный граф задач, хранилищ артефактов и внешних входов с признаками T и C и классом каждой связи;
- классы рёбер профиля: строгий детектор засчитывает контроль только за безусловной блокирующей проверкой перед каждой публикацией, свёртка берёт наибольший класс по путям графа;
- множество свидетельств, которые конвейер способен порождать (полный детектор), с пометками: зависимое от незакреплённого стороннего кода или кэша, доступного недоверенным запускам на запись; вне линии; подпись по одному ключу в секретах; неявная аттестация PEP 740;
- оценку индекса по описанию R̄ для наилучшего выпуска конвейера, решение политики стенда и наименьшие дополнения конвейера, после которых допуск возможен.

Каждое значение профиля сопровождается задачей описания и причиной, по которым оно получено. Свойства профиля выполняются при двух допущениях: засчитанный контроль действительно выполняется (корректность строгого детектора) и все порождаемые свидетельства найдены (полнота полного детектора). Обе проверены вручную и разбором вызываемых сценариев, см. «Проверка».

Репозиторий сопровождает статью «Извлечение параметров профиля графа доказательств целостности из описания конвейера сборки» и пересчитывает все её числа.

## Состав

| Каталог | Содержимое |
|---|---|
| `cigraph/` | анализатор: `workflow.py` --- модель описания (процессы, задачи, шаги с условиями и `continue-on-error`, события, права, подстановка вызываемых процессов и составных действий); `rules.py` --- каталог правил свидетельств и признаки строгого детектора; `analyze.py` --- линия происхождения, модель доверия событий, детальный граф, детекторы, свёртка, пометки зависимости; `scii.py` --- индекс SCII и правило допуска; `cli.py` --- командная строка, оценка по описанию и наименьшие дополнения |
| `tests/` | 26 модульных тестов (2 требуют клонов конвейеров автора в `validation/`) |
| `corpus/` | списки проектов корпуса (`projects.tsv`) и контрольных выборок К1 (`holdout.tsv`) и К2 (`holdout2.tsv`); снимки `*/snapshot.tsv`: проект, группа, коммит, дата коммита, ветка, число файлов процессов; `release_channels.tsv` --- тип выпуска и канал публикующих конвейеров с основаниями; `scorecard.tsv` --- результаты OpenSSF Scorecard для сравнения |
| `results/` | результаты анализа корпуса и выборок, проверки вызываемых сценариев (`scripts_*.json`), `summary.json` --- все числа статьи, `table3.md` --- табл. 3 статьи |
| `validation/` | результаты для конвейеров с известным устройством: scii-gate 0.1.5 (коммит d210811) и rbpo-pipeline (коммит 3c99544) с расширением каталога правил и без него |
| `review/` | `manual_review.json` --- вердикты ручной проверки срабатываний, пометок зависимости и пропусков, в том числе пропущенных каналов публикации; листы проверки `*_review.txt`; `annotation_blind.csv`, `annotation_sheet.csv` и `ANNOTATION.md` --- повторная разметка вторым разметчиком |
| `figures/` | рисунки статьи: TIFF 600 dpi, PNG и исходник Graphviz |
| `scripts/` | получение и восстановление снимков, проверка вызываемых сценариев, сводка, листы проверки, рисунки, таблица 3, сверка чисел статьи, согласие разметчиков |

Описания конвейеров проектов в репозиторий не входят: снимки заданы хешами коммитов и восстанавливаются сценарием `restore_snapshot.sh`.

## Установка

Нужен Python 3.10 или новее (проверено на 3.13) и PyYAML. Для тестов нужен pytest, для рисунков --- matplotlib, Pillow и Graphviz.

```bash
pip install -e ".[test,figures]"
```

## Анализ своего репозитория

```bash
python -m cigraph.cli путь/к/репозиторию --name владелец/репозиторий --out result.json
```

В `result.json` записаны линия происхождения, детальный граф, найденные свидетельства с задачами, пометками и причинами зависимости, засчитанный контроль, классы рёбер профиля, метки стадий, R̄, решения политики стенда при U = N и U = B и наименьшие дополнения. Флаг `--org-ext` включает правила для собственных команд набора rbpo-pipeline.

## Воспроизведение результатов статьи

```bash
# 1. Описания конвейеров на зафиксированных коммитах (нужен доступ к github.com)
scripts/restore_snapshot.sh corpus/data/snapshot.tsv corpus/data
scripts/restore_snapshot.sh corpus/holdout_data/snapshot.tsv corpus/holdout_data
scripts/restore_snapshot.sh corpus/holdout2_data/snapshot.tsv corpus/holdout2_data

# 2. Анализ корпуса и контрольных выборок
python -m cigraph.cli --corpus corpus/data/snapshot.tsv corpus/data/repos --out results/corpus.json
python -m cigraph.cli --corpus corpus/holdout_data/snapshot.tsv corpus/holdout_data/repos --out results/holdout.json
python -m cigraph.cli --corpus corpus/holdout2_data/snapshot.tsv corpus/holdout2_data/repos --out results/holdout2.json

# 3. Полнота: сценарии, вызываемые задачами линий (получаются из репозиториев проектов через git)
python scripts/scan_scripts.py results/corpus.json corpus/data/snapshot.tsv corpus/data/repos corpus
python scripts/scan_scripts.py results/holdout.json corpus/holdout_data/snapshot.tsv corpus/holdout_data/repos holdout
python scripts/scan_scripts.py results/holdout2.json corpus/holdout2_data/snapshot.tsv corpus/holdout2_data/repos holdout2

# 4. Конвейеры с известным устройством
git clone https://github.com/alexqzm/scii-gate validation/scii-gate
git -C validation/scii-gate checkout d210811
git clone https://github.com/alexqzm/rbpo-pipeline validation/rbpo-pipeline
git -C validation/rbpo-pipeline checkout 3c99544
python -m cigraph.cli validation/scii-gate --name scii-gate --out validation/scii-gate.json
python -m cigraph.cli validation/rbpo-pipeline --name rbpo-pipeline --org-ext --out validation/rbpo-pipeline.json
python -m cigraph.cli validation/rbpo-pipeline --name rbpo-pipeline --out validation/rbpo-pipeline_generic.json

# 5. Сводка, таблица 3, сверка чисел статьи, рисунки, тесты
python scripts/summarize.py
python scripts/make_table4.py
python scripts/check_numbers.py            # путь к тексту статьи в Markdown --- необязательный аргумент
python scripts/make_figures.py
python -m pytest tests
```

Повторный запуск даёт те же результаты, кроме времени анализа. `check_numbers.py` пересчитывает 78 групп чисел статьи, сверяет табл. 3 и сообщает о расхождениях. Сценарий `fetch_corpus.sh` создаёт новый снимок с вершины ветки по умолчанию; им получены снимки от 29.11.2026.

## Проверка

- Ручная проверка: каждое срабатывание правила на уровне «тип свидетельства в проекте» и каждая пометка зависимости сверены с текстом описания. Точность 24 из 26 на корпусе, 7 из 9 на К1 (правила первой версии) и 4 из 4 на К2 (правила зафиксированы до неё); все 5 пометок зависимости верны.
- Полнота: сценарии, вызываемые задачами линий (122, 29 и 11 файлов), проверены теми же правилами; подтверждён один пропуск (сверка аттестаций в QGroundControl). Пропуски каналов публикации: 1 в корпусе (публикация в сценарии mcuboot), 4 в К2 (`pnpm publish`, `electron-builder --publish`, неизвестные действия выгрузки).
- Сравнение с OpenSSF Scorecard (15 из 20 публикующих проектов) и критериями zizmor, воспроизведёнными по документации, --- в `summary.json`, ключи `scorecard` и `zizmor_cache_extra_dependent`.
- Ручную проверку выполнял один проверяющий. Для повторной разметки второй разметчик заполняет `review/annotation_blind.csv` по правилам `review/ANNOTATION.md`, согласие вычисляет `python scripts/agreement.py`.

## Ограничения

Анализ статический: сценарии проекта, процессы и действия других репозиториев и неизвестные средства выгрузки не раскрываются, что нарушает полноту. Строгий детектор не устанавливает объект проверки и то, что команда завершается ошибкой при расхождении. Профиль стенда из пяти вершин не содержит внешних входов. Поддерживается только GitHub Actions.

## Лицензия

Apache-2.0, см. `LICENSE`.

## Цитирование

См. `CITATION.cff`.
