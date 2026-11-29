# GI-01B · Независимый аудит ядра Lunex GameInspector

**Дата:** 2026-11-29  
**Роль:** исполнитель №3, независимый QA и Security Review  
**Статус:** **PASS_WITH_LIMITATIONS**  
**Проверяемый commit:** `337894866e6e2318b204857afc075be63b1fe354`  
**Исходная ветка:** `feature/gi-01a`  
**Ветка аудита:** `audit/gi-01b`  
**Изолированная рабочая копия:** `C:\LunexGameInspector-QA` (Windows LUNEX).  
**Ограничения соблюдены:** исходный код не менялся; feature/main не менялись; реальные игровые исходники не использовались.

## 1. Изучено

`AGENTS.md`, `docs/ARCHITECTURE.md`, `docs/ROADMAP.md`, `docs/ACCEPTANCE.md`, `docs/DECISIONS.md`, `docs/PROJECT_STATUS.md`, `docs/tasks/GI-01A.md`, полный `docs/reports/GI-01A.md`, исходники Core/Scanner/CLI/Tests, solution, project files, workflow и лицензия. Ревизия GI-01A документирует отдельный implementation commit `c33efc8487845ac27c37087c866f2106c8b5cdbd`.

## 2. Независимая проверка сборки и CI

- Windows LUNEX: Git `2.56.1.windows.1`, .NET SDK `10.0.404`.
- `dotnet clean Lunex.GameInspector.slnx -c Release`: PASS, 0 errors / 0 warnings.
- `dotnet build Lunex.GameInspector.slnx -c Release --no-incremental`: PASS, 0 errors / 0 warnings.
- `dotnet run --project Lunex.GameInspector.Tests -c Release --no-build`: **5/5 PASS**.
- GitHub Actions для точного commit: workflow `Windows build and test`, run `46249383766`, job `141303869753`, `completed/success`, Release build и automated tests `success`. [CI run](https://github.com/maillunex-lang/LunexGameInspector/actions/runs/46249383766).

## 3. Независимые дополнительные проверки (только синтетические fixtures)

| Сценарий | Результат |
|---|---|
| Пустое дерево/файл, Unicode, >260 символов, 32 MiB, SHA-256 | PASS (штатные тесты повторены) |
| Неизменность источника | PASS: повторный hash файла совпал, штатная проверка snapshot также PASS |
| Повторяемость JSON | PASS: два файла отчёта побайтно идентичны |
| NTFS ACL read denied | PASS (штатный тест): `accessDenied`, продолжение |
| Файл открыт эксклюзивно | PASS: `ioError`, null size/hash, CLI exit 3, отчёт сохранён |
| Отмена до сканирования, по progress, до сохранения | PASS (штатные тесты); реальный Ctrl+C/гонки на момент закрытия файла отдельно не подтверждены |
| Junction с циклом | PASS: skipped + CLI exit 3 |
| Junction в пути вывода | PASS: отказ, CLI exit 1 |
| Dot-dot и регистр пути вывода внутри источника | PASS: отказ, CLI exit 1 |
| UNC, extended-length `\\?\`, ADS `file:stream` | PASS: явно отклонены, exit 1 |
| Unicode-имя файла отчёта | PASS: exit 0 |
| Hardlink на существующий источник в каталоге вывода | PASS: отказ от перезаписи, источник сохранён |
| SUBST как вариант пути внутрь источника | Отказ exit 1, файл не создан; необходимо различить причину отказа при дальнейшем регрессионном тестировании |
| Существующий отчёт | PASS: exit 1, содержимое не изменилось, temp-файлов нет |
| Нет права создавать файлы в каталоге отчёта | PASS: exit 1, файл не создан |
| CLI help/version/неверная команда/scan | PASS: коды 0/0/2/0; invalid output 1; diagnostics 3 |
| CLI отмена 130, отказ на финальном File.Move, активная смена reparse point | Не подтверждено отдельным интеграционным тестом |

## 4. Findings по критичности

### Critical

**Подтверждённых Critical нет.** Это не доказывает безопасность в условиях злонамеренного конкурентного изменения файловой системы.

### High

**H-01 · TOCTOU при подмене деревьев и пути отчёта.** В `DirectoryScanner.cs:23-37,71-79` проверка reparse attributes отделена от открытия файла по имени; в `JsonReport.cs:23-35` проверка output-identity и создание временного файла/переименование не привязаны к неизменяемым directory handles. При конкурентной замене каталога на junction/reparse point между проверкой и операцией возможен выход за проверенную область. Это **статически подтверждённая гонка и потенциальная уязвимость**, а не воспроизведённый эксплойт. Рекомендация: поэтапное открытие с проверкой handle identity, запрет follow-reparse на handle, конечная проверка destination directory handle, adversarial race tests. До исправления явно ограничить угрозовую модель стабильным доверенным деревом.

### Medium

**M-01 · Контракт IAnalyzer не закрепляет sandbox и resource budgets.** `Contracts.cs:24-36`: предоставлена read-stream factory и CancellationToken, но нет enforced read-only capability, бюджетов bytes/time/memory, лимитов параллелизма/архивов, ограничения размера результатов, предсказуемого поведения при сбоях parser. Поставщик анализатора, загруженный в процесс, технически способен использовать обычный .NET I/O независимо от фабрики. Для Unity/C#/Lua/AssetBundle проектировать изолированный процесс/worker и политики ограничений, не обещать безопасность лишь контрактом.

**M-02 · File identity и согласованность snapshot не гарантированы.** `DirectoryScanner.cs:30-37,71-79` дважды проверяет attrs по имени, затем открывает; SHA и size отражают прочитанный поток, но список/имена/метаданные не являются атомарным снимком проекта. Возможны пропуски/дубликаты и изменение файлов в процессе; для incremental engine потребуются identities, timestamps и retry/changed-during-scan diagnostics.

**M-03 · Неполный охват специальных Windows-путей и ошибок записи в CI.** Штатные тесты покрывают junction, но не отдельно symlink на файл/каталог, mount point, SUBST alias с подтверждением причины, hardlink-разновидности, все фазы атомарной записи, Ctrl+C exit 130 и активные race scenarios. Нужны отдельные Windows security fixtures и явные assert'ы. Проверенная защита покрывает обычное стабильное дерево, не все варианты.

**M-04 · Контракт результатов недостаточен для масштабирования семантического анализа.** `IAnalyzer` описывает extensions (не MIME/magic/signatures), нет явного format/version capabilities, scope/ordering/determinism, частичных результатов, typed dependencies/relations и понятной стратегии backpressure для многомиллионных деревьев. `Evidence` допускает диапазоны строк/байтов, GUID/fileID, но не гарантирует их валидность. Рекомендуется версионированный protocol и fixtures для Unity META, C#, Lua, AssetBundle перед freeze API.

### Low

**L-01 · Неполная классификация.** `DirectoryScanner.cs:100-110` использует только расширения; `.asmdef`, `.shader`, `.cginc`, `.bundle`, `.unity3d` и многие файлы без расширения могут получить Unknown. Для GI-01 это допустимо, но будущим анализаторам нужны signatures и регистрация типов.

**L-02 · Устаревшая проектная документация.** `docs/ROADMAP.md` и `docs/PROJECT_STATUS.md` продолжают описывать GI-00 и нереализованный GI-01. Обновить после решения директора, не в рамках аудита.

**L-03 · Воспроизводимость ограничена одинаковым стабильным inventory.** Порядок файлов и диагностик deterministic (ordinal), но атрибуты изменяемых файлов и ошибки доступа меняют отчёт; source hash/version и machine info пока не включены. Это ограничение GI-01, не провал текущего теста.

## 5. Лицензии и отсутствие нежелательных компонентов

- В дереве текущего коммита имеются `LICENSE` (MIT), исходники самого GameInspector, документация и CI. Проверка `git ls-files` не выявила игровых исходников или бинарных артефактов игр.
- В `.csproj` отсутствуют `PackageReference`; build использует .NET SDK. CI использует `actions/checkout@v4` и `actions/setup-dotnet@v4`; для supply chain рекомендуется pin на полные commit SHA.
- По статическому просмотру исходников не выявлены внешние API, телеметрия приложения, hardcoded credentials или HTTP-вызовы. `Process.Start` встречается **только в тестовой fixture** для `cmd /c mklink /J` и не выполняет исследуемые игровые файлы.
- Проверка секретов является текстовым/статическим поиском, **не полноценным секрет-сканером всей Git-истории**. Для релиза добавить автоматический secret scanning и SBOM. CI устанавливает opt-out telemetry.

## 6. Решение по IAnalyzer и масштабируемости

**API freeze не рекомендован.** Интерфейс адекватен как простая отправная точка для GI-01, но пригодность к будущим Unity, C#, Lua и особенно небезопасным AssetBundle-парсерам требует версионирования, изоляции парсеров, resource limits, streaming/backpressure, форматов capability, валидируемых evidence, типизированного графа связей и контрактов ошибок/cancellation. `List<ScannedFile>`/списки диагностик хранят полный inventory в RAM; CPU/disk I/O ограничены преимущественно потоковым хешированием, но измерения на 100+ GB и миллионах файлов ещё не проводились. GI-33 benchmark является обязательным этапом, а не подтверждённой характеристикой.

## 7. Итог и условия приёмки

**PASS_WITH_LIMITATIONS** для GI-01A **в пределах доверенного стабильного локального дерева**. Release build, 5/5 automated tests, GitHub Actions, CLI, источник read-only и основная защита output подтверждены.

**Для директора:** допускается продолжать GI-02/GI-03 в рамках указанной модели угроз, **не считать API IAnalyzer окончательно утверждённым**. Перед GA/использованием на недоверенном изменяемом дереве: устранить H-01 или изолировать файловые операции, добавить adversarial Windows filesystem tests, ввести parser sandbox и версии контракта. Исполнитель №1 сам исправляет код по отдельной задаче; аудитор никаких исправлений не вносил.

### Команды воспроизведения

```powershell
cd C:\LunexGameInspector-QA
$env:DOTNET_CLI_TELEMETRY_OPTOUT='1'
dotnet clean Lunex.GameInspector.slnx -c Release
dotnet build Lunex.GameInspector.slnx -c Release --no-incremental
dotnet run --project Lunex.GameInspector.Tests -c Release --no-build
```

**Итог:** 0 Critical, 1 High, 4 Medium, 3 Low. Все findings основаны на указанных строках кода/документах; потенциальная гонка H-01 не эксплуатировалась.
