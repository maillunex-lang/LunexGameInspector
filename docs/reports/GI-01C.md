# GI-01C · Устранение замечаний независимого аудита

**Дата:** 2026-11-29
**Исполнитель:** ядро и Windows security remediation
**Исходный аудит:** [GI-01B](https://github.com/maillunex-lang/LunexGameInspector/blob/audit/gi-01b/docs/reports/GI-01B.md), `PASS_WITH_LIMITATIONS`
**Ветка:** `feature/gi-01a`; **main не изменялся**
**Ревизия кода GI-01C:** `6179a58423c6b9447bdf4b7e077260342d33d899`
**Рабочий каталог:** `C:\LunexGameInspector` (Windows 11 LUNEX)
**Общая рекомендация:** **PASS_WITH_LIMITATIONS**, без разрешения на merge до решения директора и повторной независимой проверки H-01.

## 1. Матрица всех восьми findings GI-01B

| Finding | Критичность | Статус | Изменения, доказательства и ограничения |
|---|---|---|---|
| **H-01 TOCTOU / исходники и отчёт** | High | **FIXED** в описанной модели Windows | `WindowsSafeFiles.cs`, `DirectoryScanner.cs`, `JsonReport.cs`: handle-based проверка каждого компонента пути, `FILE_FLAG_OPEN_REPARSE_POINT`, `FILE_LIST_DIRECTORY`, запрет share-delete на закреплённых каталогах, идентичность тома по финальному пути открытого handle. Регрессии: `Native handle guards and concurrent directory replacement`, `Report output directory concurrent substitution`, symlink/junction/reparse tests, SUBST, ADS. Публикация отчёта теперь **не crash-atomic**; см. раздел 2. Защита не заявляется против привилегированного изменения тома/ядра, hostile filesystem drivers и не распространяется на non-Windows. |
| **M-01 sandbox, budgets, IAnalyzer** | Medium | **DEFERRED** | `AnalyzerProtocolV2.cs` и `docs/ANALYZER_PROTOCOL.md`: заявлены лимиты файлов/общего чтения, времени, памяти, параллелизма, событий, глубины архива; фабрика потоков и CancellationToken не являются security boundary. Реальное OS-enforced изолирование и host limits **не реализованы** по заданию. |
| **M-02 identity, changedDuringScan** | Medium | **FIXED** в рамках неатомарного scan | `NativeFile.Info` получает serial тома, file ID, длину, lastWrite до и после хеширования, `ScannedFile.FileIdentity`, один bounded retry и `changedDuringScan` при обнаружении изменений. Файл, удалённый до открытия, отмечается `entryMissing`; запрещённое чтение `accessDenied`, sharing errors `ioError` и null SHA. Hardlinks имеют один native file ID, но две записи путей. Регрессии: `Concurrent file mutation and changedDuringScan`, `Hardlinks and native file identity`. Атомарность всего проекта не заявлена, одинаковый размер+timestamp при злонамеренной записи может ускользнуть. |
| **M-03 Windows edge tests** | Medium | **DEFERRED** (основной набор дополнен) | Автоматизированы symlink file/dir, junction с тегом `IO_REPARSE_TAG_MOUNT_POINT`, SUBST, hardlink, ADS/extended paths, конкурентная замена каталогов, две формы Ctrl-сигнала и exit 130, сериализация/ACL/коллизия публикации, меняющиеся файлы. **Настоящий volume mount point** не создавался: нужен выделенный disposable-том, небезопасно использовать рабочий системный/игровой том LUNEX. Crash/kill в середине конечной копии и привилегированные обходы остаются отдельными тестами. |
| **M-04 protocol semantics / scaling** | Medium | **DEFERRED** (draft v2 готов) | `AnalyzerProtocolV2.cs`, `ANALYZER_PROTOCOL.md`, `docs/examples/GI-01C-SYNTHETIC.json`: versioned descriptor, сигнатуры и форматы, awaitable event emission, partial/failure/cancel, typed facts+relations, evidence shape validator; четыре синтетических примера Unity META/C#/Lua/AssetBundle. Нужны host backpressure, бюджетный enforcement, проверка фактических SHA/range, IPC, sandbox, performance benchmark и независимый API review до freeze. |
| **L-01 расширения** | Low | **FIXED** для перечисленных расширений | `DirectoryScanner.Classify` теперь распознаёт `.asmdef`, `.shader`, `.cginc`, `.bundle`, `.unity3d`. Это **heuristic by extension**, не signature-based parsing; неизвестные типы допустимо `Unknown`. |
| **L-02 проектная документация** | Low | **FIXED** | `docs/PROJECT_STATUS.md`, `docs/ROADMAP.md`, `docs/ARCHITECTURE.md`, `docs/DECISIONS.md` актуализированы. GI-01C остаётся на feature-ветке, SQLite/GUI и будущие анализаторы не реализованы. |
| **L-03 JSON reproducibility** | Low | **FIXED** как документированная область гарантий | `ANALYZER_PROTOCOL.md` и `ARCHITECTURE.md`: schemaVersion 2, ordinal сортировка, только inventory+diagnostics; нет timestamp, названия ПК или случайных IDs запуска. Runtime envelope отделён концептуально, пока не реализован. Два JSON при одинаковом стабильном дереве совпадают побайтно в автоматическом тесте; `FileIdentity` зависит от NTFS объекта/тома, поэтому перенос на другой диск не byte-identical. |

**Итого:** 5 FIXED (со строго оговорёнными областями гарантий), 3 DEFERRED, 0 OPEN в рамках GI-01C. DEFERRED не следует воспринимать как закрытые задачи.

## 2. H-01: инженерное решение и результаты неудачных вариантов

1. Старое решение отдельно проверяло атрибуты по строковому пути, затем открывало путь и вызывало `File.Move`. Это допускало TOCTOU.
2. Прототип с directory handle `dwDesiredAccess=0` или `FILE_READ_ATTRIBUTES` не блокировал переименование: adversarial test обнаружил успешное перемещение закреплённого каталога. Такие варианты **отвергнуты**.
3. `FILE_LIST_DIRECTORY` (0x1) с `FileShare.Read` без `FILE_SHARE_DELETE` блокирует нормальные Rename/Delete на Windows. Локально проверены одиночное и конкурентные переименования (20 конкурирующих попыток), а также подмена каталогов во время сканирования. Каждый компонент пути открыт с `OPEN_REPARSE_POINT` и остаётся закреплённым в `DirectoryLease`. Входной файл открывается `CreateFileW` с `OPEN_REPARSE_POINT`, и reparse-attribute проверяется **на самом открытом handle**; опасные переходы не читаются.
4. Обычный `File.Move` при удержании такого каталога завершался sharing violation. Эксперимент handle-relative `SetFileInformationByHandle` вернул Win32 87, native `NtSetInformationFile` вернул NTSTATUS `0xC0000043` (sharing violation). **Не ослабляли guard, чтобы заставить rename работать.** Экспериментальные функции удалены из финального кода.
5. Вместо небезопасного rename применяется двухфазная запись: временный JSON в той же проверенной директории, затем `FileMode.CreateNew` + `FileShare.None` для итогового пути, копирование и flush при удерживаемых source/output directory handles. На исключении итоговый частичный файл удаляется, если возможно; временный файл очищается в finally. Другое существующее имя никогда не перезаписывается. Детерминированный regression test создаёт файл-коллизию между сериализацией и конечной публикацией: сохранение отклоняется, конкурентный файл сохраняется, временный файл удаляется.

**Остаточный риск:** это не атомарный rename; при внезапной потере питания/kill в момент финального копирования неполный файл может остаться. Внешний reader может увидеть имя до завершения, хотя `FileShare.None` предотвращает чтение во время нормального копирования. Настоящий snapshot ФС отсутствует; привилегированную подмену тома или bypass обычных sharing semantics не проверяли. Для следующего этапа предложить доверенный staging/commit-протокол с manifest+checksum и отдельной верификацией complete, либо ограниченный broker-worker для отчётов; преждевременно заявлять полную transactional atomicity нельзя.

## 3. Контракт IAnalyzer v2

`AnalyzerProtocolV2.MajorVersion=2`, сохранён оригинальный `IAnalyzer` для совместимости. Descriptor содержит ID/версию, форматы, расширения, magic signatures и поддерживаемые версии. Бюджеты: `MaxBytesPerFile`, `MaxTotalReadBytes`, `MaxDuration`, `MaxMemoryBytes`, `MaxParallelism`, `MaxEmittedItems`, `MaxArchiveDepth`. Typed fact/relation, confidence, SHA-based evidence и статусы `Complete/Partial/Cancelled/Failed` представлены DTO. Результаты могут передаваться через awaitable callback; реальный bounded channel, проверку порядка сообщений, hash proof, лимиты и изоляцию обязан реализовать будущий host. Синтетический примерный файл содержит только вымышленные META, C#, Lua, AssetBundle элементы.

**Нельзя трактовать декларации ограничений как реально enforced sandbox.** Сетевые API, права процесса, память и CPU пока не изолируются.

## 4. Windows Release test matrix

Окружение Windows 11 x64 LUNEX, Git 2.56.1, .NET SDK 10.0.404, пользователь с правом создавать symlink. Команды:

```powershell
cd C:\LunexGameInspector
$env:DOTNET_CLI_TELEMETRY_OPTOUT = '1'
dotnet clean Lunex.GameInspector.slnx -c Release
dotnet build Lunex.GameInspector.slnx -c Release --no-incremental
dotnet run --project Lunex.GameInspector.Tests -c Release --no-build
```

**Локальный результат:** 0 errors, 0 warnings, **17/17 PASS, 0 SKIP**.

| Тестовая группа | Результат |
|---|---|
| Empty tree/Unicode/long path/32MiB/SHA/unchanged source/identical JSON | PASS |
| ACL access denied, continue other files | PASS |
| Cancellation before/during/pre-save | PASS |
| Junction loop, root/output junction rejection | PASS |
| Output-in-source and existing output rejection | PASS |
| File and directory symlink | PASS |
| NTFS `IO_REPARSE_TAG_MOUNT_POINT` on synthetic junction | PASS |
| Native handle guarded directory rename and active substitution | PASS |
| Hardlink native ID, existing output collision | PASS |
| SUBST, ADS, extended path, case, dotdot | PASS |
| Concurrent file length mutation, `changedDuringScan` | PASS |
| Save failure (missing parent, serializer exception, ACL) | PASS |
| Output directory substitution during serialization | PASS |
| Destination collision before final copy, cleanup | PASS |
| v2 synthetic contract shape and 4 examples | PASS |
| Real isolated process CTRL+BREAK exit 130 | PASS |
| Real isolated console CTRL+C exit 130 | PASS |

CI run for code commit: [Windows build and test #46251602879](https://github.com/maillunex-lang/LunexGameInspector/actions/runs/46251602879). **CI RESULT: SUCCESS** on code commit `6179a58423c6b9447bdf4b7e077260342d33d899` (run `46251602879`, job `141310840297`). Windows hosted runner: **16/17 PASS, 1 SKIP**. The only skipped test was `Windows CTRL+BREAK console cancellation exit 130` because the GitHub runner had no attached Windows console. `Windows isolated-console CTRL+C exit 130` **PASS**. All remaining tests, Release build and the workflow completed successfully. GitHub Actions also reported a nonblocking Node.js 20 deprecation warning for `actions/checkout@v4` and `actions/setup-dotnet@v4`; upgrade/pin actions in a separate maintenance cycle.

Test permission policy: file/directory symlink needs `SeCreateSymbolicLinkPrivilege` or Windows Developer Mode; `mklink /J` and hardlink need NTFS support. CI detects missing privileges and reports `SKIP` with reason. Real volume mount-point requires a separate disposable volume, not created on LUNEX.

## 5. Security, licenses, changes and boundaries

- All regression fixtures live in temporary directories and are fabricated; no real game assets or source trees were scanned.
- No extra NuGet packages, SQLite, GUI, game parsers, network/LLM API or telemetry added.
- `LICENSE` remains MIT. Windows P/Invoke uses `kernel32.dll`, `GetFileInformationByHandle`, `GetFinalPathNameByHandle`; experimental native rename helper not committed.
- `feature/gi-01a` only, no merge to main, no modifications to unrelated projects.
- Resource management: SHA streaming per file; whole file inventory remains O(N) in memory, directory locking increases handle count and access cost; benchmark not complete. Snapshot consistency remains explicitly limited.
- Report file publication is not crash-atomic; future release needs robust incomplete-report validation/transactional publication before trust in untrusted output environments.

## 6. Director decision requested

**Accept GI-01C with limitations as a security-hardening candidate, not an unconditional release.** Require independent rereview of the handle-based Windows implementation, sharing semantics and report publication tradeoff. Freeze `IAnalyzerV2` only after host-side envelope, evidence validation and isolated worker design are reviewed. Do **not** merge to `main` until the director separately authorizes it.

**Next step:** independent GI-01C security rerun and targeted disposable-volume/kill-during-publish tests; integration with future stages only within the documented scope.
