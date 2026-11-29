# GI-01A · Ядро Lunex GameInspector

Реализация передана на приёмку директора.

- Коммит реализации: `c33efc8487845ac27c37087c866f2106c8b5cdbd`.
- [Ветка feature/gi-01a](https://github.com/maillunex-lang/LunexGameInspector/tree/feature/gi-01a).

## Архитектура и результат

| Компонент | Ответственность |
|---|---|
| `Lunex.GameInspector.slnx` | Решение .NET 10 с четырьмя проектами |
| `Lunex.GameInspector.Core/Contracts.cs` | Инвентарь, диагностики, прогресс, факты, доказательства и статусы `Confirmed`, `Inferred`, `Unknown`. Контракт `IAnalyzer` принимает поток входных файлов и токен отмены. Вход предоставляет фабрику потока чтения |
| `Lunex.GameInspector.Scanner/` | Обход, классификация по расширению, потоковый SHA-256, проверки путей и сохранение JSON |
| `Lunex.GameInspector.Cli/Program.cs` | Команды `help`, `version`, `scan`, прогресс в stderr и отмена через Ctrl+C |
| `Lunex.GameInspector.Tests/Program.cs` | Синтетические временные деревья и запускаемый набор проверок без NuGet |
| `.github/workflows/gi-ci.yml` | Release-сборка и тот же набор проверок на Windows |

Сканер открывает файлы в режиме чтения. Junction и другие reparse points пропускаются с диагностикой. Reparse points в пути корня или каталога отчёта приводят к отказу. Для проверки размещения отчёта под Windows сравниваются нормализованные пути с GUID тома. Каталог отчёта должен существовать вне дерева источника. Сериализация идёт во временный файл в этом каталоге, затем используется переименование без перезаписи назначения.

JSON содержит `schemaVersion: 1`, `files` и `diagnostics`. Путь файла относительный, с разделителем `/`. Размер и SHA-256 могут быть `null` при ошибке чтения. Тип файла выводится из расширения. Порядок сортировки ordinal обеспечивает одинаковый JSON для одинакового инвентаря. Отчёт с диагностикой сохраняется с кодом CLI 3.

## Проверки на Windows LUNEX

Git 2.56.1.windows.1, .NET SDK 10.0.404. Release-сборка завершилась с 0 ошибками и 0 предупреждений. Все 5 групп тестов прошли:

1. Пустое дерево и пустой файл, эталонный SHA-256 пустого файла, Unicode, вложения, путь более 260 символов и хеширование файла 32 МиБ. Два JSON совпали побайтно. Снимки имён, атрибутов, времён записи и хешей источника совпали.
2. NTFS ACL запрещает чтение данных одного файла. Сканер записывает `accessDenied` и продолжает обработку доступного файла.
3. Отмена до старта, отмена из события прогресса и отмена перед сохранением.
4. Junction с циклом пропускается. Вход и выход через junction отклоняются.
5. Отчёт внутри дерева и перезапись существующего файла отклоняются.

CLI также проверен напрямую. `help` отобразил справку, `version` вернул `0.1.0`, `scan` записал ожидаемый JSON для синтетического `demo.json`. Попытка записи в источник вернула код 1 и не создала файл.

## Воспроизведение

Из корня репозитория в PowerShell:

```powershell
$env:DOTNET_CLI_TELEMETRY_OPTOUT = '1'
dotnet build Lunex.GameInspector.slnx -c Release
dotnet run --project Lunex.GameInspector.Tests -c Release --no-build
dotnet run --project Lunex.GameInspector.Cli -c Release --no-build -- help
dotnet run --project Lunex.GameInspector.Cli -c Release --no-build -- version

$fixture = Join-Path ([IO.Path]::GetTempPath()) ('gi-demo-' + [guid]::NewGuid())
$source = [IO.Directory]::CreateDirectory((Join-Path $fixture 'source')).FullName
[IO.File]::WriteAllText((Join-Path $source 'demo.json'), '{}')
$output = Join-Path $fixture 'scan.json'
dotnet run --project Lunex.GameInspector.Cli -c Release --no-build -- scan $source --output $output
Get-Content -Raw $output
```

## Ограничения и приёмка

- Сканирование рассчитано на стабильное дерево. Проверки атрибутов и открытие пути выполняются отдельными операциями. Активная подмена каталогов во время сканирования или записи отчёта остаётся ограничением. Сканирование не создаёт снимок тома.
- Хеширование использует поток, инвентарь хранится в памяти. Замеры ресурсов на проектах 100+ ГБ отложены до этапа benchmark.
- Явные UNC-пути и сетевые диски отклоняются на Windows. Файловые операции не запускают содержимое источника.
- Продукт и тесты используют только .NET из установленного SDK, без сторонних NuGet-пакетов. Исходники проекта под MIT. CI использует официальные checkout и setup-dotnet под MIT.
- Контракт анализатора предложен к утверждению. Следующий шаг директора - принять GI-01A и зафиксировать версию контракта перед подключением анализаторов.
