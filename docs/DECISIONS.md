# Decisions
D001: публичный репозиторий, Windows 11, без API/LLM — требования владельца.
D002: C#/.NET 10, Avalonia, SQLite — предложенный директором стек, проверить доступность SDK.
D003: MIT — предложенная лицензия собственного кода; сторонние зависимости отдельно.
D004: режим чтения, локальные отчёты, доказательства, неизвестные явно — базовые требования.
D005: CLI-first, синтетические fixtures, до трёх исполнителей — рабочая стратегия директора.
D006: GI-01C Windows scanner guards: FILE_LIST_DIRECTORY handles without FILE_SHARE_DELETE, ancestor chain pinned and no-follow reparse file open. Fail closed on unsafe handle acquisition. This does not make a volume snapshot.
D007: Report save serializes to temp and copies to a new final file while output/source ancestor handles stay pinned. File.Move conflicted with protective handles; publication is not crash-atomic. Never claim atomic rename.
D008: Inventory JSON schema 2 includes per-object Windows native file identity; per-run machine/time metadata stays out of deterministic inventory. Analyzer protocol v2 is a proposal, no sandbox/resource enforcement.
D009: Actual volume mount-point test requires a dedicated disposable volume and explicit isolated test environment; only junction with NTFS mount-point reparse tag tested on LUNEX.
