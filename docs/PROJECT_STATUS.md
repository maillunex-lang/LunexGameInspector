# Project Status · Lunex GameInspector

Updated: 2026-11-29

- GI-00: architecture and documentation established.
- GI-01A: scanner, inventory, SHA-256, CLI, basic CI implemented on `feature/gi-01a` (commit `337894866e6e2318b204857afc075be63b1fe354`), **not merged into main**.
- GI-01B: independent audit accepted with limitations; [full audit](reports/GI-01B.md) exists on separate `audit/gi-01b` branch.
- GI-01C: security remediation candidate on `feature/gi-01a`, **under director review**. Windows handles pin the source and report directory ancestors, reparse traversal is refused, file IDs and `changedDuringScan` added; provisional analyzer protocol v2. Local Windows Release validation: **17/17 test groups passed, 0 skipped, 0 errors/warnings**. GitHub Actions run `46251602879` SUCCESS on code commit (16 PASS, 1 SKIP: Ctrl+Break unavailable without an attached runner console); director acceptance remains a separate gate. See `docs/reports/GI-01C.md`.
- GI-02 and later: not started by this cycle. Do not infer that Unity/C#/Lua/AssetBundle analyzers, SQLite, desktop UI, parser sandbox or benchmarks exist.

Important limitations: report publication prioritizes filesystem path safety over atomic rename (a crash during the final copy could leave an incomplete report); scan is not an atomic volume snapshot; analyzer limits are only declarations until enforced in a future isolated worker. Real mounted-volume integration test requires a dedicated disposable volume and was not run on LUNEX. No game source files were used.

Release and `main` merge remain **not authorized**.
