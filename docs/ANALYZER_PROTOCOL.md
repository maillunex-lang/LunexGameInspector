# Analyzer Protocol v2 · Draft (GI-01C)

**Protocol version:** 2.0. **State:** proposal, not approved/frozen. The original `IAnalyzer` remains supported. This is an in-process API model, **not a sandbox**.

## Structures and semantics

- `AnalyzerDescriptor`: identifier, semantic version, protocol major, `AnalyzerFormat` (extensions, optional signatures with byte offset, supported format versions), deterministic-output declaration. Dispatch must validate magic/signatures independently.
- `AnalyzerLimits`: maximum per-file bytes, total bytes, deadline, memory, max parallelism, event count, archive depth. Values are currently **declarations**; nothing in `IAnalyzerV2` enforces these limits. A host must wrap streams with counting/size limits, enforce deadlines and queue sizes; OS worker isolation is required for trusted memory/CPU ceilings.
- `AnalyzerInputV2`: scanned relative file name and async stream factory. This is an I/O convenience and **not a security capability boundary**. A malicious in-process analyzer can use normal .NET file/network APIs independent of this factory.
- `IAnalyzerV2.RunAsync`: emits `AnalyzerEventV2` using awaitable callback. Host implementation should connect to a bounded channel (`BoundedChannelFullMode.Wait`) to give real backpressure. Current contract makes that possible but **does not enforce it**. Sequence must be monotonic per run; emit exactly one `Completed` with `Complete`, `Partial`, `Cancelled` or `Failed`. Host must synthesize diagnostics for crashes and retain validated partial events only.
- `TypedAnalysisFact` and `TypedAnalysisRelation`: type IDs, values, provenance, confidence `Confirmed`/`Inferred`/`Unknown`; relation target IDs must be resolved by host.
- `EvidenceV2`: relative slash-delimited path, SHA-256, optional byte range and/or line range and Unity GUID/fileID. `EvidenceValidationV2.IsValid` checks **shape only**, not the truthfulness of the claimed source. Actual verification requires reopening a safe source handle, hashing the source, verifying ranges and parsing source text or binary data. Validate uniqueness and type schema before storage.

## Future isolated workers

A future protocol may use version-negotiated length-prefixed JSON/CBOR frames: `descriptor`, `input-handle`, `event`, `checkpoint`, `cancel`, `completed`. Only host grants read-only input handles and separate scratch file handles. Host controls memory/CPU, child processes, time, file descriptors and network; workers must not accept arbitrary absolute paths or write reports. Bound frame bytes and queued events; verify evidence in the host. **No worker sandbox, limits enforcement, network isolation or untrusted parser exists in GI-01C.**

## Synthetic examples only (not implemented analyzers)

| Format | Descriptor example | Evidence/typed fact | Uncertainties |
|---|---|---|---|
| Unity META | `.meta`; text keys `fileFormatVersion:`, `guid:` | `unity.asset-guid` with `Assets/demo.prefab.meta`, SHA-256, lines 1-3; relationship `unity.guid-for-file` | missing/duplicate GUID, missing target |
| C# | `.cs`, encoding by BOM/host detector | `csharp.symbol` `Demo.Actor.Move`, line range; `csharp.calls` edge with location | preprocessor branches, reflection |
| Lua | `.lua`, source text | `lua.module` `demo.inventory`, `lua.requires` edge | runtime module strings/metatables `Unknown` |
| AssetBundle | `.bundle`, `.unity3d`; `UnityFS`/`UnityRaw`/`UnityWeb` magic at offset 0 | `unity.bundle-header` with bounded byte range, `unity.references-asset` only on validated metadata | unsupported versions, malicious compression require sandbox |

All examples are synthetic. No game files or optional parser libraries are added.

## Limits of JSON reproducibility

Scanner JSON schema 2 stores deterministic inventory entries ordered ordinal by relative path, with content SHA-256 and native volume-serial/file-index identity (the latter is **stable only for the same physical NTFS object**, not portable between machines, re-copying, restore or volumes). Diagnostics are sorted; for identical files, accessibility and implementation version, repeat scans generate byte-identical inventory JSON. No run timestamp, PC name, duration, progress or arbitrary ID is included in inventory. Runtime data belongs to a **separate, intentionally non-reproducible execution envelope** planned for reporting. A scan is **not** an atomic volume snapshot: files can appear, disappear, be aliased by hardlinks, or mutate during scan; even equal size and timestamp cannot prove absence of adversarial in-place writes. File metadata before/after reading is checked; on mismatches one retry is attempted and `changedDuringScan` is emitted even if retry succeeds. Unavailable files carry null hashes and explicit diagnostics.

The hash uses constant memory per file; lists and sorting use O(number of entries) memory. Large-scale streaming aggregation and benchmarks remain future work.

## Contract acceptance gates

Before freeze: validate signature/format dispatch, versions, ranges, SHA and evidence targets, relation graph, duplicate IDs, monotonic sequence, partial and cancel outcomes, non-cooperative workers, archive bombs, resource budget enforcement and backpressure under load. Keep `IAnalyzerV2` provisional pending independent security review.

Illustrative machine-readable samples are stored in [examples/GI-01C-SYNTHETIC.json](examples/GI-01C-SYNTHETIC.json); these are synthetic data, not final IPC messages.
