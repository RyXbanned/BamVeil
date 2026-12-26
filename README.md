# BamVeil

Kernel-enforced BAM registry guard, offline hive scrubber, and execution-artifact toolkit for Windows 10/11 x64.

BamVeil packages the BAM (Background Activity Moderator) side of the USN Shield research stack: a kernel
registry callback that stops selected executables from ever being recorded under
`Services\bam\State\UserSettings`, a load-image lineage guard that follows renamed copies and child
processes, offline registry-hive scrubbers for pre-existing residue, and a controller for live
inspection and cleanup. The repository also includes the reverse-engineering report for
`BamParser++.exe` (detect.ac) and the rule set used to validate the design.

> **Status:** builds clean; host test suite passes 192/192 checks. Live elevated driver load, probe,
> and BamParser++ runs remain for a test machine with test signing or a signed build. See
> [docs/LIMITATIONS.md](docs/LIMITATIONS.md).

## Capabilities

- **BAM write veto** - `CmRegisterCallbackEx` at altitude `385100` vetoes `RegSetValue` writes to
  `Services\bam\State\UserSettings\<SID>` for registered basenames, substring rules, and directory
  path prefixes (`add-dir`). Non-matching writes pass through untouched, so ordinary BAM entries and
  the scanner's cleaning check keep working.
- **Lineage guard** - `PsSetLoadImageNotifyRoutine` detects executables from the PE
  `IMAGE_FILE_DLL` header, normalizes image paths through a 26-letter drive-alias cache, and taints
  processes that match the policy, a protected directory, or a tainted parent. Renamed copies, temp
  re-executions, and children are vetoed at process exit without a directory rule. A process-exit
  notify routine recycles PID slots.
- **Live residue scan** - `scan-bam` (alias `residue`) reads live `bam\State\UserSettings\*` keys
  and lists values matching the current policy tables before launch.
- **Offline hive tooling** - `inspect-hive` and `scrub-hive` (C) plus `bam_hive_scrub.py` (Python)
  parse `regf` hives directly, delete matching BAM values, zero freed and previously deleted cells,
  drop `SYSTEM.LOG1`/`LOG2`, recompute checksums, and verify the output. The same scrubber also
  handles Amcache.hve cleanup.
- **Artifact cleanup** - `clean-artifacts` sweeps non-BAM execution residue: Prefetch, Amcache.hve,
  AppCompatCache, SRUM, UserAssist, MUICache, RecentDocs, JumpLists, and stale staged driver copies.
- **Concealment and lifecycle** - randomized device token, pool tag, and service name; direct-key
  `NtLoadDriver` install without SCM events; `FINALIZE` permanently locks policy and unload, unlinks
  the module and control-device names, and deletes the service registry key.
- **Shared USN/MFT filter** - `usnshield.sys` also carries the in-place USN journal and MFT record
  filter described in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).
- **Analysis** - [bam_analysis/BAM_PARSER_RE.md](bam_analysis/BAM_PARSER_RE.md) maps the scanner's
  data sources, cleaning check, Deleted Keys recovery, and YARA path, and documents how the guard
  answers each one.

## At a glance

| Item | Value |
|---|---|
| Target | Windows 10/11 x64, NTFS volumes |
| Driver | `usnshield.sys` - registry callback at altitude `385100` + legacy volume/disk filter |
| Tools | `usnshield_ctl.exe`, `usnshield_probe.exe`, `usn_cycle.exe`, `test_core.exe` |
| Build | `build.ps1`, zig 0.17.1, WDK 10.0.26100 headers/libs, Python 3 + `pefile` |
| Host tests | 192 checks, 0 failures |
| License | [MIT](LICENSE) |

## Repository layout

```
build.ps1                     Build, post-link PE edits, optional signing, host tests
src/
  config.h                    Compile-time switches and defaults
  usnshield.c                 Kernel driver: BAM guard, lineage, USN/MFT filter, concealment
  usnshield_ctl.c             Controller CLI, artifact cleaner, offline hive tools
  usnshield_probe.c           Elevated live self-test probe
  usn_cycle.c                 Journal-wrap utility
  usn_filter_core.h           V2/V3 parser, cover scrubber, MFT scanner, hashing helpers
  usn_hive_scrub.h            Offline regf parser/scrubber (BAM, Amcache)
  usn_artifact_clean.h        Host-side artifact discovery and cleanup helpers
  usn_client.h                User-mode NtOpenFile / NtDeviceIoControlFile helpers
  usn_ioctl.h                 IOCTL ABI, usn_stats, usn_residue_report
  usn_types.h                 Fixed-width types
  test_core.c                 Host unit tests
tools/
  gen_bam_hive.py             Synthetic BAM hive generator for tests
  fix_dllchars.py             Post-link PE characteristics/security-directory edits
  strip_debug.py              Post-link debug directory stripping
docs/
  ARCHITECTURE.md             Driver internals and data flow
  USAGE.md                    Build, install, controller reference, maintenance tools
  LIMITATIONS.md              Scope boundaries, residual footprint, validation status
bam_analysis/
  BAM_PARSER_RE.md            BamParser++.exe reverse-engineering report and guard design
  bam_hive_scrub.py           Standalone Python BAM hive scrubber
  embedded_rules.yar          YARA ruleset extracted from BamParser++.exe
  yara_scan.py                libyara scanner matching BamParser++'s YARA pass
  agent.js                    Frida runtime-tracing agent from the analysis
  README.md                   Analysis directory notes
```

## Build

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\build.ps1
```

`build.ps1` resolves the standard Windows Kits installation first. Override any toolchain path
with `-Zig`, `-WdkInclude`, `-SdkInclude`, `-WdkLib`, `-Python`, or the matching environment
variables `USN_ZIG`, `USN_WDK_INCLUDE`, `USN_SDK_INCLUDE`, `USN_WDK_LIB`. Every build generates a
random control-device token and pool tag unless `-DeviceToken` / `-PoolTag` are passed; the driver
and tools from different builds do not interoperate.

## Quick start

All driver commands require an elevated prompt. See [docs/USAGE.md](docs/USAGE.md) for the full
controller reference.

```powershell
# One-shot: install, register dirs + names + preset, scan live BAM residue, finalize, run target
.\build\usnshield_ctl.exe deploy --temp -- "C:\path\to\target.exe"

# Or drive it manually:
.\build\usnshield_ctl.exe install
.\build\usnshield_ctl.exe add-dir "C:\path\to\targetdir"
.\build\usnshield_ctl.exe add-name target.exe
.\build\usnshield_ctl.exe scan-bam
.\build\usnshield_ctl.exe status
.\build\usnshield_ctl.exe monitor 2000      # keep open before finalize to read post-finalize counters
.\build\usnshield_ctl.exe finalize

# Offline SYSTEM-hive tools (no driver required):
.\build\usnshield_ctl.exe inspect-hive --hive SYSTEM.copy
.\build\usnshield_ctl.exe scrub-hive --hive SYSTEM.copy --out SYSTEM.clean --dry-run
python bam_analysis\bam_hive_scrub.py scrub --hive SYSTEM.copy --out SYSTEM.clean --backup

# Non-BAM artifact sweep (dry-run unless --apply):
.\build\usnshield_ctl.exe clean-artifacts

# Live self-test (elevated) and host tests:
.\build\usnshield_probe.exe C
.\build\test_core.exe
```

To scan files with the extracted `BamParser++` rule set (requires `yara-python`):

```powershell
python bam_analysis\yara_scan.py bam_analysis\embedded_rules.yar C:\path\to\samples
```

## How the BAM guard works

1. `DriverEntry` registers `CmRegisterCallbackEx(usn_registry_callback, L"385100", ...)` and
   `PsSetLoadImageNotifyRoutine(UsnLoadImageNotify)`.
2. On `RegNtPreSetValueKey` under `\SERVICES\BAM\STATE\USERSETTINGS\`, the callback checks, in
   order: up to 16 registered device-path prefixes, the 128-slot lineage auto-path table, the
   folded basename hash table (16,384 slots), and up to 32 substring rules. A hit returns
   `STATUS_ACCESS_DENIED` and increments `bam_writes_blocked`.
3. The lineage guard taints a process when its image path or basename matches, when it runs from
   a registered directory, or when its parent is tainted, then records the exact folded image path
   and PID. Because BAM writes `UserSettings` at process exit, renamed copies and child processes
   are vetoed without extra rules.
4. Values already present before the guard loaded are never deleted live (deleting them would
   leave recoverable cells and could empty the cleaning-check baseline). Use `scan-bam` to find
   them, then `scrub-hive` / `bam_hive_scrub.py` on an offline SYSTEM hive, dropping `LOG1`/`LOG2`
   so pending logs cannot replay the old values.
5. `baseline-bam` diagnoses whether the live user key has an entry older than the last logon and,
   with `--apply`, can seed one benign old `REG_BINARY` FILETIME. It never deletes BAM values.

Full details, including the registry callback ordering and capacity limits, are in
[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md#bam-registry-guard) and
[bam_analysis/BAM_PARSER_RE.md](bam_analysis/BAM_PARSER_RE.md#9-bypass-design--bam-guard-in-usnshieldsys).

## Verification

- Host tests: `test_core.exe` passes 192 checks across parser, cover substitution, MFT scanning,
  hashes, path-prefix rules, hive scrubbers, and artifact cleaners.
- Synthetic BAM hive: the C and Python scrubbers produce byte-identical output on the generated
  hive (removals, zeroed free cells, clean re-parse, no raw basename hits).
- YARA: `embedded_rules.yar` returns no matches for the built driver and tools.

Live elevated validation on a Windows test machine is the remaining gate; the current status and
known boundaries are recorded in [docs/LIMITATIONS.md](docs/LIMITATIONS.md).

## License

MIT - see [LICENSE](LICENSE).
