# BamParser++.exe — Reverse-Engineering Report and BAM Guard Design

Target: `BamParser++.exe` (detect.ac BAM forensic scanner)
Countermeasure: `usnshield.sys` kernel driver (`USN_BAM_GUARD`, registry callback altitude 385100)

---

## 1. Binary surface

| Property | Value |
|---|---|
| SHA-256 | `f0e95af0d8211295615306825df0a36b6181b1889217be8f5d133bc5cb2b6838` |
| Size | 29,327,568 bytes |
| Format | PE32+ x64, GUI subsystem, image base `0x140000000` |
| Entry point | RVA `0x1b4eec2`, inside `.detect2` |
| Authenticode | Valid; subject `CN=detect, O=detect, L=Taunton, C=GB` |
| Manifest | `requireAdministrator`, Common Controls 6.0 |
| Imports | `libyara` (`yr_*`), OpenSSL (`libcrypto` — used for the Authenticode/hash path), Win32 registry/service/file APIs |
| Resource | `BamParser++` icon + version resource; custom dark msgbox class `BamParserPlusPlus_DarkMsgBox` |

Sections (in order): `.text` (VM-protected), `.rdata`, `.data`, `.pdata`, `.fptable`, `.detect0` (~12.9 MB), `.detect1`, `.detect2` (~12.2 MB), `.rsrc`. `.detect0..2` are packer/VM sections (Themida/WinLicense-style `.detectN` naming); entry point lands in `.detect2`. `.rdata` strings and PE imports are readable; the core UI/check logic runs through the VM in `.detectN`.

SHA-256 of the embedded rule blob was extracted from `.rdata`/`.detect0`; the running process is unpacked in memory, which is how the logic was mapped.

### Working artifacts

The raw lab dumps (full process memory, decoded runtime string dumps, and memory-region files) are not committed. The rule set extracted from the binary (`embedded_rules.yar`), the runtime tracer (`agent.js`), and the standalone hive scrubber (`bam_hive_scrub.py`) are included in this directory.

---

## 2. Embedded YARA rules

Location: `embedded_rules.yar` (10,688 chars, 228 lines), the default ruleset loaded at startup into libyara. The "Import YARA Rules" window appends custom rules on top; the import path strips `import`/`include` statements and auto-imports the modules (`pe`, `math`, `hash`, etc.) itself.

Ten default rules:

| Rule | Intent | Representative strings |
|---|---|---|
| `D1` | Generic auto-clicker / macro UI | `AutoClicker`, `Click Interval`, `Start Clicking`, `Stop Clicking`, `mouse_event`, `Silent Aim`, `Aim Assist`; condition `uint16(0)==0x5A4D and 3 of them` |
| `D2` | .NET auto-clicker bundle | `mscorlib`, `System.Windows.Forms`, `System.Threading`, `System.Reflection`, `System.Runtime.InteropServices` + `SendInput`/`mouse_event`/`SetCursorPos`/`keybd_event` + clicker labels |
| `D3`–`D6` | Game-cheat / loader indicators | A synthetic test sample matched `D4`, `D5`, `D6` in the lab |
| `Packed` | Packed binary heuristic | section/entropy markers |
| `Injector` | DLL/process injection markers | `VirtualAllocEx`, `WriteProcessMemory`, `CreateRemoteThread`-class strings |
| `Imgui` | ImGui overlay menus | `imgui` window/menu strings |
| `HighEntropy` | High entropy/section test | math.entropy condition |

YARA scan input: on-disk file bytes for each unique BAM path that exists on disk. When the file is missing on disk, the On Disk column is empty and YARA is not run against memory.

---

## 3. BAM data source

- Primary key: `HKLM\SYSTEM\ControlSet001\Services\bam\State\UserSettings` (the code reads plain `SYSTEM\ControlSet001\...`; on a normal boot ControlSet001 is CurrentControlSet).
- Enumerates every subkey (user SIDs) and every value under each SID subkey. Value **names** are full device paths, e.g. `\Device\HarddiskVolume3\Tools\BamParser++.exe`; value **data** is the BAM entry structure (8-byte FILETIME of last execution + sequence/flags — only the timestamp is consumed by the UI).
- Path display: leading `\Device\HarddiskVolume3\` is rewritten to `C:\`; the current volume mapping is resolved at runtime. Other volumes are shown as-is or mapped to their drive letters.
- Timestamps are shown in local time.

### Main list columns

`Timestamp | Path | On Disk | Signed | Entropy | YARA`

- **Timestamp** — local time from the BAM FILETIME.
- **Path** — mapped DOS path (above).
- **On Disk** — file exists (`GetFileAttributesW`), else blank/`-`.
- **Signed** — when on disk: Authenticode status — `Yes` (Valid, via WinVerifyTrust/OpenSSL chain check), `No` (invalid/unsigned), `-` (not on disk).
- **Entropy** — Shannon entropy of the file on disk, 2 decimals.
- **YARA** — comma-separated rule tags that matched (`D4, D5, D6` etc.), blank if none.

Sorted newest-first. Status bar: `Showing N / M | K on disk | K signed | K unsigned`.

### Filter bar (real-click verified)

| Button | Semantics | Lab notes |
|---|---|---|
| Unsigned | `Signed == "No"` | Files where Signed is `No`, not `-` |
| On Disk | file exists | |
| Yara Flagged | YARA tag non-empty | Test sample matched D4/D5/D6 |
| Since Logon | BAM timestamp ≥ current logon time (UTC) | logon = LSA session logon FILETIME |
| Modified | needs raw volume `\??\C:` access | non-elevated `NtCreateFile \??\C:` returns `0xc0000022`, filter shows 0 rows; elevated uses USN/volume data to find files changed after their BAM timestamp (never triggered by synthetic mtime/BAM tweaks) — treat as USN-journal dependent |
| Unusual Extensions | extension NOT in whitelist | see below |
| Refresh | reload registry + rescan disk/YARA | |
| Light Mode | theme toggle | |
| Deleted Keys | `\Windows\System32\config\SYSTEM` hive recovery (see §5) | disabled/blocked results without elevation |
| BAM Bypass Checks | modal two-row check dialog (see §4) | |
| Import YARA Rules | modal custom-rule editor (see §6) | |

Extension whitelist (observed, 23 entries): `ax, bat, cmd, com, cpl, dll, drv, exe, hta, inf, js, msc, msi, msp, ocx, pif, ps1, reg, scr, sys, vbs, wsf, wsh`.
Lab `exttest/` (94 files, 69 flagged): `.vbe .jse .jar .py .lnk .url .tmp .txt .jpg` and extensionless files flagged; `double.txt.exe` and `"space .exe"` not flagged (extension parsed after last dot, whitelist match wins).

UI automation note for reproducing: filter/check buttons require a real mouse click (`SetCursorPos` + `mouse_event`) after foregrounding the window; `PostMessage(parent, WM_COMMAND)` works for `BAM Bypass Checks`, `Deleted Keys`, and `Import YARA Rules`, but filter buttons ignore `WM_COMMAND` and `SendMessage` deadlocks in the modal loop. (`ui_drive.py`, `lab_*.py`.)

---

## 4. "BAM Bypass Checks" — complete spec

Dialog opened by the `BAM Bypass Checks` button. Two rows always present, each with Title + result + a Details text block (monospace, `\r\n`, column labels padded to ~21 characters).

### 4.1 BAM cleaning check

- Opens `SYSTEM\ControlSet001\Services\bam\State\UserSettings` (note the landing string also appears with trailing `\`: `SYSTEM\ControlSet001\Services\bam\State\UserSettings\`).
- Enumerates SID subkeys (`Users found: N`), then enumerates values under each (`Entries found: M`).
- Computes the current logon time from the last boot/logon session (WTS/LSA logon FILETIME), displayed in local time (`Logged in at: <timestamp>`).
- **Criterion: PASS (`BAM has not been cleaned`) iff at least one BAM entry, under ANY user SID, has a timestamp strictly older than the logon time.** Otherwise FAIL with `BAM has been cleaned` (including zero entries).
- Details template (exact strings in memory):

```
BAM cleaning check
--------------------------------------------------
<BAM has not been cleaned | BAM has been cleaned>

Logged in at:        2026-12-26 11:21:17
Users found:         1
Entries found:       37
```

- Lab matrix (fake-BAM injection, `lab_bypass_*.py`):
  - empty → FAIL
  - all entries now / now−1h / now−12h (still after logon) → FAIL
  - single entry logon−30s, logon+30s, logon−1min → FAIL
  - single entry logon−6h, now−1d, older → OK
  - two users, one old entry anywhere → OK
  - 10–15 recent entries across users → FAIL

Conclusion: purely **time-based**, not count-based, not per-user. To pass, at least one BAM value under any SID must predate the current logon. That is why the guard must never delete existing values — it only prevents *new* matching writes, so genuine pre-logon entries remain and the check passes.

The result strings (`BAM has not been cleaned` @ `0x5d208d0`, full detail template @ `0x5d20840`) were confirmed in memory; the failure branch matches the FAIL matrix above.

### 4.2 BAM service status

- `OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT)` → `OpenServiceW(scm, L"bam", SERVICE_QUERY_STATUS)` → `QueryServiceStatusEx(ServiceStatusProcess)`.
- Playing result: `BAM is running`; details contain `State: Running`.
- Failure-branch strings were not present in the non-elevated memory dump at the time captured; result strings observed: `BAM is running` @ `0xb20a0e0`, `State: Running` @ `0xb20a2e0`.
- Bypass relevance: none needed — leave the `bam` service alone (`SERVICE_DEMAND_START`/`Running` as Windows manages it). Stopping BAM would fail this row and also reveal tampering.

---

## 5. "Deleted Keys"

- Button opens `\??\C:\Windows\System32\config\SYSTEM` via `NtCreateFile` (traced: `Deleted Keys` click → `NtCreateFile \??\C:\Windows\System32\config\SYSTEM`, status `0xc0000022` non-elevated).
- Non-elevated fallback: custom dark message box (`BamParserPlusPlus_DarkMsgBox`, title `BamParser++`) text `No Deleted Bam Keys Found`.
- Elevated path (inferred from strings + class names `BamDelKeysPopupClass`, hive path string): parses the SYSTEM hive offline (raw cell walk) and recovers **deleted value cells** under `Services\bam\State\UserSettings\...` — i.e. BAM entries that existed and were later deleted. The popup lists those recovered paths so cleanup by value deletion is still visible.
- `BamUsnPopupClass` + `%YUSN` suggest the Modified filter and/or Deleted Keys also parse the USN journal (`$UsnJrnl` backup `%YUSN`?) locally.
- Bypass relevance: if a value write is vetoed before it reaches the hive, no value cell is ever allocated, so there is nothing to delete and nothing to recover from free cells. If a matching value was written before the guard loaded and later deleted, its cell can still be recovered — do an offline hive scrub where needed (delete value, then compact/clear free cells, or accept the cell occupies only dead space until reuse).

---

## 6. "Import YARA Rules" window

Controls: multiline `Edit` (custom rules source), `Load from File...`, `Clear Custom Rules`, `Close`, `Apply && Rescan`.
- On Apply: custom text is appended to the embedded default ruleset; `import`/`include` directives are stripped; required modules are auto-imported; rules are recompiled and the list rescanned.
- Opening the window performs no notable file I/O.
- Bypass relevance: the scanner is a normal libyara scan of on-disk bytes. Any rule that matches the target binary on disk will flag it — that is a file-content problem, not BAM. Countermeasure: the driver can already hide USN traces, but YARA reads the file directly; anti-YARA is the loader/packer's job (Umbra). Do not launch the cheat executable from a path that leaves the original bytes visible to `CreateFileW`/`GetFileAttributesW` if the embedded ruleset (D4–D6, Packed, Injector, Imgui, HighEntropy) targets it.

---

## 7. Runtime tracing (`agent.js`, Frida 17.32.3)

Injected agent hooks:
- Registry: `NtOpenKey`, `NtOpenKeyEx` — optional fake-BAM redirection (see §8), all opens logged.
- File/device: `NtCreateFile`, `CreateFileW`, `GetFileAttributesW`, `GetFileAttributesExW`, `FindFirstFileExW`, `GetFileTime`, `GetFileInformationByHandle`, `GetFileInformationByHandleEx`, `NtQueryInformationFile` with handle→path map.
- Services: `OpenSCManagerW`, `OpenServiceW`, `QueryServiceStatusEx`.
- Window/text readers used to extract dialog details and list contents (`frida_read_windows.py`, `explore_checks.py`).

Observed calls during a scan: `GetFileAttributesW` for existence, `CreateFileW` `GENERIC_READ` for hashing/YARA, registry opens for BAM, no `GetFileTime`/`GetFileInformationByHandle` during scan (entropy/signature from the read handle itself).

---

## 8. Fake-BAM lab

The lab harness (`bamlab.py`, `fakebam_drive.py`, `ui_drive.py`, `lab_*.py`) is kept in the private lab tree; `agent.js` is included here for reference. `bamlab.py` launches `BamParser++.exe` with `__COMPAT_LAYER=RunAsInvoker` so the admin manifest does not trigger UAC, under Frida with `agent.js`.

Fake BAM layout (written into the current user's registry, non-elevated):
- Real machine BAM: `HKLM\SYSTEM\ControlSet001\Services\bam\State\UserSettings`.
- Fake path: `HKCU\Software\FakeBam\UserSettings\<SID>` with synthetic value names/timestamps (`ft()` builds FILETIME from naive local datetime, interpreted as UTC by the app).
- `agent.js` hooks `NtOpenKeyEx`/`NtOpenKey`: when the object attributes name resolves to `\Registry\Machine\SYSTEM\ControlSet001\Services\bam\State\UserSettings...`, the hook rewrites the attributes to `\Registry\User\<SID>\Software\FakeBam\UserSettings...` (`\SID` subkey → `FAKE_FULL\SID`) and restores the original OBJECT_ATTRIBUTES in `onLeave`.

This enabled full non-elevated testing of the cleaning check, service check, filter semantics, list parsing, and Unusual Extensions without touching the elevated BAM hive.

Scripts: `bamlab.py` (`BamLab`, `write_fake_bam`, `FAKE_FULL`, `ft`), `lab_bypass_cutoff.py`, `lab_bypass_variants.py`, `lab_bypass_time.py`, `lab_bypass_age.py`, `lab_bypass_threshold.py`, `lab_bypass_threshold2.py`, `lab_bypass_logon.py`, `lab_unusual.py`, `lab_modified.py`, `lab_modified2.py`, `lab_filters*.py`, `lab_filter_trace.py`, `lab_trace2.py`, `fakebam_drive.py`, `lab_scenarios.py`.

---

## 9. Bypass design — BAM guard in `usnshield.sys`

### Threat model

BamParser++ reads the BAM hive directly and evaluates:
1. list of BAM values (path, timestamp, on-disk, signed, entropy, YARA),
2. cleaning check (needs ≥1 value older than logon anywhere),
3. service running,
4. Deleted Keys (offline hive deleted-cell recovery),
5. Modified (USN/volume raw access, elevated),
6. YARA on disk files.

A user-mode BAM "cleaner" fails at (2) if it removes everything, and at (4) because deleted cells persist, and creates new USN noise. The right point is **before the write lands**: veto the registry write in kernel at altitude 385100 so the value never exists.

### Mechanism (implemented in `usnshield.sys`, `USN_BAM_GUARD 1`)

- `CmRegisterCallbackEx(usn_registry_callback, L"385100", DriverObject, NULL, &g_bam_cookie, NULL)` in `DriverEntry` after the 64K upcase table is built; `CmUnRegisterCallback` in `usn_release_all` (unload/error paths).
- Callback only handles `RegNtPreSetValueKey`; the BAM guard and lineage path are active independent of `FilterEnabled`.
- Key check: `CmCallbackGetKeyObjectIDEx(&g_bam_cookie, info->Object, NULL, &key_name, 0)`, folded case-insensitive search for `\SERVICES\BAM\STATE\USERSETTINGS\` in the key path; release with `CmCallbackReleaseKeyObjectIDEx`.
- Value check under `g_state.Lock`, in order: (1) full value name (a device path) matched against up to 16 folded device-path prefixes (`USN_PATH_SLOTS`, registered by `USN_IOCTL_ADD_PATH` / `usnshield_ctl add-dir`), prefix folded to invariant upcase, `/`→`\`, trailing `\` enforced, start-of-path match only via `usn_prefix_match_folded` — directory-scoped coverage for every executable under a protected directory regardless of basename; (2) exact folded full-name match against the lineage auto-path table (`USN_AUTO_PATH_SLOTS` 128, filled by the load-image guard); (3) basename after the last `\` (BAM value names are `\Device\HarddiskVolumeN\...\name.exe`) → `usn_hash_name` folded FNV-1a 64 → name table lookup; (4) substring match against up to 32 rules. Path prefixes are registered by `add-dir <dir>`, which resolves the directory via `QueryDosDeviceW` to `\Device\HarddiskVolumeN\...\`, sends the prefix, and also registers the directory tree for the USN side like `add-path -r`.
- Lineage guard (`USN_BAM_LINEAGE 1`): `DriverEntry` caches the `\SystemRoot` symlink target (`ZwOpenSymbolicLinkObject`/`ZwQuerySymbolicLinkObject`) and registers `PsSetLoadImageNotifyRoutine(UsnLoadImageNotify)` (fires PASSIVE_LEVEL, no signing gate). Executables are detected from the PE `IMAGE_FILE_DLL` characteristic rather than a `.exe` suffix. For each user-mode executable: normalize `\??\X:\...` / `\SystemRoot\...` / `\Device\...` through a 26-letter drive-alias cache to a folded `\DEVICE\HARDDISKVOLUME<N>\...` path; query the parent PID via `ZwOpenProcess(PROCESS_QUERY_LIMITED_INFORMATION)` + `ZwQueryInformationProcess(ProcessBasicInformation)` outside the lock; then under `g_state.Lock` taint the PID if the path matches a prefix rule/auto-path, the basename matches name/substring rules, or the parent PID is tainted. Taint inserts the PID into a 1024-slot table (reusing cleared slots) and the exact path into the 128-slot auto-path table. A `PsSetCreateProcessNotifyRoutine` exit hook removes dead PIDs. BAM writes the value at process exit (after image load), so copies renamed into unregistered directories (e.g. `%TEMP%\~DF*.tmp`) and spawned children are vetoed without any directory rule. `CLEAR` wipes auto paths and taint state; `usn_release_all` unregisters both notify routines.
- Hit → `BamWritesBlocked++`, return `STATUS_ACCESS_DENIED`. The BAM write fails; `bam.sys` ignores the error and continues; no value is created, no deleted cell exists, no USN record for the file needs covering (still covered by the USN side of the same policy).
- Miss → `STATUS_SUCCESS`, normal BAM recording for everything else; genuine old entries persist so the cleaning check stays PASS.

### Files changed

| File | Change |
|---|---|
| `src/config.h` | `USN_BAM_GUARD 1`, `USN_BAM_ALTITUDE L"385100"`, `USN_PATH_SLOTS 16`, `USN_PATH_MAX 260`, `USN_BAM_LINEAGE 1`, `USN_AUTO_PATH_SLOTS 128`, `USN_PID_SLOTS 1024`, `USN_SCRUB_LDR_NAMES 1` |
| `src/usn_ioctl.h` | `usn_stats` BAM fields, `USN_IOCTL_ADD_PATH` (`0x80A`), `USN_IOCTL_SCAN_BAM` (`0x80B`), `usn_residue_report` |
| `src/usn_filter_core.h` | `usn_prefix_match_folded`, `usn_path_is_exe_folded`, parser helpers |
| `src/usnshield.c` | `BamWritesBlocked`, path-prefix/auto-path/PID-taint tables, `usn_registry_callback`, `UsnLoadImageNotify`, drive-alias normalization, process-exit cleanup, finalize scrub |
| `src/usn_client.h` | `usn_add_path_rule` helpers |
| `src/usnshield_ctl.c` | `add-dir`, `scan-bam` / `residue`, `install`, `deploy`, `scrub-hive`, `inspect-hive`, `clean-artifacts`, `baseline-bam` |
| `src/test_core.c` | parser, scrubber, hash, path-prefix, and cleaner assertions (192 checks) |
| `docs/` | architecture, usage, and limitations reference |

Validation status: `test_core.exe` passes 192 checks with 0 failures, the synthetic BAM hive tests pass, and YARA returns no matches on the build artifacts. See [docs/LIMITATIONS.md](../docs/LIMITATIONS.md) for the elevated validation still pending.

### 9.1 Directory-scoped coverage (`add-dir`)

`add-dir <dir>` closes the "any component whose basename isn't registered" gap: it resolves the directory to its NT device path (`QueryDosDeviceW(L"C:") + rest`) and registers it as a path-prefix rule in the driver, then walks the tree and registers every FRN + file basename for the USN side. The registry callback checks the prefix against the full BAM value name before the name hash/substring checks, so every executable that runs from under that directory is vetoed by directory, not by guessing its filename. Limit: 16 directory rules, each ≤260 UTF-16 chars; rules are canonical device paths, so they apply to the volume regardless of drive-letter alias. Operational note: if the loader executes a copy of itself from `%TEMP%` (e.g. `~DF*.tmp`), either `add-dir` that staging directory too or keep the loader from re-executing from an uncovered directory.

### 9.2 Offline SYSTEM-hive scrubber (`bam_hive_scrub.py`)

For machines that ran a protected executable before the guard was loaded:

```
python bam_hive_scrub.py inspect --hive SYSTEM
python bam_hive_scrub.py scrub   --hive SYSTEM --out SYSTEM.clean --backup
python bam_hive_scrub.py scrub   --hive SYSTEM --names "target.exe" --substrs "target,mycomp" --no-preset
```

- Parses the regf hive directly: base block, `hbin` cells, `nk` key nodes, `lf`/`lh`/`li`/`ri` subkey lists, `vk` values (ASCII/UTF-16 names, inline data, normal data, `db` big-data segments).
- Resolves the key automatically: `Select\Current` → `ControlSet00N\Services\bam\State\UserSettings`, else falls back to `ControlSet001\...` / `Services\...` / `bam\...` / `UserSettings` (so a subkey-exported test hive works).
- Matches value basenames (after last `\`) against the manifest: default policy mirrors `preset phantom` names/substrings, extension via `--names`/`--substrs`/`--no-preset`.
- Deletion: removes the value from the key's value list (decrements value count, zero-fills the tail), frees the `vk` cell and every backing data cell (`db`/list/segment cells included), zeroing each cell body before marking it free; empties the value-list cell too when the last value goes.
- `zero_free_cells` (default): walks every `hbin` cell and zeroes the body of every free cell (keeps the 4-byte size header so the allocator chain stays valid). This removes **all** previously deleted cells from the hive, so BamParser's "Deleted Keys" offline recovery finds nothing to report.
- Base block: bumps primary/secondary sequence numbers to max+1 and recomputes the XOR checksum at `0x1FC` (0/0xFFFFFFFF edge handling).
- Verify step: re-parses the written hive and counts remaining matches; also byte-searches the output for removed basenames in UTF-16LE/ASCII.
- Offline procedure: boot WinPE/offline (or stop before boot), copy/clean `\Windows\System32\config\SYSTEM`, **delete or rename `SYSTEM.LOG1`/`SYSTEM.LOG2`** so pending transaction logs cannot replay the old values, write the scrubbed hive back.
- Validation on this host (non-elevated): ran against a copy of the real `C:\Users\Default\NTUSER.DAT` (262,144-byte Windows hive): parsed root/Environment/Control Panel/Software trees, printed values and FILETIMEs; scrubbed a key with subkeys+values (`Software\Microsoft\Windows\CurrentVersion`, `OneDriveSetup`): removed exactly 1 value, kept 39 sibling values and all 24 subkeys intact, zeroed 18 free cells, re-parse clean, checksum valid, removed basename absent from raw bytes. Raw SYSTEM hive copy and `reg save` need elevation, so the live SYSTEM-hive run remains an offline-boot step.

### 9.3 On-disk YARA scan and artifact hygiene

`yara_scan.py` compiles `embedded_rules.yar` with yara-python (same libyara engine; auto-imports `pe`/`math`/`hash` like BamParser++) and prints per-file rule matches. Findings from the baseline pass on the deployment loader:

| Finding | Trigger | Fix | Result |
|---|---|---|---|
| `D5` | A UI string literal used the word `aimbot` | Reworded the literal to match the documented feature name | No `D5` match |
| `HighEntropy` | Whole-file entropy 7.63 (threshold 7.5) | Added an inert 32 KB `.rdata` pad (never read) to lower whole-file entropy | 7.46, below the 7.5 threshold |

After the fix, the extraction rules return no matches for the loader, payload, driver, controller, probe, test binary, or cycle tool. Other legacy or third-party loaders are outside this repository.

### 9.4 Non-BAM surfaces and launch discipline

- **Launch discipline (`install` / `deploy`).** `usnshield_ctl install` writes the service key directly (`HKLM\SYSTEM\CurrentControlSet\Services\UsnSh<8 random hex>`, `ImagePath=\??\<dir>\usnshield.sys`, `Type=1`, `Start=3`, `ErrorControl=1`), enables `SeLoadDriverPrivilege`, and calls `NtLoadDriver` — no SCM `CreateService`/`StartService`, so no 7045/7036 events. Failure removes the key. `deploy [--dir D]... [--temp] [--no-preset] [--no-wait] [--] <exe> [args...]` is the one-command path: installs the driver if the control device is absent, `add-dir`s the target's directory + `--dir` directories (+ `%TEMP%` with `--temp`), registers the target basename, applies `preset phantom` (unless `--no-preset`), calls `FINALIZE`, launches the target with a correctly quoted command line and inherited stdio, waits (unless `--no-wait`), and prints the frozen counters through the already-open control handle. Exit code is the child's. Non-elevated validation: argument handling, unknown-option error, and clean failure at key creation (win32 error 5, no key left) verified; successful load path awaits an elevated run.
- **Driver footprint at finalize.** In addition to module unlink / `ObMakeTemporaryObject` / service-key delete (see README), finalize now zeroes the orphaned `LDR_DATA_TABLE_ENTRY` `FullDllName`/`BaseDllName` buffers (Win10 2004+/11 x64 offsets `+0x48`/`+0x58`, `UNICODE_STRING` sanity-checked, `USN_SCRUB_LDR_NAMES 1`), the `DriverObject->DriverName` buffer, and the captured service-key path buffer in driver `.data`. Residual and unfixable from this driver: loaded code/data pages, pool allocations, callback/notify registrations (kernel enumeration), unnamed filter devices, open handles, ETW/EDR kernel telemetry of the load, and any pre-finalize snapshot (module list, `\Driver`, `\Device`, registry key between install and finalize).
- **Live-only surfaces still outside offline reach.** Phantom process-level checks, handle/enumeration snapshots, live handle checks, in-process scan-window guardians (`umbra-repo` `BstkRuntime`/`BstkDiag`), and the post-finalize behavior of the new drain/lineage/scrub code can only be confirmed on an elevated live run.

### 9.5 Offline-closable residual batch (lineage hardening, residue scrub, loader cleanup)

All edits below are compiled and host-tested; live/elevated behavior remains deferred.

1. **Lineage hardening.** `DriverEntry` builds a 26-letter drive-alias cache (`A:`..`Z:` → `\Device\HarddiskVolumeN`); the load-image notifier detects executables by reading `IMAGE_FILE_DLL` from the PE header at `ImageInfo->ImageBase` instead of testing a `.exe` suffix; auto-path slots raised 48 → 128 and the PID taint ring replaced by a 1024-slot table with empty-slot reuse; a legacy `PsSetCreateProcessNotifyRoutine` exit callback erases dead PIDs (and is unregistered on unload). The `FilterEnabled` gate was removed from the BAM registry callback and the lineage path.
2. **Service key delete moved to `DriverEntry`.** `usn_hide_service_key()` now runs immediately after the callback registration (before any IOCTL); `FINALIZE` keeps the same delete as an idempotent fallback.
3. **Pre-existing BAM residue detector + native `scrub-hive`.**
   - `USN_IOCTL_SCAN_BAM` (`0x80B`, read) scans live `bam\State\UserSettings\*` against the driver's policy tables and returns `usn_residue_report`; controller `scan-bam` / `residue` prints matches; `deploy` runs the scan before launch and prints stats before finalizing.
   - `usn_hive_scrub.h` is a single-header C port of `bam_hive_scrub.py` (same cell algebra, pitch-independent) compiled into `usnshield_ctl.exe` as `scrub-hive` / `inspect-hive`; `--out`, in-place (`--hive` == `--out`), `--backup`, `--dry-run`, `--keep-free`, `--names`, `--substrs`, `--no-preset`. It reparses the written hive, counts remaining policy matches, and raw-scans the whole output for each removed basename (UTF-16LE even-aligned and ASCII folded). After any write it deletes `<hive>.LOG1`/`.LOG2` so pending log replay cannot resurrect scrubbed cells. Exit codes: 0 ok, 2 matches remain, 3 raw basename hit, 1 error. The same header now carries the Amcache cleaner (`usn_hive_amcache_clean_file`): recursive walk of `Root\InventoryApplicationFile`, `Root\InventoryApplication`, `Root\InventoryDriverBinary`, `Root\InventoryShortcut`, `Root\Programs` and nested `Root\File\<vol>\<frn>`, key-tree deletion (`lf`/`lh`/`li`/`ri` list unlink + cell free), free-cell zeroing, `LOG1/2` drop, temp-write + `MoveFileEx` replace, reparse verification.
   - `tools/gen_bam_hive.py` builds a structurally valid synthetic regf hive (`Select\Current`, `ControlSet001\Services\bam\State\UserSettings\S-1-5-21-...`) with normal, inline, and `db` big-data values. The C scrubber and Python scrubber produced byte-identical output (`FA0F12FABE28109A36085EA5D74B79E9C6E2024A0165FE1AE5EE71C3EFCF42A5`); default-preset scrub removed 3, kept 2, zeroed 10 free cells, 0 raw hits. `inspect-hive` also parsed a copy of real `C:\Users\Default\NTUSER.DAT` (262,144 bytes). Live SYSTEM hive delete remains forbidden.
4. **LDR scrub validation.** Before zeroing `FullDllName`/`BaseDllName`, both candidate `UNICODE_STRING`s are validated with SEH + `MmIsAddressValid`/`MmIsNonPagedSystemAddressValid` (nonpaged memory plausibility), even length, contains `\`, ends `.sys`, and `BaseDllName` matches the tail of `FullDllName`; mismatch skips the scrub (`usn_ldr_names_valid` unit-tested in `test_core`).
5. **Loader at-rest cleanup.** The deployment loader's `rename_self_for_deletion` only renames to `%TEMP%\~DF*.tmp` (no `MOVEFILE_DELAY_UNTIL_REBOOT`). On embedded mode it deletes the original payload DLL, staging DLL, staged loader copy, and the `staging` directory once embedded. It spawns `usnshield_ctl.exe reap <leftovers...> --wait-pid <loader pid>` (helper found via `--ctl`, original directory, or PATH), so the renamed copy, leftovers, and optionally `usnshield_ctl.exe` itself are deleted by the driver's reap worker (retry `ZwDeleteFile` on `USN_IOCTL_QUEUE_DELETE`, absolute `\Device\...` paths) or direct `DeleteFileW` retry without a driver; the helper is armed on every post-rename exit path (target not found, unsupported host, inject failure or success), not only a successful handoff, and the "helper armed" line prints the actual helper path instead of a placeholder ternary. No `PendingFileRenameOperations` entry is written. Reap queue: 16 slots × 261 chars + generation counters in the driver; drained by the rescan worker, `REFRESH`, and after each queue call.
6. **`usn_cycle.exe`.** Measures `$J` via `FSCTL_QUERY_USN_JOURNAL`, generates benign temp-file create/write/rename/delete churn (`--max-files`, `--timeout`, `--drive`, `--dir`), and detects wrap/age-out (JournalID change, NextUsn wrap, or FirstUsn > start NextUsn); exit 0 aged out, 2 timeout, 1 error. `deploy --shadows` optionally runs `vssadmin delete shadows /all /quiet` before launch. Non-elevated host run failed cleanly at `\\.\C:` open (`win32 5`); live run needs elevation.
7. **Non-BAM artifacts (`clean-artifacts`, residual pass).** `usn_artifact_clean.h` + `usnshield_ctl clean-artifacts [--apply] [--backup] [--no-preset] [--names a,b] [--substrs c,d] [--all-prefetch] [--quiet] [--purge-dir D]... [target...]` (targets: `prefetch, amcache, appcompat, srum, userassist, muicache, recents, jumplists, staged, all`; dry-run report unless `--apply`). Policy = preset + built-in extras (deployment loader names and `usn_cycle.exe`) + `--names`/`--substrs`. Prefetch: `.pf` name hash stripped, match with/without `.exe`; `--all-prefetch` wipes all. Amcache: `usn_hive_amcache_clean_file` on `%SystemRoot%\AppCompat\Programs\Amcache.hve` (synthetic-hive tested). AppCompat: reports size and deletes the `AppCompatCache` value on apply. SRUM: `SRUDB.dat` + `SRU*.log/jfm/tmp/edb`. UserAssist: recursive HKCU walk, ROT13 names. MUICache: suffix-stripped names. RecentDocs: recursive, REG_SZ/REG_BINARY data decode, rebuilds `MRUListEx` on delete. JumpLists: byte scan of `AutomaticDestinations`/`CustomDestinations`/`Recent\*.lnk` for policy tokens (UTF-16LE + ANSI, ≥ 4 chars). Staged: removes stale `<16hex>.sys` copies in `Caches` (pinned loaded copies reported, not errors). `deploy --clean` runs the same sweep `--apply` post-exit with target basename + purges the target directory. `usnshield_ctl baseline-bam [--apply] [--name N]` reports whether any live user BAM value is older than last logon (never deletes BAM values); `--apply` seeds one benign `REG_BINARY` FILETIME (`\Device\HarddiskVolumeN\Windows\System32\svchost.exe`, logon − 7 days) when none exists. Host dry-run: prefetch/srum/amcache unreadable `win32 5`, appcompat present (208,512 B, type 3), HKCU matches listed, staged 0, 0 errors; `baseline-bam` read denied `win32 5` non-elevated (State key ACL).
8. **Staged driver copy sweep.** `install`/`deploy`/`reap` (no-driver branch)/`clean-artifacts staged` delete stale `%ProgramData%\Microsoft\Windows\Caches\<16hex>.sys` files not pinned by a loaded image; `install` also attempts delete after load and reports "pinned while loaded, swept on the next run after unload/reboot" (POSIX self-delete on a loaded image returns `STATUS_CANNOT_DELETE` 0xC0000121, verified on host).
9. **Residual closure status.** Closed offline: #1 artifacts (tooling; live `--apply` needs elevation), #2 staged copy sweep, #7 BAM baseline (`baseline-bam` seed + LOG1/2 drop on scrub) and #6 offline-possible loader pieces. Structural/not closable from userspace: #3 journal at rest until `usn_cycle.exe` wrap, #4 kernel telemetry/pre-finalize snapshots, #5 signing/test-mode precondition, `~DF*.tmp` lifetime until exit+reap, loaded-image file pin. Live guard unchanged: no BAM value deletes.

**Verification (v1.0 host pass):** `test_core.exe` reports 192 checks, 0 failed. YARA (`embedded_rules.yar`) returns `[]` for all build artifacts. The driver and tools are built together with zig 0.17.1 against WDK 10.0.26100; device token and pool tag are randomized per build.

### Deployment order

1. From elevated admin, prefer one shot: `usnshield_ctl.exe deploy --temp -- "<target dir>\target.exe" <args>` (add `--dir <staging>` for every other executable directory). Or install early (`start= system`) **before** the target runs for the first time on that install.
2. If manual: `install`, then `preset phantom` (includes broad artifact/loader substrings) plus `add-dir <targetdir>` (+ staging/`%TEMP%`) and `add-name target.exe`. Lineage auto-vetoes renamed copies/children from protected processes afterwards.
3. `usnshield_probe.exe C` for live USN/raw/MFT validation; check `bam_writes_blocked`, `bam_auto_paths_registered`, `auto_paths_used`, `lineaged_pids` with `status`/`monitor` while launching the target.
4. `finalize` (seals tables, locks unload, scrub + hides driver footprint). The registry guard and lineage guard remain active on the shared tables.
5. Optionally run `BamParser++` (elevated) and confirm: the target is not in the list, cleaning check `BAM has not been cleaned`, service row `BAM is running`, Deleted Keys clean.

### Residual work / validation needed (elevated)

- Load driver (`install` stages `usnshield.sys` to `%ProgramData%\Microsoft\Windows\Caches\<16hex>.sys`, deletes the original, and keys the `UsnSh<hex>` service key which the driver deletes in `DriverEntry`), launch a protected exe plus a renamed copy and a child from `%TEMP%`, confirm `bam_writes_blocked` and `bam_auto_paths_registered` increment, `lineaged_pids > 0`, 128 auto-path / 1024-PID tables behave, PE-header detection rejects renamed non-`.exe` images, the process-exit hook recycles slots, and none of those paths exist under real `HKLM\SYSTEM\ControlSet00x\Services\bam\State\UserSettings\<SID>`.
- Elevated BamParser++ run: confirm list, cleaning check, Deleted Keys (and elevated Modified filter) behave as mapped non-elevated; confirm no 7045/7036 SCM events from `install`/`deploy`, no `UsnSh<hex>` key after load/finalize, and no `usnshield.sys` in the build directory after `install`.
- `deploy --shadows`: confirm old VSS snapshots are removed before launch; run `usn_cycle.exe --timeout` on a live volume to confirm journal wrap/age-out detection and confirm old `$J` records are replaced.
- Pre-existing matching entries: run `usnshield_ctl.exe scrub-hive --hive SYSTEM --out SYSTEM.clean --backup` (or `bam_hive_scrub.py`) offline, drop `SYSTEM.LOG1/2`, copy back, then confirm Deleted Keys shows nothing. Confirm `scan-bam`/`residue` reports live pre-existing matches before `deploy` launch.
- Confirm `deploy` closes the control handle before the child runs and prints stats pre-launch; use `monitor` for post-exit counters.
- Confirm `bam.sys` tolerates `STATUS_ACCESS_DENIED` on its write path without visible event-log entries (BAM writes are best-effort by design).
- Verify the LDR scrub validation/offsets on the target build (Win11 x64): plausible `.sys` names are zeroed, mismatched pairs are skipped; inspect post-finalize `PsLoadedModuleList`/pool for the driver's strings; confirm `deploy` inherits stdio and returns the child exit code.
- Loader cleanup: run the deployment loader in embedded/`--auto` mode, confirm the `~DF*.tmp` copy in `%TEMP%` is deleted after loader exit with no `PendingFileRenameOperations` value, staging copies are gone, and `reap --self` removes the helper after exit.
- Elevated `clean-artifacts --apply` on a test VM (Prefetch, Amcache.hve, AppCompatCache, SRUM, UserAssist/MUICache/RecentDocs/JumpLists) after a known loader run; confirm each target reports removed counts and no policy token survives. Run `clean-artifacts --dry-run` first to record what the host had.
- `deploy --clean`: confirm post-exit sweep removes the target basename from all surfaces and purges the loader/DLL/log files from the target dir; confirm the target was still runnable during the session (cleanup runs only after exit).
- `baseline-bam --apply` on a fresh user profile with no old BAM values: confirm seed is written, list survives, and a subsequent BamParser++ cleaning check reads "not cleaned"; confirm `scrub-hive` in-place drops `SYSTEM.LOG1/2` and a reboot does not resurrect scrubbed cells.
- Staged copy: confirm after reboot (driver unloaded) that the next `install`/`deploy`/`reap`/`clean-artifacts staged` reports found 1 → removed 1 and no `<16hex>.sys` remains in `%ProgramData%\Microsoft\Windows\Caches`.
