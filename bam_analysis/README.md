# bam_analysis

Analysis material and tooling for `BamParser++.exe` (detect.ac), the BAM forensic scanner
targeted by the registry guard in `usnshield.sys`.

| File | Purpose |
|---|---|
| `BAM_PARSER_RE.md` | Reverse-engineering report: binary surface, BAM data source, bypass checks, Deleted Keys, embedded YARA rules, runtime tracing, fake-BAM lab, and the guard design. |
| `bam_hive_scrub.py` | Standalone Python scrubber for `Services\bam\State\UserSettings` inside a `SYSTEM` regf hive. Deletes matching values, zeroes freed and deleted cells, drops `LOG1`/`LOG2`, re-parses and raw-scans the output. |
| `embedded_rules.yar` | The 10-rule default YARA set extracted from `BamParser++.exe`. |
| `yara_scan.py` | libyara scanner using the same engine and auto-imports as BamParser++'s YARA column. Requires `yara-python`. |
| `agent.js` | Frida runtime-tracing agent used for registry redirection, window reads, and UI command tracing during the lab analysis. |

## Quick use

```powershell
# Scan a file or directory with BamParser++'s embedded rules
python yara_scan.py embedded_rules.yar C:\path\to\samples

# Inspect a SYSTEM hive copy, then scrub matching BAM values into a new hive
python bam_hive_scrub.py inspect --hive SYSTEM.copy
python bam_hive_scrub.py scrub --hive SYSTEM.copy --out SYSTEM.clean --backup
```

The offline procedure (copy the hive while offline or in WinPE, remove `SYSTEM.LOG1`/`LOG2`,
write the cleaned hive back) is described in [BAM_PARSER_RE.md](BAM_PARSER_RE.md) section 9.2.
The C equivalent is built into the controller: `usnshield_ctl.exe scrub-hive --hive ...`.
