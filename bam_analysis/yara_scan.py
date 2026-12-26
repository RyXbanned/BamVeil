# language: Python 3.12, file: yara_scan.py
# Usage: python yara_scan.py <rule_file.yar> <file-or-dir> [more...]
# Compiles the ruleset with yara-python (same libyara engine BamParser++ embeds) and prints
# per-file rule matches plus the matching strings, identical to the scanner's YARA column pass.
import sys, os, io
import yara

def iter_files(path):
    if os.path.isfile(path):
        yield path
        return
    for root, dirs, files in os.walk(path):
        dirs[:] = [d for d in dirs if d not in ("node_modules", ".git")]
        for name in files:
            yield os.path.join(root, name)

def main():
    if len(sys.argv) < 3:
        print(__doc__ or "usage: yara_scan.py <rules.yar> <path>...")
        return 2
    with open(sys.argv[1], "r", encoding="utf-8", errors="replace") as fh:
        src = fh.read()
    # BamParser++ auto-imports the modules the embedded/custom rules reference.
    header = ""
    for mod in ("pe", "math", "hash"):
        if f'"{mod}"' not in src:
            header += f'import "{mod}"\n'
    rules = yara.compile(source=header + src)
    for target in sys.argv[2:]:
        for path in iter_files(target):
            try:
                with open(path, "rb") as fh:
                    data = fh.read()
                if len(data) < 2 or data[:2] != b"MZ":
                    continue
                matches = rules.match(data=data)
            except Exception as exc:
                print(f"ERR  {path}: {exc}")
                continue
            tags = ", ".join(m.rule for m in matches)
            print(f"{os.path.getsize(path):>10}  {path}  ->  [{tags}]")
            for m in matches:
                for s in m.strings:
                    hits = s.instances[:1] if s.instances else []
                    for inst in hits:
                        data = inst.matched_data if isinstance(inst.matched_data, (bytes, bytearray)) else bytes(inst.matched_data)
                        print(f"      {m.rule}:{s.identifier} @0x{inst.offset:x} {bytes(data)[:48]!r}")
    return 0

if __name__ == "__main__":
    sys.exit(main())
