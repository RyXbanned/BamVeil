# language: Python 3.12, file: bam_hive_scrub.py
# Offline scrubber for BAM values inside a SYSTEM registry hive (regf). Removes matching values
# under Services\bam\State\UserSettings\<SID>, zeroes the freed value/data cells, optionally zeroes
# every free cell in the hive (kills Deleted Keys recovery of any earlier deleted BAM values), and
# recomputes the base-block checksum. Run against a copy or offline hive; delete SYSTEM.LOG1/LOG2
# before boot if the hive is edited offline (pending logs would otherwise replay).
#
# Usage:
#   python bam_hive_scrub.py inspect --hive SYSTEM [--key auto] [--show-free]
#   python bam_hive_scrub.py scrub   --hive SYSTEM [--out FILE] [--key auto]
#                                    [--names a,b] [--substrs c,d] [--preset phantom]
#                                    [--no-preset] [--keep-free] [--dry-run] [--backup]
import argparse
import os
import struct
import sys
from datetime import datetime, timezone, timedelta

HBIN_BASE = 0x1000
NIL = 0xFFFFFFFF

PRESET_NAMES = [
    "ReShade", "ReShade64.dll", "ReShade32.dll", "ReShade.ini", "ReShadePreset.ini",
    "updater.node", "scope_v3.json",
    "JournalTrace.exe", "JournalTrace++.exe", "JournalTrace.exe.config",
    "usnshield.sys", "usnshield_ctl.exe", "usnshield_probe.exe", "usn-shield",
    "KellerSS.exe", "KellerSS.dll", "Phantom.exe", "Phantom.dll",
    "Keller.xml", "sysmon_raw_dump.xml", "Sysmon.exe", "Sysmon64.exe", "SysmonDrv.sys",
    "JNativeHook.dll", "JNativeHook.jar",
]
PRESET_SUBSTRS = [
    "reshade", "updater.node", "scope_v3", ".dmp", "crash", "journaltrace",
    "usnshield", "usn-shield", ".evtx", ".pf",
    ".sys", "drivers", "tasks", "prefetch", "jnativehook", "keller",
    "phantom", "sysmon", "umbra", "hook", "inject", "cheat", "loader",
]


def up(s: str) -> str:
    return s.upper()


class HiveError(Exception):
    pass


class Hive:
    def __init__(self, data: bytearray):
        self.d = data
        if len(data) < 0x1000 or data[0:4] != b"regf":
            raise HiveError("not a regf hive")
        self.bins_size = struct.unpack_from("<I", data, 0x28)[0]
        self.root_off = struct.unpack_from("<I", data, 0x24)[0]

    # ---- primitive cell helpers ----
    # A cell offset (relative to the first hbin) addresses the 4-byte size header; the body
    # (nk/vk/...) starts 4 bytes later.
    def hdr(self, off: int) -> int:
        return HBIN_BASE + off

    def pos(self, off: int) -> int:
        return HBIN_BASE + off + 4

    def cell_size(self, off: int) -> int:
        if off == NIL or off >= self.bins_size:
            raise HiveError(f"bad cell offset 0x{off:x}")
        p = self.hdr(off)
        raw = struct.unpack_from("<i", self.d, p)[0]
        size = abs(raw)
        if size < 4 or p + size > len(self.d):
            raise HiveError(f"corrupt cell size {raw} at 0x{off:x}")
        return size

    def cell_allocated(self, off: int) -> bool:
        return struct.unpack_from("<i", self.d, self.hdr(off))[0] < 0

    # ---- keys ----
    def nk_name(self, off: int) -> str:
        p = self.pos(off)
        if self.d[p:p + 2] != b"nk":
            raise HiveError(f"cell 0x{off:x} is not nk")
        flags = struct.unpack_from("<H", self.d, p + 2)[0]
        nlen = struct.unpack_from("<H", self.d, p + 0x48)[0]
        raw = bytes(self.d[p + 0x4C:p + 0x4C + nlen])
        return raw.decode("latin-1") if (flags & 0x20) else raw.decode("utf-16le", "replace")

    def _subkey_list(self, off: int):
        if off == NIL or off == 0:
            return []
        p = self.pos(off)
        sig = bytes(self.d[p:p + 2])
        count = struct.unpack_from("<H", self.d, p + 2)[0]
        out = []
        if sig in (b"lf", b"lh"):
            for i in range(count):
                out.append(struct.unpack_from("<I", self.d, p + 4 + i * 8)[0])
        elif sig == b"li":
            for i in range(count):
                out.append(struct.unpack_from("<I", self.d, p + 4 + i * 4)[0])
        elif sig == b"ri":
            for i in range(count):
                sub = struct.unpack_from("<I", self.d, p + 4 + i * 4)[0]
                out.extend(self._subkey_list(sub))
        else:
            raise HiveError(f"unknown subkey list sig {sig!r} at 0x{off:x}")
        return out

    def subkeys(self, nk_off: int):
        p = self.pos(nk_off)
        list_off = struct.unpack_from("<I", self.d, p + 0x1C)[0]
        return self._subkey_list(list_off)

    def find_key(self, rel_path: str):
        parts = [x for x in rel_path.replace("/", "\\").split("\\") if x]
        cur = self.root_off
        for part in parts:
            found = None
            for ch in self.subkeys(cur):
                if up(self.nk_name(ch)) == up(part):
                    found = ch
                    break
            if found is None:
                return None
            cur = found
        return cur

    # ---- values ----
    def vk_info(self, off: int):
        p = self.pos(off)
        if self.d[p:p + 2] != b"vk":
            raise HiveError(f"cell 0x{off:x} is not vk")
        nlen = struct.unpack_from("<H", self.d, p + 2)[0]
        dsize_raw = struct.unpack_from("<I", self.d, p + 4)[0]
        doff = struct.unpack_from("<I", self.d, p + 8)[0]
        dtype = struct.unpack_from("<I", self.d, p + 0xC)[0]
        flags = struct.unpack_from("<H", self.d, p + 0x10)[0]
        raw = bytes(self.d[p + 0x14:p + 0x14 + nlen])
        name = raw.decode("latin-1") if (flags & 1) else raw.decode("utf-16le", "replace")
        return {"name": name, "dsize_raw": dsize_raw, "doff": doff, "dtype": dtype}

    def key_values(self, nk_off: int):
        p = self.pos(nk_off)
        nvals = struct.unpack_from("<I", self.d, p + 0x24)[0]
        list_off = struct.unpack_from("<I", self.d, p + 0x28)[0]
        if nvals == 0 or list_off in (0, NIL):
            return []
        lp = self.pos(list_off)
        out = []
        for i in range(nvals):
            vk_off = struct.unpack_from("<I", self.d, lp + i * 4)[0]
            if vk_off in (0, NIL):
                continue
            info = self.vk_info(vk_off)
            info["vk_off"] = vk_off
            out.append(info)
        return out

    def data_cells(self, info):
        """All cells backing this value's data (excluding the vk cell itself)."""
        cells = []
        dsize_raw, doff = info["dsize_raw"], info["doff"]
        if dsize_raw & 0x80000000:  # inline data fits in the vk's data offset field
            return cells
        size = dsize_raw & 0x7FFFFFFF
        if size == 0 or doff == NIL or doff == 0:
            return cells
        dp = self.pos(doff)
        if size > 16344 and bytes(self.d[dp:dp + 2]) == b"db":
            db_count = struct.unpack_from("<H", self.d, dp + 2)[0]
            list_off = struct.unpack_from("<I", self.d, dp + 4)[0]
            cells.append(doff)
            cells.append(list_off)
            lp = self.pos(list_off)
            for i in range(db_count):
                seg = struct.unpack_from("<I", self.d, lp + i * 4)[0]
                if seg not in (0, NIL):
                    cells.append(seg)
        else:
            cells.append(doff)
        return cells

    def value_data(self, info):
        dsize_raw, doff = info["dsize_raw"], info["doff"]
        if dsize_raw & 0x80000000:
            n = dsize_raw & 0x7FFFFFFF
            p = self.pos(info["vk_off"]) + 8
            return bytes(self.d[p:p + n])
        size = dsize_raw & 0x7FFFFFFF
        if size == 0 or doff in (0, NIL):
            return b""
        if size > 16344 and bytes(self.d[self.pos(doff):self.pos(doff) + 2]) == b"db":
            dp = self.pos(doff)
            db_count = struct.unpack_from("<H", self.d, dp + 2)[0]
            list_off = struct.unpack_from("<I", self.d, dp + 4)[0]
            lp = self.pos(list_off)
            chunks = []
            for i in range(db_count):
                seg = struct.unpack_from("<I", self.d, lp + i * 4)[0]
                sp = self.pos(seg)
                n = min(16344, size - 16344 * i)
                chunks.append(bytes(self.d[sp:sp + n]))
            return b"".join(chunks)[:size]
        dp = self.pos(doff)
        return bytes(self.d[dp:dp + size])

    # ---- mutation ----
    def free_cell(self, off: int):
        p = self.hdr(off)
        size = self.cell_size(off)
        struct.pack_into("<i", self.d, p, size)  # positive = free
        self.d[p + 4:p + size] = b"\x00" * (size - 4)

    def delete_value(self, nk_off: int, info):
        """Remove the value from its key and zero the value + data cells."""
        nk = self.pos(nk_off)
        nvals = struct.unpack_from("<I", self.d, nk + 0x24)[0]
        list_off = struct.unpack_from("<I", self.d, nk + 0x28)[0]
        lp = self.pos(list_off)
        offs = [struct.unpack_from("<I", self.d, lp + i * 4)[0] for i in range(nvals)]
        if info["vk_off"] not in offs:
            raise HiveError("value not in key list")
        offs = [o for o in offs if o != info["vk_off"]]
        struct.pack_into("<I", self.d, nk + 0x24, len(offs))
        for i in range(nvals):
            struct.pack_into("<I", self.d, lp + i * 4, offs[i] if i < len(offs) else 0)
        for c in self.data_cells(info):
            self.free_cell(c)
        self.free_cell(info["vk_off"])
        if not offs:
            struct.pack_into("<I", self.d, nk + 0x28, NIL)
            self.free_cell(list_off)

    def zero_free_cells(self):
        h = HBIN_BASE
        end = HBIN_BASE + self.bins_size
        zeroed = 0
        while h + 0x20 <= min(end, len(self.d)):
            if self.d[h:h + 4] != b"hbin":
                raise HiveError(f"bad hbin at 0x{h:x}")
            hbin_size = struct.unpack_from("<I", self.d, h + 8)[0]
            if hbin_size < 0x20:
                raise HiveError(f"bad hbin size at 0x{h:x}")
            c = h + 0x20
            hend = h + hbin_size
            while c + 4 <= hend:
                raw = struct.unpack_from("<i", self.d, c)[0]
                size = abs(raw)
                if size < 8 or c + size > hend:
                    raise HiveError(f"corrupt cell chain at 0x{c:x}")
                if raw > 0:  # free cell: wipe its contents, keep size header
                    self.d[c + 4:c + size] = b"\x00" * (size - 4)
                    zeroed += 1
                c += size
            h = hend
        return zeroed

    def finalize(self, seq_bump=True):
        # base block checksum: XOR of the first 0x1FC bytes, recompute after edits
        if seq_bump:
            s1, s2 = struct.unpack_from("<II", self.d, 4)
            new = max(s1, s2) + 1
            struct.pack_into("<II", self.d, 4, new, new)
        xor = 0
        for off in range(0, 0x1FC, 4):
            xor ^= struct.unpack_from("<I", self.d, off)[0]
        if xor == 0:
            xor = 0xFFFFFFFF
        elif xor == 0xFFFFFFFF:
            xor = 0xFFFFFFFE
        struct.pack_into("<I", self.d, 0x1FC, xor)


def resolve_bam_key(hive: Hive, key_arg: str):
    if key_arg != "auto":
        return key_arg
    sel = hive.find_key("Select")
    if sel is not None:
        cur = None
        for v in hive.key_values(sel):
            if up(v["name"]) == "CURRENT":
                data = hive.value_data(v)
                if len(data) >= 4:
                    cur = struct.unpack_from("<I", data, 0)[0]
        if cur is not None:
            cs = f"ControlSet{cur:03d}"
            cand = f"{cs}\\Services\\bam\\State\\UserSettings"
            if hive.find_key(cand) is not None:
                return cand
    for cand in ("ControlSet001\\Services\\bam\\State\\UserSettings",
                 "Services\\bam\\State\\UserSettings",
                 "bam\\State\\UserSettings",
                 "UserSettings"):
        if hive.find_key(cand) is not None:
            return cand
    raise HiveError("BAM UserSettings key not found in hive")


def key_display_path(rel: str, nk_off: int, hive: Hive) -> str:
    return rel


def basename_of(value_name: str) -> str:
    b = value_name.replace("/", "\\").rsplit("\\", 1)[-1]
    return b


def matches_policy(value_name: str, names_upper, substrs_upper) -> str:
    base = up(basename_of(value_name))
    if base in names_upper:
        return "name"
    for s in substrs_upper:
        if s and s in base:
            return "substr:" + s
    return ""


def ft_to_utc(raw: bytes) -> str:
    if len(raw) < 8:
        return ""
    ft = struct.unpack_from("<Q", raw, 0)[0]
    if ft == 0:
        return "0"
    try:
        secs = ft / 10_000_000 - 11644473600
        return datetime.fromtimestamp(secs, timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    except Exception:
        return f"FILETIME 0x{ft:016X}"


def cmd_inspect(args):
    data = bytearray(open(args.hive, "rb").read())
    hive = Hive(data)
    rel = resolve_bam_key(hive, args.key)
    nk = hive.find_key(rel)
    if nk is None:
        print(f"key not found: {rel}")
        return 1
    print(f"hive      : {args.hive} ({len(data)} bytes, bins {hive.bins_size})")
    print(f"bam key   : \\{rel}")
    sids = hive.subkeys(nk)
    total = 0
    for sid in sids:
        vals = hive.key_values(sid)
        print(f"  SID {hive.nk_name(sid)}: {len(vals)} value(s)")
        for v in vals:
            total += 1
            data = hive.value_data(v)
            extra = ""
            if v["dtype"] == 4 and len(data) >= 4:
                extra = f" dword={struct.unpack_from('<I', data, 0)[0]}"
            elif v["dtype"] == 1:
                extra = f" str={data.decode('utf-16le', 'replace')[:60]!r}"
            elif len(data) >= 8:
                extra = f" ft={ft_to_utc(data)}"
            print(f"    [{v['dtype']:>2}] {v['name']}{extra}")
    print(f"total values: {total}")
    return 0


def cmd_scrub(args):
    data = bytearray(open(args.hive, "rb").read())
    hive = Hive(data)
    rel = resolve_bam_key(hive, args.key)
    nk = hive.find_key(rel)
    if nk is None:
        print(f"key not found: {rel}")
        return 1
    names = []
    substrs = []
    if not args.no_preset:
        names += PRESET_NAMES
        substrs += PRESET_SUBSTRS
    if args.names:
        names += [x for x in args.names.split(",") if x]
    if args.substrs:
        substrs += [x for x in args.substrs.split(",") if x]
    names_u = {up(x) for x in names}
    substrs_u = [up(x) for x in substrs if x]

    print(f"hive      : {args.hive}")
    print(f"bam key   : \\{rel}")
    print(f"policy    : {len(names_u)} names, {len(substrs_u)} substrings")

    removed = []
    kept = 0
    for sid in hive.subkeys(nk):
        for v in hive.key_values(sid):
            why = matches_policy(v["name"], names_u, substrs_u)
            if why:
                removed.append((hive.nk_name(sid), v["name"], why))
                if not args.dry_run:
                    hive.delete_value(sid, v)
            else:
                kept += 1
    for sid, name, why in removed:
        print(f"  remove [{why}] {sid}\\{name}")
    print(f"matching values: {len(removed)}, kept: {kept}")

    zeroed = 0
    if not args.dry_run and not args.keep_free:
        zeroed = hive.zero_free_cells()
        print(f"free cells zeroed: {zeroed}")

    if args.dry_run:
        print("dry run: nothing written")
        return 0

    hive.finalize()
    if args.backup:
        backup = args.hive + ".bak"
        with open(backup, "wb") as fh:
            fh.write(open(args.hive, "rb").read())
        print(f"backup    : {backup}")
    out = args.out or args.hive
    with open(out, "wb") as fh:
        fh.write(data)
    print(f"written   : {out} ({len(data)} bytes, checksum updated)")
    # verify by re-parsing
    check = Hive(bytearray(open(out, "rb").read()))
    nk2 = check.find_key(rel)
    left = 0
    for sid in check.subkeys(nk2):
        for v in check.key_values(sid):
            if matches_policy(v["name"], names_u, substrs_u):
                left += 1
    print(f"verify    : matching values after scrub = {left}")
    if removed:
        base = [up(basename_of(n)) for _, n, _ in removed]
        raw = open(out, "rb").read()
        hits = 0
        for b in set(base):
            for enc in (b.encode("utf-16le"), b.encode("ascii", "ignore")):
                if enc and enc in raw:
                    hits += 1
        print(f"verify    : removed basenames still present as raw bytes = {hits}")
    return 0 if left == 0 else 2


def main():
    ap = argparse.ArgumentParser(description="Offline BAM SYSTEM-hive scrubber")
    sub = ap.add_subparsers(dest="cmd", required=True)
    ins = sub.add_parser("inspect")
    ins.add_argument("--hive", required=True)
    ins.add_argument("--key", default="auto")
    ins.set_defaults(func=cmd_inspect)
    scr = sub.add_parser("scrub")
    scr.add_argument("--hive", required=True)
    scr.add_argument("--out", default=None)
    scr.add_argument("--key", default="auto")
    scr.add_argument("--names", default="")
    scr.add_argument("--substrs", default="")
    scr.add_argument("--preset", action="store_true", default=True)
    scr.add_argument("--no-preset", action="store_true")
    scr.add_argument("--keep-free", action="store_true", help="do not wipe all free cells")
    scr.add_argument("--dry-run", action="store_true")
    scr.add_argument("--backup", action="store_true")
    scr.set_defaults(func=cmd_scrub)
    args = ap.parse_args()
    try:
        return args.func(args)
    except HiveError as exc:
        print(f"hive error: {exc}")
        return 1


if __name__ == "__main__":
    sys.exit(main())
