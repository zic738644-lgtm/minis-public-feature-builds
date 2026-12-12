#!/usr/bin/env python3
"""Read-only, fail-closed ObjC superclass chained-fixup schema gate.

Thin little-endian arm64e MH_DYLIB/MH_BUNDLE, image base zero only.
Supports DYLD_CHAINED_PTR_ARM64E (1), USERLAND (9), USERLAND24 (12).
This inspects on-disk metadata, not PAC cryptography or runtime safety.
"""
import argparse
import hashlib
import json
import pathlib
import struct
import sys
import uuid

LIMITATIONS = [
    "Thin little-endian arm64e MH_DYLIB/MH_BUNDLE; image base must be zero.",
    "Chained pointer formats 1/9/12 only; uncompressed imports 1/2/3.",
    "Only superclass schema is checked. isa and data_bits schema remain UNKNOWN.",
    "Static metadata only: no PAC authentication, signing, loading or runtime guarantee.",
    "Class list, class data and class name must resolve through local chained rebases.",
    "No legacy relocations, compressed symbols or encrypted metadata; reject unsupported input.",
]
EXPECTED = {"auth": 1, "key": 2, "key_name": "DA", "addrDiv": 1,
            "diversity": "0xb5ab"}


class Rejected(Exception):
    pass


def need(ok, message):
    if not ok:
        raise Rejected(message)


class Image:
    def __init__(self, data):
        self.b = data
        self.segments = []
        self.sections = []
        self.chains = {}
        self.imports = []
        self.ident = {"uuid": None}
        self.fix = None

    def bounds(self, off, size, end=None):
        end = len(self.b) if end is None else end
        need(off >= 0 and size >= 0 and off <= end and size <= end - off,
             "out of bounds: offset=%#x size=%#x end=%#x" % (off, size, end))

    def unpack(self, fmt, off, end=None):
        self.bounds(off, struct.calcsize(fmt), end)
        return struct.unpack_from(fmt, self.b, off)

    def text(self, off, end):
        self.bounds(off, 1, end)
        stop = self.b.find(b"\0", off, end)
        need(stop >= 0, "unterminated string at %#x" % off)
        try:
            return self.b[off:stop].decode("utf-8", "strict")
        except UnicodeDecodeError as e:
            raise Rejected("invalid UTF-8 string at %#x" % off) from e

    def vmoff(self, va, size=8):
        for s in self.segments:
            if s["va"] <= va and va - s["va"] + size <= s["fs"]:
                off = s["fo"] + va - s["va"]
                self.bounds(off, size)
                return off
        raise Rejected("VA %#x (%d bytes) is not file-backed" % (va, size))

    def raw(self, va):
        return self.unpack("<Q", self.vmoff(va))[0]

    def parse_header(self):
        magic, cpu, sub, kind, ncmd, cmdbytes, flags, reserved = self.unpack("<8I", 0)
        need(magic == 0xfeedfacf, "unsupported: require thin little-endian Mach-O 64")
        need(cpu == 0x100000c and (sub & 0xffffff) == 2,
             "unsupported: require ARM64E CPU/subtype")
        need(kind in (6, 8), "unsupported: require MH_DYLIB or MH_BUNDLE")
        self.ident.update(architecture="arm64e", cpu_subtype=hex(sub),
                          filetype="MH_DYLIB" if kind == 6 else "MH_BUNDLE")
        self.bounds(32, cmdbytes)
        end = 32 + cmdbytes
        need(ncmd <= cmdbytes // 8, "load command count exceeds table")
        p = 32
        for _ in range(ncmd):
            cmd, size = self.unpack("<II", p, end)
            need(size >= 8 and size % 8 == 0, "invalid load command size")
            self.bounds(p, size, end)
            if cmd == 0x19:
                need(size >= 72, "truncated segment command")
                name, va, vs, fo, fs, maxprot, prot, ns, sf = self.unpack("<16sQQQQIIII", p+8, p+size)
                need(size == 72 + ns*80, "section count/command size mismatch")
                need(fs <= vs and va + vs <= 1 << 64, "invalid segment range")
                self.bounds(fo, fs)
                seg = {"name": name.split(b"\0")[0].decode("ascii", "replace"),
                       "va": va, "vs": vs, "fo": fo, "fs": fs}
                for old in self.segments:
                    need(not (vs and old["vs"] and va < old["va"]+old["vs"] and old["va"] < va+vs),
                         "overlapping segment VAs")
                    need(not (fs and old["fs"] and fo < old["fo"]+old["fs"] and old["fo"] < fo+fs),
                         "overlapping segment file ranges")
                self.segments.append(seg)
                for j in range(ns):
                    q = p + 72 + j*80
                    sn, sg, a, z, off, align, reloff, nr, fl, r1, r2, r3 = self.unpack("<16s16sQQ8I", q, p+size)
                    need(sg.split(b"\0")[0] == name.split(b"\0")[0], "section segment name mismatch")
                    need(va <= a and a + z <= va + vs, "section VA outside segment")
                    zero = (fl & 255) in (1, 12, 18)
                    if not zero:
                        need(a - va + z <= fs and off == fo + a - va,
                             "section file mapping outside segment/mismatched")
                        self.bounds(off, z)
                    self.sections.append({"name": sn.split(b"\0")[0].decode("ascii", "replace"),
                                          "va": a, "size": z, "off": off, "zero": zero})
            elif cmd == 0x1b:
                need(size == 24 and self.ident["uuid"] is None, "invalid or duplicate LC_UUID")
                self.ident["uuid"] = str(uuid.UUID(bytes=self.b[p+8:p+24]))
            elif cmd == 0x80000034:
                need(size == 16 and self.fix is None, "invalid or duplicate chained fixups command")
                self.fix = self.unpack("<II", p+8, p+size)
                self.bounds(*self.fix)
            elif cmd in (0x21, 0x2c):
                need(size >= 20, "truncated encryption command")
                need(self.unpack("<I", p+16, p+size)[0] == 0, "unsupported: encrypted image")
            p += size
        need(p == end, "load commands do not exactly fill sizeofcmds")
        need(self.segments, "no segments")
        headersegs = [s for s in self.segments if s["fo"] == 0 and s["fs"] >= end]
        need(len(headersegs) == 1 and headersegs[0]["va"] == 0,
             "unsupported: image base must be zero with file-backed header")
        need(self.fix is not None, "missing LC_DYLD_CHAINED_FIXUPS")
        f, z = self.fix
        need(any(s["fo"] <= f and f+z <= s["fo"]+s["fs"] for s in self.segments),
             "fixups blob is outside file-backed segments")

    def decode(self, raw, fmt):
        auth = raw >> 63
        bind = (raw >> 62) & 1
        d = {"raw": "%016x" % raw, "auth": auth, "bind": bind,
             "next": (raw >> 51) & 0x7ff, "pointer_format": fmt}
        if auth:
            d.update(diversity=hex((raw >> 32) & 0xffff),
                     addrDiv=(raw >> 48) & 1, key=(raw >> 49) & 3)
        if bind:
            bits = 24 if fmt == 12 else 16
            ordinal = raw & ((1 << bits)-1)
            need(((raw >> bits) & ((1 << (32-bits))-1)) == 0,
                 "nonzero reserved chained bind bits")
            need(ordinal < len(self.imports), "chained import ordinal out of bounds")
            d["import_index"] = ordinal
            d["import"] = self.imports[ordinal]
            if not auth:
                add = (raw >> 32) & 0x7ffff
                d["pointer_addend"] = add - (1 << 19) if add & (1 << 18) else add
        else:
            target = (raw & 0xffffffff) if auth else ((raw & ((1 << 43)-1)) | (((raw >> 43) & 255) << 56))
            d["target"] = hex(target)
        return d

    def parse_fixups(self):
        f, z = self.fix
        e = f + z
        ver, starts, imports, symbols, count, ifmt, sfmt = self.unpack("<7I", f, e)
        need(ver == 0 and sfmt == 0, "unsupported: chained header version/compressed symbols")
        need(ifmt in (1, 2, 3), "unsupported: chained import format")
        need(starts >= 28 and imports >= 28 and symbols >= 28,
             "chained header offsets overlap header")
        self.bounds(f+symbols, 0, e)
        stride = {1: 4, 2: 8, 3: 16}[ifmt]
        self.bounds(f+imports, count*stride, e)
        need(imports + count*stride <= symbols, "import array overlaps symbols")
        for j in range(count):
            p = f + imports + j*stride
            if ifmt in (1, 2):
                w = self.unpack("<I", p, e)[0]
                lib, weak, name = w & 255, (w >> 8) & 1, w >> 9
                lib = lib-256 if lib >= 0xf0 else lib
                add = self.unpack("<i", p+4, e)[0] if ifmt == 2 else 0
            else:
                w, add = self.unpack("<Qq", p, e)
                need(((w >> 17) & 0x7fff) == 0, "nonzero reserved import bits")
                lib, weak, name = w & 65535, (w >> 16) & 1, w >> 32
                lib = lib-65536 if lib >= 0xfff0 else lib
            symbol = self.text(f+symbols+name, e)
            need(bool(symbol), "empty import symbol")
            self.imports.append({"symbol": symbol, "library_ordinal": lib,
                                 "weak": bool(weak), "addend": add})
        ss = f + starts
        sc = self.unpack("<I", ss, e)[0]
        need(sc == len(self.segments), "chained starts segment count mismatch")
        self.bounds(ss+4, sc*4, e)
        need(starts + 4 + sc*4 <= imports, "starts table overlaps imports")
        ranges = []
        for n, seg in enumerate(self.segments):
            rel = self.unpack("<I", ss+4+n*4, e)[0]
            if not rel:
                continue
            need(rel >= 4 + sc*4, "starts segment overlaps starts table")
            q = ss + rel
            size, page_size, fmt, seg_off, maxptr, pc = self.unpack("<IHHQIH", q, e)
            need(size >= 22+pc*2 and size % 2 == 0, "invalid chained starts size")
            self.bounds(q, size, min(e, f+imports))
            need(not any(q < b and a < q+size for a, b in ranges), "overlapping chained starts records")
            ranges.append((q, q+size))
            need(fmt in (1, 9, 12), "unsupported: chained pointer format %d" % fmt)
            need(page_size in (4096, 16384), "unsupported chained page size")
            need(seg_off == seg["va"], "chained segment_offset does not match segment VA")
            need(pc <= (seg["vs"] + page_size-1)//page_size, "page count exceeds segment")
            for page in range(pc):
                start = self.unpack("<H", q+22+page*2, q+size)[0]
                if start == 0xffff:
                    continue
                if start & 0x8000:
                    # Overflow entries are in the same page_start array; index is absolute.
                    k = start & 0x7fff
                    need(k >= pc, "MULTI start index overlaps page entries")
                    page_starts = []
                    while True:
                        v = self.unpack("<H", q+22+2*k, q+size)[0]
                        page_starts.append(v & 0x7fff)
                        k += 1
                        if v & 0x8000:
                            break
                else:
                    page_starts = [start]
                for start in page_starts:
                    need(start % 8 == 0 and start+8 <= page_size, "invalid page chain start")
                    va = seg_off + page*page_size + start
                    page_end = seg_off + (page+1)*page_size
                    while True:
                        need(va not in self.chains, "chain loop/overlap at %#x" % va)
                        need(va + 8 <= min(page_end, seg["va"]+seg["fs"]),
                             "chain next out of page/segment bounds")
                        raw = self.raw(va)
                        d = self.decode(raw, fmt)
                        d.update(slot=hex(va), fileoff=hex(self.vmoff(va)))
                        self.chains[va] = d
                        if not d["next"]:
                            break
                        va += d["next"]*8

    def local(self, slot, label):
        d = self.chains.get(slot)
        need(d is not None, "%s: unchained pointer at %#x" % (label, slot))
        need(not d["bind"], "%s: requires local rebase, found bind" % label)
        return int(d["target"], 16)

    def classes(self):
        lists = [s for s in self.sections if s["name"] == "__objc_classlist"]
        need(lists and sum(s["size"] for s in lists) > 0, "empty/missing __objc_classlist")
        rows = []
        seen = set()
        for s in lists:
            need(not s["zero"] and s["size"] % 8 == 0, "invalid __objc_classlist section")
            for slot in range(s["va"], s["va"]+s["size"], 8):
                va = self.local(slot, "classlist")
                need(va != 0 and va % 8 == 0 and va not in seen, "NULL/unaligned/duplicate class in classlist")
                seen.add(va)
                self.vmoff(va, 40)
                ro = self.local(va+32, "class data_bits") & ~7
                self.vmoff(ro, 72)
                nameva = self.local(ro+24, "class name")
                nameoff = self.vmoff(nameva, 1)
                seg = next(x for x in self.segments if x["va"] <= nameva < x["va"]+x["fs"])
                name = self.text(nameoff, min(seg["fo"]+seg["fs"], nameoff+4096))
                need(bool(name), "empty class name")
                super_slot = va+8
                raw = self.raw(super_slot)
                d = self.chains.get(super_slot)
                row = {"name": name, "class_va": hex(va), "classlist_slot": hex(slot),
                       "superclass_slot": hex(super_slot), "raw": "%016x" % raw,
                       "isa_schema": "UNKNOWN", "isa_raw": "%016x" % self.raw(va),
                       "data_bits_schema": "UNKNOWN", "data_bits_raw": "%016x" % self.raw(va+32),
                       "expected_superclass_schema": EXPECTED}
                if d is None and raw == 0:
                    row.update(status="NULL_SUPERCLASS", schema=None)
                elif d is None:
                    row.update(status="REJECT", reason="non-NULL superclass is not chained", schema=None)
                else:
                    row["fixup"] = d
                    schema = {k: d.get(k) for k in ("auth", "key", "addrDiv", "diversity")}
                    row["schema"] = schema
                    errors = ["%s=%s expected %s" % (k, schema[k], EXPECTED[k])
                              for k in schema if schema[k] != EXPECTED[k]]
                    if not d["bind"]:
                        # Validate local superclass backing even when its schema mismatches.
                        target = int(d["target"], 16)
                        try:
                            self.vmoff(target, 40)
                            need(target != 0 and target % 8 == 0, "NULL/unaligned local superclass target")
                        except Rejected as ex:
                            errors.append(str(ex))
                    row.update(status="REJECT" if errors else "MATCH", reason="; ".join(errors))
                rows.append(row)
        need(len({r["name"] for r in rows}) == len(rows), "duplicate class names")
        return rows


def inspect_bytes(data, path="<memory>", expect=()):
    report = {"path": str(path), "sha256": hashlib.sha256(data).hexdigest(),
              "bytes": len(data), "status": "REJECT", "classes": [],
              "limitations": LIMITATIONS, "target_executed": False}
    image = Image(data)
    try:
        image.parse_header()
        report.update(image.ident)
        image.parse_fixups()
        report["chained_fixup_count"] = len(image.chains)
        report["classes"] = image.classes()
        names = {r["name"] for r in report["classes"]}
        missing = sorted(set(expect)-names)
        need(not missing, "expected classes missing: " + ", ".join(missing))
        need(all(r["status"] != "REJECT" for r in report["classes"]),
             "superclass schema mismatch (see class rows)")
        report["status"] = "STATIC_SUPERCLASS_SCHEMA_MATCH"
        return report, 0
    except Rejected as ex:
        report.update(image.ident)
        report["error"] = str(ex)
        return report, 1


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input", metavar="INPUT")
    parser.add_argument("--json", metavar="PATH")
    parser.add_argument("--expect-class", action="append", nargs="+", default=[], metavar="NAME")
    args = parser.parse_args(argv)
    path = pathlib.Path(args.input)
    try:
        if args.json:
            need(path.resolve() != pathlib.Path(args.json).resolve(), "JSON output must not overwrite input")
            if pathlib.Path(args.json).exists() and path.exists():
                need(not path.samefile(args.json), "JSON output aliases input")
        data = path.read_bytes()
        report, rc = inspect_bytes(data, str(path), [x for group in args.expect_class for x in group])
    except (OSError, Rejected) as ex:
        report, rc = {"path": str(path), "status": "REJECT", "error": str(ex),
                      "target_executed": False, "limitations": LIMITATIONS}, 1
    rendered = json.dumps(report, indent=2, ensure_ascii=True) + "\n"
    if args.json:
        try:
            # Never replace an existing result: preserves frozen evidence and input aliases.
            with open(args.json, "x", encoding="utf-8") as output:
                output.write(rendered)
        except OSError as ex:
            print("JSON output failed: %s" % ex, file=sys.stderr)
            rc = 2
    print(rendered, end="")
    return rc


if __name__ == "__main__":
    sys.exit(main())
