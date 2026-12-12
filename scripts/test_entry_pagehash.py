#!/usr/bin/env python3
"""Host-only exact page-hash exception regression; uses synthetic bytes only."""
from pathlib import Path
import ctypes, hashlib, json, os, re, subprocess, sys, tempfile

ROOT = Path(__file__).resolve().parents[1]
HEADER = ROOT / "product-src/entry/IREntryIdentity.h"
IDENTITY = ROOT / "product-src/entry/IRVendorIdentity.h"
MANIFEST = ROOT / "product-src/SOURCE-MANIFEST.json"
SIZE = 274608
MASKS = [(16512, 8), (141542, 20), (142500, 32),
         (147584, 8), (272630, 20), (273588, 32)]
PAGES = [(16384, 4096, 141542, 1, 20), (16384, 4096, 142500, 2, 32),
         (147456, 4096, 272630, 1, 20), (147456, 4096, 273588, 2, 32)]
checks = []
def need(value, name):
    if not value:
        raise RuntimeError("failed: " + name)
    checks.append(name)

def parse_rows(text, kind):
    match = re.search(r"static const IRVendor" + kind + r"\s+\w+\[\]\s*=\s*\{(.*?)\};", text, re.S)
    if not match:
        raise RuntimeError("cannot parse production " + kind + " table")
    return [tuple(map(int, re.findall(r"\d+", row))) for row in re.findall(r"\{([^{}]+)\}", match.group(1))]

def identity_text(normalized):
    m = ",\n".join("    {%d, %d}" % x for x in MASKS)
    p = ",\n".join("    {%d, %d, %d, %d, %d}" % x for x in PAGES)
    return ("#pragma once\n#include <cstddef>\n"
            "struct IRVendorMask { size_t offset; size_t length; };\n"
            "struct IRVendorPage { size_t offset; size_t length; size_t hashOffset; unsigned hashType; size_t hashSize; };\n"
            "static const char IRVendorNormalizedSHA[] = \"%s\";\n" % normalized +
            "static const IRVendorMask IRVendorMasks[] = {\n%s\n};\n" % m +
            "static const IRVendorPage IRVendorPages[] = {\n%s\n};\n" % p)

source = HEADER.read_text()
identity = IDENTITY.read_text()
need('"' + "f325f4ede670f1dbfe771ce058917575a39bc978cd839233fa342a10192462b7" + '"' in identity,
     "original normalized SHA constant retained")
need(parse_rows(identity, "Mask") == MASKS, "six original normalization masks retained")
need(parse_rows(identity, "Page") == PAGES, "all four page hashes retained")
for fragment, title in [
    ("page.offset != 147456 || page.length != 4096 || page.hashOffset != 272630 ||", "fixed page and SHA1 slot guard"),
    ("page.hashType != 1 || page.hashSize != 20", "SHA1-only mismatch exception guard"),
    ("hash(bytes+147456,4096,current256,2)", "recheck current page SHA256"),
    ("memcmp(current256,bytes+273588,32)", "compare fixed current SHA256 slot"),
    ("memset(originalPage+128,0,8)", "restore only fixed eight-byte padding"),
    ("hash(originalPage,4096,originalSHA1,1)", "recompute legacy SHA1 after restoration"),
    ("return !strcmp(hex,IRVendorNormalizedSHA) || IRFail(e,107,\"vendor.normalized.hash\");", "retain mandatory full normalized hash")]:
    need(fragment in source, title)
manifest = json.loads(MANIFEST.read_text())
row = next((x for x in manifest["files"] if x.get("path") == "product-src/entry/IREntryIdentity.h"), None)
need(row is not None and row.get("bytes") == HEADER.stat().st_size and
     row.get("sha256") == hashlib.sha256(HEADER.read_bytes()).hexdigest(),
     "production header SHA bound by source manifest")

# Construct a synthetic, structurally faithful buffer. No vendor/device bytes are
# embedded, loaded, exported, or uploaded by this test.
baseline = bytearray(((i * 131 + 17) & 255) for i in range(SIZE))
baseline[147584:147592] = bytes(8)
def rehash_pages(buf, first=True, second=True):
    for off, h1, h2, enabled in [(16384, 141542, 142500, first), (147456, 272630, 273588, second)]:
        if enabled:
            buf[h1:h1+20] = hashlib.sha1(buf[off:off+4096]).digest()
            buf[h2:h2+32] = hashlib.sha256(buf[off:off+4096]).digest()
    return buf
rehash_pages(baseline)
normalized = bytearray(baseline)
for off, length in MASKS:
    normalized[off:off+length] = bytes(length)
normalized_sha = hashlib.sha256(normalized).hexdigest()

cpp = r'''#include <vector>
#include "IREntryIdentity.h"
#if defined(__APPLE__)
#include <CommonCrypto/CommonDigest.h>
#else
extern "C" unsigned char *SHA1(const unsigned char *, size_t, unsigned char *);
extern "C" unsigned char *SHA256(const unsigned char *, size_t, unsigned char *);
#endif
static void IRTestHash(const unsigned char *p, size_t n, unsigned char *out, unsigned type) {
#if defined(__APPLE__)
    if (type == 1) CC_SHA1(p, (CC_LONG)n, out);
    else CC_SHA256(p, (CC_LONG)n, out);
#else
    if (type == 1) SHA1(p, n, out);
    else SHA256(p, n, out);
#endif
}
extern "C" int IRTestVerify(const unsigned char *p, size_t n, int *code, const char **stage) {
    std::vector<unsigned char> data(p, p+n);
    IREntryFailure failure;
    bool ok = IRVerifyVendorBytes(data.data(), data.size(), IRTestHash, &failure);
    if (code) *code = failure.code;
    if (stage) *stage = failure.stage;
    return ok ? 1 : 0;
}
'''

compiler = os.environ.get("CXX", "c++")
rows = []
for opt in (0, 1, 2):
    with tempfile.TemporaryDirectory(prefix="entry-pagehash-", dir=os.environ.get("TMPDIR")) as td:
        td = Path(td)
        (td / "IREntryIdentity.h").write_bytes(HEADER.read_bytes())
        (td / "IRVendorIdentity.h").write_text(identity_text(normalized_sha))
        source_path = td / "host_test.cpp"
        source_path.write_text(cpp)
        lib_path = td / ("host_test.dylib" if sys.platform == "darwin" else "host_test.so")
        cmd = [compiler, "-std=c++17", "-O%d" % opt, "-fPIC"]
        cmd += ["-dynamiclib"] if sys.platform == "darwin" else ["-shared"]
        cmd += ["-I", str(td), str(source_path), "-o", str(lib_path)]
        if sys.platform != "darwin":
            cmd.append("-l:libcrypto.so.3")
        built = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=45)
        if built.returncode:
            raise RuntimeError("compile O%d rc=%d: %s" % (opt, built.returncode, built.stderr.decode(errors="replace")))
        lib = ctypes.CDLL(str(lib_path))
        verify = lib.IRTestVerify
        verify.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_int), ctypes.POINTER(ctypes.c_char_p)]
        verify.restype = ctypes.c_int
        def run(name, payload, accepted, stage=None):
            raw = bytes(payload)
            buf = ctypes.create_string_buffer(raw, len(raw) + 1)
            code = ctypes.c_int()
            stage_out = ctypes.c_char_p()
            actual = bool(verify(buf, len(raw), ctypes.byref(code), ctypes.byref(stage_out)))
            actual_stage = stage_out.value.decode() if stage_out.value else ""
            if actual != accepted or (stage is not None and actual_stage != stage):
                raise RuntimeError("O%d %s mismatch: accepted=%s code=%d stage=%s" % (opt, name, actual, code.value, actual_stage))
            checks.append("O%d %s" % (opt, name))
        run("synthetic baseline accepts", baseline, True)
        allowed = bytearray(baseline)
        allowed[147584:147592] = bytes.fromhex("0102030405060708")
        allowed[273588:273620] = hashlib.sha256(allowed[147456:151552]).digest()
        run("only fixed padding changed with current SHA256 and stale SHA1", allowed, True)
        bad = bytearray(allowed); bad[273588] ^= 1
        run("wrong current SHA256 rejected", bad, False, "vendor.page.hash")
        bad = bytearray(allowed); bad[272630] ^= 1
        run("forged stale SHA1 rejected", bad, False, "vendor.page.hash")
        bad = bytearray(baseline); bad[141542] ^= 1
        run("other page SHA1 mismatch rejected", bad, False, "vendor.page.hash")
        bad = bytearray(baseline); bad[142500] ^= 1
        run("other page SHA256 mismatch rejected", bad, False, "vendor.page.hash")
        bad = bytearray(allowed); bad[147600] ^= 1
        bad[273588:273620] = hashlib.sha256(bad[147456:151552]).digest()
        run("non-padding page change with stale SHA1 rejected", bad, False, "vendor.page.hash")
        bad = bytearray(baseline); bad[147600] ^= 1
        rehash_pages(bad, first=False, second=True)
        run("rehash-valid non-padding page change rejected", bad, False, "vendor.normalized.hash")
        bad = bytearray(baseline); bad[180000] ^= 1
        run("body change rejected by full normalized hash", bad, False, "vendor.normalized.hash")
        bad = bytearray(baseline); bad[142600] ^= 1
        run("unmasked signature byte rejected", bad, False, "vendor.normalized.hash")
        run("short input rejected", baseline[:-1], False, "vendor.bytes.size")
        run("extended input rejected", bytes(baseline) + b"\\0", False, "vendor.bytes.size")
        rows.append({"optimization": opt, "compile_rc": built.returncode, "compile_stderr_bytes": len(built.stderr), "checks": 12})

result = {"status": "PASS_SYNTHETIC_ACTUAL_CXX_PAGEHASH_MATRIX_O0_O1_O2", "checks": len(checks),
          "rows": rows, "names": checks, "captured_vendor_bytes_used": False,
          "network_calls": 0, "device_operations": 0, "product_pass": False}
print(json.dumps(result, indent=2))
