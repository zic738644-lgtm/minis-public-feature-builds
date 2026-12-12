#!/usr/bin/env python3
"""Small in-memory Mach-O fixture tests; no target execution or PAC simulation."""
import struct
import unittest
import check_objc_superclass as gate


def fixture(fmt=1, auth=1, key=2, addr=1, diversity=0xb5ab,
            local=False, kind=6, ifmt=1):
    b = bytearray(0x3000)
    def put(off, pattern, *values):
        struct.pack_into(pattern, b, off, *values)
    put(0, '<8I', 0xfeedfacf, 0x100000c, 2, kind, 3, 272, 0, 0)
    put(32, '<II16sQQQQIIII', 0x19, 232, b'__DATA', 0, len(b),
        0, len(b), 3, 3, 2, 0)
    put(104, '<16s16sQQ8I', b'__objc_classlist', b'__DATA',
        0x800, 8, 0x800, 3, 0, 0, 0, 0, 0, 0)
    put(184, '<16s16sQQ8I', b'__objc_data', b'__DATA',
        0x1000, 0x300, 0x1000, 3, 0, 0, 0, 0, 0, 0)
    put(264, '<II16s', 0x1b, 24, bytes(range(16)))
    put(288, '<IIII', 0x80000034, 16, 0x2000, 0x100)
    # Independent per-page chains: classlist; class+8 -> class+32 -> ro+24.
    put(0x800, '<Q', 0x1000)
    raw = ((auth << 63) | ((not local) << 62) | (3 << 51))
    if auth:
        raw |= diversity << 32 | addr << 48 | key << 49
    if local:
        raw |= 0x1200
    put(0x1008, '<Q', raw)
    put(0x1020, '<Q', 0x1100 | (31 << 51))
    put(0x1118, '<Q', 0x1180)
    b[0x1180:0x118c] = b'FixtureLeaf\0'
    # dyld_chained_fixups_header, starts_in_image and starts_in_segment.
    put(0x2000, '<7I', 0, 28, 96, 128, 1, ifmt, 0)
    put(0x201c, '<II', 1, 8)
    put(0x2024, '<IHHQIH', 28, 4096, fmt, 0, 0, 3)
    put(0x203a, '<3H', 0x800, 8, 0xffff)
    if ifmt == 1:
        put(0x2060, '<I', 1)
    elif ifmt == 2:
        put(0x2060, '<Ii', 1, 0)
    else:
        put(0x2060, '<Qq', 1, 0)
    b[0x2080:0x2096] = b'_OBJC_CLASS_$_Fixture\0'
    return b


def put(b, offset, fmt, *values):
    struct.pack_into(fmt, b, offset, *values)


class GateTests(unittest.TestCase):
    def accept(self, b):
        report, rc = gate.inspect_bytes(bytes(b), expect=['FixtureLeaf'])
        self.assertEqual(rc, 0, report)
        self.assertEqual(report['classes'][0]['isa_schema'], 'UNKNOWN')
        self.assertEqual(report['classes'][0]['data_bits_schema'], 'UNKNOWN')
        return report

    def reject(self, b, fragment):
        report, rc = gate.inspect_bytes(bytes(b))
        self.assertNotEqual(rc, 0, report)
        self.assertIn(fragment, str(report))
        return report

    def test_positive_supported_formats_and_imports(self):
        for fmt in (1, 9, 12):
            for ifmt in (1, 2, 3):
                with self.subTest(fmt=fmt, ifmt=ifmt):
                    r = self.accept(fixture(fmt=fmt, ifmt=ifmt))
                    self.assertEqual(r['classes'][0]['fixup']['import']['symbol'],
                                     '_OBJC_CLASS_$_Fixture')

    def test_local_superclass_and_bundle(self):
        r = self.accept(fixture(local=True, kind=8))
        self.assertEqual(r['classes'][0]['fixup']['target'], '0x1200')

    def test_auth_key_address_diversity_variants(self):
        for kw, reason in (({'auth': 0}, 'auth=0 expected 1'),
                           ({'key': 0}, 'key=0 expected 2'),
                           ({'key': 1}, 'key=1 expected 2'),
                           ({'key': 3}, 'key=3 expected 2'),
                           ({'addr': 0}, 'addrDiv=0 expected 1'),
                           ({'diversity': 0xb5aa}, 'diversity=0xb5aa expected 0xb5ab')):
            with self.subTest(kw=kw):
                self.reject(fixture(**kw), reason)

    def test_unknown_pointer_format(self):
        self.reject(fixture(fmt=7), 'unsupported: chained pointer format 7')

    def test_unchained_nonnull_superclass(self):
        b = fixture()
        # Skip superclass, retaining class data/name reachability.
        put(b, 0x203c, '<H', 0x20)
        self.reject(b, 'non-NULL superclass is not chained')

    def test_overlap_cycle_via_duplicate_multi_start(self):
        b = fixture()
        put(b, 0x2024, '<I', 32)
        # MULTI duplicates a visited start: reject cycle/convergent chain.
        put(b, 0x203a, '<5H', 0x8003, 0xffff, 0xffff, 0x800, 0x8800)
        self.reject(b, 'chain loop/overlap')

    def test_chain_out_of_page(self):
        b = fixture()
        put(b, 0x800, '<Q', 0x1000 | (2047 << 51))
        self.reject(b, 'chain next out of page/segment bounds')

    def test_empty_classlist(self):
        b = fixture()
        put(b, 104+40, '<Q', 0)
        self.reject(b, 'empty/missing __objc_classlist')

    def test_missing_classlist(self):
        b = fixture()
        b[104:120] = b'__unused'.ljust(16, b'\0')
        self.reject(b, 'empty/missing __objc_classlist')

    def test_expect_class_is_mandatory(self):
        report, rc = gate.inspect_bytes(bytes(fixture()), expect=['Absent'])
        self.assertNotEqual(rc, 0)
        self.assertIn('expected classes missing', report['error'])

    def test_truncated_load_command_and_section(self):
        b = fixture()
        put(b, 36, '<I', 240)
        self.reject(b, 'section count/command size mismatch')
        self.reject(fixture()[:128], 'out of bounds')

    def test_import_ordinal_and_string_bounds(self):
        b = fixture()
        put(b, 0x1008, '<Q', struct.unpack_from('<Q', b, 0x1008)[0] | 2)
        self.reject(b, 'chained import ordinal out of bounds')
        b = fixture()
        put(b, 0x2060, '<I', 0xffffff01)
        self.reject(b, 'out of bounds')

    def test_invalid_page_start_and_segment_offset(self):
        b = fixture()
        put(b, 0x203a, '<H', 0x801)
        self.reject(b, 'invalid page chain start')
        b = fixture()
        put(b, 0x202c, '<Q', 8)
        self.reject(b, 'segment_offset does not match')

    def test_null_root_is_explicit_not_schema_pass(self):
        b = fixture()
        put(b, 0x203c, '<H', 0x20)
        put(b, 0x1008, '<Q', 0)
        r = self.accept(b)
        self.assertEqual(r['classes'][0]['status'], 'NULL_SUPERCLASS')
        self.assertIsNone(r['classes'][0]['schema'])

    def test_unsupported_cpu_base_and_import(self):
        b = fixture()
        put(b, 8, '<I', 0)
        self.reject(b, 'require ARM64E')
        b = fixture()
        put(b, 0x2014, '<I', 4)
        self.reject(b, 'chained import format')

    def test_local_target_outside_file(self):
        b = fixture(local=True)
        raw = struct.unpack_from('<Q', b, 0x1008)[0]
        put(b, 0x1008, '<Q', (raw & ~0xffffffff) | 0xfffffff0)
        self.reject(b, 'not file-backed')

    def test_symbol_compression_and_missing_fixups(self):
        b = fixture()
        put(b, 0x2018, '<I', 1)
        self.reject(b, 'compressed symbols')
        b = fixture()
        put(b, 288, '<I', 0)
        self.reject(b, 'missing LC_DYLD_CHAINED_FIXUPS')


if __name__ == '__main__':
    unittest.main(verbosity=2)
