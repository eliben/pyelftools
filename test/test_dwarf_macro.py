#-------------------------------------------------------------------------------
# elftools tests
#
# .debug_macro and .debug_macinfo
#
# The dwarf_macro_v*.o.elf files are built from dwarf_macro.c with
# clang --target=x86_64-unknown-none-elf -undef -gdwarf-{4,5} -fdebug-macro -c
#
# This code is in the public domain
#-------------------------------------------------------------------------------
import os
import unittest
from io import BytesIO

from elftools.common.exceptions import DWARFError, ELFParseError
from elftools.dwarf.dwarfinfo import DebugSectionDescriptor, DwarfConfig, DWARFInfo
from elftools.elf.elffile import ELFFile

TESTFILES = os.path.join('test', 'testfiles_for_unittests')


def make_dwarfinfo(macro, strings=b''):
    def section(data):
        return DebugSectionDescriptor(BytesIO(data), '', 0, len(data), 0)

    names = ('info', 'aranges', 'abbrev', 'frame', 'loc', 'ranges', 'line',
             'pubtypes', 'pubnames', 'addr', 'str_offsets', 'line_str',
             'loclists', 'rnglists', 'sup', 'types')
    sections = {f'debug_{name}_sec': None for name in names}
    sections['debug_str_sec'] = section(strings)
    return DWARFInfo(
        config=DwarfConfig(little_endian=True, machine_arch='x64', default_address_size=8),
        eh_frame_sec=None, gnu_debugaltlink_sec=None,
        debug_macro_sec=section(macro), **sections)


def entries(unit):
    return [dict(e) for e in unit.iter_entries()]


class TestMacroInfo(unittest.TestCase):
    def check_compiled(self, filename, prefix):
        with open(os.path.join(TESTFILES, filename), 'rb') as f:
            dwarfinfo = ELFFile(f).get_dwarf_info()
            unit = dwarfinfo.macros_for_CU(next(dwarfinfo.iter_CUs()))
            found = [(e.opcode[len(prefix):], e.get('lineno'), e.get('macro'))
                     for e in unit.iter_entries()]
        self.assertEqual([e for e in found if e[1] != 0 and e[2] is not None], [
            ('define' + self.suffix, 1, b'ANSWER 42'),
            ('define' + self.suffix, 2, b'SQ(x) ((x) * (x))'),
            ('define' + self.suffix, 1, b'FROM_HEADER 1'),
            ('undef' + self.suffix, 4, b'ANSWER'),
        ])

    def test_clang_debug_macro(self):
        self.suffix = '_strx'
        self.check_compiled('dwarf_macro_v5.o.elf', 'DW_MACRO_')

    def test_clang_debug_macro_strx_without_cu(self):
        with open(os.path.join(TESTFILES, 'dwarf_macro_v5.o.elf'), 'rb') as f:
            dwarfinfo = ELFFile(f).get_dwarf_info()
            unit, = dwarfinfo.iter_macro_units()
            self.assertIn(b'ANSWER 42', [e.get('macro') for e in unit.iter_entries()])

    def test_clang_debug_macinfo(self):
        self.suffix = ''
        self.check_compiled('dwarf_macro_v4.o.elf', 'DW_MACINFO_')

    def test_units_and_import(self):
        macro = (
            # Unit at 0: version 4 (GNU extension), no line offset
            b'\x04\x00\x00'
            b'\x07\x0f\x00\x00\x00'      # import of the unit at 0xf
            b'\x05\x03\x02\x00\x00\x00'  # define_strp, line 3, offset 2
            b'\x00'
            # Unit at 0xf: version 5, 64-bit, opcode operands table
            b'\x05\x00\x05'
            b'\x01\xe0\x02\x0b\x0f'      # opcode 0xe0: data1, udata
            b'\x06\x04\x02\x00\x00\x00\x00\x00\x00\x00'  # undef_strp
            b'\x00')
        dwarfinfo = make_dwarfinfo(macro, b'x\x00A 1\x00')
        first, second = dwarfinfo.iter_macro_units()
        self.assertEqual(first.version, 4)
        self.assertEqual(entries(first), [
            {'opcode': 'DW_MACRO_import', 'offset': 0xf},
            {'opcode': 'DW_MACRO_define_strp', 'lineno': 3, 'offset': 2, 'macro': b'A 1'},
        ])
        self.assertEqual(second.structs.dwarf_format, 64)
        self.assertEqual(entries(dwarfinfo.get_macro_unit(second.offset)), [
            {'opcode': 'DW_MACRO_undef_strp', 'lineno': 4, 'offset': 2, 'macro': b'A 1'},
        ])

    def test_supplementary_file(self):
        dwarfinfo = make_dwarfinfo(
            b'\x05\x00\x00'
            b'\x08\x01\x02\x00\x00\x00'  # define_sup, line 1, offset 2
            b'\x09\x02\x02\x00\x00\x00'  # undef_sup, line 2, offset 2
            b'\x0a\x10\x00\x00\x00'      # import_sup of the unit at 0x10
            b'\x00')
        unit = dwarfinfo.get_macro_unit(0)
        self.assertEqual([e.get('macro') for e in unit.iter_entries()], [None, None, None])
        dwarfinfo.supplementary_dwarfinfo = make_dwarfinfo(b'', b'x\x00A 1\x00')
        self.assertEqual(entries(unit), [
            {'opcode': 'DW_MACRO_define_sup', 'lineno': 1, 'offset': 2, 'macro': b'A 1'},
            {'opcode': 'DW_MACRO_undef_sup', 'lineno': 2, 'offset': 2, 'macro': b'A 1'},
            {'opcode': 'DW_MACRO_import_sup', 'offset': 0x10},
        ])

    def test_macinfo_vendor_extension(self):
        dwarfinfo = make_dwarfinfo(b'')
        data = b'\xff\x07abc\x00\x00'
        dwarfinfo.debug_macinfo_sec = DebugSectionDescriptor(BytesIO(data), '', 0, len(data), 0)
        unit, = dwarfinfo.iter_macinfo_units()
        self.assertEqual(entries(unit), [
            {'opcode': 'DW_MACINFO_vendor_ext', 'constant': 7, 'string': b'abc'},
        ])

    def test_no_section(self):
        dwarfinfo = make_dwarfinfo(b'')
        self.assertEqual(list(dwarfinfo.iter_macro_units()), [])
        self.assertEqual(list(dwarfinfo.iter_macinfo_units()), [])

    def test_bad_input(self):
        for data in (b'\x05', b'\x05\x00', b'\x09\x00\x00\x00',
                     b'\x05\x00\x00\x01\x01A',          # unterminated string
                     b'\x05\x00\x00\x03\x00\x01',       # no terminating zero
                     b'\x05\x00\x00\xe0\x00'):          # vendor opcode
            with self.subTest(data=data), self.assertRaises((DWARFError, ELFParseError)):
                for unit in make_dwarfinfo(data).iter_macro_units():
                    list(unit.iter_entries())


if __name__ == '__main__':
    unittest.main()
