#-------------------------------------------------------------------------------
# elftools tests
#
# Eli Bendersky (eliben@gmail.com)
# This code is in the public domain
#-------------------------------------------------------------------------------
import io
import os
import struct
import unittest
from unittest.mock import patch

from elftools.common.exceptions import ELFError
from elftools.elf.elffile import ELFFile


class TestMap(unittest.TestCase):
    def test_address_offsets(self):
        class MockELF(ELFFile):
            __init__ = object.__init__
            def iter_segments(self, type=None):
                if type == 'PT_LOAD':
                    return iter((
                        {'p_type': 'PT_LOAD', 'p_vaddr': 0x10200, 'p_filesz': 0x200, 'p_offset': 0x100},
                        {'p_type': 'PT_LOAD', 'p_vaddr': 0x10100, 'p_filesz': 0x100, 'p_offset': 0x400},
                    ))
                else:
                    return iter((
                        {'p_type': 'PT_PHDR', 'p_vaddr': 0x10100, 'p_filesz': 0x100, 'p_offset': 0x400},
                        {'p_type': 'PT_LOAD', 'p_vaddr': 0x10200, 'p_filesz': 0x200, 'p_offset': 0x100},
                        {'p_type': 'PT_LOAD', 'p_vaddr': 0x10100, 'p_filesz': 0x100, 'p_offset': 0x400},
                    ))

        elf = MockELF()

        self.assertEqual(tuple(elf.address_offsets(0x10100)), (0x400,))
        self.assertEqual(tuple(elf.address_offsets(0x10120)), (0x420,))
        self.assertEqual(tuple(elf.address_offsets(0x101FF)), (0x4FF,))
        self.assertEqual(tuple(elf.address_offsets(0x10200)), (0x100,))
        self.assertEqual(tuple(elf.address_offsets(0x100FF)), ())
        self.assertEqual(tuple(elf.address_offsets(0x10400)), ())

        self.assertEqual(
            tuple(elf.address_offsets(0x10100, 0x100)), (0x400,))
        self.assertEqual(tuple(elf.address_offsets(0x10100, 4)), (0x400,))
        self.assertEqual(tuple(elf.address_offsets(0x10120, 4)), (0x420,))
        self.assertEqual(tuple(elf.address_offsets(0x101FC, 4)), (0x4FC,))
        self.assertEqual(tuple(elf.address_offsets(0x10200, 4)), (0x100,))
        self.assertEqual(tuple(elf.address_offsets(0x10100, 0x200)), ())
        self.assertEqual(tuple(elf.address_offsets(0x10000, 0x800)), ())
        self.assertEqual(tuple(elf.address_offsets(0x100FC, 4)), ())
        self.assertEqual(tuple(elf.address_offsets(0x100FE, 4)), ())
        self.assertEqual(tuple(elf.address_offsets(0x101FE, 4)), ())
        self.assertEqual(tuple(elf.address_offsets(0x103FE, 4)), ())
        self.assertEqual(tuple(elf.address_offsets(0x10400, 4)), ())

class TestSectionFilter(unittest.TestCase):

    def test_section_filter(self):
        with open(os.path.join('test', 'testfiles_for_unittests',
                               'arm_exidx_test.so'), 'rb') as f:
            elf = ELFFile(f)
            self.assertEqual(len(list(elf.iter_sections())), 26)
            self.assertEqual(len(list(elf.iter_sections('SHT_REL'))), 2)
            self.assertEqual(len(list(elf.iter_sections('SHT_ARM_EXIDX'))), 1)
            self.assertTrue(elf.has_ehabi_info())


class TestSectionNames(unittest.TestCase):
    def test_no_section_name_string_table(self):
        # ELF64 relocatable with a null section, an empty PROGBITS section,
        # and e_shstrndx == SHN_UNDEF.
        ident = b'\x7fELF\x02\x01\x01'.ljust(16, b'\x00')
        header = struct.pack('<16sHHIQQQIHHHHHH', ident, 1, 62, 1,
                             0, 0, 64, 0, 64, 0, 0, 64, 2, 0)
        progbits = struct.pack('<IIQQQQIIQQ', 0, 1, 0, 0, 192, 0, 0, 0, 1, 0)
        elf = ELFFile(io.BytesIO(header + bytes(64) + progbits))

        self.assertEqual([(s['sh_type'], s.name) for s in elf.iter_sections()],
                         [('SHT_NULL', ''), ('SHT_PROGBITS', '')])


class TestIdentification(unittest.TestCase):
    def test_invalid_magic_resets_stream_position(self):
        stream = io.BytesIO(b'not an ELF file')

        with self.assertRaises(ELFError):
            ELFFile(stream)

        self.assertEqual(stream.tell(), 0)

    def test_load_from_path_closes_stream_on_parse_error(self):
        stream = io.BytesIO(b'not an ELF file')

        with patch('elftools.elf.elffile.open', return_value=stream, create=True), self.assertRaises(ELFError):
            ELFFile.load_from_path('invalid.elf')

        self.assertTrue(stream.closed)


if __name__ == '__main__':
    unittest.main()
