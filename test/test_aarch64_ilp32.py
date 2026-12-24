#-------------------------------------------------------------------------------
# elftools tests
#
# Relocations of AArch64 ILP32 (ELFCLASS32) object files
#
# aarch64_ilp32_eh.o.elf is built from aarch64_ilp32.c with
# clang --target=aarch64-linux-gnu_ilp32 -g -ffreestanding
#       -fasynchronous-unwind-tables -c
#
# This code is in the public domain
#-------------------------------------------------------------------------------
import os
import unittest

from elftools.dwarf.callframe import FDE
from elftools.elf.elffile import ELFFile

TESTFILE = os.path.join('test', 'testfiles_for_unittests', 'aarch64_ilp32_eh.o.elf')


class TestAArch64ILP32(unittest.TestCase):
    def test_dwarf_sections_are_relocated(self):
        with open(TESTFILE, 'rb') as f:
            elffile = ELFFile(f)
            self.assertEqual(elffile.elfclass, 32)
            dwarfinfo = elffile.get_dwarf_info()
            cu = next(dwarfinfo.iter_CUs())
            # Names are resolved through relocated .debug_str_offsets entries
            functions = [die for die in cu.iter_DIEs() if die.tag == 'DW_TAG_subprogram']
            self.assertEqual([die.attributes['DW_AT_name'].value for die in functions],
                             [b'add', b'twice'])
            # R_AARCH64_P32_PREL32 in .eh_frame
            self.assertEqual(
                [entry['initial_location'] for entry in dwarfinfo.EH_CFI_entries()
                 if isinstance(entry, FDE)],
                [0, 0x34])


if __name__ == '__main__':
    unittest.main()
