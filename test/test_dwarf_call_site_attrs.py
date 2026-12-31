#------------------------------------------------------------------------------
# elftools tests
#
# This code is in the public domain
#------------------------------------------------------------------------------
import os
import unittest

from elftools.dwarf.descriptions import (
    describe_attr_value,
    set_global_machine_arch,
)
from elftools.elf.elffile import ELFFile


class TestDWARF5CallSiteAttributes(unittest.TestCase):
    """ The DWARF 5 call site attributes that hold DWARF expressions should be
        described like their DW_AT_GNU_call_site_* counterparts.
    """
    def test_call_site_expressions(self):
        set_global_machine_arch('x64')
        path = os.path.join('test', 'testfiles_for_readelf',
                            'dwarf5-callsite.o.elf')
        descs = {}
        with open(path, 'rb') as f:
            dwarfinfo = ELFFile(f).get_dwarf_info()
            for cu in dwarfinfo.iter_CUs():
                for die in cu.iter_DIEs():
                    for name in ('DW_AT_call_target', 'DW_AT_call_data_value'):
                        if name in die.attributes:
                            descs.setdefault(name, []).append(
                                describe_attr_value(die.attributes[name], die,
                                                    cu.cu_offset))

        self.assertEqual(descs['DW_AT_call_target'],
            ['2 byte block: 76 0 \t(DW_OP_breg6 (rbp): 0)'] * 2)
        self.assertEqual(descs['DW_AT_call_data_value'], [
            '7 byte block: 73 0 31 24 73 0 22 \t(DW_OP_breg3 (rbx): 0; '
            + 'DW_OP_lit1; DW_OP_shl; DW_OP_breg3 (rbx): 0; DW_OP_plus)'])


if __name__ == '__main__':
    unittest.main()
