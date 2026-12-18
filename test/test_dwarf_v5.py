import os
import unittest

from elftools.elf.elffile import ELFFile


class TestDWARFv5(unittest.TestCase):
    def test_dwarfv5_parses(self):
        dwarfv5_basic = os.path.join('test', 'testfiles_for_unittests', 'dwarfv5_basic.elf')
        with open(dwarfv5_basic, 'rb') as f:
            elf = ELFFile(f)
            # DWARFv5 debugging information is detected.
            self.assertTrue(elf.has_dwarf_info())

            # Fetching DWARFInfo for DWARFv5 doesn't completely explode.
            dwarf = elf.get_dwarf_info()
            self.assertIsNotNone(dwarf)

    def test_dwarfv5_type_unit_signature(self):
        # Built with g++ -fdebug-types-section; in DWARF 5 the type units are
        # in .debug_info and referenced with DW_FORM_ref_sig8.
        path = os.path.join('test', 'testfiles_for_unittests', 'dwarfv5_type_units.elf')
        with open(path, 'rb') as f:
            dwarf = ELFFile(f).get_dwarf_info()
            var = next(die for cu in dwarf.iter_CUs() for die in cu.iter_DIEs()
                       if die.tag == 'DW_TAG_variable')
            self.assertEqual(var.attributes['DW_AT_type'].form, 'DW_FORM_ref_sig8')

            type_die = var.get_DIE_from_attribute('DW_AT_type')
            self.assertEqual(type_die.tag, 'DW_TAG_structure_type')
            self.assertEqual(type_die.attributes['DW_AT_name'].value, b'Point')


if __name__ == '__main__':
    unittest.main()
