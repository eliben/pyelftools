"""
A .gnu.version section with sh_entsize == 0 is reported as an ELFError.
"""
import os
import unittest
from io import BytesIO

from elftools.common.exceptions import ELFError
from elftools.elf.elffile import ELFFile


class TestZeroEntsizeVersym(unittest.TestCase):
    def test_num_symbols(self):
        path = os.path.join(os.path.dirname(__file__), 'testfiles_for_unittests',
                            'lib_versioned64.so.elf')
        with open(path, 'rb') as f:
            data = bytearray(f.read())
        elf = ELFFile(BytesIO(data))
        index = elf.get_section_index('.gnu.version')
        start = elf['e_shoff'] + index * elf['e_shentsize']
        # sh_entsize is the last 8 bytes of a 64-bit section header
        data[start + 56:start + 64] = bytes(8)

        section = ELFFile(BytesIO(data)).get_section(index)
        with self.assertRaises(ELFError):
            section.num_symbols()


if __name__ == '__main__':
    unittest.main()
