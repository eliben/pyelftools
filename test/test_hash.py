#-------------------------------------------------------------------------------
# elftools tests
#
# Andreas Ziegler (andreas.ziegler@fau.de)
# This code is in the public domain
#-------------------------------------------------------------------------------
import io
import os
import struct
import unittest
import unittest.mock

from elftools.elf.elffile import ELFFile
from elftools.elf.hash import ELFHashTable, GNUHashTable, _SymbolTable


def build_elf_with_hash_chain(chain: int) -> bytes:
    """ Build a minimal ELF64 file with one symbol ("foo") and a .hash
        section with one bucket and two chains, where chains[1] is the given
        value. A value of 1 makes the chain point to itself, any value above
        1 makes it point outside of the table.
    """
    dynstr = b'\x00foo\x00'
    shstr = b'\x00.dynstr\x00.dynsym\x00.hash\x00.shstrtab\x00'
    nsyms = 2
    off_dynstr = 64
    off_dynsym = off_dynstr + len(dynstr)
    off_hash = off_dynsym + nsyms * 24
    # nbuckets=1, nchains=2, buckets=[1], chains=[0, chain]
    hashdata = struct.pack('<IIII', 1, 2, 1, 0) + struct.pack('<I', chain)
    off_shstr = off_hash + len(hashdata)
    off_shdr = off_shstr + len(shstr)
    off_shdr += (-off_shdr) % 8
    ehdr = struct.pack('<16sHHIQQQIHHHHHH',
                       b'\x7fELF\x02\x01\x01' + b'\x00' * 9,
                       3, 62, 1, 0, 0, off_shdr, 0, 64, 0, 0, 64, 5, 4)
    syms = b'\x00' * 24 + struct.pack('<IBBHQQ', 1, 0x12, 0, 1, 0, 0)

    def shdr(name, typ, off, size, link, info, align, entsize):
        return struct.pack('<IIQQQQIIQQ', name, typ, 0, 0, off, size,
                           link, info, align, entsize)

    shdrs = b''.join([
        b'\x00' * 64,
        shdr(1, 3, off_dynstr, len(dynstr), 0, 0, 1, 0),
        shdr(9, 11, off_dynsym, nsyms * 24, 1, 1, 8, 24),
        shdr(17, 5, off_hash, len(hashdata), 2, 0, 8, 4),
        shdr(23, 3, off_shstr, len(shstr), 0, 0, 1, 0),
    ])
    data = bytearray(ehdr + dynstr + syms + hashdata + shstr)
    data += b'\x00' * (off_shdr - len(data))
    return bytes(data) + shdrs


class TestELFHash(unittest.TestCase):
    """ Tests for the ELF hash table.
    """

    def test_elf_hash(self):
        """ Verify correctness of ELF hashing function. The expected values
            were computed with the C implementation from the glibc source code.
        """
        self.assertEqual(ELFHashTable.elf_hash(''), 0x00000000)
        self.assertEqual(ELFHashTable.elf_hash('main'), 0x000737fe)
        self.assertEqual(ELFHashTable.elf_hash('printf'), 0x077905a6)
        self.assertEqual(ELFHashTable.elf_hash('exit'), 0x0006cf04)
        self.assertEqual(ELFHashTable.elf_hash('ïó®123'), 0x0efddae3)
        self.assertEqual(ELFHashTable.elf_hash(b'\xe4\xbd\xa0\xe5\xa5\xbd'),
                         0x0f07f00d)

    def test_get_number_of_syms(self):
        """ Verify we can get get the number of symbols from an ELF hash
            section.
        """
        with open(os.path.join('test', 'testfiles_for_unittests',
                               'aarch64_super_stripped.elf'), 'rb') as f:
            elf = ELFFile(f)
            dynamic_segment = None
            for segment in elf.iter_segments():
                if segment.header.p_type == 'PT_DYNAMIC':
                    dynamic_segment = segment
                    break

            _, hash_offset = dynamic_segment.get_table_offset('DT_HASH')

            hash_section = ELFHashTable(elf, hash_offset, None, dynamic_segment)
            self.assertIsNotNone(hash_section)
            self.assertEqual(hash_section.get_number_of_symbols(), 4)

    def test_get_symbol(self):
        """ Verify we can get a specific symbol from an ELF hash section.
        """
        path = os.path.join('test', 'testfiles_for_unittests',
                            'simple_mipsel.elf')
        with open(path, 'rb') as f:
            elf = ELFFile(f)
            hash_section = elf.get_section_by_name('.hash')
            self.assertIsNotNone(hash_section)
            symbol_main = hash_section.get_symbol('main')
            self.assertIsNotNone(symbol_main)
            self.assertEqual(symbol_main['st_value'], 0x400790)

    def test_get_symbol_malformed_chain(self):
        """ Verify that a chain which points to itself, or outside of the
            table, ends the lookup instead of hanging or raising.
        """
        for chain in (1, 5):
            with self.subTest(chain=chain):
                elf = ELFFile(io.BytesIO(build_elf_with_hash_chain(chain)))
                hash_section = elf.get_section_by_name('.hash')
                self.assertIsNotNone(hash_section)
                self.assertIsNotNone(hash_section.get_symbol('foo'))
                self.assertIsNone(hash_section.get_symbol('bar'))

    def test_empty_table_without_header(self):
        """ Verify we can handle an empty (0 byte) ELF hash section.
        """
        elffile = unittest.mock.MagicMock(ELFFile)
        symboltable = unittest.mock.MagicMock(_SymbolTable)
        empty_hash_section = ELFHashTable(elffile, 0, 0, symboltable)
        self.assertEqual(empty_hash_section.get_number_of_symbols(), 0)
        self.assertEqual(empty_hash_section.params['nbuckets'], 0)


class TestGNUHash(unittest.TestCase):
    """ Tests for the GNU hash table.
    """

    def test_gnu_hash(self):
        """ Verify correctness of GNU hashing function. The expected values
            were computed with the C implementation from the glibc source code.
        """
        self.assertEqual(GNUHashTable.gnu_hash(''), 0x00001505)
        self.assertEqual(GNUHashTable.gnu_hash('main'), 0x7c9a7f6a)
        self.assertEqual(GNUHashTable.gnu_hash('printf'), 0x156b2bb8)
        self.assertEqual(GNUHashTable.gnu_hash('exit'), 0x7c967e3f)
        self.assertEqual(GNUHashTable.gnu_hash('ïó®123'), 0x8025a693)
        self.assertEqual(GNUHashTable.gnu_hash(b'\xe4\xbd\xa0\xe5\xa5\xbd'),
                         0x296eec2d)

    def test_get_number_of_syms(self):
        """ Verify we can get get the number of symbols from a GNU hash
            section.
        """

        with open(os.path.join('test', 'testfiles_for_unittests',
                               'lib_versioned64.so.elf'), 'rb') as f:
            elf = ELFFile(f)
            hash_section = elf.get_section_by_name('.gnu.hash')
            self.assertIsNotNone(hash_section)
            self.assertEqual(hash_section.get_number_of_symbols(), 24)

    def test_get_symbol(self):
        """ Verify we can get a specific symbol from a GNU hash section.
        """
        with open(os.path.join('test', 'testfiles_for_unittests',
                               'lib_versioned64.so.elf'), 'rb') as f:
            elf = ELFFile(f)
            hash_section = elf.get_section_by_name('.gnu.hash')
            self.assertIsNotNone(hash_section)
            symbol_f1 = hash_section.get_symbol('function1_ver1_1')
            self.assertIsNotNone(symbol_f1)
            self.assertEqual(symbol_f1['st_value'], 0x9a2)

    def test_get_symbol_hash_collision(self):
        path = os.path.join('test', 'testfiles_for_unittests',
                            'gnu_hash_collision.so.elf')
        with open(path, 'rb') as f:
            elf = ELFFile(f)
            hash_section = elf.get_section_by_name('.gnu.hash')
            # Both names have the same GNU hash, so lookup must continue
            # along the chain after a candidate's name does not match.
            for name in ('ab', 'bA'):
                with self.subTest(name=name):
                    symbol = hash_section.get_symbol(name)
                    self.assertIsNotNone(symbol)
                    self.assertEqual(symbol.name, name)

    def test_get_symbol_big_endian(self):
        """ Verify we can get a specific symbol from a GNU hash section in a
            big-endian file.
        """
        with open(os.path.join('test', 'testfiles_for_unittests',
                               'aarch64_be_gnu_hash.so.elf'), 'rb') as f:
            elf = ELFFile(f)
            self.assertFalse(elf.little_endian)
            hash_section = elf.get_section_by_name('.gnu.hash')
            self.assertIsNotNone(hash_section)
            symbol_f1 = hash_section.get_symbol('caller')
            self.assertIsNotNone(symbol_f1)
            self.assertEqual(symbol_f1['st_value'], 0x5a4)
