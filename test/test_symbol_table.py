"""Symbol table decoding and buffer bounds."""
import struct
import unittest
from io import BytesIO
from tempfile import TemporaryFile
from types import SimpleNamespace
from unittest.mock import Mock

from elftools.common.exceptions import ELFParseError
from elftools.construct import Container
from elftools.elf.dynamic import _DynamicStringTable
from elftools.elf.sections import StringTableSection, SymbolTableSection
from elftools.elf.structs import ELFStructs


def make_symbol_table(data=None, strings=b'\0', *, elfclass=64,
                      little_endian=True, entsize=None):
    structs = ELFStructs(elfclass=elfclass, little_endian=little_endian)
    structs.create_basic_structs()
    structs.create_advanced_structs()
    if entsize is None:
        entsize = structs.Elf_Sym.sizeof()
    if data is None:
        data = bytes(entsize)
    elf = SimpleNamespace(stream=BytesIO(data), structs=structs)
    strtab = StringTableSection(Container(
        sh_offset=0, sh_size=len(strings), sh_flags=0, sh_addralign=1), '.strtab', elf)
    strtab.stream = BytesIO(strings)
    return SymbolTableSection(Container(
        sh_offset=0, sh_size=len(data), sh_entsize=entsize,
        sh_flags=0, sh_addralign=1), '.symtab', elf, strtab)


class TestSymbolTableBounds(unittest.TestCase):
    def test_invalid_ranges_rejected_before_read(self):
        for target in ('symbols', 'strings'):
            for factory in (BytesIO, TemporaryFile):
                for field, value in (
                    ('sh_offset', -1),
                    ('sh_offset', 2**64 - 1),
                    ('sh_offset', 25),
                    ('sh_size', -24),
                    ('sh_size', 48),
                    ('sh_size', 24 * (2**64 // 24)),
                ):
                    with (self.subTest(target=target, stream=factory.__name__,
                                       field=field, value=value), factory() as raw):
                        table = make_symbol_table()
                        section = table if target == 'symbols' else table.stringtable
                        raw.write(section.stream.getvalue())
                        raw.seek(0)
                        section.stream = Mock(wraps=raw)
                        section.stream.read.side_effect = AssertionError('Must reject before reading')
                        section.header[field] = value
                        with self.assertRaises(ELFParseError):
                            table.get_symbol(0)
                        with self.assertRaises(ELFParseError):
                            next(table.iter_symbols())
                        section.stream.read.assert_not_called()

    def test_short_reads(self):
        for target in ('symbols', 'strings'):
            with self.subTest(target=target):
                table = make_symbol_table()
                section = table if target == 'symbols' else table.stringtable
                data = section.stream.getvalue()
                section.stream = Mock(wraps=section.stream)
                section.stream.read.return_value = data[:-1]
                with self.assertRaisesRegex(ELFParseError, 'Expected .* bytes.*found'):
                    table.get_symbol(0)

    def test_truncated_after_construction(self):
        for target in ('symbols', 'strings'):
            with self.subTest(target=target):
                table = make_symbol_table()
                section = table if target == 'symbols' else table.stringtable
                section.stream.truncate(section['sh_size'] - 1)
                with self.assertRaises(ELFParseError):
                    list(table.iter_symbols())


class TestSymbolTableDecoding(unittest.TestCase):
    def test_matches_construct(self):
        # Exercise both byte orders, both layouts, all st_info/st_other byte
        # values, and named/unnamed section indices against the original parser.
        indices = (0, 42, 0xff00, 0xfff1, 0xfff2, 0xffff)
        names = (0, 1, 3, 6)
        for elfclass in (32, 64):
            value = 0x12345678 if elfclass == 32 else 0x123456789abcdef0
            size = 0x87654321 if elfclass == 32 else 0xfedcba9876543210
            for little_endian in (False, True):
                fmt = ('<' if little_endian else '>') + ('IIIBBH' if elfclass == 32 else 'IBBHQQ')
                for padding in (0, 8):
                    with self.subTest(elfclass=elfclass, little_endian=little_endian,
                                      padding=padding):
                        records = []
                        for byte in range(256):
                            name = names[byte % len(names)]
                            index = indices[byte % len(indices)]
                            fields = ((name, value, size, byte, 255 - byte, index)
                                      if elfclass == 32 else
                                      (name, byte, 255 - byte, index, value, size))
                            records.append(struct.pack(fmt, *fields) + b'\xa5' * padding)
                        table = make_symbol_table(
                            b''.join(records), b'\0name\0\xff\0', elfclass=elfclass,
                            little_endian=little_endian, entsize=len(records[0]))
                        self.assertEqual(table.num_symbols(), len(records))
                        singles = [table.get_symbol(i) for i in range(len(records))]
                        iterated = list(table.iter_symbols())
                        self.assertEqual(len(iterated), len(records))
                        for record, single, symbol in zip(records, singles, iterated):
                            expected = table.structs.Elf_Sym.parse(record)
                            name = table.stringtable.get_string(expected['st_name'])
                            self.assertEqual(single.entry, expected)
                            self.assertEqual(symbol.entry, expected)
                            self.assertEqual(single.name, name)
                            self.assertEqual(symbol.name, name)

    def test_symbols_do_not_share_mutable_containers(self):
        table = make_symbol_table(bytes(48))
        symbols = [table.get_symbol(0), table.get_symbol(0), table.get_symbol(1)]
        symbols.extend(table.iter_symbols())
        symbols[0].entry['st_value'] = 123
        symbols[0]['st_info']['type'] = 'changed'
        symbols[0]['st_other']['visibility'] = 'changed'
        for symbol in [*symbols[1:], table.get_symbol(0)]:
            self.assertIsInstance(symbol.entry, Container)
            self.assertIsInstance(symbol['st_info'], Container)
            self.assertIsInstance(symbol['st_other'], Container)
            self.assertEqual(symbol['st_value'], 0)
            self.assertEqual(symbol['st_info']['type'], 'STT_NOTYPE')
            self.assertEqual(symbol['st_other']['visibility'], 'STV_DEFAULT')

    def test_string_table_fallback(self):
        record = struct.pack('<IBBHQQ', 6, 0, 0, 0, 0, 0)
        for data, table_size, expected in (
            (b'prefixhello\0', 6, 'hello'),  # Name starts outside the table.
            (b'prefixhello\0', 8, 'hello'),  # Terminator is outside the table.
            (b'prefixhello', 11, ''),       # No terminator before EOF.
            (b'prefix', 6, ''),            # Name starts at EOF.
        ):
            with self.subTest(data=data, table_size=table_size):
                table = make_symbol_table(record, data)
                table.stringtable.header['sh_size'] = table_size
                self.assertEqual(table.get_symbol(0).name, expected)
                self.assertEqual(next(table.iter_symbols()).name, expected)

    def test_dynamic_string_table(self):
        table = make_symbol_table()
        table.stringtable = _DynamicStringTable(BytesIO(b'prefixhello\0'), 6)
        self.assertEqual(table.get_symbol(0).name, 'hello')
        self.assertEqual(next(table.iter_symbols()).name, 'hello')

    def test_empty_table_and_invalid_indices(self):
        for data in (b'', bytes(48)):
            with self.subTest(size=len(data)):
                table = make_symbol_table(data)
                self.assertEqual(len(list(table.iter_symbols())), table.num_symbols())
                for index in (-1, table.num_symbols(), 2**64):
                    with self.assertRaisesRegex(ELFParseError, 'Symbol index .* out of range'):
                        table.get_symbol(index)


if __name__ == '__main__':
    unittest.main()
