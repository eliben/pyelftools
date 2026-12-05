"""Symbol table decoding and buffer bounds."""
import unittest
from io import BytesIO
from tempfile import TemporaryFile
from types import SimpleNamespace
from unittest.mock import Mock

from elftools.common.exceptions import ELFParseError
from elftools.construct import Container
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


if __name__ == '__main__':
    unittest.main()
