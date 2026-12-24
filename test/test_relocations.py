import os
import struct
import unittest
from io import BytesIO
from types import SimpleNamespace
from unittest.mock import Mock

from elftools.common.exceptions import ELFError, ELFParseError, ELFRelocationError
from elftools.construct import Container
from elftools.construct.core import Struct
from elftools.dwarf.dwarf_expr import DWARFExprParser
from elftools.elf.dynamic import DynamicSection, DynamicSegment
from elftools.elf.elffile import ELFFile
from elftools.elf.relocation import (
    Relocation,
    RelocationHandler,
    RelocationSection,
    RelocationTable,
)
from elftools.elf.sections import SymbolTableSection
from elftools.elf.structs import ELFStructs


class TestRelocation(unittest.TestCase):
    def _make_handler(self, arch):
        elf = Mock(spec=ELFFile)
        elf.get_machine_arch.return_value = arch
        elf.structs = ELFStructs(little_endian=True, elfclass=64)
        elf.structs.create_basic_structs()
        symtab = Mock(spec=SymbolTableSection)
        symtab.num_symbols.return_value = 1
        symtab.get_symbol.return_value = {'st_value': 0x100}
        return RelocationHandler(elf), symtab

    def test_find_relocations_duplicate_names(self):
        # Issue #564: verify relocation lookup for duplicate section names.
        # This does not test loading all of them through get_dwarf_info(),
        # which still selects only one DWARF section per name.
        path = os.path.join('test', 'testfiles_for_unittests', 'gmtime_r.o.elf')
        with open(path, 'rb') as f:
            elf = ELFFile(f)
            handler = RelocationHandler(elf)
            for name in ('.debug_info', '.debug_line'):
                sections = [(i, s) for i, s in enumerate(elf.iter_sections()) if s.name == name]
                self.assertGreater(len(sections), 1)
                relocated = 0
                for index, section in sections:
                    with self.subTest(name=name, section=index):
                        relocation = handler.find_relocations_for_section(section)
                        if relocation is not None:
                            # The returned relocation must target this particular
                            # section, not another section with the same name.
                            self.assertEqual(relocation['sh_info'], index)
                            relocated += 1
                # Every .debug_info has relocations, but only one .debug_line
                # does; lookup must return None for the remaining line sections.
                self.assertEqual(relocated, len(sections) if name == '.debug_info' else 1)

    def test_find_relocations_rela(self):
        path = os.path.join('test', 'testfiles_for_unittests', 'sample_exe64.elf')
        with open(path, 'rb') as f:
            elf = ELFFile(f)
            handler = RelocationHandler(elf)
            self.assertEqual(
                handler.find_relocations_for_section(elf.get_section_by_name('.plt')),
                elf.get_section_by_name('.rela.plt'))
            # .rela.dyn has sh_info == 0, which does not target the null section.
            self.assertIsNone(handler.find_relocations_for_section(elf.get_section(0)))

    def test_none_relocations(self):
        # Exercise every supported architecture, including both AArch64 codes
        # and both REL and RELA. NONE must ignore its symbol, offset and addend.
        cases = (
            ('x86', 0), ('x64', 0), ('MIPS', 0), ('ARM', 0),
            ('AArch64', 0), ('AArch64', 256), ('64-bit PowerPC', 0),
            ('IBM S/390', 0), ('Linux BPF - in-kernel virtual machine', 0),
            ('LoongArch', 0), ('RISC-V', 0),
        )
        targets = (
            (b'', 0, 0),
            (b'x\0', 0, 0),
            (b'abcdefgh', 0, 0),
            (b'x\0', 100, 100),
        )
        for arch, reloc_type in cases:
            for is_rela in (False, True):
                for data, offset, symbol in targets:
                    with self.subTest(arch=arch, type=reloc_type, rela=is_rela,
                                      data=data, offset=offset, symbol=symbol):
                        handler, symtab = self._make_handler(arch)
                        target = BytesIO(data)
                        stream = Mock(wraps=target)
                        entry = Container(r_info_type=reloc_type,
                                          r_info_sym=symbol, r_offset=offset)
                        if is_rela:
                            entry['r_addend'] = 123
                        reloc = Relocation(entry, handler.elffile)
                        handler._do_apply_relocation(stream, reloc, symtab)
                        self.assertEqual(stream.mock_calls, [])
                        self.assertEqual(symtab.mock_calls, [])
                        self.assertEqual(target.getvalue(), data)

    def test_non_none_relocation(self):
        handler, symtab = self._make_handler('x64')
        # R_X86_64_32 still resolves its symbol and writes S + A at r_offset.
        reloc = Relocation(Container(r_info_type=10, r_info_sym=0,
                                     r_offset=1, r_addend=0x23), handler.elffile)
        stream = BytesIO(b'\xaa\0\0\0\0\xbb')
        handler._do_apply_relocation(stream, reloc, symtab)
        self.assertEqual(stream.getvalue(), b'\xaa\x23\x01\0\0\xbb')
        symtab.get_symbol.assert_called_once_with(0)

    def test_unsupported_relocations(self):
        # A no-op code on one architecture must not be skipped on another.
        for arch, reloc_type in (('x64', 256), ('AArch64', 9999), ('<unknown>', 0)):
            with self.subTest(arch=arch, type=reloc_type):
                handler, symtab = self._make_handler(arch)
                reloc = Relocation(Container(r_info_type=reloc_type, r_info_sym=0,
                                             r_offset=0, r_addend=0), handler.elffile)
                with self.assertRaisesRegex(ELFRelocationError, 'Unsupported relocation type') as error:
                    handler._do_apply_relocation(BytesIO(), reloc, symtab)
                self.assertIn(f'type: {reloc_type}', str(error.exception))
                self.assertIn(f'for {arch}', str(error.exception))

    def test_unsupported_dynamic_relocation(self):
        # Issue #143: applying .rela.dyn requires dynamic-linker functionality
        # that the section relocation handler does not provide.
        path = os.path.join('test', 'testfiles_for_unittests', 'sample_exe64.elf')
        with open(path, 'rb') as f:
            elf = ELFFile(f)
            data = elf.get_section_by_name('.got').data()
            stream = BytesIO(data)
            relocs = elf.get_section_by_name('.rela.dyn')
            with self.assertRaisesRegex(
                    ELFRelocationError,
                    r'Unsupported relocation type: 6 \(R_X86_64_GLOB_DAT\) for x64'):
                RelocationHandler(elf).apply_section_relocations(stream, relocs)
            self.assertEqual(stream.getvalue(), data)

    def test_mips_composed_relocation_is_not_none(self):
        # MIPS64 has up to three operations in a single relocation entry.
        for type2, type3 in ((2, 0), (0, 2)):
            with self.subTest(type2=type2, type3=type3):
                handler, symtab = self._make_handler('MIPS')
                reloc = Relocation(Container(r_info_type=0, r_type2=type2,
                                             r_type3=type3, r_info_sym=0,
                                             r_offset=0, r_addend=0), handler.elffile)
                with self.assertRaisesRegex(ELFRelocationError, 'Unsupported relocation type'):
                    handler._do_apply_relocation(BytesIO(b'\0' * 4), reloc, symtab)

    def test_tls_offsets_in_debug_info(self):
        # The location of a thread-local variable in the debug info of an
        # object file is its offset in its TLS section. The offsets are the
        # ones objdump --dwarf=info shows.
        test_dir = os.path.join('test', 'testfiles_for_unittests')
        for filename, offsets in (
            ('tls_relocs_x64_gcc.o', {'first': 4, 'second': 0, 'buffer': 0}),
            ('tls_relocs_x64_clang.o', {'first': 0, 'second': 4, 'buffer': 0}),
            ('tls_relocs_i386_gcc.o', {'first': 4, 'second': 0, 'buffer': 0}),
        ):
            with (self.subTest(filename=filename),
                  open(os.path.join(test_dir, filename), 'rb') as f):
                dwarfinfo = ELFFile(f).get_dwarf_info()
                locations = {}
                for cu in dwarfinfo.iter_CUs():
                    parser = DWARFExprParser(cu.structs)
                    for die in cu.iter_DIEs():
                        if die.tag == 'DW_TAG_variable':
                            expr = parser.parse_expr(die.attributes['DW_AT_location'].value)
                            locations[die.attributes['DW_AT_name'].value.decode()] = expr[0].args[0]
                self.assertEqual(locations, offsets)

    def test_dynamic_segment(self):
        """Verify that we can process relocations on the PT_DYNAMIC segment without section headers"""

        test_dir = os.path.join('test', 'testfiles_for_unittests')
        with open(os.path.join(test_dir, 'x64_bad_sections.elf'), 'rb') as f:
            elff = ELFFile(f)

            for seg in elff.iter_segments():
                if isinstance(seg, DynamicSegment):
                    relos = seg.get_relocation_tables()
                    self.assertEqual(set(relos), {'JMPREL', 'RELA'})

    def test_dynamic_section(self):
        """Verify that we can parse relocations from the .dynamic section"""

        test_dir = os.path.join('test', 'testfiles_for_unittests')
        with open(os.path.join(test_dir, 'sample_exe64.elf'), 'rb') as f:
            elff = ELFFile(f)

            for sect in elff.iter_sections():
                if isinstance(sect, DynamicSection):
                    relos = sect.get_relocation_tables()
                    self.assertEqual(set(relos), {'JMPREL', 'RELA'})

    def test_dynamic_section_solaris(self):
        """Verify that we can parse relocations from the .dynamic section"""

        test_dir = os.path.join('test', 'testfiles_for_unittests')
        with open(os.path.join(test_dir, 'exe_solaris32_cc.elf'), 'rb') as f:
            elff = ELFFile(f)

            for sect in elff.iter_sections():
                if isinstance(sect, DynamicSection):
                    relos = sect.get_relocation_tables()
                    self.assertEqual(set(relos), {'JMPREL', 'REL'})


class TestRelocationTableDecoding(unittest.TestCase):
    """Relocation entries decoded with struct match the construct parser."""

    PREFIX = b'\xa5' * 32

    def _make_table(self, records, elfclass, little_endian, machine, is_rela,
                    size=None, tail=b''):
        structs = ELFStructs(little_endian=little_endian, elfclass=elfclass)
        structs.create_basic_structs()
        structs.create_advanced_structs(None, machine, None)
        data = self.PREFIX + b''.join(records) + tail
        stream = BytesIO(data)
        elf = SimpleNamespace(stream=stream, structs=structs)
        if size is None:
            size = sum(len(r) for r in records)
        table = RelocationTable(elf, len(self.PREFIX), size, is_rela)
        return table, stream, structs

    @staticmethod
    def _records(elfclass, little_endian, machine, is_rela, count=6):
        e = '<' if little_endian else '>'
        mips64 = elfclass == 64 and machine == 'EM_MIPS'
        word = 'I' if elfclass == 32 else 'Q'
        addends = (0, -1, -4, 2**31 - 1, -(2**31) if elfclass == 32 else -(2**63),
                   12345)
        records = []
        for i in range(count):
            offset = 0x1000 * (i + 1) + 0x2a
            if mips64:
                fields = (offset, 0x10203 * (i + 1), 0x80 + i, 3 + i, 5 + i, 7 + i)
                fmt = 'QIBBBB'
            else:
                info = ((0x1234 + i) << (8 if elfclass == 32 else 32)) | (i + 1)
                fields = (offset, info)
                fmt = word * 2
            if is_rela:
                fields += (addends[i % len(addends)],)
                fmt += 'i' if elfclass == 32 else 'q'
            records.append(struct.pack(e + fmt, *fields))
        return records

    def _check(self, table, stream, structs, records, is_rela):
        expected = [structs.Elf_Rela.parse(r) if is_rela else structs.Elf_Rel.parse(r)
                    for r in records]
        self.assertEqual(table.num_relocations(), len(records))
        iterated = list(table.iter_relocations())
        self.assertEqual(len(iterated), len(records))
        for i, (exp, got) in enumerate(zip(expected, iterated)):
            single = table.get_relocation(i)
            for reloc in (single, got):
                self.assertIsInstance(reloc.entry, Container)
                self.assertEqual(reloc.entry, exp)
                self.assertEqual(list(reloc.entry.items()), list(exp.items()))
                self.assertEqual([type(v) for v in reloc.entry.values()],
                                 [type(v) for v in exp.values()])
                self.assertEqual(reloc.is_RELA(), is_rela)
                self.assertEqual(repr(reloc), repr(Relocation(exp, reloc.elffile)))
        if is_rela and records:
            self.assertTrue(any(r['r_addend'] < 0 for r in iterated))

    def test_layouts_match_construct(self):
        for elfclass in (32, 64):
            for little_endian in (True, False):
                for machine in (None, 'EM_MIPS'):
                    for is_rela in (False, True):
                        with self.subTest(elfclass=elfclass, little_endian=little_endian,
                                          machine=machine, is_rela=is_rela):
                            records = self._records(elfclass, little_endian, machine, is_rela)
                            table, stream, structs = self._make_table(
                                records, elfclass, little_endian, machine, is_rela)
                            self._check(table, stream, structs, records, is_rela)

    def test_real_mips64_files(self):
        for filename in (os.path.join('test', 'testfiles_for_readelf', 'mips64-relocs-be.o.elf'),
                         os.path.join('test', 'testfiles_for_readelf', 'mips64-relocs-le.o.elf'),
                         os.path.join('test', 'testfiles_for_dwarfdump', 'dwarf_mips64el.o.elf')):
            with (self.subTest(filename=filename),
                  open(filename, 'rb') as f):
                elf = ELFFile(f)
                self.assertEqual(elf['e_machine'], 'EM_MIPS')
                tables = [s for s in elf.iter_sections()
                          if isinstance(s, RelocationSection)]
                self.assertTrue(tables)
                for table in tables:
                    raw = table.data()
                    esz = table.entry_size
                    for i, reloc in enumerate(table.iter_relocations()):
                        exp = table.entry_struct.parse(raw[i * esz:(i + 1) * esz])
                        self.assertEqual(list(reloc.entry.items()), list(exp.items()))
                        self.assertEqual(list(table.get_relocation(i).entry.items()),
                                         list(exp.items()))

    def test_decoding_does_not_depend_on_stream_position(self):
        # Like symbol tables (#653), entries are decoded from the cached
        # table bytes, so the stream position doesn't affect the result.
        records = self._records(64, True, None, True)
        table, stream, structs = self._make_table(records, 64, True, None, True,
                                                  tail=bytes(24))
        expected = [list(structs.Elf_Rela.parse(r).items()) for r in records]
        for pos in (0, 1, len(stream.getvalue())):
            stream.seek(pos)
            self.assertEqual([list(r.entry.items())
                              for r in table.iter_relocations()], expected)
            stream.seek(pos)
            self.assertEqual([list(table.get_relocation(i).entry.items())
                              for i in range(len(records))], expected)

    def test_indices_outside_table_use_original_behavior(self):
        records = self._records(64, False, None, True, count=3)
        # Extra bytes after the table: get_relocation() beyond the table still
        # reads them, and negative indices read the bytes before it.
        tail = records[0] + records[1]
        table, stream, structs = self._make_table(records, 64, False, None, True,
                                      tail=tail)
        data = stream.getvalue()
        esz = table.entry_size
        for i in (-1, 3, 4):
            with self.subTest(index=i):
                start = len(self.PREFIX) + i * esz
                exp = structs.Elf_Rela.parse(data[start:start + esz])
                self.assertEqual(list(table.get_relocation(i).entry.items()),
                                 list(exp.items()))
        with self.assertRaises(ELFParseError):
            table.get_relocation(10**6)

    def test_empty_and_truncated_tables(self):
        table, _, _ = self._make_table([], 32, True, None, False)
        self.assertEqual(table.num_relocations(), 0)
        self.assertEqual(list(table.iter_relocations()), [])

        # The declared table size extends past the end of the stream.
        records = self._records(32, True, None, True, count=2)
        full = sum(len(r) for r in records)
        table, _, structs = self._make_table(records, 32, True, None, True,
                                      size=full + 64)
        with self.assertRaises(ELFError):
            list(table.iter_relocations())
        self.assertEqual(list(table.get_relocation(0).entry.items()),
                         list(structs.Elf_Rela.parse(records[0]).items()))
        with self.assertRaises(ELFParseError):
            table.get_relocation(4)

        # A partial trailing entry is ignored by iteration.
        table, _, _ = self._make_table(records, 32, True, None, True,
                                      size=full + 3,
                                      tail=b'\x01\x02\x03')
        self.assertEqual(table.num_relocations(), 2)
        self.assertEqual(len(list(table.iter_relocations())), 2)

    def test_replaced_entry_struct_keeps_construct_parser(self):
        records = self._records(64, True, None, True, count=3)
        table, _, _ = self._make_table(records, 64, True, None, True)
        # Drop r_addend from the entry struct: entries become REL-like.
        replaced = Struct('Elf_Rela', *table.entry_struct.subcons[:4])
        table.entry_struct = replaced
        table.entry_size = replaced.sizeof()
        self.assertIsNone(table._reloc_decoder)
        relocs = [*table.iter_relocations(), table.get_relocation(0)]
        self.assertEqual(len(relocs), 5)
        for reloc in relocs:
            self.assertNotIn('r_addend', reloc.entry)
            self.assertFalse(reloc.is_RELA())


if __name__ == '__main__':
    unittest.main()
