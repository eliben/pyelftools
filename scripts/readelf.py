#!/usr/bin/env python
#-------------------------------------------------------------------------------
# scripts/readelf.py
#
# A clone of 'readelf' in Python, based on the pyelftools library
#
# Eli Bendersky (eliben@gmail.com)
# This code is in the public domain
#-------------------------------------------------------------------------------
from __future__ import annotations

import argparse
import itertools
import os
import re
import sys
import traceback
from functools import cached_property
from typing import IO, TYPE_CHECKING

# For running from development directory. It should take precedence over the
# installed pyelftools.
sys.path.insert(0, '.')


from elftools import __version__
from elftools.common.exceptions import ELFError
from elftools.common.utils import bytes2str
from elftools.dwarf.callframe import CIE, FDE, ZERO
from elftools.dwarf.constants import DW_LNE_define_file, DW_LNS_copy, DW_LNS_set_file
from elftools.dwarf.descriptions import (
    describe_attr_value,
    describe_CFI_CFA_rule,
    describe_CFI_instructions,
    describe_CFI_register_rule,
    describe_DWARF_expr,
    describe_reg_name,
    set_global_machine_arch,
)
from elftools.dwarf.enums import ENUM_DW_UT
from elftools.dwarf.locationlists import BaseAddressEntry as LocBaseAddressEntry
from elftools.dwarf.locationlists import (
    LocationEntry,
    LocationListsPair,
    LocationParser,
    LocationViewPair,
)
from elftools.dwarf.ranges import BaseAddressEntry as RangeBaseAddressEntry
from elftools.dwarf.ranges import RangeEntry, RangeListsPair
from elftools.ehabi.ehabiinfo import (
    CannotUnwindEHABIEntry,
    CorruptEHABIEntry,
    GenericEHABIEntry,
)
from elftools.elf.constants import E_FLAGS, E_FLAGS_MASKS, SH_FLAGS, SHN_INDICES
from elftools.elf.descriptions import (
    describe_attr_tag_arm,
    describe_attr_tag_riscv,
    describe_dt_flags,
    describe_dt_flags_1,
    describe_dyn_tag,
    describe_e_machine,
    describe_e_type,
    describe_e_version_numeric,
    describe_ei_class,
    describe_ei_data,
    describe_ei_osabi,
    describe_ei_version,
    describe_note,
    describe_p_flags,
    describe_p_type,
    describe_reloc_type,
    describe_rh_flags,
    describe_sh_flags,
    describe_sh_type,
    describe_symbol_bind,
    describe_symbol_other,
    describe_symbol_shndx,
    describe_symbol_type,
    describe_ver_flags,
)
from elftools.elf.dynamic import DynamicSection
from elftools.elf.elffile import ELFFile
from elftools.elf.enums import ENUM_D_TAG
from elftools.elf.gnuversions import (
    GNUVerDefSection,
    GNUVerNeedSection,
    GNUVerSymSection,
)
from elftools.elf.relocation import RelocationSection
from elftools.elf.sections import (
    ARMAttribute,
    NoteSection,
    SymbolTableIndexSection,
    SymbolTableSection,
)
from elftools.elf.segments import InterpSegment

if TYPE_CHECKING:
    from elftools.construct.lib.container import Container
    from elftools.dwarf.compileunit import CompileUnit
    from elftools.dwarf.dwarfinfo import DWARFInfo
    from elftools.elf.sections import Section


def _get_cu_base(cu: CompileUnit):
    top_die = cu.get_top_DIE()
    attr = top_die.attributes
    if 'DW_AT_low_pc' in attr:
        return attr['DW_AT_low_pc'].value
    elif 'DW_AT_entry_pc' in attr:
        return attr['DW_AT_entry_pc'].value
    elif 'DW_AT_ranges' in attr:
        # Rare case but happens: rangelist in the top DIE.
        # If there is a base or at least one absolute entry,
        # this will give us the base IP for the CU.
        rl = cu.dwarfinfo.range_lists().get_range_list_at_offset(attr['DW_AT_ranges'].value, cu)
        base_ip = None
        for r in rl:
            if isinstance(r, RangeBaseAddressEntry):
                ip = r.base_address
            elif isinstance(r, RangeEntry) and r.is_absolute:
                ip = r.begin_offset
            else:
                ip = None
            if ip is not None and (base_ip is None or ip < base_ip):
                base_ip = ip
        if base_ip is None:
            raise ValueError("Can't find the base IP (low_pc) for a CU")
        return base_ip
    else:
        raise ValueError("Can't find the base IP (low_pc) for a CU")

# Matcher for all control characters, for transforming them into "^X" form when
# formatting symbol names for display.
_CONTROL_CHAR_RE = re.compile(r'[\x01-\x1f]')

def _format_symbol_name(s: str) -> str:
    return _CONTROL_CHAR_RE.sub(lambda match: '^' + chr(0x40 + ord(match[0])), s)

class ReadElf:
    """ display_* methods are used to emit output into the output stream
    """
    def __init__(self, file: IO[bytes], output: IO[str]) -> None:
        """ file:
                stream object with the ELF file to read

            output:
                output stream to write to
        """
        self.elffile = ELFFile(file)
        self.output = output

    def display_file_header(self) -> None:
        """ Display the ELF file header
        """
        self._emitline('ELF Header:')
        self._emit('  Magic:   ')
        self._emit(' '.join(f'{b:02x}'
                   for b in self.elffile.e_ident_raw))
        self._emitline('      ')
        header = self.elffile.header
        e_ident = header['e_ident']
        self._emitline('  Class:                             {}'.format(describe_ei_class(e_ident['EI_CLASS'])))
        self._emitline('  Data:                              {}'.format(describe_ei_data(e_ident['EI_DATA'])))
        self._emitline('  Version:                           {}'.format(describe_ei_version(e_ident['EI_VERSION'])))
        self._emitline('  OS/ABI:                            {}'.format(describe_ei_osabi(e_ident['EI_OSABI'])))
        self._emitline(
            f"  ABI Version:                       {e_ident['EI_ABIVERSION']:d}"
        )
        self._emitline('  Type:                              {}'.format(describe_e_type(header['e_type'], self.elffile)))
        self._emitline('  Machine:                           {}'.format(describe_e_machine(header['e_machine'])))
        self._emitline('  Version:                           {}'.format(describe_e_version_numeric(header['e_version'])))
        self._emitline('  Entry point address:               {}'.format(self._format_hex(header['e_entry'])))
        self._emit('  Start of program headers:          {}'.format(header['e_phoff']))
        self._emitline(' (bytes into file)')
        self._emit('  Start of section headers:          {}'.format(header['e_shoff']))
        self._emitline(' (bytes into file)')
        self._emitline('  Flags:                             {}{}'.format(self._format_hex(header['e_flags']),
                self.decode_flags(header['e_flags'])))
        self._emitline('  Size of this header:               {} (bytes)'.format(header['e_ehsize']))
        self._emitline('  Size of program headers:           {} (bytes)'.format(header['e_phentsize']))
        self._emitline('  Number of program headers:         {}'.format(header['e_phnum']))
        self._emitline('  Size of section headers:           {} (bytes)'.format(header['e_shentsize']))
        self._emit('  Number of section headers:         {}'.format(header['e_shnum']))
        if header['e_shnum'] == 0 and self.elffile.num_sections() != 0:
            self._emitline(f' ({int(self.elffile.num_sections())})')
        else:
            self._emitline('')
        self._emit('  Section header string table index: {}'.format(header['e_shstrndx']))
        if header['e_shstrndx'] == SHN_INDICES.SHN_XINDEX:
            self._emitline(f' ({int(self.elffile.get_shstrndx())})')
        else:
            self._emitline('')

    def decode_flags(self, flags: int) -> str:
        description = ""
        if self.elffile['e_machine'] == "EM_ARM":
            eabi = flags & E_FLAGS.EF_ARM_EABIMASK
            flags &= ~E_FLAGS.EF_ARM_EABIMASK

            if flags & E_FLAGS.EF_ARM_RELEXEC:
                description += ', relocatable executabl'
                flags &= ~E_FLAGS.EF_ARM_RELEXEC

            if eabi == E_FLAGS.EF_ARM_EABI_VER5:
                EF_ARM_KNOWN_FLAGS = E_FLAGS.EF_ARM_ABI_FLOAT_SOFT|E_FLAGS.EF_ARM_ABI_FLOAT_HARD|E_FLAGS.EF_ARM_LE8|E_FLAGS.EF_ARM_BE8
                description += ', Version5 EABI'
                if flags & E_FLAGS.EF_ARM_ABI_FLOAT_SOFT:
                    description += ", soft-float ABI"
                elif flags & E_FLAGS.EF_ARM_ABI_FLOAT_HARD:
                    description += ", hard-float ABI"

                if flags & E_FLAGS.EF_ARM_BE8:
                    description += ", BE8"
                elif flags & E_FLAGS.EF_ARM_LE8:
                    description += ", LE8"

                if flags & ~EF_ARM_KNOWN_FLAGS:
                    description += ', <unknown>'
            else:
                description += ', <unrecognized EABI>'

        elif self.elffile['e_machine'] == 'EM_PPC64':
            if flags & E_FLAGS.EF_PPC64_ABI_V2:
                description += ', abiv2'

        elif self.elffile['e_machine'] == "EM_MIPS":
            if flags & E_FLAGS.EF_MIPS_NOREORDER:
                description += ", noreorder"
            if flags & E_FLAGS.EF_MIPS_PIC:
                description += ", pic"
            if flags & E_FLAGS.EF_MIPS_CPIC:
                description += ", cpic"
            if (flags & E_FLAGS.EF_MIPS_ABI2):
                description += ", abi2"
            if (flags & E_FLAGS.EF_MIPS_32BITMODE):
                description += ", 32bitmode"
            if (flags & E_FLAGS_MASKS.EFM_MIPS_ABI_O32):
                description += ", o32"
            elif (flags & E_FLAGS_MASKS.EFM_MIPS_ABI_O64):
                description += ", o64"
            elif (flags & E_FLAGS_MASKS.EFM_MIPS_ABI_EABI32):
                description += ", eabi32"
            elif (flags & E_FLAGS_MASKS.EFM_MIPS_ABI_EABI64):
                description += ", eabi64"
            if (flags & E_FLAGS.EF_MIPS_ARCH) == E_FLAGS.EF_MIPS_ARCH_1:
                description += ", mips1"
            if (flags & E_FLAGS.EF_MIPS_ARCH) == E_FLAGS.EF_MIPS_ARCH_2:
                description += ", mips2"
            if (flags & E_FLAGS.EF_MIPS_ARCH) == E_FLAGS.EF_MIPS_ARCH_3:
                description += ", mips3"
            if (flags & E_FLAGS.EF_MIPS_ARCH) == E_FLAGS.EF_MIPS_ARCH_4:
                description += ", mips4"
            if (flags & E_FLAGS.EF_MIPS_ARCH) == E_FLAGS.EF_MIPS_ARCH_5:
                description += ", mips5"
            if (flags & E_FLAGS.EF_MIPS_ARCH) == E_FLAGS.EF_MIPS_ARCH_32R2:
                description += ", mips32r2"
            if (flags & E_FLAGS.EF_MIPS_ARCH) == E_FLAGS.EF_MIPS_ARCH_64R2:
                description += ", mips64r2"
            if (flags & E_FLAGS.EF_MIPS_ARCH) == E_FLAGS.EF_MIPS_ARCH_32:
                description += ", mips32"
            if (flags & E_FLAGS.EF_MIPS_ARCH) == E_FLAGS.EF_MIPS_ARCH_64:
                description += ", mips64"

        elif self.elffile['e_machine'] == "EM_RISCV":
            if flags & E_FLAGS.EF_RISCV_RVC:
                description += ", RVC"
            if (flags & E_FLAGS.EF_RISCV_RVE):
                description += ", RVE"
            if (flags & E_FLAGS.EF_RISCV_TSO):
                description += ", TSO"
            if (flags & E_FLAGS.EF_RISCV_FLOAT_ABI) == E_FLAGS.EF_RISCV_FLOAT_ABI_SOFT:
                description += ", soft-float ABI"
            if (flags & E_FLAGS.EF_RISCV_FLOAT_ABI) == E_FLAGS.EF_RISCV_FLOAT_ABI_SINGLE:
                description += ", single-float ABI"
            if (flags & E_FLAGS.EF_RISCV_FLOAT_ABI) == E_FLAGS.EF_RISCV_FLOAT_ABI_DOUBLE:
                description += ", double-float ABI"
            if (flags & E_FLAGS.EF_RISCV_FLOAT_ABI) == E_FLAGS.EF_RISCV_FLOAT_ABI_QUAD:
                description += ", quad-float ABI"

        elif self.elffile['e_machine'] == "EM_LOONGARCH":
            if (flags & E_FLAGS.EF_LOONGARCH_ABI_MODIFIER_MASK) == E_FLAGS.EF_LOONGARCH_ABI_SOFT_FLOAT:
                description += ", SOFT-FLOAT"
            if (flags & E_FLAGS.EF_LOONGARCH_ABI_MODIFIER_MASK) == E_FLAGS.EF_LOONGARCH_ABI_SINGLE_FLOAT:
                description += ", SINGLE-FLOAT"
            if (flags & E_FLAGS.EF_LOONGARCH_ABI_MODIFIER_MASK) == E_FLAGS.EF_LOONGARCH_ABI_DOUBLE_FLOAT:
                description += ", DOUBLE-FLOAT"
            if (flags & E_FLAGS.EF_LOONGARCH_OBJABI_MASK) == E_FLAGS.EF_LOONGARCH_OBJABI_V0:
                description += ", OBJ-v0"
            if (flags & E_FLAGS.EF_LOONGARCH_OBJABI_MASK) == E_FLAGS.EF_LOONGARCH_OBJABI_V1:
                description += ", OBJ-v1"

        return description

    def display_program_headers(self, show_heading: bool = True) -> None:
        """ Display the ELF program headers.
            If show_heading is True, displays the heading for this information
            (Elf file type is...)
        """
        self._emitline()
        if self.elffile.num_segments() == 0:
            self._emitline('There are no program headers in this file.')
            return

        elfheader = self.elffile.header
        if show_heading:
            self._emitline('Elf file type is {}'.format(describe_e_type(elfheader['e_type'], self.elffile)))
            self._emitline('Entry point is {}'.format(self._format_hex(elfheader['e_entry'])))
            # readelf weirness - why isn't e_phoff printed as hex? (for section
            # headers, it is...)
            self._emitline('There are {} program headers, starting at offset {}'.format(
                self.elffile.num_segments(), elfheader['e_phoff']))
            self._emitline()

        self._emitline('Program Headers:')

        # Now comes the table of program headers with their attributes. Note
        # that due to different formatting constraints of 32-bit and 64-bit
        # addresses, there are some conditions on elfclass here.
        #
        # First comes the table heading
        #
        if self.elffile.elfclass == 32:
            self._emitline('  Type           Offset   VirtAddr   PhysAddr   FileSiz MemSiz  Flg Align')
        else:
            self._emitline('  Type           Offset             VirtAddr           PhysAddr')
            self._emitline('                 FileSiz            MemSiz              Flags  Align')

        # Now the entries
        #
        for segment in self.elffile.iter_segments():
            self._emit(f"  {describe_p_type(segment['p_type']):14} ")

            if self.elffile.elfclass == 32:
                self._emitline(
                    f"{self._format_hex(segment['p_offset'], fieldsize=6)} "
                    f"{self._format_hex(segment['p_vaddr'], fullhex=True)} "
                    f"{self._format_hex(segment['p_paddr'], fullhex=True)} "
                    f"{self._format_hex(segment['p_filesz'], fieldsize=5)} "
                    f"{self._format_hex(segment['p_memsz'], fieldsize=5)} "
                    f"{describe_p_flags(segment['p_flags']):<3} "
                    f"{self._format_hex(segment['p_align'])}"
                )
            else: # 64
                self._emitline('{} {} {}'.format(
                    self._format_hex(segment['p_offset'], fullhex=True),
                    self._format_hex(segment['p_vaddr'], fullhex=True),
                    self._format_hex(segment['p_paddr'], fullhex=True)))
                # lead0x is False for p_align to mimic readelf.
                # No idea why the difference from 32-bit mode :-|
                self._emitline(
                    f"                 "
                    f"{self._format_hex(segment['p_filesz'], fullhex=True)} "
                    f"{self._format_hex(segment['p_memsz'], fullhex=True)}  "
                    f"{describe_p_flags(segment['p_flags']):<3}    "
                    f"{self._format_hex(segment['p_align'], lead0x=False)}"
                )

            if isinstance(segment, InterpSegment):
                self._emitline(f'      [Requesting program interpreter: {segment.get_interp_name()}]')

        # Sections to segments mapping
        #
        if self.elffile.num_sections() == 0:
            # No sections? We're done
            return

        self._emitline('\n Section to Segment mapping:')
        self._emitline('  Segment Sections...')

        for nseg, segment in enumerate(self.elffile.iter_segments()):
            self._emit(f'   {int(nseg):02d}     ')

            for section in self.elffile.iter_sections():
                if (    not section.is_null() and
                        not ((section['sh_flags'] & SH_FLAGS.SHF_TLS) != 0 and
                             section['sh_type'] == 'SHT_NOBITS' and
                             segment['p_type'] != 'PT_TLS') and
                        segment.section_in_segment(section)):
                    self._emit(f'{section.name} ')

            self._emitline('')

    def display_section_headers(self, show_heading: bool = True) -> None:
        """ Display the ELF section headers
        """
        elfheader = self.elffile.header
        if show_heading:
            self._emitline('There are {} section headers, starting at offset {}'.format(
                elfheader['e_shnum'], self._format_hex(elfheader['e_shoff'])))

        if self.elffile.num_sections() == 0:
            self._emitline('There are no sections in this file.')
            return

        self._emitline('\nSection Header%s:' % (
            's' if self.elffile.num_sections() > 1 else ''))

        # Different formatting constraints of 32-bit and 64-bit addresses
        #
        if self.elffile.elfclass == 32:
            self._emitline('  [Nr] Name              Type            Addr     Off    Size   ES Flg Lk Inf Al')
        else:
            self._emitline('  [Nr] Name              Type             Address           Offset')
            self._emitline('       Size              EntSize          Flags  Link  Info  Align')

        # Now the entries
        #
        for nsec, section in enumerate(self.elffile.iter_sections()):
            self._emit(
                f"  [{nsec:2d}] {section.name:<17.17} "
                f"{describe_sh_type(section['sh_type']):<15.15} "
            )

            if self.elffile.elfclass == 32:
                self._emitline(
                    f"{self._format_hex(section['sh_addr'], fieldsize=8, lead0x=False)} "
                    f"{self._format_hex(section['sh_offset'], fieldsize=6, lead0x=False)} "
                    f"{self._format_hex(section['sh_size'], fieldsize=6, lead0x=False)} "
                    f"{self._format_hex(section['sh_entsize'], fieldsize=2, lead0x=False)} "
                    f"{describe_sh_flags(section['sh_flags']):>3} "
                    f"{section['sh_link']:>2} {section['sh_info']:>3} "
                    f"{section['sh_addralign']:>2}"
                )
            else: # 64
                self._emitline(' {}  {}'.format(
                    self._format_hex(section['sh_addr'], fullhex=True, lead0x=False),
                    self._format_hex(section['sh_offset'],
                        fieldsize=16 if section['sh_offset'] > 0xffffffff else 8,
                        lead0x=False)))
                self._emitline(
                    f"       "
                    f"{self._format_hex(section['sh_size'], fullhex=True, lead0x=False)}  "
                    f"{self._format_hex(section['sh_entsize'], fullhex=True, lead0x=False)} "
                    f"{describe_sh_flags(section['sh_flags']):>3}      "
                    f"{section['sh_link']:>2}   {section['sh_info']:>3}     "
                    f"{section['sh_addralign']}"
                )

        self._emitline('Key to Flags:')
        self._emitline('  W (write), A (alloc), X (execute), M (merge),'
                       ' S (strings), I (info),')
        self._emitline('  L (link order), O (extra OS processing required),'
                       ' G (group), T (TLS),')
        self._emitline('  C (compressed), x (unknown), o (OS specific),'
                       ' E (exclude),')
        self._emit('  ')
        if self.elffile['e_machine'] == 'EM_ARM':
            self._emit('y (purecode), ')
        self._emitline('p (processor specific)')

    def display_symbol_tables(self) -> None:
        """ Display the symbol tables contained in the file
        """
        symbol_tables = [(idx, s) for idx, s in enumerate(self.elffile.iter_sections())
                         if isinstance(s, SymbolTableSection)]

        if not symbol_tables and self.elffile.num_sections() == 0:
            self._emitline('')
            self._emitline('Dynamic symbol information is not available for'
                           ' displaying symbols.')

        for section_index, section in symbol_tables:
            if not isinstance(section, SymbolTableSection):
                continue

            if section['sh_entsize'] == 0:
                self._emitline(f"\nSymbol table '{section.name}' has a sh_entsize of zero!")
                continue

            symbol_count = section.num_symbols()
            self._emitline(
                f"\nSymbol table '{section.name}' contains {symbol_count:d} "
                f"{'entry' if symbol_count == 1 else 'entries'}:"
            )

            if self.elffile.elfclass == 32:
                self._emitline('   Num:    Value  Size Type    Bind   Vis      Ndx Name')
            else: # 64
                self._emitline('   Num:    Value          Size Type    Bind   Vis      Ndx Name')

            versym = self._version_sections.get(section_index)
            for nsym, symbol in enumerate(section.iter_symbols()):
                version_info = ''
                # readelf doesn't display version info for Solaris versioning
                if (section['sh_type'] == 'SHT_DYNSYM' and
                        versym is not None and versym.is_gnu):
                    version = versym.get_symbol_version(nsym)
                    if (version is not None and version['name'] != symbol.name and
                        version['index'] not in ('VER_NDX_LOCAL',
                                                 'VER_NDX_GLOBAL')):
                        if version['filename']:
                            # external symbol
                            version_info = f"@{version['name']} ({int(version['index'])})"
                        else:
                            # internal symbol
                            if version['hidden']:
                                version_info = '@{name}'.format(**version)
                            else:
                                version_info = '@@{name}'.format(**version)

                symbol_name = symbol.name
                # Print section names for STT_SECTION symbols as readelf does
                if (symbol['st_info']['type'] == 'STT_SECTION'
                    and symbol['st_shndx'] != 'SHN_UNDEF'
                    and symbol['st_shndx'] < self.elffile.num_sections()
                    and symbol['st_name'] == 0):
                    symbol_name = self.elffile.get_section(symbol['st_shndx']).name

                # symbol names are truncated to 25 chars, similarly to readelf
                symbol_size = (
                    f"{symbol['st_size']:5d}"
                    if symbol['st_size'] < 100000
                    else hex(symbol['st_size'])
                )
                symbol_shndx = describe_symbol_shndx(
                    self._get_symbol_shndx(symbol, nsym, section_index)
                )
                symbol_bind = describe_symbol_bind(
                    symbol['st_info']['bind'], self.elffile)
                self._emitline(
                    f"{nsym:6d}: "
                    f"{self._format_hex(symbol['st_value'], fullhex=True, lead0x=False)} "
                    f"{symbol_size} "
                    f"{describe_symbol_type(symbol['st_info']['type']):<7} "
                    f"{symbol_bind:<6} "
                    f"{describe_symbol_other(symbol['st_other']):<7} "
                    f"{symbol_shndx:>4} "
                    f"{_format_symbol_name(symbol_name):.25}{version_info}"
                )

    def display_dynamic_tags(self) -> None:
        """ Display the dynamic tags contained in the file
        """
        has_dynamic_sections = False
        for section in self.elffile.iter_sections():
            if not isinstance(section, DynamicSection):
                continue

            has_dynamic_sections = True
            tag_count = section.num_tags()
            self._emitline(
                f"\nDynamic section at offset "
                f"{self._format_hex(section['sh_offset'])} contains {tag_count:d} "
                f"{'entry' if tag_count == 1 else 'entries'}:"
            )
            self._emitline("  Tag        Type                         Name/Value")

            padding = 20 + (8 if self.elffile.elfclass == 32 else 0)
            for tag in section.iter_tags():
                # Enum decoding returns a 'DT_*' string for a known tag and
                # preserves an unknown tag as an int (_default_=Pass). Recover
                # the number for the Tag column, keeping d_tag for dispatch.
                d_tag = tag.entry.d_tag
                tag_number = ENUM_D_TAG[d_tag] if isinstance(d_tag, str) else d_tag
                # d_tag is stored as a signed 32- or 64-bit integer, but readelf
                # prints its original bit pattern as unsigned hex. Masking to
                # the ELF word size turns -1 into 0xffffffff (32-bit) or
                # 0xffffffffffffffff (64-bit). Only the display value changes.
                tag_number &= (1 << self.elffile.elfclass) - 1
                if isinstance(d_tag, int):
                    # Unknown tags have no symbolic name or known value
                    # semantics. Match readelf's range-based label and raw hex
                    # value, before reaching the string operations below.
                    if ENUM_D_TAG['DT_LOOS'] <= tag_number <= ENUM_D_TAG['DT_HIOS']:
                        tag_type = f'Operating System specific: {tag_number:x}'
                    elif ENUM_D_TAG['DT_LOPROC'] <= tag_number <= ENUM_D_TAG['DT_HIPROC']:
                        tag_type = f'Processor Specific: {tag_number:x}'
                    else:
                        tag_type = f'<unknown>: {tag_number:x}'
                    parsed = f"{tag['d_val']:#x}"
                elif d_tag == 'DT_NEEDED':
                    parsed = f'Shared library: [{tag.needed}]'
                elif d_tag == 'DT_RPATH':
                    parsed = f'Library rpath: [{tag.rpath}]'
                elif d_tag == 'DT_RUNPATH':
                    parsed = f'Library runpath: [{tag.runpath}]'
                elif d_tag == 'DT_SONAME':
                    parsed = f'Library soname: [{tag.soname}]'
                elif d_tag.endswith(('SZ', 'ENT')):
                    parsed = f"{int(tag['d_val'])} (bytes)"
                elif d_tag == 'DT_FLAGS':
                    parsed = describe_dt_flags(tag.entry.d_val)
                elif d_tag == 'DT_FLAGS_1':
                    parsed = f'Flags: {describe_dt_flags_1(tag.entry.d_val)}'
                elif d_tag.endswith(('NUM', 'COUNT')):
                    parsed = f"{int(tag['d_val'])}"
                elif d_tag == 'DT_PLTREL':
                    s = describe_dyn_tag(tag.entry.d_val)
                    s = s.removeprefix('DT_')
                    parsed = f'{s}'
                elif d_tag == 'DT_MIPS_FLAGS':
                    parsed = describe_rh_flags(tag.entry.d_val)
                elif d_tag in ('DT_MIPS_SYMTABNO', 'DT_MIPS_LOCAL_GOTNO'):
                    parsed = str(tag.entry.d_val)
                elif d_tag == 'DT_AARCH64_BTI_PLT':
                    parsed = ''
                else:
                    parsed = '{:#x}'.format(tag['d_val'])

                # Known tags display their name without the 'DT_' prefix;
                # unknown integers already received a descriptive label above.
                if isinstance(d_tag, str):
                    tag_type = d_tag[3:]
                tag_value = self._format_hex(
                    tag_number,
                    fullhex=True,
                    lead0x=True,
                )
                self._emitline(
                    f" {tag_value} {f'({tag_type})':<{padding}} {parsed}"
                )
        if not has_dynamic_sections:
            self._emitline("\nThere is no dynamic section in this file.")

    def display_notes(self) -> None:
        """ Display the notes contained in the file
        """
        for section in self.elffile.iter_sections():
            if isinstance(section, NoteSection):
                for note in section.iter_notes():
                      self._emitline(f"\nDisplaying notes found in: {section.name}")
                      self._emitline('  Owner                Data size        Description')
                      self._emitline('  {} {}\t{}'.format(
                          note['n_name'].ljust(20),
                          self._format_hex(note['n_descsz'], fieldsize=8),
                          describe_note(note, self.elffile.header.e_machine)))

    def display_relocations(self) -> None:
        """ Display the relocations contained in the file
        """
        has_relocation_sections = False
        for section in self.elffile.iter_sections():
            if not isinstance(section, RelocationSection):
                continue

            has_relocation_sections = True
            relocation_count = section.num_relocations()
            self._emitline(
                f"\nRelocation section '{section.name:.128}' at offset "
                f"{self._format_hex(section['sh_offset'])} contains "
                f"{relocation_count:d} "
                f"{'entry' if relocation_count == 1 else 'entries'}:"
            )
            if section.is_RELA():
                self._emitline("  Offset          Info           Type           Sym. Value    Sym. Name + Addend")
            else:
                self._emitline(" Offset     Info    Type            Sym.Value  Sym. Name")

            # The symbol table section pointed to in sh_link
            symtable = self.elffile.get_section(section['sh_link'])
            versym = self._version_sections.get(section['sh_link'])

            for rel in section.iter_relocations():
                hexwidth = 8 if self.elffile.elfclass == 32 else 12
                self._emit(
                    f"{self._format_hex(rel['r_offset'], fieldsize=hexwidth, lead0x=False)}  "
                    f"{self._format_hex(rel['r_info'], fieldsize=hexwidth, lead0x=False)} "
                    f"{describe_reloc_type(rel['r_info_type'], self.elffile):<17.17}"
                )

                if rel['r_info_sym'] == 0:
                    if section.is_RELA():
                        fieldsize = 8 if self.elffile.elfclass == 32 else 16
                        addend = self._format_hex(rel['r_addend'], lead0x=False)
                        self._emit(' {}   {}'.format(' ' * fieldsize, addend))
                    self._emitline()

                else:
                    symbol = symtable.get_symbol(rel['r_info_sym'])
                    # Some symbols have zero 'st_name', so instead what's used
                    # is the name of the section they point at. Truncate symbol
                    # names (excluding version info) to 22 chars, similarly to
                    # readelf.
                    if symbol['st_name'] == 0:
                        symsecidx = self._get_symbol_shndx(symbol,
                                                           rel['r_info_sym'],
                                                           section['sh_link'])
                        symsec = self.elffile.get_section(symsecidx)
                        symbol_name = symsec.name
                        version = ''
                    else:
                        symbol_name = symbol.name
                        version = (versym.get_symbol_version(rel['r_info_sym'])
                                   if versym is not None else None)
                        version = (version['name']
                                   if version and version['name'] else '')
                    symbol_name = f'{symbol_name:.22}'
                    if version:
                        symbol_name += '@' + version

                    self._emit(' {} {}'.format(
                        self._format_hex(
                            symbol['st_value'],
                            fullhex=True, lead0x=False),
                        _format_symbol_name(symbol_name)))
                    if section.is_RELA():
                        self._emit(' {} {:x}'.format(
                            '+' if rel['r_addend'] >= 0 else '-',
                            abs(rel['r_addend'])))
                    self._emitline()

                # Emit the two additional relocation types for ELF64 MIPS
                # binaries.
                if (self.elffile.elfclass == 64 and
                    self.elffile['e_machine'] == 'EM_MIPS'):
                    for i in (2, 3):
                        rtype = rel[f'r_info_type{i}']
                        self._emit(f'                    Type{i}: {describe_reloc_type(rtype, self.elffile)}')
                        self._emitline()

        if not has_relocation_sections:
            self._emitline('\nThere are no relocations in this file.')

    def display_arm_unwind(self) -> None:
        if not self.elffile.has_ehabi_info():
            self._emitline('There are no .ARM.idx sections in this file.')
            return
        for ehabi_info in self.elffile.get_ehabi_infos():
            # Unwind section '.ARM.exidx' at offset 0x203e8 contains 1009 entries:
            entry_count = ehabi_info.num_entry()
            self._emitline(
                f"\nUnwind section '{ehabi_info.section_name()}' at offset "
                f"0x{ehabi_info.section_offset():x} contains {entry_count:d} "
                f"{'entry' if entry_count == 1 else 'entries'}"
            )

            for i in range(ehabi_info.num_entry()):
                entry = ehabi_info.get_entry(i)
                self._emitline()
                self._emitline(f"Entry {int(i)}:")
                if isinstance(entry, CorruptEHABIEntry):
                    self._emitline(f"    [corrupt] {entry.reason}")
                    continue
                self._emit(f"    Function offset 0x{entry.function_offset:x}: ")
                if isinstance(entry, CannotUnwindEHABIEntry):
                    self._emitline("[cantunwind]")
                    continue
                elif entry.eh_table_offset:
                    self._emitline(f"@0x{entry.eh_table_offset:x}")
                else:
                    self._emitline("Compact (inline)")
                if isinstance(entry, GenericEHABIEntry):
                    self._emitline(f"    Personality: 0x{entry.personality:x}")
                else:
                    self._emitline(f"    Compact model index: {int(entry.personality)}")
                    for mnemonic_item in entry.mnmemonic_array():
                        self._emit('    ')
                        self._emitline(mnemonic_item)

    def display_version_info(self) -> None:
        """ Display the version info contained in the file
        """
        sections = [section for section in self.elffile.iter_sections()
                    if isinstance(section, (GNUVerSymSection, GNUVerDefSection, GNUVerNeedSection))]
        if not sections:
            self._emitline("\nNo version information found in this file.")
            return

        for section in sections:
            if isinstance(section, GNUVerSymSection):
                self._print_version_section_header(section, 'Version symbols')
                num_symbols = section.num_symbols()

                # Symbol version info are printed four by four entries
                for idx_by_4 in range(0, num_symbols, 4):

                    self._emit(f'  {idx_by_4:03x}:')

                    for idx in range(idx_by_4, min(idx_by_4 + 4, num_symbols)):

                        symbol_version = section.get_symbol_version(idx)
                        if symbol_version['index'] == 'VER_NDX_LOCAL':
                            version_index = 0
                            version_name = '(*local*)'
                        elif symbol_version['index'] == 'VER_NDX_GLOBAL':
                            version_index = 1
                            version_name = '(*global*)'
                        else:
                            version_index = symbol_version['index']
                            version_name = '({name})'.format(**symbol_version)

                        visibility = 'h' if symbol_version['hidden'] else ' '

                        self._emit(f'{version_index:4x}{visibility}{version_name:13}')

                    self._emitline()

            elif isinstance(section, GNUVerDefSection):
                self._print_version_section_header(
                    section, 'Version definition', indent=2)

                offset = 0
                for verdef, verdaux_iter in section.iter_versions():
                    verdaux = next(verdaux_iter)

                    name = verdaux.name
                    if verdef['vd_flags']:
                        flags = describe_ver_flags(verdef['vd_flags'])
                        # Mimic exactly the readelf output
                        flags += ' '
                    else:
                        flags = 'none'

                    self._emitline(
                        f"  {self._format_hex(offset, fieldsize=6, alternate=True)}: "
                        f"Rev: {verdef['vd_version']:d}  Flags: {flags}  "
                        f"Index: {verdef['vd_ndx']:d}  Cnt: {verdef['vd_cnt']:d}  "
                        f"Name: {name}"
                    )

                    verdaux_offset = (
                            offset + verdef['vd_aux'] + verdaux['vda_next'])
                    for idx, verdaux in enumerate(verdaux_iter, start=1):
                        self._emitline(
                            f"  {self._format_hex(verdaux_offset, fieldsize=4)}: "
                            f"Parent {idx:d}: {verdaux.name}"
                        )
                        verdaux_offset += verdaux['vda_next']

                    offset += verdef['vd_next']

            elif isinstance(section, GNUVerNeedSection):
                self._print_version_section_header(section, 'Version needs')

                offset = 0
                for verneed, verneed_iter in section.iter_versions():

                    self._emitline(
                        f"  {self._format_hex(offset, fieldsize=6, alternate=True)}: "
                        f"Version: {verneed['vn_version']:d}  File: {verneed.name}  "
                        f"Cnt: {verneed['vn_cnt']:d}"
                    )

                    vernaux_offset = offset + verneed['vn_aux']
                    for idx, vernaux in enumerate(verneed_iter, start=1):
                        if vernaux['vna_flags']:
                            flags = describe_ver_flags(vernaux['vna_flags'])
                            # Mimic exactly the readelf output
                            flags += ' '
                        else:
                            flags = 'none'

                        self._emitline(
                            f"  {self._format_hex(vernaux_offset, fieldsize=4)}:   "
                            f"Name: {vernaux.name}  Flags: {flags}  "
                            f"Version: {vernaux['vna_other']:d}"
                        )

                        vernaux_offset += vernaux['vna_next']

                    offset += verneed['vn_next']

    def display_arch_specific(self) -> None:
        """ Display the architecture-specific info contained in the file.
        """
        if self.elffile['e_machine'] == 'EM_ARM':
            self._display_arch_specific_arm()
        elif self.elffile['e_machine'] == 'EM_RISCV':
            self._display_arch_specific_riscv()

    def display_hex_dump(self, section_spec: int | str) -> None:
        """ Display a hex dump of a section. section_spec is either a section
            number or a name.
        """
        section = self._section_from_spec(section_spec)
        if section is None:
            # readelf prints the warning to stderr. Even though stderrs are not compared
            # in tests, we comply with that behavior.
            sys.stderr.write(f'readelf: Warning: Section \'{section_spec}\' was not dumped because it does not exist!\n')
            return
        if section['sh_type'] == 'SHT_NOBITS' or not (data := section.data()):
            self._emitline(f"Section '{section_spec}' has no data to dump.")
            return

        self._emitline(f"\nHex dump of section '{section.name}':")
        self._note_relocs_for_section(section)
        addr = section['sh_addr']
        dataptr = 0

        while dataptr < len(data):
            bytesleft = len(data) - dataptr
            # chunks of 16 bytes per line
            linebytes = min(bytesleft, 16)

            self._emit(f'  {self._format_hex(addr, fieldsize=8)} ')
            for i in range(16):
                if i < linebytes:
                    self._emit(f'{data[dataptr + i]:02x}')
                else:
                    self._emit('  ')
                if i % 4 == 3:
                    self._emit(' ')

            for i in range(linebytes):
                c = data[dataptr + i : dataptr + i + 1]
                if c[0] >= 32 and c[0] < 0x7f:
                    self._emit(bytes2str(c))
                else:
                    self._emit(bytes2str(b'.'))

            self._emitline()
            addr += linebytes
            dataptr += linebytes

        self._emitline()

    def display_string_dump(self, section_spec: int | str) -> None:
        """ Display a strings dump of a section. section_spec is either a
            section number or a name.
        """
        section = self._section_from_spec(section_spec)
        if section is None:
            # readelf prints the warning to stderr. Even though stderrs are not compared
            # in tests, we comply with that behavior.
            sys.stderr.write(f'readelf.py: Warning: Section \'{section_spec}\' was not dumped because it does not exist!\n')
            return
        if section['sh_type'] == 'SHT_NOBITS':
            self._emitline(f"\nSection '{section_spec}' has no data to dump.")
            return

        self._emitline(f"\nString dump of section '{section.name}':")

        found = False
        data = section.data()
        dataptr = 0

        while dataptr < len(data):
            while ( dataptr < len(data) and
                    not (32 <= data[dataptr] <= 127)):
                dataptr += 1

            if dataptr >= len(data):
                break

            endptr = dataptr
            while endptr < len(data) and data[endptr] != 0:
                endptr += 1

            found = True
            self._emitline(f'  [{dataptr:6x}]  {bytes2str(data[dataptr:endptr])}')

            dataptr = endptr

        if not found:
            self._emitline('  No strings found in this section.')
        else:
            self._emitline()

    def display_debug_dump(self, dump_what: str) -> None:
        """ Dump a DWARF section
        """
        if self._dwarfinfo is None:
            return

        set_global_machine_arch(self.elffile.get_machine_arch())

        if dump_what == 'info':
            self._dump_debug_info()
            self._dump_debug_types()
        elif dump_what == 'decodedline':
            self._dump_debug_line_programs()
        elif dump_what == 'frames':
            self._dump_debug_frames()
        elif dump_what == 'frames-interp':
            self._dump_debug_frames_interp()
        elif dump_what == 'aranges':
            self._dump_debug_aranges()
        elif dump_what in { 'pubtypes', 'pubnames' }:
            self._dump_debug_namelut(dump_what)
        elif dump_what == 'loc':
            self._dump_debug_locations()
        elif dump_what == 'Ranges':
            self._dump_debug_ranges()
        elif dump_what == 'macro':
            macro = self._dwarfinfo.debug_macro_sec
            macinfo = self._dwarfinfo.debug_macinfo_sec
            dumps = [self._dump_debug_macro, self._dump_debug_macinfo]
            # GNU readelf follows the order of the sections in the file
            if macro and macinfo and macinfo.global_offset < macro.global_offset:
                dumps.reverse()
            for dump in dumps:
                dump()
        else:
            self._emitline(f'debug dump not yet supported for "{dump_what}"')

    def _format_hex(
        self,
        addr: int,
        fieldsize: int | None = None,
        fullhex: bool = False,
        lead0x: bool = True,
        alternate: bool = False,
    ) -> str:
        """ Format an address into a hexadecimal string.

            fieldsize:
                Size of the hexadecimal field (with leading zeros to fit the
                address into. For example with fieldsize=8, the format will
                be %08x
                If None, the minimal required field size will be used.

            fullhex:
                If True, override fieldsize to set it to the maximal size
                needed for the elfclass

            lead0x:
                If True, leading 0x is added

            alternate:
                If True, override lead0x to emulate the alternate
                hexadecimal form specified in format string with the #
                character: only non-zero values are prefixed with 0x.
                This form is used by readelf.
        """
        if alternate:
            if addr == 0:
                lead0x = False
            else:
                lead0x = True
                if fieldsize is not None:
                    fieldsize -= 2

        s = '0x' if lead0x else ''
        if fullhex:
            fieldsize = 8 if self.elffile.elfclass == 32 else 16
        if fieldsize is None:
            field = '%x'
        else:
            field = '%' + f'0{fieldsize}x'
        return s + field % addr

    def _print_version_section_header(
        self,
        version_section,
        name: str,
        lead0x: bool = True,
        indent: int = 1,
    ) -> None:
        """ Print a section header of one version related section (versym,
            verneed or verdef) with some options to accomodate readelf
            little differences between each header (e.g. indentation
            and 0x prefixing).
        """
        if hasattr(version_section, 'num_versions'):
            num_entries = version_section.num_versions()
        else:
            num_entries = version_section.num_symbols()

        self._emitline(
            f"\n{name} section '{version_section.name}' contains {num_entries:d} "
            f"{'entry' if num_entries == 1 else 'entries'}:"
        )
        link = version_section['sh_link']
        self._emitline(
            f"{' ' * indent}Addr: "
            f"{self._format_hex(version_section['sh_addr'], fieldsize=16, lead0x=lead0x)}  "
            f"Offset: "
            f"{self._format_hex(version_section['sh_offset'], fieldsize=8, lead0x=True)}  "
            f"Link: {link:d} ({self.elffile.get_section(link).name})"
        )

    @cached_property
    def _version_sections(self) -> dict[int, GNUVerSymSection]:
        """ Map symbol table section indices to their version symbol sections.
        """
        return {section['sh_link']: section
                for section in self.elffile.iter_sections()
                if isinstance(section, GNUVerSymSection)}

    def _section_from_spec(self, spec: int | str) -> Section | None:
        """ Retrieve a section given a "spec" (either number or name).
            Return None if no such section exists in the file.
        """
        try:
            num = int(spec)
            if num < self.elffile.num_sections():
                return self.elffile.get_section(num)
            else:
                return None
        except ValueError:
            # Not a number. Must be a name then
            return self.elffile.get_section_by_name(spec)

    def _get_symbol_shndx(self, symbol, symbol_index, symtab_index):
        """ Get the index into the section header table for the "symbol"
            at "symbol_index" located in the symbol table with section index
            "symtab_index".
        """
        symbol_shndx = symbol['st_shndx']
        if symbol_shndx != SHN_INDICES.SHN_XINDEX:
            return symbol_shndx

        return self._shndx_sections[symtab_index].get_section_index(symbol_index)

    @cached_property
    def _shndx_sections(self) -> dict[Container, SymbolTableIndexSection]:
        return  {
            sec.symboltable: sec
            for sec in self.elffile.iter_sections()
            if isinstance(sec, SymbolTableIndexSection)
        }

    def _note_relocs_for_section(self, section: Section) -> None:
        """ If there are relocation sections pointing to the givne section,
            emit a note about it.
        """
        for relsec in self.elffile.iter_sections():
            if isinstance(relsec, RelocationSection):
                info_idx = relsec['sh_info']
                if self.elffile.get_section(info_idx) == section:
                    self._emitline('  Note: This section has relocations against it, but these have NOT been applied to this dump.')
                    return

    @cached_property
    def _dwarfinfo(self) -> DWARFInfo | None:
        """ Initialize the DWARF info contained in the file.
            Leave self._dwarfinfo at None if no DWARF info was found in the file
        """
        return self.elffile.get_dwarf_info() if self.elffile.has_dwarf_info() else None

    def _dump_debug_info(self) -> None:
        """ Dump the debugging info section.
        """
        if not self._dwarfinfo.has_debug_info:
            return
        self._emitline(f'Contents of the {self._dwarfinfo.debug_info_sec.name} section:\n')

        # Offset of the .debug_info section in the stream
        section_offset = self._dwarfinfo.debug_info_sec.global_offset

        for cu in self._dwarfinfo.iter_CUs():
            self._emitline(f'  Compilation Unit @ offset {self._format_hex(cu.cu_offset, alternate=True)}:')
            self._emitline('   Length:        {} ({})'.format(
                self._format_hex(cu['unit_length']),
                f'{cu.dwarf_format()}-bit'))
            self._emitline('   Version:       {}'.format(cu['version']))
            if cu['version'] >= 5:
                if cu.header.get("unit_type", ''):
                    unit_type = cu.header.unit_type
                    self._emitline(
                        f"   Unit Type:     {unit_type} "
                        f"({ENUM_DW_UT.get(cu.header.unit_type, 0):d})"
                    )
                    self._emitline('   Abbrev Offset: {}'.format(self._format_hex(cu['debug_abbrev_offset'], alternate=True)))
                    self._emitline('   Pointer Size:  {}'.format(cu['address_size']))
                    if unit_type in ('DW_UT_skeleton', 'DW_UT_split_compile'):
                        self._emitline('   Dwo id:        {}'.format(cu['dwo_id']))
                    elif unit_type in ('DW_UT_type', 'DW_UT_split_type'):
                        self._emitline('   Signature:     0x{:x}'.format(cu['type_signature']))
                        self._emitline('   Type Offset:   0x{:x}'.format(cu['type_offset']))
            else:
                self._emitline('   Abbrev Offset: {}'.format(self._format_hex(cu['debug_abbrev_offset'], alternate=True))),
                self._emitline('   Pointer Size:  {}'.format(cu['address_size']))

            # The nesting depth of each DIE within the tree of DIEs must be
            # displayed. To implement this, a counter is incremented each time
            # the current DIE has children, and decremented when a null die is
            # encountered. Due to the way the DIE tree is serialized, this will
            # correctly reflect the nesting depth
            #
            die_depth = 0
            current_function = None
            for die in cu.iter_DIEs():
                if die.tag == 'DW_TAG_subprogram':
                    current_function = die
                self._emitline(' <{}><{:x}>: Abbrev Number: {}{}'.format(
                    die_depth,
                    die.offset,
                    die.abbrev_code,
                    (f' ({die.tag})') if not die.is_null() else ''))
                if die.is_null():
                    die_depth -= 1
                    continue

                for attr in die.attributes.values():
                    name = attr.name
                    # Unknown attribute values are passed-through as integers
                    if isinstance(name, int):
                        name = f'Unknown AT value: {name:x}'

                    attr_desc = describe_attr_value(attr, die, section_offset)

                    if 'DW_OP_fbreg' in attr_desc and current_function and 'DW_AT_frame_base' not in current_function.attributes:
                        postfix = ' [without dw_at_frame_base]'
                    else:
                        postfix = ''

                    self._emitline(
                        f"    <{attr.offset:x}>   {name:<18}: {attr_desc}{postfix}"
                    )

                if die.has_children:
                    die_depth += 1

        self._emitline()

    def _dump_debug_types(self) -> None:
        """Dump the debug types section
        """
        if not self._dwarfinfo.has_debug_info:
            return
        if self._dwarfinfo.debug_types_sec is None:
            return
        self._emitline(f'Contents of the {self._dwarfinfo.debug_types_sec.name} section:\n')

        # Offset of the .debug_types section in the stream
        section_offset = self._dwarfinfo.debug_types_sec.global_offset

        for tu in self._dwarfinfo.iter_TUs():
            self._emitline(f'  Compilation Unit @ offset {self._format_hex(tu.tu_offset, alternate=True)}:')
            self._emitline('   Length:        {} ({})'.format(self._format_hex(tu['unit_length']),
                                                          f'{tu.dwarf_format()}-bit'))
            self._emitline('   Version:       {}'.format(tu['version']))
            self._emitline('   Abbrev Offset: {}'.format(self._format_hex(tu['debug_abbrev_offset'], alternate=True)))
            self._emitline('   Pointer Size:  {}'.format(tu['address_size']))
            self._emitline('   Signature:     0x{:x}'.format(tu['signature']))
            self._emitline('   Type Offset:   0x{:x}'.format(tu['type_offset']))

            die_depth = 0
            for die in tu.iter_DIEs():
                self._emitline(' <{}><{:x}>: Abbrev Number: {}{}'.format(
                    die_depth,
                    die.offset,
                    die.abbrev_code,
                    (f' ({die.tag})') if not die.is_null() else ''))
                if die.is_null():
                    die_depth -= 1
                    continue

                for attr in die.attributes.values():
                    name = attr.name
                    # Unknown attribute values are passed-through as integers
                    if isinstance(name, int):
                        name = f'Unknown AT value: {name:x}'

                    attr_desc = describe_attr_value(attr, die, section_offset)

                    self._emitline(f'    <{attr.offset:x}>   {name:18}: {attr_desc}')

                if die.has_children:
                    die_depth += 1

        self._emitline()

    def _dump_debug_line_programs(self) -> None:
        """ Dump the (decoded) line programs from .debug_line
            The programs are dumped in the order of the CUs they belong to.
        """
        if not self._dwarfinfo.has_debug_info:
            return
        self._emitline(f'Contents of the {self._dwarfinfo.debug_line_sec.name} section:')
        self._emitline()
        lineprogram_list = []

        for cu in self._dwarfinfo.iter_CUs():
            # Avoid dumping same lineprogram multiple times
            lineprogram = self._dwarfinfo.line_program_for_CU(cu)

            if lineprogram is None or lineprogram in lineprogram_list:
                continue

            lineprogram_list.append(lineprogram)
            # File and directory numbers are 0 based in DWARFv5
            ver5 = lineprogram['version'] >= 5
            index_base = 0 if ver5 else 1
            cu_filename = bytes2str(lineprogram['file_entry'][0].name)
            if lineprogram['include_directory']:
                # GNU readelf 2.38 only outputs directory in wide mode
                self._emitline(f'{cu_filename}:')
            else:
                self._emitline(f'CU: {cu_filename}:')

            self._emitline('File name                            Line number    Starting address    Stmt')
            # GNU readelf has a View column that we don't try to replicate
            # The autotest has logic in place to ignore that

            # Print each state's file, line and address information. For some
            # instructions other output is needed to be compatible with
            # readelf.
            for entry in lineprogram.get_entries():
                state = entry.state
                if state is None:
                    # Special handling for commands that don't set a new state
                    if entry.command == DW_LNS_set_file:
                        file_entry = lineprogram['file_entry'][entry.args[0] - index_base]
                        if file_entry.dir_index == 0 and not ver5:
                            # current directory
                            self._emitline(f'\n./{bytes2str(file_entry.name)}:[++]')
                        else:
                            self._emitline('\n{}/{}:'.format(
                                bytes2str(lineprogram['include_directory'][file_entry.dir_index - index_base]),
                                bytes2str(file_entry.name)))
                    elif entry.command == DW_LNE_define_file:
                        self._emitline('{}:'.format(bytes2str(lineprogram['include_directory'][entry.args[0].dir_index])))
                elif lineprogram['version'] < 4 or self.elffile['e_machine'] == 'EM_PPC64':
                    filename = bytes2str(
                        lineprogram['file_entry'][state.file - index_base].name
                    )
                    line = state.line if not state.end_sequence else '-'
                    address = (
                        '0'
                        if state.address == 0
                        else self._format_hex(state.address)
                    )
                    stmt = 'x' if state.is_stmt and not state.end_sequence else ''
                    self._emitline(
                        f"{filename:<35}  {line:>11}  {address:>18}    {stmt}"
                    )
                else:
                    # In readelf, on non-VLIW machines there is no op_index postfix after address.
                    # It used to be unconditional.
                    filename = bytes2str(
                        lineprogram['file_entry'][state.file - index_base].name
                    )
                    line = f"{state.line:11d}" if not state.end_sequence else '-'
                    address = (
                        '0'
                        if state.address == 0
                        else self._format_hex(state.address)
                    )
                    op_index = (
                        ''
                        if lineprogram.header.maximum_operations_per_instruction
                        == 1
                        else f'[{state.op_index:d}]'
                    )
                    stmt = 'x' if state.is_stmt and not state.end_sequence else ''
                    self._emitline(
                        f"{filename:<35}  {line}  {address:>18}{op_index} {stmt}"
                    )
                if entry.command == DW_LNS_copy:
                    # Another readelf oddity...
                    self._emitline()

    def _dump_debug_macinfo(self) -> None:
        """ Dump the .debug_macinfo section
        """
        section = self._dwarfinfo.debug_macinfo_sec
        if section is None:
            return
        if section.size == 0:
            self._emitline(f"\nSection '{section.name}' has no debugging data.")
            return
        self._emitline(f'Contents of the {section.name} section:')
        self._emitline()
        for unit in self._dwarfinfo.iter_macinfo_units():
            for entry in unit.iter_entries():
                if entry.opcode == 'DW_MACINFO_start_file':
                    self._emitline(f' {entry.opcode} - lineno: {entry.lineno} filenum: {entry.filenum}')
                elif entry.opcode == 'DW_MACINFO_end_file':
                    self._emitline(f' {entry.opcode}')
                elif entry.opcode == 'DW_MACINFO_vendor_ext':
                    self._emitline(f' {entry.opcode} - constant : {entry.constant} string : {bytes2str(entry.string)}')
                else:
                    self._emitline(f' {entry.opcode} - lineno : {entry.lineno} macro : {bytes2str(entry.macro)}')

    def _dump_debug_macro(self) -> None:
        """ Dump the .debug_macro section
        """
        section = self._dwarfinfo.debug_macro_sec
        if section is None:
            return
        if section.size == 0:
            self._emitline(f"\nSection '{section.name}' has no debugging data.")
            return
        self._emitline(f'Contents of the {section.name} section:')
        self._emitline()
        for unit in self._dwarfinfo.iter_macro_units():
            self._emitline(f'  Offset:                      {self._format_hex(unit.offset, alternate=True)}')
            self._emitline(f'  Version:                     {unit.version}')
            self._emitline(f'  Offset size:                 {unit.structs.dwarf_format // 8}')
            if unit.debug_line_offset is not None:
                self._emitline('  Offset into .debug_line:     ' +
                    self._format_hex(unit.debug_line_offset, alternate=True))
            self._emitline()

            for entry in unit.iter_entries():
                opcode = entry.opcode
                if opcode in ('DW_MACRO_define', 'DW_MACRO_undef',
                              'DW_MACRO_define_strp', 'DW_MACRO_undef_strp',
                              'DW_MACRO_define_strx', 'DW_MACRO_undef_strx'):
                    # GNU readelf has no dash for the strx opcodes. It also
                    # reads their strings without DW_AT_str_offsets_base,
                    # which prints the wrong strings; we do not copy that.
                    dash = '' if opcode.endswith('strx') else '- '
                    macro = '' if entry.macro is None else bytes2str(entry.macro)
                    self._emitline(f' {opcode} {dash}lineno : {entry.lineno} macro : {macro}')
                elif opcode == 'DW_MACRO_start_file':
                    filename = self._macro_filename(unit, entry.filenum)
                    suffix = f' filename: {filename}' if filename else ''
                    self._emitline(f' {opcode} - lineno: {entry.lineno} filenum: {entry.filenum}{suffix}')
                elif opcode in ('DW_MACRO_define_sup', 'DW_MACRO_undef_sup'):
                    self._emitline(f' {opcode} - lineno : {entry.lineno} macro offset : ' +
                        self._format_hex(entry.offset, alternate=True))
                elif opcode in ('DW_MACRO_import', 'DW_MACRO_import_sup'):
                    self._emitline(f' {opcode} - offset : {self._format_hex(entry.offset, alternate=True)}')
                else:
                    self._emitline(f' {opcode}')
            self._emitline()

    def _macro_filename(self, unit, filenum: int) -> str | None:
        """ The name of a DW_MACRO_start_file file, from the line program of
            the unit. Like GNU readelf, only for line programs before DWARF 5.
        """
        if unit.debug_line_offset is None or self._dwarfinfo.debug_line_sec is None:
            return None
        lineprogram = self._dwarfinfo._parse_line_program_at_offset(
            unit.debug_line_offset, unit.structs)
        if lineprogram['version'] >= 5 or not 0 < filenum <= len(lineprogram['file_entry']):
            return None
        file_entry = lineprogram['file_entry'][filenum - 1]
        name = bytes2str(file_entry.name)
        if file_entry.dir_index:
            name = bytes2str(lineprogram['include_directory'][file_entry.dir_index - 1]) + '/' + name
        return name

    def _dump_frames_info(self, section, cfi_entries) -> None:
        """ Dump the raw call frame info in a section.

            `section` is the Section instance that contains the call frame info
            while `cfi_entries` must be an iterable that yields the sequence of
            CIE or FDE instances.
        """
        self._emitline(f'Contents of the {section.name} section:')

        for entry in cfi_entries:
            if isinstance(entry, CIE):
                self._emitline('\n{:08x} {} {} CIE'.format(
                    entry.offset,
                    self._format_hex(entry['length'], fullhex=True, lead0x=False),
                    self._format_hex(entry['CIE_id'], fieldsize=8, lead0x=False)))
                self._emitline(f"  Version:               {int(entry['version'])}")
                self._emitline('  Augmentation:          "{}"'.format(bytes2str(entry['augmentation'])))
                if(entry['version'] >= 4):
                    self._emitline(f"  Pointer Size:          {int(entry['address_size'])}")
                    self._emitline(f"  Segment Size:          {int(entry['segment_size'])}")
                self._emitline(f"  Code alignment factor: {int(entry['code_alignment_factor'])}")
                self._emitline(f"  Data alignment factor: {int(entry['data_alignment_factor'])}")
                self._emitline(f"  Return address column: {int(entry['return_address_register'])}")
                if entry.augmentation_bytes:
                    self._emitline(f'  Augmentation data:     {entry.augmentation_bytes.hex(" ")}')
                self._emitline()

            elif isinstance(entry, FDE):
                # Readelf bug #31973
                length = entry['length'] if entry.cie.offset < entry.offset else entry.cie['length']
                self._emitline('\n{:08x} {} {} FDE cie={:08x} pc={}..{}'.format(
                    entry.offset,
                    self._format_hex(length, fullhex=True, lead0x=False),
                    self._format_hex(entry['CIE_pointer'], fieldsize=8, lead0x=False),
                    entry.cie.offset,
                    self._format_hex(entry['initial_location'], fullhex=True, lead0x=False),
                    self._format_hex(
                        entry['initial_location'] + entry['address_range'],
                        fullhex=True, lead0x=False)))
                if entry.augmentation_bytes:
                    self._emitline(f'  Augmentation data:     {entry.augmentation_bytes.hex(" ")}')

            else: # ZERO terminator
                assert isinstance(entry, ZERO)
                self._emitline(f'\n{entry.offset:08x} ZERO terminator')
                continue

            self._emit(describe_CFI_instructions(entry))
        self._emitline()

    def _dump_debug_frames(self) -> None:
        """ Dump the raw frame info from .debug_frame and .eh_frame sections.
        """
        if self._dwarfinfo.has_EH_CFI():
            self._dump_frames_info(
                    self._dwarfinfo.eh_frame_sec,
                    self._dwarfinfo.EH_CFI_entries())
        self._emitline()

        if self._dwarfinfo.has_CFI():
            self._dump_frames_info(
                    self._dwarfinfo.debug_frame_sec,
                    self._dwarfinfo.CFI_entries())

    def _dump_debug_namelut(self, what: str) -> None:
        """
        Dump the debug pubnames section.
        """
        if what == 'pubnames':
            namelut = self._dwarfinfo.get_pubnames()
            section = self._dwarfinfo.debug_pubnames_sec
        else:
            namelut = self._dwarfinfo.get_pubtypes()
            section = self._dwarfinfo.debug_pubtypes_sec

        # readelf prints nothing if the section is not present.
        if not namelut:
            return

        self._emitline(f'Contents of the {section.name} section:')
        self._emitline()

        cu_headers = namelut.get_cu_headers()

        # go over CU-by-CU first and item-by-item next.
        for (cu_hdr, (cu_ofs, items)) in zip(cu_headers, itertools.groupby(
            namelut.items(), key = lambda x: x[1].cu_ofs)):

            self._emitline(f'  Length:                              {int(cu_hdr.unit_length)}')
            self._emitline(f'  Version:                             {int(cu_hdr.version)}')
            self._emitline(f'  Offset into .debug_info section:     0x{cu_hdr.debug_info_offset:x}')
            self._emitline(f'  Size of area in .debug_info section: {int(cu_hdr.debug_info_length)}')
            self._emitline()
            self._emitline('    Offset  Name')
            for item in items:
                self._emitline(f'    {item[1].die_ofs - cu_ofs:x}          {item[0]}')
        self._emitline()

    def _dump_debug_aranges(self) -> None:
        """ Dump the aranges table
        """
        aranges_table = self._dwarfinfo.get_aranges()
        if aranges_table is None:
            return
        # Seems redundant, but we need to get the unsorted set of entries
        # to match system readelf.
        # Also, sometimes there are blank sections in aranges, but readelf
        # dumps them, so we should too.
        unordered_entries = aranges_table._get_entries(need_empty=True)

        if not unordered_entries:
            self._emitline()
            self._emitline("Section '.debug_aranges' has no debugging data.")
            return

        self._emitline(f'Contents of the {self._dwarfinfo.debug_aranges_sec.name} section:')
        self._emitline()
        prev_offset = None
        for entry in unordered_entries:
            if prev_offset != entry.info_offset:
                if entry != unordered_entries[0]:
                    self._emitline(f'    {self._format_hex(0, fullhex=True, lead0x=False)} {self._format_hex(0, fullhex=True, lead0x=False)}')
                self._emitline(f'  Length:                   {int(entry.unit_length)}')
                self._emitline(f'  Version:                  {int(entry.version)}')
                self._emitline(f'  Offset into .debug_info:  0x{entry.info_offset:x}')
                self._emitline(f'  Address size:             {int(entry.address_size)}')
                self._emitline(f'  Segment Size:             {int(entry.segment_size)}')
                self._emitline()
                self._emitline('    Address            Length')
            if entry.begin_addr != 0 or entry.length != 0:
                self._emitline(f'    {self._format_hex(entry.begin_addr, fullhex=True, lead0x=False)} {self._format_hex(entry.length, fullhex=True, lead0x=False)}')
            prev_offset = entry.info_offset
        self._emitline(f'    {self._format_hex(0, fullhex=True, lead0x=False)} {self._format_hex(0, fullhex=True, lead0x=False)}')

    def _dump_frames_interp_info(self, section, cfi_entries) -> None:
        """ Dump interpreted (decoded) frame information in a section.

        `section` is the Section instance that contains the call frame info
        while `cfi_entries` must be an iterable that yields the sequence of
        CIE or FDE instances.
        """
        self._emitline(f'Contents of the {section.name} section:')

        for entry in cfi_entries:
            if isinstance(entry, CIE):
                self._emitline(
                    f"\n{entry.offset:08x} "
                    f"{self._format_hex(entry['length'], fullhex=True, lead0x=False)} "
                    f"{self._format_hex(entry['CIE_id'], fieldsize=8, lead0x=False)} "
                    f'CIE "{bytes2str(entry["augmentation"])}" '
                    f"cf={entry['code_alignment_factor']:d} "
                    f"df={entry['data_alignment_factor']:d} "
                    f"ra={entry['return_address_register']:d}"
                )
                ra_regnum = entry['return_address_register']

            elif isinstance(entry, FDE):
                # Readelf bug #31973 - FDE length misreported if FDE precedes its CIE
                length = entry['length'] if entry.cie.offset < entry.offset else entry.cie['length']
                self._emitline('\n{:08x} {} {} FDE cie={:08x} pc={}..{}'.format(
                    entry.offset,
                    self._format_hex(length, fullhex=True, lead0x=False),
                    self._format_hex(entry['CIE_pointer'], fieldsize=8, lead0x=False),
                    entry.cie.offset,
                    self._format_hex(entry['initial_location'], fullhex=True, lead0x=False),
                    self._format_hex(entry['initial_location'] + entry['address_range'],
                        fullhex=True, lead0x=False)))
                ra_regnum = entry.cie['return_address_register']

                # If the FDE brings adds no unwinding information compared to
                # its CIE, omit its table.
                if (len(entry.get_decoded().table) ==
                        len(entry.cie.get_decoded().table)):
                    continue

            else: # ZERO terminator
                assert isinstance(entry, ZERO)
                self._emitline(f'\n{entry.offset:08x} ZERO terminator')
                continue

            # Decode the table.
            decoded_table = entry.get_decoded()
            if not decoded_table.table:
                continue

            # Print the heading row for the decoded table
            self._emit('   LOC')
            self._emit('  ' if entry.structs.address_size == 4 else '          ')
            self._emit(' CFA      ')

            # Look at the registers the decoded table describes.
            # We build reg_order here to match readelf's order. In particular,
            # registers are sorted by their number, so that the register
            # matching ra_regnum is usually listed last with a special heading.
            # (LoongArch is a notable exception in that its return register's
            # DWARF register number is not greater than other GPRs.)
            decoded_table = entry.get_decoded()
            reg_order = sorted(decoded_table.reg_order)
            if decoded_table.reg_order:
                # Headings for the registers
                for regnum in reg_order:
                    if regnum == ra_regnum:
                        self._emit('ra      ')
                        continue
                    self._emit(f' {describe_reg_name(regnum):5}')
            self._emitline()

            for line in decoded_table.table:
                self._emit(self._format_hex(
                    line['pc'], fullhex=True, lead0x=False))

                if line['cfa'] is not None:
                    s = describe_CFI_CFA_rule(line['cfa'])
                else:
                    s = 'u'
                self._emit(f' {s:9}')

                for regnum in reg_order:
                    if regnum in line:
                        s = describe_CFI_register_rule(line[regnum])
                    else:
                        s = 'u'
                    self._emit(f' {s:5}')
                self._emitline()
        self._emitline()

    def _dump_debug_frames_interp(self) -> None:
        """ Dump the interpreted (decoded) frame information from .debug_frame
            and .eh_frame sections.
        """
        if self._dwarfinfo.has_EH_CFI():
            self._dump_frames_interp_info(
                    self._dwarfinfo.eh_frame_sec,
                    self._dwarfinfo.EH_CFI_entries())
        self._emitline()

        if self._dwarfinfo.has_CFI():
            self._dump_frames_interp_info(
                    self._dwarfinfo.debug_frame_sec,
                    self._dwarfinfo.CFI_entries())

    def _dump_debug_locations(self) -> None:
        """ Dump the location lists from .debug_loc/.debug_loclists section
        """
        di = self._dwarfinfo
        loc_lists_sec = di.location_lists()
        if not loc_lists_sec: # No locations section - readelf outputs nothing
            return

        if isinstance(loc_lists_sec, LocationListsPair):
            self._dump_debug_locsection(di, loc_lists_sec._loc)
            self._dump_debug_locsection(di, loc_lists_sec._loclists)
        else:
            self._dump_debug_locsection(di, loc_lists_sec)

    def _dump_debug_locsection(self, di: DWARFInfo, loc_lists_sec) -> None:
        """ Dump the location lists from .debug_loc/.debug_loclists section
        """
        ver5 = loc_lists_sec.version >= 5
        section_name = (di.debug_loclists_sec if ver5 else di.debug_loc_sec).name

        # To dump a location list, one needs to know the CU.
        # Scroll through DIEs once, list the known location list offsets.
        # Don't need this CU/DIE scan if all entries are absolute or prefixed by base,
        # but let's not optimize for that yet.
        cu_map = {  # Loc list offset => CU
            attr.value: cu
            for cu in di.iter_CUs()
            for die in cu.iter_DIEs()
            for attr in die.attributes.values()
            if (LocationParser.attribute_has_location(attr, cu['version']) and
                LocationParser._attribute_has_loc_list(attr, cu['version']))
        }

        addr_size = di.config.default_address_size # In bytes, 4 or 8
        addr_width = addr_size * 2 # In hex digits, 8 or 16
        line_template = f"    %08x %0{addr_width}x %0{addr_width}x %s%s"

        loc_lists = list(loc_lists_sec.iter_location_lists())
        if not loc_lists:
            # Present but empty locations section - readelf outputs a message
            self._emitline(f"\nSection '{section_name}' has no debugging data.")
            return

        # The v5 loclists section consists of CUs - small header, and
        # an optional loclist offset table. Readelf prints out the header data dump
        # on top of every CU, so we should too. But we don't scroll through
        # the loclists section, we are effectively scrolling through the info
        # section (as to not stumble upon gaps in the secion, and not miss the
        # GNU locviews, so we have to keep track which loclists-CU we are in.
        # Same logic in v5 rnglists section dump.
        lcus = list(loc_lists_sec.iter_CUs()) if ver5 else None
        lcu_index = 0
        next_lcu_offset = 0

        self._emitline(f'Contents of the {section_name} section:\n')
        if not ver5:
            self._emitline('    Offset   Begin            End              Expression')

        for loc_list in loc_lists:
            # Emit CU headers before the current loclist, if we've moved to the next CU
            if ver5 and loc_list[0].entry_offset > next_lcu_offset:
                while loc_list[0].entry_offset > next_lcu_offset:
                    lcu = lcus[lcu_index]
                    self._dump_debug_loclists_CU_header(lcu)
                    next_lcu_offset = lcu.offset_after_length + lcu.unit_length
                    lcu_index += 1
                self._emitline('    Offset   Begin            End              Expression')
            self._dump_loclist(loc_list, line_template, cu_map)

    def _dump_loclist(self, loc_list, line_template: str, cu_map: dict) -> None:
        in_views = False
        has_views = False
        base_ip = None
        loc_entry_count = 0
        cu = None
        for entry in loc_list:
            if isinstance(entry, LocationViewPair):
                has_views = in_views = True
                # The "v" before address is conditional in binutils, haven't figured out how
                self._emitline(f"    {entry.entry_offset:08x} v{entry.begin:015x} v{entry.end:015x} location view pair")
            else:
                if in_views:
                    in_views = False
                    self._emitline("")

                # Readelf quirk: indexed loclists don't show the real base IP
                if cu_map is None:
                    base_ip = 0
                elif cu is None:
                    cu = cu_map.get(entry.entry_offset, False)
                    if not cu:
                        raise ValueError("Location list can't be tracked to a CU")

                if isinstance(entry, LocationEntry):
                    if base_ip is None and not entry.is_absolute:
                        base_ip = _get_cu_base(cu)

                    begin_offset = (0 if entry.is_absolute else base_ip) + entry.begin_offset
                    end_offset = (0 if entry.is_absolute else base_ip) + entry.end_offset
                    expr = describe_DWARF_expr(entry.loc_expr, cu.structs, cu.cu_offset)
                    if has_views:
                        view = loc_list[loc_entry_count]
                        postfix = ' (start == end)' if entry.begin_offset == entry.end_offset and view.begin == view.end else ''
                        self._emitline(f'    {entry.entry_offset:08x} v{view.begin:015x} v{view.end:015x} views at {view.entry_offset:08x} for:')
                        self._emitline(f'             {begin_offset:016x} {end_offset:016x} {expr}{postfix}')
                        loc_entry_count += 1
                    else:
                        postfix = ' (start == end)' if entry.begin_offset == entry.end_offset else ''
                        self._emitline(line_template % (
                            entry.entry_offset,
                            begin_offset,
                            end_offset,
                            expr,
                            postfix))
                elif isinstance(entry, LocBaseAddressEntry):
                    base_ip = entry.base_address
                    self._emitline(f"    {entry.entry_offset:08x} {entry.base_address:016x} (base address)")

        # Pyelftools doesn't store the terminating entry,
        # but readelf emits its offset, so this should too.
        last = loc_list[-1]
        self._emitline(f"    {last.entry_offset + last.entry_length:08x} <End of list>")

    def _dump_debug_loclists_CU_header(self, cu: Container) -> None:
        # Header slightly different from that of v5 rangelist in-section CU header dump
        self._emitline(f'Table at Offset {self._format_hex(cu.cu_offset, alternate=True)}')
        self._emitline(f'  Length:          {self._format_hex(cu.unit_length, alternate=True)}')
        self._emitline(f'  DWARF version:   {int(cu.version)}')
        self._emitline(f'  Address size:    {int(cu.address_size)}')
        self._emitline(f'  Segment size:    {int(cu.segment_selector_size)}')
        self._emitline(f'  Offset entries:  {int(cu.offset_count)}\n')
        if cu.offsets:
            self._emitline(f'   Offset Entries starting at 0x{cu.offset_table_offset:x}:')
            for i_offset in enumerate(cu.offsets):
                self._emitline(f"    [{i_offset[0]:6d}] 0x{i_offset[1]:x}")

    def _dump_debug_ranges(self) -> None:
        # TODO: GNU readelf format doesn't need entry_length?
        di = self._dwarfinfo
        range_lists_sec = di.range_lists()
        if not range_lists_sec: # No ranges section - readelf outputs nothing
            return

        if isinstance(range_lists_sec, RangeListsPair):
            self._dump_debug_rangesection(di, range_lists_sec._ranges)
            self._dump_debug_rangesection(di, range_lists_sec._rnglists)
        else:
            self._dump_debug_rangesection(di, range_lists_sec)

    def _dump_debug_rnglists_CU_header(self, cu: CompileUnit) -> None:
        self._emitline(f' Table at Offset: {self._format_hex(cu.cu_offset, alternate=True)}:')
        self._emitline(f'  Length:          {self._format_hex(cu.unit_length, alternate=True)}')
        self._emitline(f'  DWARF version:   {int(cu.version)}')
        self._emitline(f'  Address size:    {int(cu.address_size)}')
        self._emitline(f'  Segment size:    {int(cu.segment_selector_size)}')
        self._emitline(f'  Offset entries:  {int(cu.offset_count)}\n')
        if cu.offsets:
            self._emitline(f'  Offsets starting at 0x{cu.offset_table_offset:x}:')
            for i_offset in enumerate(cu.offsets):
                self._emitline(f"    [{i_offset[0]:6d}] 0x{i_offset[1]:x}")

    def _dump_debug_rangesection(self, di: DWARFInfo, range_lists_sec) -> None:
        # Last amended to match readelf 2.41
        ver5 = range_lists_sec.version >= 5
        section_name = (di.debug_rnglists_sec if ver5 else di.debug_ranges_sec).name
        addr_size = di.config.default_address_size # In bytes, 4 or 8
        addr_width = addr_size * 2 # In hex digits, 8 or 16
        line_template = f"    %08x %0{addr_width}x %0{addr_width}x %s"
        base_template = f"    %08x %0{addr_width}x (base address)"
        base_template_indexed = (
            f"    %08x %0{addr_width}x (base address index) "
            f"%0{addr_width}x (base address)"
        )

        # In order to determine the base address of the range
        # We need to know the corresponding CU.
        cu_map = {die.attributes['DW_AT_ranges'].value : cu  # Range list offset => CU
            for cu in di.iter_CUs()
            for die in cu.iter_DIEs()
            if 'DW_AT_ranges' in die.attributes}

        rcus = list(range_lists_sec.iter_CUs()) if ver5 else None
        rcu_index = 0
        next_rcu_offset = 0

        range_lists = list(range_lists_sec.iter_range_lists())
        if not range_lists:
            # Present but empty ranges section - readelf outputs a message
            self._emitline(f"\nSection '{section_name}' has no debugging data.")
            return

        self._emitline(f'Contents of the {section_name} section:\n\n\n')
        if not ver5:
            self._emitline('    Offset   Begin    End')

        for range_list in range_lists:
            # Emit CU headers before the curernt rangelist
            if ver5 and range_list[0].entry_offset > next_rcu_offset:
                while range_list[0].entry_offset > next_rcu_offset:
                    rcu = rcus[rcu_index]
                    self._dump_debug_rnglists_CU_header(rcu)
                    next_rcu_offset = rcu.offset_after_length + rcu.unit_length
                    rcu_index += 1
                self._emitline('    Offset   Begin    End')
            self._dump_rangelist(range_list, cu_map, ver5, line_template, base_template, base_template_indexed, range_lists_sec)

        # TODO: trailing empty CUs, if any?

    def _dump_rangelist(
        self,
        range_list: list,
        cu_map: dict,
        ver5: bool,
        line_template: str,
        base_template: str,
        base_template_indexed: str,
        range_lists_sec,
    ) -> None:
        # Weird discrepancy in binutils: for DWARFv5 it outputs entry offset,
        # for DWARF<=4 list offset.
        first = range_list[0]
        base_ip = _get_cu_base(cu_map[first.entry_offset])
        raw_v5_rangelist = None
        for entry in range_list:
            if isinstance(entry, RangeEntry):
                postfix = ' (start == end)' if entry.begin_offset == entry.end_offset else ''
                self._emitline(line_template % (
                    entry.entry_offset if ver5 else first.entry_offset,
                    (0 if entry.is_absolute else base_ip) + entry.begin_offset,
                    (0 if entry.is_absolute else base_ip) + entry.end_offset,
                    postfix))
            elif isinstance(entry,RangeBaseAddressEntry):
                base_ip = entry.base_address
                # V5 base entries with index are reported differently in readelf - need to go back to the raw V5 format
                # Maybe other subtypes too, but no such cases  in the test corpus
                raw_v5_entry = None
                if ver5:
                    if not raw_v5_rangelist:
                        raw_v5_rangelist = range_lists_sec.get_range_list_at_offset_ex(range_list[0].entry_offset)
                    raw_v5_entry = next(re for re in raw_v5_rangelist if re.entry_offset == entry.entry_offset)
                if raw_v5_entry and raw_v5_entry.entry_type == 'DW_RLE_base_addressx':
                    self._emitline(base_template_indexed % (
                        entry.entry_offset,
                        raw_v5_entry.index,
                        entry.base_address))
                else:
                    self._emitline(base_template % (
                        entry.entry_offset if ver5 else first.entry_offset,
                        entry.base_address))
            else:
                raise NotImplementedError("Unknown object in a range list")
        last = range_list[-1]
        self._emitline(f'    {(last.entry_offset + last.entry_length if ver5 else first.entry_offset):08x} <End of list>')

    def _display_attributes(self, attr_sec, descriptor) -> None:
        """ Display the attributes contained in the section.
        """
        for s in attr_sec.iter_subsections():
            self._emitline("Attribute Section: {}".format(s.header['vendor_name']))
            for ss in s.iter_subsubsections():
                h_val = " ".join(str(x) for x in ss.header.extra)
                self._emitline(descriptor(ss.header.tag, h_val, None))

                for attr in ss.iter_attributes():
                    self._emit('  ')
                    vendor_name = attr.vendor_name if isinstance(attr, ARMAttribute) else None
                    self._emitline(descriptor(attr.tag, attr.value, vendor_name))

    def _display_arch_specific_arm(self) -> None:
        """ Display the ARM architecture-specific info contained in the file.
        """
        attr_sec = self.elffile.get_section_by_name('.ARM.attributes')
        if attr_sec:
            self._display_attributes(attr_sec, describe_attr_tag_arm)

    def _display_arch_specific_riscv(self) -> None:
        """ Display the RISC-V architecture-specific info contained in the file.
        """
        attr_sec = self.elffile.get_section_by_name('.riscv.attributes')
        if attr_sec:
            self._display_attributes(attr_sec, describe_attr_tag_riscv)

    def _emit(self, s: str = '') -> None:
        """ Emit an object to output
        """
        self.output.write(str(s))

    def _emitline(self, s: str = '') -> None:
        """ Emit an object to output, followed by a newline
        """
        self.output.write(str(s).rstrip() + '\n')


SCRIPT_DESCRIPTION = 'Display information about the contents of ELF format files'
VERSION_STRING = f'%(prog)s: based on pyelftools {__version__}'


def main(stream: IO[str] | None = None) -> None:
    # parse the command-line arguments and invoke ReadElf
    argparser = argparse.ArgumentParser(
            usage='usage: %(prog)s [options] <elf-file>',
            description=SCRIPT_DESCRIPTION,
            add_help=False, # -h is a real option of readelf
            prog='readelf.py')
    argparser.add_argument('file',
            nargs='?', default=None,
            help='ELF file to parse')
    argparser.add_argument('-v', '--version',
            action='version', version=VERSION_STRING)
    argparser.add_argument('-d', '--dynamic',
            action='store_true', dest='show_dynamic_tags',
            help='Display the dynamic section')
    argparser.add_argument('-H', '--help',
            action='store_true', dest='help',
            help='Display this information')
    argparser.add_argument('-h', '--file-header',
            action='store_true', dest='show_file_header',
            help='Display the ELF file header')
    argparser.add_argument('-l', '--program-headers', '--segments',
            action='store_true', dest='show_program_header',
            help='Display the program headers')
    argparser.add_argument('-S', '--section-headers', '--sections',
            action='store_true', dest='show_section_header',
            help="Display the sections' headers")
    argparser.add_argument('-e', '--headers',
            action='store_true', dest='show_all_headers',
            help='Equivalent to: -h -l -S')
    argparser.add_argument('-s', '--symbols', '--syms',
            action='store_true', dest='show_symbols',
            help='Display the symbol table')
    argparser.add_argument('-n', '--notes',
            action='store_true', dest='show_notes',
            help='Display the core notes (if present)')
    argparser.add_argument('-r', '--relocs',
            action='store_true', dest='show_relocs',
            help='Display the relocations (if present)')
    argparser.add_argument('-au', '--arm-unwind',
            action='store_true', dest='show_arm_unwind',
            help='Display the armeabi unwind information (if present)')
    argparser.add_argument('-x', '--hex-dump',
            action='store', dest='show_hex_dump', metavar='<number|name>',
            help='Dump the contents of section <number|name> as bytes')
    argparser.add_argument('-p', '--string-dump',
            action='store', dest='show_string_dump', metavar='<number|name>',
            help='Dump the contents of section <number|name> as strings')
    argparser.add_argument('-V', '--version-info',
            action='store_true', dest='show_version_info',
            help='Display the version sections (if present)')
    argparser.add_argument('-A', '--arch-specific',
            action='store_true', dest='show_arch_specific',
            help='Display the architecture-specific information (if present)')
    argparser.add_argument('--debug-dump',
            action='store', dest='debug_dump_what', metavar='<what>',
            help=(
                'Display the contents of DWARF debug sections. <what> can ' +
                'one of {info,decodedline,frames,frames-interp,aranges,pubtypes,pubnames,loc,Ranges,macro}'))
    argparser.add_argument('--traceback',
                           action='store_true', dest='show_traceback',
                           help='Dump the Python traceback on ELFError'
                                ' exceptions from elftools')

    args = argparser.parse_args()

    if args.help or not args.file:
        argparser.print_help()
        sys.exit(0)

    if args.show_all_headers:
        do_file_header = do_section_header = do_program_header = True
    else:
        do_file_header = args.show_file_header
        do_section_header = args.show_section_header
        do_program_header = args.show_program_header

    output = stream or sys.stdout

    with open(args.file, 'rb') as file:
        try:
            readelf = ReadElf(file, output)
            if do_file_header:
                readelf.display_file_header()
            if do_section_header:
                readelf.display_section_headers(
                        show_heading=not do_file_header)
            if do_program_header:
                readelf.display_program_headers(
                        show_heading=not do_file_header)
            if args.show_dynamic_tags:
                readelf.display_dynamic_tags()
            if args.show_symbols:
                readelf.display_symbol_tables()
            if args.show_notes:
                readelf.display_notes()
            if args.show_relocs:
                readelf.display_relocations()
            if args.show_arm_unwind:
                readelf.display_arm_unwind()
            if args.show_version_info:
                readelf.display_version_info()
            if args.show_arch_specific:
                readelf.display_arch_specific()
            if args.show_hex_dump:
                readelf.display_hex_dump(args.show_hex_dump)
            if args.show_string_dump:
                readelf.display_string_dump(args.show_string_dump)
            if args.debug_dump_what:
                readelf.display_debug_dump(args.debug_dump_what)
            output.flush()
        except ELFError as ex:
            sys.stdout.flush()
            sys.stderr.write(f'ELF error: {ex}\n')
            if args.show_traceback:
                traceback.print_exc()
            sys.exit(1)
        except BrokenPipeError:
            # Python flushes standard streams on exit; redirect remaining output
            # to devnull to avoid another BrokenPipeError at shutdown
            devnull = os.open(os.devnull, os.O_WRONLY)
            os.dup2(devnull, output.fileno())
            sys.exit(1)


def profile_main() -> None:
    # Run 'main' redirecting its output to readelfout.txt
    # Saves profiling information in readelf.profile
    PROFFILE = 'readelf.profile'
    import cProfile
    cProfile.run('main(open("readelfout.txt", "w"))', PROFFILE)

    # Dig in some profiling stats
    import pstats
    p = pstats.Stats(PROFFILE)
    p.sort_stats('cumulative').print_stats(25)


#-------------------------------------------------------------------------------
if __name__ == '__main__':
    main()
    #profile_main()
