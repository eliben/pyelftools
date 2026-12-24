#-------------------------------------------------------------------------------
# elftools: dwarf/macro.py
#
# DWARF macro information: the .debug_macro section (DWARF 5, and the GNU
# extension of DWARF 4) and the .debug_macinfo section (DWARF 2 to 4)
#
# Eli Bendersky (eliben@gmail.com)
# This code is in the public domain
#-------------------------------------------------------------------------------
from __future__ import annotations

from typing import IO, TYPE_CHECKING

from ..common.exceptions import DWARFError
from ..common.utils import parse_cstring_from_stream, struct_parse
from ..construct.lib.container import Container
from .constants import DW_MACINFO, DW_MACRO
from .dwarf_util import _get_base_offset
from .structs import DWARFStructs

if TYPE_CHECKING:
    from collections.abc import Iterator

    from .compileunit import CompileUnit
    from .dwarfinfo import DWARFInfo


def _parse_string(stream: IO[bytes]) -> bytes:
    pos = stream.tell()
    string = parse_cstring_from_stream(stream)
    if string is None:
        raise DWARFError('Unterminated string in macro information')
    # parse_cstring_from_stream reads in chunks: move back after the string
    stream.seek(pos + len(string) + 1)
    return string


class MacroUnit:
    """ One unit of the .debug_macro section: the header and the macro entries
        that follow it.

        cu is the CU that refers to the unit. It is needed only to resolve
        DW_MACRO_define_strx and DW_MACRO_undef_strx. Without it, the unit
        looks for a CU with a matching DW_AT_macros attribute.
    """
    def __init__(
        self,
        dwarfinfo: DWARFInfo,
        offset: int,
        cu: CompileUnit | None = None,
    ) -> None:
        assert dwarfinfo.debug_macro_sec is not None
        self.dwarfinfo = dwarfinfo
        self.offset = offset
        self.cu = cu
        self.stream = dwarfinfo.debug_macro_sec.stream

        structs = dwarfinfo.structs
        self.stream.seek(offset)
        self.version = struct_parse(structs.the_Dwarf_uint16, self.stream)
        if self.version not in (4, 5):
            raise DWARFError(f'Unsupported macro unit version {self.version}')
        flags = struct_parse(structs.the_Dwarf_uint8, self.stream)
        self.structs = DWARFStructs(
            little_endian=dwarfinfo.config.little_endian,
            dwarf_format=64 if flags & 1 else 32,
            address_size=dwarfinfo.config.default_address_size)

        # Offset of the line number program that DW_MACRO_start_file refers to
        self.debug_line_offset: int | None = None
        if flags & 2:
            self.debug_line_offset = struct_parse(self.structs.the_Dwarf_offset, self.stream)

        # The table of vendor-defined opcodes. Skip it.
        if flags & 4:
            for _ in range(struct_parse(structs.the_Dwarf_uint8, self.stream)):
                struct_parse(structs.the_Dwarf_uint8, self.stream)
                for _ in range(struct_parse(structs.the_Dwarf_uleb128, self.stream)):
                    struct_parse(structs.the_Dwarf_uint8, self.stream)

        self._entries_offset = self.stream.tell()

    def iter_entries(self) -> Iterator[Container]:
        """ Yield the entries of the unit, up to its terminating zero opcode.

            Each entry is a Container with an 'opcode' name. Depending on the
            opcode it also has 'lineno', 'filenum', 'macro' (the macro name and
            definition, as bytes) and 'offset'.
        """
        pos = self._entries_offset
        while True:
            # The stream is shared, and the caller may read from it between
            # two entries (for example to follow DW_MACRO_import).
            self.stream.seek(pos)
            entry = self._parse_entry()
            if entry is None:
                return
            pos = self.stream.tell()
            yield entry

    def _parse_entry(self) -> Container | None:
        structs = self.structs
        stream = self.stream
        code = struct_parse(structs.the_Dwarf_uint8, stream)
        if code == 0:
            return None
        try:
            opcode = DW_MACRO(code)
        except ValueError:
            raise DWARFError(f'Unsupported macro opcode {code:#x}')

        entry = Container(opcode=opcode.FQN.rstrip('_'))
        if opcode in (DW_MACRO.define, DW_MACRO.undef):
            entry.lineno = struct_parse(structs.the_Dwarf_uleb128, stream)
            entry.macro = _parse_string(stream)
        elif opcode == DW_MACRO.start_file:
            entry.lineno = struct_parse(structs.the_Dwarf_uleb128, stream)
            entry.filenum = struct_parse(structs.the_Dwarf_uleb128, stream)
        elif opcode in (DW_MACRO.define_strp, DW_MACRO.undef_strp):
            entry.lineno = struct_parse(structs.the_Dwarf_uleb128, stream)
            entry.offset = struct_parse(structs.the_Dwarf_offset, stream)
            pos = stream.tell()
            entry.macro = self.dwarfinfo.get_string_from_table(entry.offset)
            stream.seek(pos)
        elif opcode in (DW_MACRO.define_sup, DW_MACRO.undef_sup):
            # The string is in the supplementary object file
            entry.lineno = struct_parse(structs.the_Dwarf_uleb128, stream)
            entry.offset = struct_parse(structs.the_Dwarf_offset, stream)
            sup = self.dwarfinfo.supplementary_dwarfinfo
            entry.macro = sup.get_string_from_table(entry.offset) if sup else None
        elif opcode in (DW_MACRO.define_strx, DW_MACRO.undef_strx):
            entry.lineno = struct_parse(structs.the_Dwarf_uleb128, stream)
            entry.index = struct_parse(structs.the_Dwarf_uleb128, stream)
            pos = stream.tell()
            entry.macro = self._get_indexed_string(entry.index)
            stream.seek(pos)
        elif opcode in (DW_MACRO.import_, DW_MACRO.import_sup):
            entry.offset = struct_parse(structs.the_Dwarf_offset, stream)
        return entry

    def _get_indexed_string(self, index: int) -> bytes | None:
        """ Resolve an index into the .debug_str_offsets contribution of the CU
            that owns this unit. None if there is no such CU.
        """
        if self.cu is None:
            self.cu = self.dwarfinfo._CUs_by_macro_offset.get(self.offset)
            if self.cu is None:
                return None
        section = self.dwarfinfo.debug_str_offsets_sec
        if section is None:
            raise DWARFError('The file does not contain a debug_str_offsets section')
        base = _get_base_offset(self.cu, 'DW_AT_str_offsets_base')
        offset_size = 4 if self.cu.structs.dwarf_format == 32 else 8
        str_offset = struct_parse(
            self.cu.structs.the_Dwarf_offset, section.stream, base + index * offset_size)
        return self.dwarfinfo.get_string_from_table(str_offset)


class MacinfoUnit:
    """ One list of the .debug_macinfo section, as referred to by the
        DW_AT_macro_info attribute of a CU.
    """
    def __init__(self, dwarfinfo: DWARFInfo, offset: int) -> None:
        assert dwarfinfo.debug_macinfo_sec is not None
        self.dwarfinfo = dwarfinfo
        self.offset = offset
        self.stream = dwarfinfo.debug_macinfo_sec.stream

    def iter_entries(self) -> Iterator[Container]:
        """ Yield the entries of the list, up to its terminating zero opcode.
            The entries are like those of MacroUnit.iter_entries. A
            DW_MACINFO_vendor_ext entry has 'constant' and 'string'.
        """
        structs = self.dwarfinfo.structs
        stream = self.stream
        pos = self.offset
        while True:
            stream.seek(pos)
            code = struct_parse(structs.the_Dwarf_uint8, stream)
            if code == 0:
                return
            try:
                opcode = DW_MACINFO(code)
            except ValueError:
                raise DWARFError(f'Unsupported macinfo opcode {code:#x}')

            entry = Container(opcode=opcode.FQN)
            if opcode in (DW_MACINFO.define, DW_MACINFO.undef):
                entry.lineno = struct_parse(structs.the_Dwarf_uleb128, stream)
                entry.macro = _parse_string(stream)
            elif opcode == DW_MACINFO.start_file:
                entry.lineno = struct_parse(structs.the_Dwarf_uleb128, stream)
                entry.filenum = struct_parse(structs.the_Dwarf_uleb128, stream)
            elif opcode == DW_MACINFO.vendor_ext:
                entry.constant = struct_parse(structs.the_Dwarf_uleb128, stream)
                entry.string = _parse_string(stream)
            pos = stream.tell()
            yield entry
