#-------------------------------------------------------------------------------
# elftools: elf/sections.py
#
# ELF sections
#
# Eli Bendersky (eliben@gmail.com)
# This code is in the public domain
#-------------------------------------------------------------------------------
from __future__ import annotations

import struct
import zlib
from collections import defaultdict
from functools import cached_property
from typing import IO, TYPE_CHECKING, Any, Literal, cast, overload

from elftools.construct.lib.container import Container

from ..common.exceptions import ELFCompressionError, ELFParseError
from ..common.utils import (
    check_file_range,
    elf_assert,
    parse_cstring_from_stream,
    stream_read,
    struct_parse,
)
from .constants import SH_FLAGS
from .enums import (
    ST_INFO_BIND_raw2name,
    ST_INFO_TYPE_raw2name,
    ST_LOCAL_raw2name,
    ST_SHNDX_raw2name,
    ST_VISIBILITY_raw2name,
)
from .notes import iter_notes

if TYPE_CHECKING:
    from collections.abc import Iterator

    from .elffile import ELFFile
    from .structs import ELFStructs

# Fixed Elf_Sym layout per (elfclass, little_endian), matching the construct
# definition in elftools.elf.structs. 32-bit: name, value, size, info, other,
# shndx; 64-bit reorders info/other/shndx ahead of value/size.
_ELF_SYM_STRUCT = {
    (32, True): struct.Struct("<IIIBBH"),
    (32, False): struct.Struct(">IIIBBH"),
    (64, True): struct.Struct("<IBBHQQ"),
    (64, False): struct.Struct(">IBBHQQ"),
}

# Decoded (bind, type) / (local, visibility) names for every possible
# st_info / st_other byte, as structs.Elf_Sym decodes them.
_ST_INFO_NAMES = tuple(
    (ST_INFO_BIND_raw2name.get(b >> 4, b >> 4),
     ST_INFO_TYPE_raw2name.get(b & 0x0F, b & 0x0F))
    for b in range(256))
_ST_OTHER_NAMES = tuple(
    (ST_LOCAL_raw2name.get((b >> 5) & 0x07, (b >> 5) & 0x07),
     ST_VISIBILITY_raw2name.get(b & 0x07, b & 0x07))
    for b in range(256))


class Section:
    """ Base class for ELF sections. Also used for all sections types that have
        no special functionality.

        Allows dictionary-like access to the section header. For example:
         > sec = Section(...)
         > sec['sh_type']  # section type
    """
    def __init__(self, header: Container, name: str, elffile: ELFFile) -> None:
        self.header = header
        self.name = name
        self.elffile = elffile
        self.stream: IO[bytes] = self.elffile.stream
        self.structs: ELFStructs = self.elffile.structs
        self._compressed: int = header['sh_flags'] & SH_FLAGS.SHF_COMPRESSED

        if self.compressed:
            # Read the compression header now to know about the size/alignment
            # of the decompressed data.
            check_file_range(self['sh_offset'], self['sh_size'], self.elffile.stream_len)
            if self['sh_size'] < self.structs.Elf_Chdr.sizeof():
                raise ELFCompressionError('Compressed section is too small for its header')
            header = struct_parse(self.structs.Elf_Chdr,
                                  self.stream,
                                  stream_pos=self['sh_offset'])
            self._compression_type: str | int = header['ch_type']
            self._decompressed_size: int = header['ch_size']
            self._decompressed_align: int = header['ch_addralign']
        else:
            self._decompressed_size = header['sh_size']
            self._decompressed_align = header['sh_addralign']

    @property
    def compressed(self) -> int:
        """ Is this section compressed?
        """
        return self._compressed

    @property
    def data_size(self) -> int:
        """ Return the logical size for this section's data.

        This can be different from the .sh_size header field when the section
        is compressed.
        """
        return self._decompressed_size

    @property
    def data_alignment(self) -> int:
        """ Return the logical alignment for this section's data.

        This can be different from the .sh_addralign header field when the
        section is compressed.
        """
        return self._decompressed_align

    def data(self) -> bytes:
        """ The section data from the file.

        Note that data is decompressed if the stored section data is
        compressed.
        """
        # If this section is NOBITS, there is no data. provide a dummy answer
        if self.header['sh_type'] == 'SHT_NOBITS':
            try:
                return b'\0'*self.data_size
            except OverflowError as e:
                raise ELFParseError(f'NOBITS section size {self.data_size} is too large') from e

        # Section zero can store extended numbering in sh_size, not file data.
        if self.header['sh_type'] == 'SHT_NULL':
            return b''

        # If this section is compressed, deflate it
        if self.compressed:
            c_type = self._compression_type
            if c_type == 'ELFCOMPRESS_ZLIB':
                # Read the data to decompress starting right after the
                # compression header until the end of the section.
                hdr_size: int = self.structs.Elf_Chdr.sizeof()
                compressed = stream_read(
                    self.stream, self['sh_offset'] + hdr_size, self['sh_size'] - hdr_size)

                decomp = zlib.decompressobj()
                result = decomp.decompress(compressed, self.data_size)
            elif isinstance(c_type, int):
                raise ELFCompressionError(
                    f'Unknown compression type: {c_type:#0x}'
                )
            else:
                raise ELFCompressionError(
                    f'Unknown compression type: {c_type!r}'
                )

            if len(result) != self._decompressed_size:
                raise ELFCompressionError(
                    f'Decompressed data is {len(result)} bytes long, should be {self._decompressed_size} bytes'
                    ' long'
                )
        else:
            result = stream_read(self.stream, self['sh_offset'], self._decompressed_size)

        return result

    def is_null(self) -> bool:
        """ Is this a null section?
        """
        return False

    @overload
    def __getitem__(self, name: Literal["sh_addr", "sh_entsize", "sh_flags", "sh_offset", "sh_size"]) -> int: ...
    @overload
    def __getitem__(self, name: Literal["sh_type"]) -> str | int: ...
    @overload
    def __getitem__(self, name: str) -> Any: ...
    def __getitem__(self, name: str) -> Any:
        """ Implement dict-like access to header entries
        """
        return self.header[name]

    def __eq__(self, other: object) -> bool:
        return isinstance(other, Section) and self.header == other.header

    def __repr__(self) -> str:
        return (f"<{type(self).__name__} {self.name!r} "
                f"addr={self['sh_addr']:#x} size={self['sh_size']:#x} "
                f"type={self['sh_type']!r}>")


class NullSection(Section):
    """ ELF NULL section
    """
    def is_null(self) -> bool:
        return True


class StringTableSection(Section):
    """ ELF string table section.
    """
    def get_string(self, offset: int) -> str:
        """ Get the string stored at the given offset in this string table.
        """
        if self.compressed:
            data = self._decompressed_data
            end = data.find(b'\x00', offset)
            s = data[offset:end] if 0 <= offset <= end else b''
        else:
            table_offset = self['sh_offset']
            s = parse_cstring_from_stream(self.stream, table_offset + offset)
        return s.decode('utf-8', errors='replace') if s else ''

    @cached_property
    def _decompressed_data(self) -> bytes:
        # Inflate once on the first lookup, retaining the logical table for
        # this section's lifetime rather than decompressing for every symbol.
        return self.data()


class SymbolTableIndexSection(Section):
    """ A section containing the section header table indices corresponding
        to symbols in the linked symbol table. This section has to exist if the
        symbol table contains an entry with a section header index set to
        SHN_XINDEX (0xffff). The format of the section is described at
        https://refspecs.linuxfoundation.org/elf/gabi4+/ch4.sheader.html
    """
    def __init__(
        self,
        header: Container,
        name: str,
        elffile: ELFFile,
        symboltable: Container,
    ) -> None:
        super().__init__(header, name, elffile)
        self.symboltable = symboltable

    def get_section_index(self, n: int) -> int:
        """ Get the section header table index for the symbol with index #n.
            The section contains an array of Elf32_word values with one entry
            for every symbol in the associated symbol table.
        """
        return struct_parse(self.elffile.structs.Elf_word(''), self.stream,
                            self['sh_offset'] + n * self['sh_entsize'])


class SymbolTableSection(Section):
    """ ELF symbol table section. Has an associated StringTableSection that's
        passed in the constructor.

        On first symbol access, the complete symbol table and its uncompressed
        StringTableSection, if any, are read into memory. These raw bytes are
        retained for this section object's lifetime and are not refreshed from
        the streams. Memory use and initial read cost are proportional to the
        combined table size, even when only one symbol is requested. This trades
        memory and first-lookup latency for faster iteration and repeated
        lookups. Decoded Symbol objects are created on demand and are not
        cached.
    """
    def __init__(
        self,
        header: Container,
        name: str,
        elffile: ELFFile,
        stringtable: StringTableSection,
    ) -> None:
        super().__init__(header, name, elffile)
        self.stringtable = stringtable
        elf_assert(self['sh_entsize'] > 0,
                f'Expected entry size of section {name!r} to be > 0')
        elf_assert(self['sh_size'] % self['sh_entsize'] == 0,
                f'Expected section size to be a multiple of entry size in section {name!r}')

    def num_symbols(self) -> int:
        """ Number of symbols in the table
        """
        return self['sh_size'] // self['sh_entsize']

    def get_symbol(self, n: int) -> Symbol:
        """ Get the symbol at index #n from the table (Symbol object)

            The first lookup loads the table buffers described in the class
            docstring; subsequent lookups decode only the requested entry.
        """
        # Decode the entry straight from the table bytes with a plain struct;
        # going through the construct Elf_Sym parser per symbol dominates the
        # cost of reading large symbol tables.
        sfmt = self._sym_struct
        offset = n * self['sh_entsize']
        data = self._symtab_data
        if n < 0 or offset + sfmt.size > len(data):
            raise ELFParseError(f'Symbol index {n} out of range in section {self.name!r}')
        return self._make_symbol(sfmt.unpack_from(data, offset))

    def get_symbol_by_name(self, name: str) -> list[Symbol] | None:
        """ Get a symbol(s) by name. Return None if no symbol by the given name
            exists.
        """
        symnums = self._symbol_name_map.get(name)
        return [self.get_symbol(i) for i in symnums] if symnums else None

    @cached_property
    def _symbol_name_map(self) -> dict[str, list[int]]:
        smap = defaultdict(list)
        for i, sym in enumerate(self.iter_symbols()):
            smap[sym.name].append(i)
        return smap

    def iter_symbols(self) -> Iterator[Symbol]:
        """ Yield all the symbols in the table
        """
        sfmt = self._sym_struct
        data = self._symtab_data
        if self['sh_entsize'] == sfmt.size:
            make_symbol = self._make_symbol
            for fields in sfmt.iter_unpack(data):
                yield make_symbol(fields)
        else:
            # Padded entries
            for i in range(self.num_symbols()):
                yield self.get_symbol(i)

    @cached_property
    def _sym_struct(self) -> struct.Struct:
        return _ELF_SYM_STRUCT[(self.structs.elfclass, self.structs.little_endian)]

    def _make_symbol(self, fields: tuple[int, ...]) -> Symbol:
        """ Build a Symbol from an unpacked Elf_Sym tuple, with the same
            layout and decoded values as structs.Elf_Sym.
        """
        if self.structs.elfclass == 32:
            st_name, st_value, st_size, st_info, st_other, st_shndx = fields
        else:
            st_name, st_info, st_other, st_shndx, st_value, st_size = fields
        bind, type_ = _ST_INFO_NAMES[st_info]
        local, visibility = _ST_OTHER_NAMES[st_other]
        entry = Container(
            st_name=st_name,
            st_value=st_value,
            st_size=st_size,
            st_info=Container(bind=bind, type=type_),
            st_other=Container(local=local, visibility=visibility),
            st_shndx=ST_SHNDX_raw2name.get(st_shndx, st_shndx),
        )
        return Symbol(entry, self._get_name(st_name))

    @cached_property
    def _symtab_data(self) -> bytes:
        """ Raw bytes of the symbol table, read on first use. Read lazily
            rather than in __init__ since users may replace the stream
            after constructing the section.
        """
        return stream_read(self.stream, self['sh_offset'], self['sh_size'])

    @cached_property
    def _strtab_data(self) -> bytes | None:
        """ Raw bytes of the associated string table, or None when it isn't a
            regular string table section (e.g. a _DynamicStringTable built from
            dynamic tags), in which case names go through get_string().
        """
        strtab = self.stringtable
        if not isinstance(strtab, StringTableSection) or strtab.compressed:
            return None
        return stream_read(strtab.stream, strtab['sh_offset'], strtab['sh_size'])

    def _get_name(self, st_name: int) -> str:
        strdata = self._strtab_data
        if strdata is not None:
            end = strdata.find(b'\x00', st_name)
            if end >= 0:
                return strdata[st_name:end].decode('utf-8', errors='replace')
        # Unterminated or out-of-table offset: keep the stream-based behavior
        return self.stringtable.get_string(st_name)


class Symbol:
    """ Symbol object - representing a single symbol entry from a symbol table
        section.

        Similarly to Section objects, allows dictionary-like access to the
        symbol entry.
    """
    def __init__(self, entry: Container, name: str) -> None:
        self.entry = entry
        self.name = name

    def __getitem__(self, name: str) -> Any:
        """ Implement dict-like access to entries
        """
        return self.entry[name]

    def __repr__(self) -> str:
        return (f"<{type(self).__name__} {self.name!r} "
                f"value={self['st_value']:#x} size={self['st_size']:#x} "
                f"type={self['st_info']['type']!r}>")


class SUNWSyminfoTableSection(Section):
    """ ELF .SUNW Syminfo table section.
        Has an associated SymbolTableSection that's passed in the constructor.
    """
    def __init__(
        self,
        header: Container,
        name: str,
        elffile: ELFFile,
        symboltable: SymbolTableSection,
    ) -> None:
        super().__init__(header, name, elffile)
        self.symboltable = symboltable

    def num_symbols(self) -> int:
        """ Number of symbols in the table
        """
        return self['sh_size'] // self['sh_entsize'] - 1

    def get_symbol(self, n: int) -> Symbol:
        """ Get the symbol at index #n from the table (Symbol object).
            It begins at 1 and not 0 since the first entry is used to
            store the current version of the syminfo table.
        """
        # Grab the symbol's entry from the stream
        entry_offset = self['sh_offset'] + n * self['sh_entsize']
        entry = struct_parse(
            self.structs.Elf_Sunw_Syminfo,
            self.stream,
            stream_pos=entry_offset)
        # Find the symbol name in the associated symbol table
        name = self.symboltable.get_symbol(n).name
        return Symbol(entry, name)

    def iter_symbols(self) -> Iterator[Symbol]:
        """ Yield all the symbols in the table
        """
        for i in range(1, self.num_symbols() + 1):
            yield self.get_symbol(i)


class NoteSection(Section):
    """ ELF NOTE section. Knows how to parse notes.
    """
    def iter_notes(self) -> Iterator[Container]:
        """ Yield all the notes in the section.  Each result is a dictionary-
            like object with "n_name", "n_type", and "n_desc" fields, amongst
            others.
        """
        return iter_notes(self.elffile, self['sh_offset'], self['sh_size'])


class StabSection(Section):
    """ ELF stab section.
    """
    def iter_stabs(self) -> Iterator[Container]:
        """ Yield all stab entries.  Result type is ELFStructs.Elf_Stabs.
        """
        offset: int = self['sh_offset']
        size: int = self['sh_size']
        end = offset + size
        while offset < end:
            stabs = struct_parse(
                self.structs.Elf_Stabs,
                self.stream,
                stream_pos=offset)
            stabs['n_offset'] = offset
            offset += self.structs.Elf_Stabs.sizeof()
            self.stream.seek(offset)
            yield stabs

class Attribute:
    """ Attribute object - representing a build attribute of ELF files.
    """
    if TYPE_CHECKING:
        value: Any

    def __init__(self, structs: ELFStructs, stream: IO[bytes]) -> None:
        self._tag = self._parse(structs, stream)
        # Section/symbol indices for TAG_SECTION/TAG_SYMBOL; otherwise empty.
        self.extra: list[int] = []

    @classmethod
    def _parse(cls, structs: ELFStructs, stream: IO[bytes]) -> Container:
        raise NotImplementedError

    @property
    def tag(self) -> str:
        # ARM and RISC-V attribute enums reject unknown values rather than
        # passing them through, so these tags are always symbolic names.
        return cast(str, self._tag['tag'])

    def __repr__(self) -> str:
        s = f'<{self.__class__.__name__} ({self.tag}): {self.value!r}>'
        s += f' {self.extra}' if self.extra else ''
        return s


class AttributesSubsubsection(Section):
    """ Subsubsection of an ELF attribute section's subsection.
    """
    attribute: type[Attribute]

    def __init__(self, stream: IO[bytes], structs: ELFStructs, offset: int) -> None:
        self.stream = stream
        self.offset = offset
        self.structs = structs

        self.header: Attribute = self.attribute(self.structs, self.stream)  # type: ignore[assignment]

        self.attr_start = self.stream.tell()

    def iter_attributes(self, tag: str | None = None) -> Iterator[Attribute]:
        """ Yield all attributes (limit to |tag| if specified).
        """
        for attribute in self._make_attributes():
            if tag is None or attribute.tag == tag:
                yield attribute

    @property
    def num_attributes(self) -> int:
        """ Number of attributes in the subsubsection.
        """
        return sum(1 for _ in self.iter_attributes()) + 1

    @property
    def attributes(self) -> list[Attribute]:
        """ List of all attributes in the subsubsection.
        """
        return [self.header, *(self.iter_attributes())]

    def _make_attributes(self) -> Iterator[Attribute]:
        """ Create all attributes for this subsubsection except the first one
            which is the header.
        """
        end = self.offset + self.header.value

        self.stream.seek(self.attr_start)

        while self.stream.tell() != end:
            yield self.attribute(self.structs, self.stream)

    def __repr__(self) -> str:
        s = "<%s (%s): %d bytes>"
        return s % (self.__class__.__name__,
                    self.header.tag[4:], self.header.value)


class AttributesSubsection(Section):
    """ Subsection of an ELF attributes section.
    """
    subsubsection = AttributesSubsubsection

    def __init__(self, stream: IO[bytes], structs: ELFStructs, offset: int) -> None:
        self.stream = stream
        self.offset = offset
        self.structs = structs

        self.header: Container = struct_parse(structs.Elf_Attr_Subsection_Header, self.stream, self.offset)

        self.subsubsec_start = self.stream.tell()

    def iter_subsubsections(self, scope: str | None = None) -> Iterator[AttributesSubsubsection]:
        """ Yield all subsubsections (limit to |scope| if specified).
        """
        for subsubsec in self._make_subsubsections():
            if scope is None or subsubsec.header.tag == scope:
                yield subsubsec

    @property
    def num_subsubsections(self) -> int:
        """ Number of subsubsections in the subsection.
        """
        return sum(1 for _ in self.iter_subsubsections())

    @property
    def subsubsections(self) -> list[AttributesSubsubsection]:
        """ List of all subsubsections in the subsection.
        """
        return list(self.iter_subsubsections())

    def _make_subsubsections(self) -> Iterator[AttributesSubsubsection]:
        """ Create all subsubsections for this subsection.
        """
        end = self.offset + self['length']

        self.stream.seek(self.subsubsec_start)

        while self.stream.tell() != end:
            subsubsec = self.subsubsection(self.stream,
                                           self.structs,
                                           self.stream.tell())
            elf_assert(subsubsec.header.value > 0,
                       'Attributes subsubsection has zero size')
            self.stream.seek(subsubsec.offset + subsubsec.header.value)
            yield subsubsec

    def __getitem__(self, name: str) -> Any:
        """ Implement dict-like access to header entries.
        """
        return self.header[name]

    def __repr__(self) -> str:
        s = "<%s (%s): %d bytes>"
        return s  % (self.__class__.__name__,
                     self.header['vendor_name'], self.header['length'])


class AttributesSection(Section):
    """ ELF attributes section.
    """
    subsection = AttributesSubsection

    def __init__(self, header: Container, name: str, elffile: ELFFile) -> None:
        super().__init__(header, name, elffile)

        fv: int = struct_parse(self.structs.Elf_byte('format_version'),
                          self.stream,
                          self['sh_offset'])

        elf_assert(chr(fv) == 'A',
                   f"Unknown attributes version {chr(fv)}, expecting 'A'.")

        self.subsec_start = self.stream.tell()

    def iter_subsections(self, vendor_name: str | None = None) -> Iterator[AttributesSubsection]:
        """ Yield all subsections (limit to |vendor_name| if specified).
        """
        for subsec in self._make_subsections():
            if vendor_name is None or subsec['vendor_name'] == vendor_name:
                yield subsec

    @property
    def num_subsections(self) -> int:
        """ Number of subsections in the section.
        """
        return sum(1 for _ in self.iter_subsections())

    @property
    def subsections(self) -> list[AttributesSubsection]:
        """ List of all subsections in the section.
        """
        return list(self.iter_subsections())

    def _make_subsections(self) -> Iterator[AttributesSubsection]:
        """ Create all subsections for this section.
        """
        end = self['sh_offset'] + self.data_size

        self.stream.seek(self.subsec_start)

        while self.stream.tell() != end:
            subsec = self.subsection(self.stream,
                                     self.structs,
                                     self.stream.tell())
            elf_assert(subsec['length'] > 0,
                       'Attributes subsection has zero length')
            self.stream.seek(subsec.offset + subsec['length'])
            yield subsec


class ARMAttribute(Attribute):
    """ ARM attribute object - representing a build attribute of ARM ELF files.

        vendor_name holds the vendor for TAG_COMPATIBILITY, or None for other
        tags.
    """

    @classmethod
    def _parse(cls, structs: ELFStructs, stream: IO[bytes]) -> Container:
        return struct_parse(structs.Elf_Arm_Attribute_Tag, stream)

    def __init__(self, structs: ELFStructs, stream: IO[bytes]) -> None:
        super().__init__(structs, stream)
        self.vendor_name: str | None = None

        if self.tag in ('TAG_FILE', 'TAG_SECTION', 'TAG_SYMBOL'):
            self.value = struct_parse(structs.Elf_word('value'), stream)

            if self.tag != 'TAG_FILE':
                s_number: int = struct_parse(structs.Elf_uleb128('s_number'), stream)

                while s_number != 0:
                    self.extra.append(s_number)
                    s_number = struct_parse(structs.Elf_uleb128('s_number'),
                                            stream)

        elif self.tag in ('TAG_CPU_RAW_NAME', 'TAG_CPU_NAME', 'TAG_CONFORMANCE'):
            self.value = struct_parse(structs.Elf_ntbs('value',
                                                       encoding='utf-8'),
                                      stream)

        elif self.tag == 'TAG_COMPATIBILITY':
            self.value = struct_parse(structs.Elf_uleb128('value'), stream)
            self.vendor_name = struct_parse(
                structs.Elf_ntbs('vendor_name', encoding='utf-8'), stream)

        elif self.tag == 'TAG_ALSO_COMPATIBLE_WITH':
            self.value = ARMAttribute(structs, stream)

            if type(self.value.value) is not str:
                nul: int = struct_parse(structs.Elf_byte('nul'), stream)
                elf_assert(nul == 0,
                           f"Invalid terminating byte {nul!r}, expecting NUL.")

        else:
            self.value = struct_parse(structs.Elf_uleb128('value'), stream)

    def __repr__(self) -> str:
        s = super().__repr__()
        return s + f' {self.vendor_name}' if self.vendor_name is not None else s


class ARMAttributesSubsubsection(AttributesSubsubsection):
    """ Subsubsection of an ELF .ARM.attributes section's subsection.
    """
    attribute = ARMAttribute


class ARMAttributesSubsection(AttributesSubsection):
    """ Subsection of an ELF .ARM.attributes section.
    """
    subsubsection = ARMAttributesSubsubsection


class ARMAttributesSection(AttributesSection):
    """ ELF .ARM.attributes section.
    """
    subsection = ARMAttributesSubsection


class RISCVAttribute(Attribute):
    """ Attribute of an ELF .riscv.attributes section.
    """

    @classmethod
    def _parse(cls, structs: ELFStructs, stream: IO[bytes]) -> Container:
        return struct_parse(structs.Elf_RiscV_Attribute_Tag, stream)

    def __init__(self, structs: ELFStructs, stream: IO[bytes]) -> None:
        super().__init__(structs, stream)

        if self.tag in ('TAG_FILE', 'TAG_SECTION', 'TAG_SYMBOL'):
            self.value = struct_parse(structs.Elf_word('value'), stream)

            if self.tag != 'TAG_FILE':
                s_number: int = struct_parse(structs.Elf_uleb128('s_number'), stream)

                while s_number != 0:
                    self.extra.append(s_number)
                    s_number = struct_parse(structs.Elf_uleb128('s_number'),
                                            stream)

        elif self.tag == 'TAG_ARCH':
            self.value = struct_parse(structs.Elf_ntbs('value',
                                                       encoding='utf-8'),
                                      stream)

        else:
            self.value = struct_parse(structs.Elf_uleb128('value'), stream)


class RISCVAttributesSubsubsection(AttributesSubsubsection):
    """ Subsubsection of an ELF .riscv.attributes subsection.
    """
    attribute = RISCVAttribute


class RISCVAttributesSubsection(AttributesSubsection):
    """ Subsection of an ELF .riscv.attributes section.
    """
    subsubsection = RISCVAttributesSubsubsection


class RISCVAttributesSection(AttributesSection):
    """ ELF .riscv.attributes section.
    """
    subsection = RISCVAttributesSubsection
