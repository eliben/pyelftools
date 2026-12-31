#-------------------------------------------------------------------------------
# elftools: dwarf/descriptions.py
#
# Textual descriptions of the various values and enums of DWARF
#
# Eli Bendersky (eliben@gmail.com)
# This code is in the public domain
#-------------------------------------------------------------------------------
from __future__ import annotations

from collections import defaultdict
from typing import TYPE_CHECKING, Any, Literal, overload

from ..common.utils import bytes2str, dwarf_assert, preserve_stream_pos
from .callframe import CIE, FDE
from .constants import (
    DW_ACCESS,
    DW_ATE,
    DW_CC,
    DW_CFA,
    DW_ID,
    DW_INL,
    DW_LANG,
    DW_ORD,
    DW_VIRTUALITY,
    DW_VIS,
)
from .die import DIE
from .dwarf_expr import DW_OP_name2opcode, DWARFExprParser

if TYPE_CHECKING:
    from collections.abc import Callable, Iterable, Mapping
    from typing import TypeVar

    from .callframe import CallFrameInstruction, CFARule, CFIEntry, RegisterRule
    from .die import AttributeValue
    from .structs import DWARFStructs

    _INT = TypeVar("_INT", bound=int)


def set_global_machine_arch(machine_arch: str) -> None:
    global _MACHINE_ARCH
    _MACHINE_ARCH = machine_arch


def describe_attr_value(attr: AttributeValue, die: DIE, section_offset: int) -> str:
    """ Given an attribute attr, return the textual representation of its
        value, suitable for tools like readelf.

        To cover all cases, this function needs some extra arguments:

        die: the DIE this attribute was extracted from
        section_offset: offset in the stream of the section the DIE belongs to
    """
    descr_func = _ATTR_DESCRIPTION_MAP[attr.form]
    val_description = descr_func(attr, die, section_offset)

    # For some attributes we can display further information
    extra_info_func = _EXTRA_INFO_DESCRIPTION_MAP[attr.name]
    extra_info = extra_info_func(attr, die, section_offset)
    return str(val_description) + '\t' + extra_info


def describe_CFI_instructions(entry: CFIEntry) -> str:
    """ Given a CFI entry (CIE or FDE), return the textual description of its
        instructions.
    """
    def _assert_FDE_instruction(instr: CallFrameInstruction) -> None:
        dwarf_assert(
            isinstance(entry, FDE),
            f'Unexpected instruction "{instr}" for a CIE')

    def _full_reg_name(regnum: int) -> str:
        regname = describe_reg_name(regnum, _MACHINE_ARCH, False)
        if regname:
            return f'r{regnum} ({regname})'
        else:
            return f'r{regnum}'

    if isinstance(entry, CIE):
        cie = entry
        pc: int | None = None
    else: # FDE
        assert entry.cie is not None
        cie = entry.cie
        pc = entry['initial_location']

    s = ''
    for instr in entry.instructions:
        name = instr.opcode.FQN
        match instr.opcode:
            case DW_CFA.offset | DW_CFA.offset_extended | DW_CFA.offset_extended_sf | DW_CFA.val_offset | DW_CFA.val_offset_sf:
                offset = instr.args[1] * cie['data_alignment_factor']
                s += f"  {name}: {_full_reg_name(instr.args[0])} at cfa{offset:+d}\n"
            case DW_CFA.restore | DW_CFA.restore_extended | DW_CFA.undefined | DW_CFA.same_value | DW_CFA.def_cfa_register:
                s += f'  {name}: {_full_reg_name(instr.args[0])}\n'
            case DW_CFA.register:
                s += f'  {name}: {_full_reg_name(instr.args[0])} in {_full_reg_name(instr.args[1])}\n'
            case DW_CFA.set_loc:
                pc = instr.args[0]
                assert pc is not None
                s += f'  {name}: {pc:08x}\n'
            case DW_CFA.advance_loc1 | DW_CFA.advance_loc2 | DW_CFA.advance_loc4 | DW_CFA.advance_loc:
                _assert_FDE_instruction(instr)
                assert pc is not None
                factored_offset: int = instr.args[0] * cie['code_alignment_factor']
                s += f'  {name}: {factored_offset} to {factored_offset + pc:08x}\n'
                pc += factored_offset
            case DW_CFA.remember_state | DW_CFA.restore_state | DW_CFA.nop | DW_CFA.AARCH64_negate_ra_state:
                s += f'  {name}\n'
            case DW_CFA.def_cfa:
                s += f'  {name}: {_full_reg_name(instr.args[0])} ofs {instr.args[1]}\n'
            case DW_CFA.def_cfa_sf:
                s += '  {}: {} ofs {}\n'.format(
                    name, _full_reg_name(instr.args[0]),
                    instr.args[1] * cie['data_alignment_factor'])
            case DW_CFA.def_cfa_offset | DW_CFA.GNU_args_size:
                s += f'  {name}: {instr.args[0]}\n'
            case DW_CFA.def_cfa_offset_sf:
                assert entry.cie is not None
                s += '  {}: {}\n'.format(name, instr.args[0]*entry.cie['data_alignment_factor'])
            case DW_CFA.def_cfa_expression:
                expr_dumper = ExprDumper(entry.structs)
                # readelf output is missing a colon for DW_CFA.def_cfa_expression
                s += f'  {name} ({expr_dumper.dump_expr(instr.args[0])})\n'
            case DW_CFA.expression:
                expr_dumper = ExprDumper(entry.structs)
                s += f'  {name}: {_full_reg_name(instr.args[0])} ({expr_dumper.dump_expr(instr.args[1])})\n'
            case _:
                s += f'  {name}: <??>\n'

    return s


def describe_CFI_register_rule(rule: RegisterRule) -> str:
    s = _DESCR_CFI_REGISTER_RULE_TYPE[rule.type]
    if rule.type in ('OFFSET', 'VAL_OFFSET'):
        assert isinstance(rule.arg, int)
        s += f'{int(rule.arg):+}'
    elif rule.type == 'REGISTER':
        assert isinstance(rule.arg, int)
        reg = describe_reg_name(rule.arg, _MACHINE_ARCH, False)
        s += f'r{rule.arg}' + (f' ({reg})' if reg else '')
    return s


def describe_CFI_CFA_rule(rule: CFARule) -> str:
    if rule.expr:
        return 'exp'
    else:
        assert isinstance(rule.reg, int)
        assert isinstance(rule.offset, int)
        return f'{describe_reg_name(rule.reg)}{int(rule.offset):+}'


def describe_DWARF_expr(expr: Any, structs: DWARFStructs, cu_offset: int | None = None) -> str:
    """ Textual description of a DWARF expression encoded in 'expr'.
        structs should come from the entity encompassing the expression - it's
        needed to be able to parse it correctly.
    """
    # Since this function can be called a lot, initializing a fresh new
    # ExprDumper per call is expensive. So a rudimentary caching scheme is in
    # place to create only one such dumper per instance of structs.
    cache_key = id(structs)
    if cache_key not in _DWARF_EXPR_DUMPER_CACHE:
        _DWARF_EXPR_DUMPER_CACHE[cache_key] = \
            ExprDumper(structs)
    dwarf_expr_dumper = _DWARF_EXPR_DUMPER_CACHE[cache_key]
    return '(' + dwarf_expr_dumper.dump_expr(expr, cu_offset) + ')'


@overload
def describe_reg_name(regnum: int, machine_arch: str | None, default: Literal[False]) -> str | None: ...
@overload
def describe_reg_name(regnum: int, machine_arch: str | None = ..., default: Literal[True] = ...) -> str: ...
def describe_reg_name(regnum: int, machine_arch: str | None = None, default: bool = True) -> str | None:
    """ Provide a textual description for a register name, given its serial
        number. The number is expected to be valid.
    """
    if machine_arch is None:
        machine_arch = _MACHINE_ARCH

    if machine_arch == 'x86':
        return _REG_NAMES_x86[regnum]
    elif machine_arch == 'x64':
        return _REG_NAMES_x64[regnum]
    elif machine_arch == 'AArch64':
        return _REG_NAMES_AArch64[regnum]
    elif machine_arch == 'LoongArch' and 0 <= regnum < len(_REG_NAMES_LoongArch):
        return _REG_NAMES_LoongArch[regnum]
    elif machine_arch == 'RISC-V' and regnum in _REG_NAMES_RISCV:
        return _REG_NAMES_RISCV[regnum]
    elif default:
        return f'r{regnum}'
    else:
        return None

def describe_form_class(form: str) -> str | None:
    """For a given form name, determine its value class.

    For example, given 'DW_FORM.data1' returns 'constant'.

    For some forms, like DW_FORM.indirect and DW_FORM.sec_offset, the class is
    not hard-coded and extra information is required. For these, None is
    returned.
    """
    return _FORM_CLASS[form]


#-------------------------------------------------------------------------------

# The machine architecture. Set globally via set_global_machine_arch
#
_MACHINE_ARCH: str | None = None

# Implements the alternative format of readelf: lowercase hex, prefixed with 0x unless 0
def _format_hex(n: int) -> str:
    return f'0x{n:x}' if n != 0 else '0'

def _describe_attr_ref(attr: AttributeValue, die: DIE, section_offset: int) -> str:
    return f'<{_format_hex(attr.value + die.cu.cu_offset)}>'

def _describe_attr_ref_sig8(attr: AttributeValue, die: DIE, section_offset: int) -> str:
    return f'signature: {_format_hex(attr.value)}'

def _describe_attr_value_passthrough(
    attr: AttributeValue,
    die: DIE,
    section_offset: int,
) -> str | int:
    return attr.value

def _describe_attr_hex(attr: AttributeValue, die: DIE, section_offset: int) -> str:
    return f'{_format_hex(attr.value)}'

def _describe_attr_hex_addr(attr: AttributeValue, die: DIE, section_offset: int) -> str:
    return f'<{_format_hex(attr.value)}>'

def _describe_attr_split_64bit(attr: AttributeValue, die: DIE, section_offset: int) -> str:
    low_word = attr.value & 0xFFFFFFFF
    high_word = (attr.value >> 32) & 0xFFFFFFFF
    return f'{_format_hex(low_word)} {_format_hex(high_word)}'

def _describe_attr_strp(attr: AttributeValue, die: DIE, section_offset: int) -> str:
    return f'(indirect string, offset: {_format_hex(attr.raw_value)}): {bytes2str(attr.value)}'

def _describe_attr_line_strp(attr: AttributeValue, die: DIE, section_offset: int) -> str:
    return f'(indirect line string, offset: {_format_hex(attr.raw_value)}): {bytes2str(attr.value)}'

def _describe_attr_strx(attr: AttributeValue, die: DIE, section_offset: int) -> str:
    return f'(indexed string: {_format_hex(attr.raw_value)}): {bytes2str(attr.value)}'

def _describe_attr_index(attr: AttributeValue, die: DIE, section_offset: int) -> str:
    # addrx, loclistx and rnglistx: the index and the address or offset it
    # resolves to
    return f'(index: {_format_hex(attr.raw_value)}): {_format_hex(attr.value)}'

def _describe_attr_string(attr: AttributeValue, die: DIE, section_offset: int) -> str:
    return bytes2str(attr.value)

def _describe_attr_debool(attr: AttributeValue, die: DIE, section_offset: int) -> str:
    """ To be consistent with readelf, generate 1 for True flags, 0 for False
        flags.
    """
    return '1' if attr.value else '0'

def _describe_attr_present(attr: AttributeValue, die: DIE, section_offset: int) -> str:
    """ Some forms may simply mean that an attribute is present,
        without providing any value.
    """
    return '1'

def _describe_attr_block(attr: AttributeValue, die: DIE, section_offset: int) -> str:
    # readelf leaves out the bytes of a block that starts with DW_OP_addrx,
    # only the decoded expression follows
    if attr.value and attr.value[0] == DW_OP_name2opcode['DW_OP_addrx']:
        return ''
    s = f'{len(attr.value)} byte block: '
    s += ' '.join(f'{item:x}' for item in attr.value) + ' '
    return s


_ATTR_DESCRIPTION_MAP = defaultdict(
    lambda: _describe_attr_value_passthrough, # default_factory

    DW_FORM_ref1=_describe_attr_ref,
    DW_FORM_ref2=_describe_attr_ref,
    DW_FORM_ref4=_describe_attr_ref,
    DW_FORM_ref8=_describe_attr_split_64bit,
    DW_FORM_ref_udata=_describe_attr_ref,
    DW_FORM_ref_addr=_describe_attr_hex_addr,
    DW_FORM_data4=_describe_attr_hex,
    DW_FORM_data8=_describe_attr_hex,
    DW_FORM_addr=_describe_attr_hex,
    DW_FORM_sec_offset=_describe_attr_hex,
    DW_FORM_flag=_describe_attr_debool,
    DW_FORM_data1=_describe_attr_value_passthrough,
    DW_FORM_data2=_describe_attr_value_passthrough,
    DW_FORM_sdata=_describe_attr_value_passthrough,
    DW_FORM_udata=_describe_attr_value_passthrough,
    DW_FORM_string=_describe_attr_string,
    DW_FORM_strp=_describe_attr_strp,
    DW_FORM_line_strp=_describe_attr_line_strp,
    DW_FORM_strx=_describe_attr_strx,
    DW_FORM_strx1=_describe_attr_strx,
    DW_FORM_strx2=_describe_attr_strx,
    DW_FORM_strx3=_describe_attr_strx,
    DW_FORM_strx4=_describe_attr_strx,
    DW_FORM_addrx=_describe_attr_index,
    DW_FORM_addrx1=_describe_attr_index,
    DW_FORM_addrx2=_describe_attr_index,
    DW_FORM_addrx3=_describe_attr_index,
    DW_FORM_addrx4=_describe_attr_index,
    DW_FORM_loclistx=_describe_attr_index,
    DW_FORM_rnglistx=_describe_attr_index,
    DW_FORM_block1=_describe_attr_block,
    DW_FORM_block2=_describe_attr_block,
    DW_FORM_block4=_describe_attr_block,
    DW_FORM_block=_describe_attr_block,
    DW_FORM_flag_present=_describe_attr_present,
    DW_FORM_exprloc=_describe_attr_block,
    DW_FORM_ref_sig8=_describe_attr_ref_sig8,
)

_FORM_CLASS = {
    "DW_FORM_addr": 'address',
    "DW_FORM_block2": 'block',
    "DW_FORM_block4": 'block',
    "DW_FORM_data2": 'constant',
    "DW_FORM_data4": 'constant',
    "DW_FORM_data8": 'constant',
    "DW_FORM_string": 'string',
    "DW_FORM_block": 'block',
    "DW_FORM_block1": 'block',
    "DW_FORM_data1": 'constant',
    "DW_FORM_flag": 'flag',
    "DW_FORM_sdata": 'constant',
    "DW_FORM_strp": 'string',
    "DW_FORM_udata": 'constant',
    "DW_FORM_ref_addr": 'reference',
    "DW_FORM_ref1": 'reference',
    "DW_FORM_ref2": 'reference',
    "DW_FORM_ref4": 'reference',
    "DW_FORM_ref8": 'reference',
    "DW_FORM_ref_udata": 'reference',
    "DW_FORM_indirect": None,
    "DW_FORM_sec_offset": None,
    "DW_FORM_exprloc": 'exprloc',
    "DW_FORM_flag_present": 'flag',
    "DW_FORM_ref_sig8": 'reference',
}

_DESCR_DW_INL = {
    DW_INL.not_inlined: '(not inlined)',
    DW_INL.inlined: '(inlined)',
    DW_INL.declared_not_inlined: '(declared as inline but ignored)',
    DW_INL.declared_inlined: '(declared as inline and inlined)',
}

_DESCR_DW_LANG = {
    DW_LANG.C89: '(ANSI C)',
    DW_LANG.C: '(non-ANSI C)',
    DW_LANG.Ada83: '(Ada)',
    DW_LANG.C_plus_plus: '(C++)',
    DW_LANG.Cobol74: '(Cobol 74)',
    DW_LANG.Cobol85: '(Cobol 85)',
    DW_LANG.Fortran77: '(FORTRAN 77)',
    DW_LANG.Fortran90: '(Fortran 90)',
    DW_LANG.Pascal83: '(ANSI Pascal)',
    DW_LANG.Modula2: '(Modula 2)',
    DW_LANG.Java: '(Java)',
    DW_LANG.C99: '(ANSI C99)',
    DW_LANG.Ada95: '(ADA 95)',
    DW_LANG.Fortran95: '(Fortran 95)',
    DW_LANG.PLI: '(PLI)',
    DW_LANG.ObjC: '(Objective C)',
    DW_LANG.ObjC_plus_plus: '(Objective C++)',
    DW_LANG.UPC: '(Unified Parallel C)',
    DW_LANG.D: '(D)',
    DW_LANG.Python: '(Python)',
    DW_LANG.OpenCL: '(OpenCL)',
    DW_LANG.Go: '(Go)',
    DW_LANG.Modula3: '(Modula 3)',
    DW_LANG.Haskell: '(Haskell)',
    DW_LANG.C_plus_plus_03: '(C++03)',
    DW_LANG.C_plus_plus_11: '(C++11)',
    DW_LANG.OCaml: '(OCaml)',
    DW_LANG.Rust: '(Rust)',
    DW_LANG.C11: '(C11)',
    DW_LANG.Swift: '(Swift)',
    DW_LANG.Julia: '(Julia)',
    DW_LANG.Dylan: '(Dylan)',
    DW_LANG.C_plus_plus_14: '(C++14)',
    DW_LANG.Fortran03: '(Fortran 03)',
    DW_LANG.Fortran08: '(Fortran 08)',
    DW_LANG.RenderScript: '(RenderScript)',
    DW_LANG.BLISS: '(Bliss)', # Not in binutils
    DW_LANG.Mips_Assembler: '(MIPS assembler)',
    DW_LANG.HP_Bliss: '(HP Bliss)',
    DW_LANG.HP_Basic91: '(HP Basic 91)',
    DW_LANG.HP_Pascal91: '(HP Pascal 91)',
    DW_LANG.HP_IMacro: '(HP IMacro)',
    DW_LANG.HP_Assembler: '(HP assembler)'
}

_DESCR_DW_ATE = {
    DW_ATE.void: '(void)',
    DW_ATE.address: '(machine address)',
    DW_ATE.boolean: '(boolean)',
    DW_ATE.complex_float: '(complex float)',
    DW_ATE.float: '(float)',
    DW_ATE.signed: '(signed)',
    DW_ATE.signed_char: '(signed char)',
    DW_ATE.unsigned: '(unsigned)',
    DW_ATE.unsigned_char: '(unsigned char)',
    DW_ATE.imaginary_float: '(imaginary float)',
    DW_ATE.decimal_float: '(decimal float)',
    DW_ATE.packed_decimal: '(packed_decimal)',
    DW_ATE.numeric_string: '(numeric_string)',
    DW_ATE.edited: '(edited)',
    DW_ATE.signed_fixed: '(signed_fixed)',
    DW_ATE.unsigned_fixed: '(unsigned_fixed)',
    DW_ATE.UTF: '(unicode string)',
    DW_ATE.HP_float80: '(HP_float80)',
    DW_ATE.HP_complex_float80: '(HP_complex_float80)',
    DW_ATE.HP_float128: '(HP_float128)',
    DW_ATE.HP_complex_float128: '(HP_complex_float128)',
    DW_ATE.HP_floathpintel: '(HP_floathpintel)',
    DW_ATE.HP_imaginary_float80: '(HP_imaginary_float80)',
    DW_ATE.HP_imaginary_float128: '(HP_imaginary_float128)',
}

_DESCR_DW_ACCESS = {
    DW_ACCESS.public: '(public)',
    DW_ACCESS.protected: '(protected)',
    DW_ACCESS.private: '(private)',
}

_DESCR_DW_VIS = {
    DW_VIS.local: '(local)',
    DW_VIS.exported: '(exported)',
    DW_VIS.qualified: '(qualified)',
}

_DESCR_DW_VIRTUALITY = {
    DW_VIRTUALITY.none: '(none)',
    DW_VIRTUALITY.virtual: '(virtual)',
    DW_VIRTUALITY.pure_virtual: '(pure virtual)',
}

_DESCR_DW_ID_CASE = {
    DW_ID.case_sensitive: '(case_sensitive)',
    DW_ID.up_case: '(up_case)',
    DW_ID.down_case: '(down_case)',
    DW_ID.case_insensitive: '(case_insensitive)',
}

_DESCR_DW_CC = {
    DW_CC.normal: '(normal)',
    DW_CC.program: '(program)',
    DW_CC.nocall: '(nocall)',
    DW_CC.pass_by_reference: '(pass by ref)',
    DW_CC.pass_by_valuee: '(pass by value)',
}

_DESCR_DW_ORD = {
    DW_ORD.row_major: '(row major)',
    DW_ORD.col_major: '(column major)',
}

_DESCR_CFI_REGISTER_RULE_TYPE = {
    "UNDEFINED": 'u',
    "SAME_VALUE": 's',
    "OFFSET": 'c',
    "VAL_OFFSET": 'v',
    "REGISTER": '',
    "EXPRESSION": 'exp',
    "VAL_EXPRESSION": 'vexp',
    "ARCHITECTURAL": 'a',
}

def _make_extra_mapper(
    mapping: Mapping[_INT, str],
    default: str,
    default_interpolate_value: bool = False,
) -> Callable[[AttributeValue, DIE, int], str]:
    """ Create a mapping function from attribute parameters to an extra
        value that should be displayed.
    """

    def mapper(attr: AttributeValue, die: DIE, section_offset: int) -> str:
        if default_interpolate_value:
            d = default % attr.value
        else:
            d = default
        return mapping.get(attr.value, d)

    return mapper


def _make_extra_string(s: str = '') -> Callable[[AttributeValue, DIE, int], str]:
    """ Create an extra function that just returns a constant string.
    """
    def extra(attr: AttributeValue, die: DIE, section_offset: int) -> str:
        return s
    return extra


_DWARF_EXPR_DUMPER_CACHE: dict[int, ExprDumper] = {}

def _location_list_extra(attr: AttributeValue, die: DIE, section_offset: int) -> str:
    # According to section 2.6 of the DWARF spec v3, class loclistptr means
    # a location list, and class block means a location expression.
    # DW_FORM.sec_offset is new in DWARFv4 as a section offset, and
    # DW_FORM_loclistx in DWARFv5 as an index into the offset table.
    if attr.form in ('DW_FORM_data4', 'DW_FORM_data8', 'DW_FORM_sec_offset', 'DW_FORM_loclistx'):
        return '(location list)'
    else:
        return describe_DWARF_expr(attr.value, die.cu.structs, die.cu.cu_offset)


def _data_member_location_extra(attr: AttributeValue, die: DIE, section_offset: int) -> str:
    # According to section 5.5.6 of the DWARF spec v4, a data member location
    # can be an integer offset, or a location description.
    #
    if attr.form in ('DW_FORM_data1', 'DW_FORM_data2',
                     'DW_FORM_data4', 'DW_FORM_data8',
                     'DW_FORM_sdata', 'DW_FORM_implicit_const'):
        return ''  # No extra description needed
    else:
        return describe_DWARF_expr(attr.value, die.cu.structs, die.cu.cu_offset)


def _import_extra(attr: AttributeValue, die: DIE, section_offset: int) -> str:
    # For DW_AT_import the value points to a DIE (that can be either in the
    # current DIE's CU or in another CU, depending on the FORM). The extra
    # information for it is the abbreviation number in this DIE and its tag.
    if attr.form == 'DW_FORM_ref_addr':
        # Absolute offset value
        ref_die_offset = section_offset + attr.value
    else:
        # Relative offset to the current DIE's CU
        ref_die_offset = attr.value + die.cu.cu_offset

    # Now find the CU this DIE belongs to (since we have to find its abbrev
    # table). This is done by linearly scanning through all CUs, looking for
    # one spanning an address space containing the referred DIE's offset.
    for cu in die.dwarfinfo.iter_CUs():
        if cu['unit_length'] + cu.cu_offset > ref_die_offset >= cu.cu_offset:
            # Once we have the CU, we can actually parse this DIE from the
            # stream.
            with preserve_stream_pos(die.stream):
                ref_die = DIE(cu, die.stream, ref_die_offset)
            return f'[Abbrev Number: {ref_die.abbrev_code} ({ref_die.tag})]'

    return '[unknown]'


_EXTRA_INFO_DESCRIPTION_MAP = defaultdict(
    lambda: _make_extra_string(''), # default_factory

    DW_AT_inline=_make_extra_mapper(
        _DESCR_DW_INL, '(Unknown inline attribute value: %x)',
        default_interpolate_value=True),
    DW_AT_language=_make_extra_mapper(
        _DESCR_DW_LANG, '(Unknown: %x)', default_interpolate_value=True),
    DW_AT_encoding=_make_extra_mapper(_DESCR_DW_ATE, '(unknown type)'),
    DW_AT_accessibility=_make_extra_mapper(
        _DESCR_DW_ACCESS, '(unknown accessibility)'),
    DW_AT_visibility=_make_extra_mapper(
        _DESCR_DW_VIS, '(unknown visibility)'),
    DW_AT_virtuality=_make_extra_mapper(
        _DESCR_DW_VIRTUALITY, '(unknown virtuality)'),
    DW_AT_identifier_case=_make_extra_mapper(
        _DESCR_DW_ID_CASE, '(unknown case)'),
    DW_AT_calling_convention=_make_extra_mapper(
        _DESCR_DW_CC, '(unknown convention)'),
    DW_AT_ordering=_make_extra_mapper(
        _DESCR_DW_ORD, '(undefined)'),
    DW_AT_frame_base=_location_list_extra,
    DW_AT_location=_location_list_extra,
    DW_AT_loclists_base=_location_list_extra,
    DW_AT_string_length=_location_list_extra,
    DW_AT_return_addr=_location_list_extra,
    DW_AT_data_member_location=_data_member_location_extra,
    DW_AT_vtable_elem_location=_location_list_extra,
    DW_AT_segment=_location_list_extra,
    DW_AT_static_link=_location_list_extra,
    DW_AT_use_location=_location_list_extra,
    DW_AT_allocated=_location_list_extra,
    DW_AT_associated=_location_list_extra,
    DW_AT_data_location=_location_list_extra,
    DW_AT_stride=_location_list_extra,
    DW_AT_call_value=_location_list_extra,
    DW_AT_call_data_value=_location_list_extra,
    DW_AT_call_target=_location_list_extra,
    DW_AT_call_target_clobbered=_location_list_extra,
    DW_AT_import=_import_extra,
    DW_AT_GNU_call_site_value=_location_list_extra,
    DW_AT_GNU_call_site_data_value=_location_list_extra,
    DW_AT_GNU_call_site_target=_location_list_extra,
    DW_AT_GNU_call_site_target_clobbered=_location_list_extra,
)

# 8 in a line, for easier counting
_REG_NAMES_x86 = [
    'eax', 'ecx', 'edx', 'ebx', 'esp', 'ebp', 'esi', 'edi',
    'eip', 'eflags', '<none>', 'st0', 'st1', 'st2', 'st3', 'st4',
    'st5', 'st6', 'st7', '<none>', '<none>', 'xmm0', 'xmm1', 'xmm2',
    'xmm3', 'xmm4', 'xmm5', 'xmm6', 'xmm7', 'mm0', 'mm1', 'mm2',
    'mm3', 'mm4', 'mm5', 'mm6', 'mm7', 'fcw', 'fsw', 'mxcsr',
    'es', 'cs', 'ss', 'ds', 'fs', 'gs', '<none>', '<none>', 'tr', 'ldtr'
]

_REG_NAMES_x64 = [
    'rax', 'rdx', 'rcx', 'rbx', 'rsi', 'rdi', 'rbp', 'rsp',
    'r8',  'r9',  'r10', 'r11', 'r12', 'r13', 'r14', 'r15',
    'rip', 'xmm0',  'xmm1',  'xmm2',  'xmm3', 'xmm4', 'xmm5', 'xmm6',
    'xmm7', 'xmm8', 'xmm9', 'xmm10', 'xmm11', 'xmm12', 'xmm13', 'xmm14',
    'xmm15', 'st0', 'st1', 'st2', 'st3', 'st4', 'st5', 'st6',
    'st7', 'mm0', 'mm1', 'mm2', 'mm3', 'mm4', 'mm5', 'mm6',
    'mm7', 'rflags', 'es', 'cs', 'ss', 'ds', 'fs', 'gs',
    '<none>', '<none>', 'fs.base', 'gs.base', '<none>', '<none>', 'tr', 'ldtr',
    'mxcsr', 'fcw', 'fsw'
]

# https://developer.arm.com/documentation/ihi0057/e/?lang=en#dwarf-register-names
_REG_NAMES_AArch64 = [
    'x0', 'x1', 'x2', 'x3', 'x4', 'x5', 'x6', 'x7',
    'x8', 'x9', 'x10', 'x11', 'x12', 'x13', 'x14', 'x15',
    'x16', 'x17', 'x18', 'x19', 'x20', 'x21', 'x22', 'x23',
    'x24', 'x25', 'x26', 'x27', 'x28', 'x29', 'x30', 'sp',
    '<none>', 'ELR_mode', 'RA_SIGN_STATE', '<none>', '<none>', '<none>', '<none>', '<none>',
    '<none>', '<none>', '<none>', '<none>', '<none>', '<none>', 'VG', 'FFR',
    'p0', 'p1', 'p2', 'p3', 'p4', 'p5', 'p6', 'p7',
    'p8', 'p9', 'p10', 'p11', 'p12', 'p13', 'p14', 'p15',
    'v0', 'v1', 'v2', 'v3', 'v4', 'v5', 'v6', 'v7',
    'v8', 'v9', 'v10', 'v11', 'v12', 'v13', 'v14', 'v15',
    'v16', 'v17', 'v18', 'v19', 'v20', 'v21', 'v22', 'v23',
    'v24', 'v25', 'v26', 'v27', 'v28', 'v29', 'v30', 'v31',
    'z0', 'z1', 'z2', 'z3', 'z4', 'z5', 'z6', 'z7',
    'z8', 'z9', 'z10', 'z11', 'z12', 'z13', 'z14', 'z15',
    'z16', 'z17', 'z18', 'z19', 'z20', 'z21', 'z22', 'z23',
    'z24', 'z25', 'z26', 'z27', 'z28', 'z29', 'z30', 'z31'
]


_REG_NAMES_LoongArch = [
    '$zero', '$ra', '$tp', '$sp', '$a0', '$a1', '$a2', '$a3',
    '$a4', '$a5', '$a6', '$a7', '$t0', '$t1', '$t2', '$t3',
    '$t4', '$t5', '$t6', '$t7', '$t8', '$r21', '$fp', '$s0',
    '$s1', '$s2', '$s3', '$s4', '$s5', '$s6', '$s7', '$s8',
    '$fa0', '$fa1', '$fa2', '$fa3', '$fa4', '$fa5', '$fa6', '$fa7',
    '$ft0', '$ft1', '$ft2', '$ft3', '$ft4', '$ft5', '$ft6', '$ft7',
    '$ft8', '$ft9', '$ft10', '$ft11', '$ft12', '$ft13', '$ft14', '$ft15',
    '$fs0', '$fs1', '$fs2', '$fs3', '$fs4', '$fs5', '$fs6', '$fs7',
]


# https://riscv-non-isa.github.io/riscv-elf-psabi-doc/#_dwarf_register_numbers
# Use ABI names, as readelf does. DWARF registers 64-95 have no names.
_REG_NAMES_RISCV = dict(enumerate([
    'zero', 'ra', 'sp', 'gp', 'tp', 't0', 't1', 't2',
    's0', 's1', 'a0', 'a1', 'a2', 'a3', 'a4', 'a5',
    'a6', 'a7', 's2', 's3', 's4', 's5', 's6', 's7',
    's8', 's9', 's10', 's11', 't3', 't4', 't5', 't6',
    'ft0', 'ft1', 'ft2', 'ft3', 'ft4', 'ft5', 'ft6', 'ft7',
    'fs0', 'fs1', 'fa0', 'fa1', 'fa2', 'fa3', 'fa4', 'fa5',
    'fa6', 'fa7', 'fs2', 'fs3', 'fs4', 'fs5', 'fs6', 'fs7',
    'fs8', 'fs9', 'fs10', 'fs11', 'ft8', 'ft9', 'ft10', 'ft11',
]))
_REG_NAMES_RISCV.update((96 + n, f'v{n}') for n in range(32))


class ExprDumper:
    """ A dumper for DWARF expressions that dumps a textual
        representation of the complete expression.

        Usage: after creation, call dump_expr repeatedly - it's stateless.
    """
    def __init__(self, structs: DWARFStructs) -> None:
        self.structs = structs
        self.expr_parser = DWARFExprParser(self.structs)
        self._init_lookups()

    def dump_expr(self, expr: bytes | Iterable[int], cu_offset: int | None = None) -> str:
        """ Parse and dump a DWARF expression.
            expr should be bytes or a list of (integer) byte values.
            cu_offset is the cu_offset
            value from the CU object where the expression resides.
            Only affects a handful of GNU opcodes, if None is provided,
            that's not a crash condition, only the expression dump will
            not be consistent of that of readelf.

            Returns a string representing the expression.
        """
        parsed = self.expr_parser.parse_expr(bytes(expr))
        return '; '.join(
            self._dump_to_string(deo.op, deo.op_name, deo.args, cu_offset)
            for deo in parsed
        )

    def _init_lookups(self) -> None:
        self._ops_with_decimal_arg = {
            'DW_OP_const1u', 'DW_OP_const1s', 'DW_OP_const2u', 'DW_OP_const2s',
            'DW_OP_const4u', 'DW_OP_const4s', 'DW_OP_const8u', 'DW_OP_const8s',
            'DW_OP_constu', 'DW_OP_consts', 'DW_OP_pick', 'DW_OP_plus_uconst',
            'DW_OP_bra', 'DW_OP_skip', 'DW_OP_fbreg', 'DW_OP_piece',
            'DW_OP_deref_size', 'DW_OP_xderef_size', 'DW_OP_regx'}

        for n in range(32):
            self._ops_with_decimal_arg.add(f'DW_OP_breg{n}')

        self._ops_with_two_decimal_args = {'DW_OP_bregx'}

        self._ops_with_hex_arg = {
            'DW_OP_addr', 'DW_OP_call2', 'DW_OP_call4', 'DW_OP_call_ref'}

    def _dump_to_string(
        self,
        opcode: int,
        opcode_name: str,
        args: list[Any],
        cu_offset: int | None = None,
    ) -> str:
        # Some GNU ops contain an offset from the current CU as an argument,
        # but readelf emits those ops with offset from the info section
        # so we need the base offset of the parent CU.
        # If omitted, arguments on some GNU opcodes will be off.
        if cu_offset is None:
            cu_offset = 0

        if not args:
            if opcode_name.startswith('DW_OP_reg'):
                regnum = int(opcode_name[9:])
                return f'{opcode_name} ({describe_reg_name(regnum, _MACHINE_ARCH)})'
            else:
                return opcode_name
        elif opcode_name in self._ops_with_decimal_arg:
            if opcode_name.startswith('DW_OP_breg'):
                regnum = int(opcode_name[10:])
                return f'{opcode_name} ({describe_reg_name(regnum, _MACHINE_ARCH)}): {args[0]}'
            elif opcode_name.endswith('regx'):
                # applies to both regx and bregx
                return f'{opcode_name}: {args[0]} ({describe_reg_name(args[0], _MACHINE_ARCH)})'
            else:
                return f'{opcode_name}: {args[0]}'
        elif opcode_name in self._ops_with_hex_arg:
            return f'{opcode_name}: {args[0]:x}'
        elif opcode_name in self._ops_with_two_decimal_args:
            return f'{opcode_name}: {args[0]} {args[1]}'
        elif opcode_name in ('DW_OP_GNU_entry_value', 'DW_OP_entry_value'):
            return '{}: ({})'.format(opcode_name, ','.join([self._dump_to_string(deo.op, deo.op_name, deo.args, cu_offset) for deo in args[0]]))
        elif opcode_name == 'DW_OP_implicit_value':
            return "{} {} byte block: {}".format(opcode_name, len(args[0]), ''.join([f"{b:x} " for b in args[0]]))
        elif opcode_name == 'DW_OP_GNU_parameter_ref':
            return f"{opcode_name}: <0x{args[0] + cu_offset:x}>"
        elif opcode_name in ('DW_OP_GNU_implicit_pointer', 'DW_OP_implicit_pointer'):
            return f"{opcode_name}: <0x{args[0]:x}> {int(args[1])}"
        elif opcode_name in ('DW_OP_GNU_convert', 'DW_OP_convert'):
            return f"{opcode_name} <0x{args[0] + cu_offset:x}>"
        elif opcode_name in ('DW_OP_GNU_deref_type', 'DW_OP_deref_type'):
            return f"{opcode_name}: {int(args[0])} <0x{args[1] + cu_offset:x}>"
        elif opcode_name in ('DW_OP_GNU_const_type', 'DW_OP_const_type'):
            return f"{opcode_name}: <0x{args[0] + cu_offset:x}>  {len(args[1])} byte block: {' '.join(f'{b:x}' for b in args[1])} "
        elif opcode_name in ('DW_OP_GNU_regval_type', 'DW_OP_regval_type'):
            return f"{opcode_name}: {int(args[0])} ({describe_reg_name(args[0], _MACHINE_ARCH)}) <0x{args[1] + cu_offset:x}>"
        elif opcode_name == 'DW_OP_bit_piece':
            return f'{opcode_name}: size: {args[0]} offset: {args[1]}'
        elif opcode_name in ('DW_OP_addrx', 'DW_OP_GNU_addr_index', 'DW_OP_GNU_const_index'):
            return f'{opcode_name} <{_format_hex(args[0])}>'
        else:
            return f'<unknown {opcode_name}>'
