#-------------------------------------------------------------------------------
# elftools: dwarf/datatype_cpp.py
#
# First draft at restoring the source level name a C/C++ datatype
# from DWARF data. Aiming at compatibility with llvm-dwarfdump v15.
#
# Eli Bendersky (eliben@gmail.com)
# This code is in the public domain
#-------------------------------------------------------------------------------
from __future__ import annotations

from typing import TYPE_CHECKING

from ..common.utils import bytes2str

if TYPE_CHECKING:
    from .die import DIE


cpp_symbols = {
    "pointer": "*",
    "reference": "&",
    "const": "const",
    "volatile": "volatile"}

def describe_cpp_datatype(var_die: DIE) -> str:
    return str(parse_cpp_datatype(var_die))

def parse_cpp_datatype(var_die: DIE) -> TypeDesc:
    """Given a DIE that describes a variable, a parameter, or a member
    with DW_AT_type in it, tries to return the C++ datatype as a string

    Returns a TypeDesc.

    Does not follow typedefs, doesn't  resolve array element types
    or struct members. Not good for a debugger.
    """
    t = TypeDesc()

    if 'DW_AT_type' not in var_die.attributes:
        t.tag = ''
        return t

    type_die = var_die.get_DIE_from_attribute('DW_AT_type')

    mods: list[str] = []
    # Unlike readelf, dwarfdump doesn't chase typedefs
    while type_die.tag in ('DW_TAG_const_type', 'DW_TAG_volatile_type', 'DW_TAG_pointer_type', 'DW_TAG_reference_type'):
        modifier = _strip_type_tag(type_die) # const/volatile/reference/pointer
        mods.insert(0, modifier)
        if 'DW_AT_type' not in type_die.attributes: # void* is encoded as a pointer to nothing
            t.name = t.tag = "void"
            t.modifiers = tuple(mods)
            return t
        type_die = type_die.get_DIE_from_attribute('DW_AT_type')

    # From this point on, type_die doesn't change
    t.tag = _strip_type_tag(type_die)
    t.modifiers = tuple(mods)

    if t.tag in ('ptr_to_member', 'subroutine'):
        if t.tag == 'ptr_to_member':
            ptr_prefix = DIE_name(type_die.get_DIE_from_attribute('DW_AT_containing_type')) + "::"
            type_die = type_die.get_DIE_from_attribute('DW_AT_type')
        elif "DW_AT_object_pointer" in type_die.attributes: # Older compiler... Subroutine, but with an object pointer
            ptr_prefix = DIE_name(DIE_type(DIE_type(type_die.get_DIE_from_attribute('DW_AT_object_pointer')))) + "::"
        else: # Not a pointer to member
            ptr_prefix = ''

        if t.tag == 'subroutine':
            params = ", ".join(
                format_function_param(p, p)
                for p in type_die.iter_children()
                if p.tag in ("DW_TAG_formal_parameter", "DW_TAG_unspecified_parameters") and 'DW_AT_artificial' not in p.attributes
            )
            if 'DW_AT_type' in type_die.attributes:
                datatype = parse_cpp_datatype(type_die)
                is_pointer = datatype.modifiers and datatype.modifiers[-1] == 'pointer'
                retval_type = str(datatype)
                if not is_pointer:
                    retval_type += " "
            else:
                retval_type = "void "

            # Pointers/references to the function go inside the parentheses:
            # int (*)(int), int (&)(int), int (*&)(int), int (*const)(int)
            declarator = list(mods)
            while declarator and declarator[0] in ('const', 'volatile'):
                declarator.pop(0)
            if declarator:
                t.modifiers = tuple(mods[:len(mods) - len(declarator)])
                t.name = f"{retval_type}({ptr_prefix}{_format_modifiers(declarator)})({params})"
            else:
                t.name = f"{retval_type}({params})"
            return t
    elif DIE_is_ptr_to_member_struct(type_die):
        dt =  parse_cpp_datatype(next(type_die.iter_children())) # The first element is pfn, a function pointer with a this
        dt.modifiers = tuple(dt.modifiers[:-1]) # Pop the extra pointer
        dt.tag = "ptr_to_member_type" # Not a function pointer per se
        return dt
    elif t.tag == 'array':
        t.dimensions = tuple(_array_subtype_size(sub)
            for sub
            in type_die.iter_children()
            if sub.tag == 'DW_TAG_subrange_type')
        t.name = describe_cpp_datatype(type_die)
        return t

    # Now the nonfunction types
    # Blank name is sometimes legal (unnamed unions, etc)

    t.name = safe_DIE_name(type_die, t.tag + " ")

    # Check the nesting - important for parameters
    parent = type_die.get_parent()
    scopes: list[str] = []
    while parent and parent.tag in ('DW_TAG_class_type', 'DW_TAG_structure_type', 'DW_TAG_union_type', 'DW_TAG_namespace'):
        scopes.insert(0, safe_DIE_name(parent, _strip_type_tag(parent) + " "))
        # If unnamed scope, fall back to scope type - like "structure "
        parent = parent.get_parent()
    t.scopes = tuple(scopes)

    return t

#--------------------------------------------------

class TypeDesc:
    """ Encapsulates a description of a datatype, as parsed from DWARF DIEs.
        Not enough to display the variable in the debugger, but enough
        to produce a type description string similar to those of llvm-dwarfdump.

        name - name for primitive datatypes, element name for arrays, the
            whole name for functions and function pouinters

        modifiers - a collection of "const"/"pointer"/"reference", from the
            chain of DIEs preceeding the real type DIE

        scopes - a collection of struct/class/namespace names, parents of the
            real type DIE

        tag - the tag of the real type DIE, stripped of initial DW_TAG_ and
            final _type

        dimensions - the collection of array dimensions, if the type is an
            array. -1 means an array of unknown dimension.

    """
    def __init__(self) -> None:
        self.name: str | None = None
        self.modifiers: tuple[str, ...] = () # Reads left to right
        self.scopes: tuple[str, ...] = () # Reads left to right
        self.tag: str | None = None
        self.dimensions: tuple[int, ...] | None = None

    def __str__(self) -> str:
        # Some reference points from dwarfdump:
        # const->pointer->const->char = const char *const
        # const->reference->const->int = const const int &
        # const->reference->int = const int &
        name = str(self.name)
        mods = self.modifiers

        parts = []
        # Initial const/volatile applies to the var ifself, other consts apply to the pointee
        leading_cv = []
        while mods and mods[0] in ('const', 'volatile'):
            leading_cv.append(mods[0])
            mods = mods[1:]
        parts.extend(_ordered_cv(leading_cv))

        # ref->const in the end, const goes in front
        if mods[-2:] == ("reference", "const"):
            parts.append("const")
            mods = mods[0:-1]

        if self.scopes:
            name = '::'.join(self.scopes)+'::' + name
        parts.append(name)

        if self.dimensions:
            dims = "".join('[{}]'.format(str(dim) if dim > 0 else '')
                for dim in self.dimensions)
        else:
            dims = ''

        if mods and dims:
            # Pointer/reference to array: int (*)[3]
            declarator = f"({_format_modifiers(mods)}){dims}"
            if name.endswith(('*', '&')): # int *(*)[3]
                parts[-1] += declarator
            else:
                parts.append(declarator)
            return " ".join(parts)

        if mods:
            parts.append(_format_modifiers(mods))

        return " ".join(parts)+dims

def _ordered_cv(cv: list[str] | tuple[str, ...]) -> list[str]:
    """ Consecutive cv-qualifiers in the order llvm-dwarfdump prints them """
    return [q for q in ('const', 'volatile') if q in cv]

def _format_modifiers(mods: tuple[str, ...] | list[str]) -> str:
    """ Formats a run of pointer/reference/cv modifiers the way llvm-dwarfdump
        does: "*", "**", "*const", "*const volatile", "*const &", "*&&".
    """
    out = ''
    cv: list[str] = []
    def flush_cv() -> None:
        nonlocal out
        if cv:
            out += ' '.join(_ordered_cv(cv))
            cv.clear()
    for mod in mods:
        if mod in ('const', 'volatile'):
            cv.append(mod)
        else:
            if cv:
                flush_cv()
                out += ' '
            out += cpp_symbols[mod]
    flush_cv()
    return out

def DIE_name(die: DIE) -> str:
    return bytes2str(die.attributes['DW_AT_name'].value)

def safe_DIE_name(die: DIE, default: str = '') -> str:
    return bytes2str(die.attributes['DW_AT_name'].value) if 'DW_AT_name' in die.attributes else default

def DIE_type(die: DIE) -> DIE:
    return die.get_DIE_from_attribute("DW_AT_type")

class ClassDesc:
    def __init__(self) -> None:
        self.scopes: tuple[str, ...] = ()
        self.const_member: bool = False

def get_class_spec_if_member(func_spec: DIE, the_func: DIE) -> ClassDesc | None:
    if 'DW_AT_object_pointer' in the_func.attributes:
        this_param = the_func.get_DIE_from_attribute('DW_AT_object_pointer')
        this_type = parse_cpp_datatype(this_param)
        class_spec = ClassDesc()
        class_spec.scopes = (*this_type.scopes, str(this_type.name))
        class_spec.const_member = any(("const", "pointer") == this_type.modifiers[i:i+2]
            for i in range(len(this_type.modifiers))) # const -> pointer -> const for this arg of const
        return class_spec

    # Check the parent element chain - could be a class
    parent = func_spec.get_parent()

    scopes: list[str] = []
    while parent and parent.tag in ("DW_TAG_class_type", "DW_TAG_structure_type", "DW_TAG_namespace"):
        scopes.insert(0, DIE_name(parent))
        parent = parent.get_parent()
    if scopes:
        cs = ClassDesc()
        cs.scopes = tuple(scopes)
        return cs

    return None

def format_function_param(param_spec: DIE, param: DIE) -> str:
    if param_spec.tag == 'DW_TAG_formal_parameter':
        type = parse_cpp_datatype(param_spec)
        return  str(type)
    else: # unspecified_parameters AKA variadic
        return "..."

def DIE_is_ptr_to_member_struct(type_die: DIE) -> bool:
    if type_die.tag == 'DW_TAG_structure_type':
        members = tuple(die for die in type_die.iter_children() if die.tag == "DW_TAG_member")
        return len(members) == 2 and safe_DIE_name(members[0]) == "__pfn" and safe_DIE_name(members[1]) == "__delta"
    return False

def _strip_type_tag(die: DIE) -> str:
    """Given a DIE with DW_TAG_foo_type, returns foo"""
    if not isinstance(die.tag, str): # User-defined tag
        return ""
    return die.tag[7:-5]

def _array_subtype_size(sub: DIE) -> int:
    if 'DW_AT_upper_bound' in sub.attributes:
        return sub.attributes['DW_AT_upper_bound'].value + 1
    if 'DW_AT_count' in sub.attributes:
        return sub.attributes['DW_AT_count'].value
    else:
        return -1
