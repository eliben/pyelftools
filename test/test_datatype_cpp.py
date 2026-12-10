import unittest
from types import SimpleNamespace
from typing import cast

from elftools.dwarf.datatype_cpp import describe_cpp_datatype
from elftools.dwarf.die import DIE


class FakeDIE:
    """ Just enough of a DIE for datatype_cpp: a tag, attributes, and links
        to the DIEs referenced by DW_AT_type and similar attributes.
    """
    def __init__(self, tag, name=None, children=(), **refs):
        self.tag = tag
        self.attributes = {}
        if name is not None:
            self.attributes['DW_AT_name'] = SimpleNamespace(value=name.encode())
        self._refs = {}
        for attr, target in refs.items():
            self.attributes[f'DW_AT_{attr}'] = SimpleNamespace(value=0)
            self._refs[f'DW_AT_{attr}'] = target
        self._children = list(children)
        self._parent = None
        for child in self._children:
            child._parent = self

    def get_DIE_from_attribute(self, name):
        return self._refs[name]

    def iter_children(self):
        return iter(self._children)

    def get_parent(self):
        return self._parent


def var(type_die):
    return cast(DIE, FakeDIE('DW_TAG_variable', 'v', type=type_die))


def modified(type_die, *tags):
    """ Wrap type_die in modifier DIEs, innermost first. """
    for tag in tags:
        type_die = FakeDIE(f'DW_TAG_{tag}_type', type=type_die)
    return type_die


class TestDatatypeCpp(unittest.TestCase):
    def test_missing_type(self):
        die = cast(DIE, SimpleNamespace(attributes={}))

        self.assertEqual(describe_cpp_datatype(die), "None")

    def test_ptr_to_data_member(self):
        int_die = FakeDIE('DW_TAG_base_type', 'int')
        struct_die = FakeDIE('DW_TAG_structure_type', 'A')
        FakeDIE('DW_TAG_namespace', 'ns', children=[struct_die])
        ptm = FakeDIE('DW_TAG_ptr_to_member_type', type=int_die, containing_type=struct_die)
        self.assertEqual(describe_cpp_datatype(var(ptm)), "ns::A::int ns::A::*"
                         if False else "int ns::A::*")

    def _member_function_ptm(self, *, gcc_style, this_cv=(), **sub_attrs):
        struct_die = FakeDIE('DW_TAG_structure_type', 'A')
        this_type = modified(struct_die, *this_cv, 'pointer')
        this_param = FakeDIE('DW_TAG_formal_parameter', type=this_type)
        this_param.attributes['DW_AT_artificial'] = SimpleNamespace(value=True)
        int_param = FakeDIE('DW_TAG_formal_parameter', type=FakeDIE('DW_TAG_base_type', 'int'))
        sub = FakeDIE('DW_TAG_subroutine_type', children=[this_param, int_param])
        if gcc_style:
            sub.attributes['DW_AT_object_pointer'] = SimpleNamespace(value=0)
            sub._refs['DW_AT_object_pointer'] = this_param
        for attr in sub_attrs:
            sub.attributes[f'DW_AT_{attr}'] = SimpleNamespace(value=True)
        return FakeDIE('DW_TAG_ptr_to_member_type', type=sub, containing_type=struct_die)

    def test_ptr_to_member_function(self):
        for gcc_style in (False, True):
            with self.subTest(gcc_style=gcc_style):
                self.assertEqual(
                    describe_cpp_datatype(var(self._member_function_ptm(gcc_style=gcc_style))),
                    "void (A::*)(int)")
                self.assertEqual(
                    describe_cpp_datatype(var(self._member_function_ptm(gcc_style=gcc_style, this_cv=('const',)))),
                    "void (A::*)(int) const")
                self.assertEqual(
                    describe_cpp_datatype(var(self._member_function_ptm(
                        gcc_style=gcc_style, this_cv=('const', 'volatile'), rvalue_reference=True))),
                    "void (A::*)(int) const volatile &&")

    def test_ptr_to_const_member_function_type(self):
        # GCC describes the subroutine type of a pointer to const member
        # function with DW_AT_object_pointer -> "const A *"; describing the
        # DW_TAG_ptr_to_member_type DIE itself used to raise KeyError.
        ptm = self._member_function_ptm(gcc_style=True, this_cv=('const',))
        self.assertEqual(describe_cpp_datatype(cast(DIE, ptm)), "void (int)")


if __name__ == "__main__":
    unittest.main()
