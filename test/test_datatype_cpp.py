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

    def test_rvalue_reference(self):
        int_die = FakeDIE('DW_TAG_base_type', 'int')
        struct_die = FakeDIE('DW_TAG_structure_type', 'A')
        self.assertEqual(
            describe_cpp_datatype(var(modified(int_die, 'rvalue_reference'))),
            "int &&")
        self.assertEqual(
            describe_cpp_datatype(var(modified(struct_die, 'const', 'rvalue_reference'))),
            "const A &&")
        self.assertEqual(
            describe_cpp_datatype(var(modified(int_die, 'pointer', 'rvalue_reference'))),
            "int *&&")


if __name__ == "__main__":
    unittest.main()
