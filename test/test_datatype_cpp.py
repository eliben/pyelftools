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

    def test_pointer_and_reference_to_array(self):
        int_die = FakeDIE('DW_TAG_base_type', 'int')
        subranges = [FakeDIE('DW_TAG_subrange_type') for _ in range(2)]
        for subrange, count in zip(subranges, (3, 4)):
            subrange.attributes['DW_AT_count'] = SimpleNamespace(value=count)
        array_die = FakeDIE('DW_TAG_array_type', type=int_die, children=subranges)
        self.assertEqual(describe_cpp_datatype(var(array_die)), "int[3][4]")
        self.assertEqual(
            describe_cpp_datatype(var(modified(array_die, 'pointer'))),
            "int (*)[3][4]")
        self.assertEqual(
            describe_cpp_datatype(var(modified(array_die, 'reference'))),
            "int (&)[3][4]")
        self.assertEqual(
            describe_cpp_datatype(var(modified(array_die, 'pointer', 'const'))),
            "int (*const)[3][4]")
        ptr_array_die = FakeDIE('DW_TAG_array_type', type=modified(int_die, 'pointer'),
                                children=subranges[:1])
        self.assertEqual(
            describe_cpp_datatype(var(modified(ptr_array_die, 'pointer'))),
            "int *(*)[3]")

    def test_pointer_and_reference_to_function(self):
        int_die = FakeDIE('DW_TAG_base_type', 'int')
        func_die = FakeDIE('DW_TAG_subroutine_type', type=int_die, children=[
            FakeDIE('DW_TAG_formal_parameter', type=int_die)])
        self.assertEqual(
            describe_cpp_datatype(var(modified(func_die, 'pointer'))),
            "int (*)(int)")
        self.assertEqual(
            describe_cpp_datatype(var(modified(func_die, 'pointer', 'reference'))),
            "int (*&)(int)")
        self.assertEqual(
            describe_cpp_datatype(var(modified(func_die, 'pointer', 'pointer'))),
            "int (**)(int)")
        self.assertEqual(
            describe_cpp_datatype(var(modified(func_die, 'reference'))),
            "int (&)(int)")

    def test_cv_qualified_pointers(self):
        int_die = FakeDIE('DW_TAG_base_type', 'int')
        cases = [
            (('const', 'pointer'), "const int *"),
            (('volatile', 'const'), "const volatile int"),
            (('const', 'volatile'), "const volatile int"),
            (('volatile', 'pointer', 'const', 'volatile'), "volatile int *const volatile"),
            (('pointer', 'const', 'pointer'), "int *const *"),
            (('pointer', 'const', 'reference'), "int *const &"),
        ]
        for mods, expected in cases:
            with self.subTest(mods=mods):
                self.assertEqual(
                    describe_cpp_datatype(var(modified(int_die, *mods))), expected)


if __name__ == "__main__":
    unittest.main()
