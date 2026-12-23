#-------------------------------------------------------------------------------
# elftools tests
#
# Ricardo Barbedo (ricardo@barbedo.me)
# This code is in the public domain
#-------------------------------------------------------------------------------
import os
import unittest

from elftools.elf.descriptions import describe_attr_tag_riscv, describe_note
from elftools.elf.elffile import ELFFile


class TestRISCVSupport(unittest.TestCase):
    def test_hello(self):
        with open(os.path.join('test', 'testfiles_for_unittests',
                               'simple_gcc.elf.riscv'), 'rb') as f:
            elf = ELFFile(f)
            self.assertEqual(elf.get_machine_arch(), 'RISC-V')

            # Check some other properties of this ELF file derived from readelf
            self.assertEqual(elf['e_entry'], 0x10116)
            self.assertEqual(elf.num_sections(), 13)
            self.assertEqual(elf.num_segments(), 3)

    def test_build_attributes(self):
        with open(os.path.join('test', 'testfiles_for_unittests',
                               'simple_gcc.elf.riscv'), 'rb') as f:
            elf = ELFFile(f)

            sec = elf.get_section_by_name('.riscv.attributes')
            self.assertEqual(sec['sh_type'], 'SHT_RISCV_ATTRIBUTES')
            self.assertEqual(sec.num_subsections, 1)

            subsec = sec.subsections[0]
            self.assertEqual(subsec.header['vendor_name'], 'riscv')
            self.assertEqual(subsec.num_subsubsections, 1)

            subsubsec = subsec.subsubsections[0]
            self.assertEqual(subsubsec.header.tag, 'TAG_FILE')

            for i in subsubsec.iter_attributes('TAG_STACK_ALIGN'):
                self.assertEqual(i.value, 16)

            for i in subsubsec.iter_attributes('TAG_ARCH'):
                self.assertEqual(i.value, 'rv64i2p0_m2p0_a2p0_f2p0_d2p0_c2p0_v1p0_zfh1p0_zfhmin1p0_zba1p0_zbb1p0_zbc1p0_zbs1p0_zve32f1p0_zve32x1p0_zve64d1p0_zve64f1p0_zve64x1p0_zvl128b1p0_zvl32b1p0_zvl64b1p0')

        with open(os.path.join('test', 'testfiles_for_unittests',
                               'simple_clang.elf.riscv'), 'rb') as f:
            elf = ELFFile(f)

            sec = elf.get_section_by_name('.riscv.attributes')
            self.assertEqual(sec['sh_type'], 'SHT_RISCV_ATTRIBUTES')
            self.assertEqual(sec.num_subsections, 1)

            subsec = sec.subsections[0]
            self.assertEqual(subsec.header['vendor_name'], 'riscv')
            self.assertEqual(subsec.num_subsubsections, 1)

            subsubsec = subsec.subsubsections[0]
            self.assertEqual(subsubsec.header.tag, 'TAG_FILE')

            for i in subsubsec.iter_attributes('TAG_STACK_ALIGN'):
                self.assertEqual(i.value, 16)

            for i in subsubsec.iter_attributes('TAG_ARCH'):
                self.assertEqual(i.value, 'rv64i2p1_m2p0_a2p1_f2p2_d2p2_c2p0_v1p0_zicsr2p0_zifencei2p0_zmmul1p0_zfh1p0_zba1p0_zbb1p0_zbc1p0_zbs1p0_zve32f1p0_zve32x1p0_zve64d1p0_zve64f1p0_zve64x1p0_zvl128b1p0_zvl32b1p0_zvl64b1p0')

            for i in subsubsec.iter_attributes('TAG_PRIV_SPEC'):
                self.assertEqual(i.value, 1)

            for i in subsubsec.iter_attributes('TAG_PRIV_SPEC_MINOR'):
                self.assertEqual(i.value, 11)

    def test_describe_attributes(self):
        # Values and meanings from the RISC-V ELF psABI, integers printed as
        # GNU readelf prints them.
        cases = (
            ('TAG_UNALIGNED_ACCESS', 'unaligned_access', ('Not Allowed', 'Allowed')),
            ('TAG_PRIV_SPEC', 'priv_spec', ('0', '1')),
            ('TAG_PRIV_SPEC_MINOR', 'priv_spec_minor', ('0', '1')),
            ('TAG_PRIV_SPEC_REVISION', 'priv_spec_revision', ('0', '1')),
            ('TAG_ATOMIC_ABI', 'atomic_abi', (
                'UNKNOWN: This object uses unknown atomic ABI.',
                'A6C: This object uses the A6 classical atomic ABI.',
                'A6S: This object uses the strengthened A6 ABI.',
                'A7: This object uses the A7 atomic ABI.')),
            ('TAG_X3_REG_USAGE', 'x3_reg_usage', (
                'This object uses x3 as a fixed register with unknown purpose.',
                'This object uses x3 as the global pointer, for relaxation purposes.',
                'This object uses x3 as the shadow stack pointer.',
                'This object uses X3 as a temporary register.')),
        )
        for tag, name, texts in cases:
            for val, text in enumerate(texts):
                with self.subTest(tag=tag, val=val):
                    self.assertEqual(describe_attr_tag_riscv(tag, val, None),
                                     f'Tag_RISCV_{name}: {text}')
        self.assertEqual(describe_attr_tag_riscv('TAG_PRIV_SPEC_MINOR', 11, None),
                         'Tag_RISCV_priv_spec_minor: 11')
        for val in (4, 8, 16):
            with self.subTest(tag='TAG_STACK_ALIGN', val=val):
                self.assertEqual(describe_attr_tag_riscv('TAG_STACK_ALIGN', val, None),
                                 f'Tag_RISCV_stack_align: {val}-bytes')

    def test_cfi_compiler_objects(self):
        root = os.path.join('test', 'testfiles_for_unittests', 'riscv_cfi')
        cases = (
            ('unlabeled.o',
             'RISC-V AND feature: CFI_LP_UNLABELED, CFI_SS'),
            ('func_sig.o',
             'RISC-V AND feature: CFI_SS, CFI_LP_FUNC_SIG'),
        )
        for name, expected in cases:
            with self.subTest(name=name):
                with open(os.path.join(root, name), 'rb') as f:
                    elf = ELFFile(f)
                    note = next(elf.get_section_by_name('.note.gnu.property').iter_notes())
                    desc = describe_note(note, elf.header['e_machine'])
                self.assertIn(expected, desc)


if __name__ == '__main__':
    unittest.main()
