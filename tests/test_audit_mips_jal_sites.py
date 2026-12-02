import importlib.util, os, sys, unittest
SCRIPT = os.path.join(os.path.dirname(__file__), '..', 'scripts', 'audit_mips_jal_sites.py')
spec = importlib.util.spec_from_file_location('audit_mips_jal_sites', SCRIPT)
mod = importlib.util.module_from_spec(spec); sys.modules[spec.name] = mod; spec.loader.exec_module(mod)

class JalDecodeTests(unittest.TestCase):
    def test_i43_target_from_kseg0_pc(self):
        d = mod.decode_jal(0x0C0C9D52, 0x800B4E00)
        self.assertTrue(d['is_jal'])
        self.assertEqual(d['target_kseg0'], 0x80327548)
    def test_inflate_target_from_kseg0_pc(self):
        d = mod.decode_jal(0x0C13C24F, 0x800CB3E0)
        self.assertTrue(d['is_jal'])
        self.assertEqual(d['target_kseg0'], 0x804F093C)
    def test_paddr_field_is_not_jal_target(self):
        d = mod.decode_jal(0x0C0C9D52, 0x800B4E00)
        self.assertNotEqual(d['target_kseg0'], 0xC0327548)

if __name__ == '__main__': unittest.main()
