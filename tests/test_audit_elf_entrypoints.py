import importlib.util, os, struct, tempfile, unittest
SCRIPT = os.path.join(os.path.dirname(__file__), '..', 'scripts', 'audit_elf_entrypoints.py')
spec = importlib.util.spec_from_file_location('audit_elf_entrypoints', SCRIPT)
mod = importlib.util.module_from_spec(spec)
import sys
sys.modules[spec.name] = mod
spec.loader.exec_module(mod)

def make_elf(entry, vaddr, filesz=0x100, memsz=0x180, flags=5):
    b = bytearray(0x300)
    b[:16] = b'\x7fELF' + bytes([1,1,1]) + bytes(9)
    struct.pack_into('<HHIIIIIHHHHHH', b, 16, 2, 8, 1, entry, 52, 0, 0, 52, 32, 1, 40, 0, 0)
    struct.pack_into('<IIIIIIII', b, 52, 1, 0x100, vaddr, vaddr+0x40000000, filesz, memsz, flags, 4)
    return bytes(b)

class EntryAuditTests(unittest.TestCase):
    def test_entry_inside_executable_pt_load(self):
        e = mod.parse_elf(make_elf(0x80000120, 0x80000100), 'x', 0)
        self.assertTrue(e.entry_in_any_pt_load_memory)
        self.assertTrue(e.entry_in_any_file_backed_pt_load)
        self.assertTrue(e.entry_in_executable_pt_load)
    def test_entry_outside_pt_load(self):
        e = mod.parse_elf(make_elf(0x80000000, 0x80000100), 'x', 0)
        self.assertFalse(e.entry_in_any_pt_load_memory)
        self.assertFalse(e.entry_in_any_file_backed_pt_load)
        self.assertFalse(e.entry_in_executable_pt_load)
    def test_bss_only_entry_is_not_file_backed(self):
        e = mod.parse_elf(make_elf(0x80000220, 0x80000100, 0x100, 0x180), 'x', 0)
        self.assertTrue(e.entry_in_any_pt_load_memory)
        self.assertFalse(e.entry_in_any_file_backed_pt_load)
        self.assertTrue(e.entry_in_executable_pt_load)

if __name__ == '__main__': unittest.main()
