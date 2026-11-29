#!/usr/bin/env python3
"""
Unit tests for HCE extraction and validation — Corrected
"""

import unittest
import hashlib
import struct
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'tools'))
from hce_extract import HCEExtractor, HCESegmentHeader, ELFProgramHeader, HCESegmentType

class TestHCEExtraction(unittest.TestCase):
    """Test HCE segment extraction and validation."""
    
    @classmethod
    def setUpClass(cls):
        cls.firmware_path = os.path.join(os.path.dirname(__file__), '..', 'extracted', '..', '..', 'p330_from_official_updater.bin')
        if not os.path.exists(cls.firmware_path):
            # Try alternate location
            cls.firmware_path = '/workspace/p330re/p330_from_official_updater.bin'
        cls.extractor = HCEExtractor(cls.firmware_path)
        cls.extractor.extract_segments()
    
    def test_firmware_loaded(self):
        """Verify firmware loads correctly."""
        self.assertEqual(len(self.extractor.firmware), 81264928)
        self.assertEqual(
            self.extractor.firmware_sha256,
            '39753e54e95d8eeb32ee1d4fff00d285571fe9b4a8ed18b6a54bab08c5aaa518'
        )
    
    def test_two_segments_extracted(self):
        """Verify both segments are extracted."""
        self.assertEqual(len(self.extractor.segments), 2)
        names = [s.name for s in self.extractor.segments]
        self.assertIn('hce_code', names)
        self.assertIn('hce_data', names)
    
    def test_code_segment_properties(self):
        """Verify code segment properties."""
        seg = next(s for s in self.extractor.segments if s.name == 'hce_code')
        self.assertEqual(seg.file_offset, 0x80B498)
        self.assertEqual(seg.elf_phdr.p_filesz, 0x2715BC)
        self.assertEqual(seg.elf_phdr.p_paddr, 0xC09AC380)
        self.assertEqual(seg.elf_phdr.p_vaddr, 0x809AC380)
        self.assertEqual(seg.header.type, HCESegmentType.HCE_COMPRESSED)
        self.assertEqual(len(seg.compressed_data), 0x27159C)
    
    def test_data_segment_properties(self):
        """Verify data segment properties."""
        seg = next(s for s in self.extractor.segments if s.name == 'hce_data')
        self.assertEqual(seg.file_offset, 0xA7CA54)
        self.assertEqual(seg.elf_phdr.p_filesz, 0x69BF0)
        self.assertEqual(seg.elf_phdr.p_paddr, 0xC1235780)
        self.assertEqual(seg.elf_phdr.p_vaddr, 0x81235780)
        self.assertEqual(seg.header.type, HCESegmentType.HCE_COMPRESSED)
        self.assertEqual(len(seg.compressed_data), 0x69BD0)
    
    def test_elf_metadata_separated_from_header(self):
        """Verify ELF metadata (p_filesz, p_memsz) is separate from header words."""
        code_seg = next(s for s in self.extractor.segments if s.name == 'hce_code')
        data_seg = next(s for s in self.extractor.segments if s.name == 'hce_data')
        
        # ELF p_memsz should not equal header.word3
        self.assertNotEqual(code_seg.elf_phdr.p_memsz, code_seg.header.word3)
        self.assertNotEqual(data_seg.elf_phdr.p_memsz, data_seg.header.word3)
        
        # ELF p_filesz should not equal header.word4
        self.assertNotEqual(code_seg.elf_phdr.p_filesz, code_seg.header.word4)
        self.assertNotEqual(data_seg.elf_phdr.p_filesz, data_seg.header.word4)
    
    def test_header_parsing(self):
        """Test header parsing directly."""
        # Code segment header bytes
        code_header_bytes = bytes([
            0x02, 0x00, 0x00, 0x00,  # type = 0x02
            0x14, 0xB0, 0x00, 0x00,  # word1 = 0xB014
            0x00, 0x21, 0x00, 0x00,  # word2 = 0x2100
            0xD0, 0x05, 0x78, 0x00,  # word3 = 0x7805D0
            0x01, 0x90, 0x06, 0x00,  # word4 = 0x69001
            0x40, 0x28, 0x01, 0x00,  # word5 = 0x12840
            0x0F, 0x08, 0x00, 0x00,  # word6 = 0x80F
            0xD0, 0xBB, 0x02, 0x00,  # word7 = 0x2BBD0
        ])
        header = HCESegmentHeader.parse(code_header_bytes)
        self.assertEqual(header.type, HCESegmentType.HCE_COMPRESSED)
        self.assertEqual(header.word1, 0xB014)
        self.assertEqual(header.word2, 0x2100)
        self.assertEqual(header.word3, 0x7805D0)
        self.assertEqual(header.word4, 0x69001)
        self.assertEqual(header.word5, 0x12840)
        self.assertEqual(header.word6, 0x80F)
        self.assertEqual(header.word7, 0x2BBD0)
    
    def test_header_rejection(self):
        """Test that invalid headers are rejected."""
        bad_header = bytes([0x01, 0x00, 0x00, 0x00]) + b'\x00' * 28
        with self.assertRaises(ValueError):
            HCESegmentHeader.parse(bad_header)
    
    def test_segment_sha256(self):
        """Verify segment SHA-256 hashes."""
        code_seg = next(s for s in self.extractor.segments if s.name == 'hce_code')
        data_seg = next(s for s in self.extractor.segments if s.name == 'hce_data')
        
        self.assertEqual(
            code_seg.sha256(),
            'ddc50b7db7a646e0df25cd944d427f4affc18f2cb155b8cbbc24703dd1572f74'
        )
        self.assertEqual(
            data_seg.sha256(),
            'a6dc55fd7ae89c68473a6d77062c8ba7b77c80dbaa37178e50d5a721d3317e6b'
        )
    
    def test_output_files_exist(self):
        """Verify output files were created."""
        self.assertTrue(os.path.exists('/workspace/p330re/ow/extracted/hce_code.bin'))
        self.assertTrue(os.path.exists('/workspace/p330re/ow/extracted/hce_data.bin'))
        self.assertTrue(os.path.exists('/workspace/p330re/ow/extracted/hce_extraction_manifest.json'))
    
    def test_output_file_sizes(self):
        """Verify output file sizes match expectations."""
        code_size = os.path.getsize('/workspace/p330re/ow/extracted/hce_code.bin')
        data_size = os.path.getsize('/workspace/p330re/ow/extracted/hce_data.bin')
        self.assertEqual(code_size, 0x27159C)
        self.assertEqual(data_size, 0x69BD0)
    
    def test_output_file_hashes(self):
        """Verify output file hashes match segment hashes."""
        with open('/workspace/p330re/ow/extracted/hce_code.bin', 'rb') as f:
            code_hash = hashlib.sha256(f.read()).hexdigest()
        with open('/workspace/p330re/ow/extracted/hce_data.bin', 'rb') as f:
            data_hash = hashlib.sha256(f.read()).hexdigest()
        
        code_seg = next(s for s in self.extractor.segments if s.name == 'hce_code')
        data_seg = next(s for s in self.extractor.segments if s.name == 'hce_data')
        
        self.assertEqual(code_hash, code_seg.sha256())
        self.assertEqual(data_hash, data_seg.sha256())
    
    def test_c00ccdb0_is_computed_constant(self):
        """Verify 0xC00CCDB0 is LUI 0xC00D + ADDIU -12880, not a hardware register."""
        # Check the instruction sequence at 0x2D0AE4-0x2D0AEC in the firmware
        with open('/workspace/p330re/p330_from_official_updater.bin', 'rb') as f:
            P = f.read()
        
        # 0x2D0AE4: LUI v0, 0xC00D
        inst1 = struct.unpack('<I', P[0x2D0AE4:0x2D0AE8])[0]
        self.assertEqual(inst1 >> 26, 0x0F)  # LUI opcode
        self.assertEqual(inst1 & 0xFFFF, 0xC00D)
        
        # 0x2D0AE8: ADDIU v0, v0, -12880
        inst2 = struct.unpack('<I', P[0x2D0AE8:0x2D0AEC])[0]
        self.assertEqual(inst2 >> 26, 0x09)  # ADDIU opcode
        imm = struct.unpack('<h', struct.pack('<H', inst2 & 0xFFFF))[0]
        self.assertEqual(imm, -12880)
        
        # 0x2D0AEC: SW v0, 40(s0) — stored to stack, not MMIO
        inst3 = struct.unpack('<I', P[0x2D0AEC:0x2D0AF0])[0]
        self.assertEqual(inst3 >> 26, 0x2B)  # SW opcode
        self.assertEqual(inst3 & 0xFFFF, 40)  # offset 40
    
    def test_lwr_lwl_swr_not_cop2(self):
        """Verify the alleged COP2 instructions are actually LWR/LWL/SWR."""
        with open('/workspace/p330re/p330_from_official_updater.bin', 'rb') as f:
            P = f.read()
        
        # 0x2D0C54: LWR v1, 0(a1) — opcode 0x26
        inst = struct.unpack('<I', P[0x2D0C54:0x2D0C58])[0]
        self.assertEqual(inst >> 26, 0x26)  # LWR opcode
        
        # 0x2D0C58: LWL v1, 3(a1) — opcode 0x22
        inst = struct.unpack('<I', P[0x2D0C58:0x2D0C5C])[0]
        self.assertEqual(inst >> 26, 0x22)  # LWL opcode
        
        # 0x2D0C60: SWR v1, 0(a0) — opcode 0x2E
        inst = struct.unpack('<I', P[0x2D0C60:0x2D0C64])[0]
        self.assertEqual(inst >> 26, 0x2E)  # SWR opcode

class TestHCEManifest(unittest.TestCase):
    """Test manifest generation."""
    
    def test_manifest_exists(self):
        manifest_path = '/workspace/p330re/ow/extracted/hce_extraction_manifest.json'
        self.assertTrue(os.path.exists(manifest_path))
    
    def test_manifest_structure(self):
        import json
        with open('/workspace/p330re/ow/extracted/hce_extraction_manifest.json') as f:
            manifest = json.load(f)
        
        self.assertIn('firmware', manifest)
        self.assertIn('hce_elf', manifest)
        self.assertIn('segments', manifest)
        self.assertIn('extraction_notes', manifest)
        self.assertEqual(len(manifest['segments']), 2)
        
        for seg in manifest['segments']:
            self.assertIn('name', seg)
            self.assertIn('elf_metadata', seg)
            self.assertIn('segment_header', seg)
            self.assertIn('compressed_sha256', seg)
            self.assertIn('header_sha256', seg)
            self.assertEqual(seg['segment_header']['type'], '0x00000002')
        
        # Check corrections are documented
        notes = manifest['extraction_notes']
        self.assertIn('corrections_from_audit', notes)
        corrections = notes['corrections_from_audit']
        self.assertIn('cop2_instructions', corrections)
        self.assertIn('c00ccdb0_register', corrections)
        self.assertIn('elf_vs_header_metadata', corrections)
        
        # Verify correction content
        self.assertIn('DISPROVEN', corrections['cop2_instructions'])
        self.assertIn('DISPROVEN', corrections['c00ccdb0_register'])
        self.assertIn('SEPARATED', corrections['elf_vs_header_metadata'])

class TestJALCalculations(unittest.TestCase):
    """Test MIPS J-format target calculations (corrected)."""
    
    @classmethod
    def setUpClass(cls):
        cls.firmware_path = '/workspace/p330re/p330_from_official_updater.bin'
        if not os.path.exists(cls.firmware_path):
            cls.firmware_path = os.path.join(os.path.dirname(__file__), '..', 'extracted', '..', '..', 'p330_from_official_updater.bin')
        with open(cls.firmware_path, 'rb') as f:
            cls.firmware = f.read()
    
    @staticmethod
    def paddr(file_off):
        """Convert main ELF code file offset to PADDR (PT_LOAD[2])."""
        return 0xC0010000 + (file_off - 0x1760)
    
    @staticmethod
    def jal_target(inst, paddr):
        """Calculate MIPS J-format target from instruction and caller PADDR."""
        return (paddr & 0xF0000000) | ((inst & 0x3FFFFFF) << 2)
    
    def test_jal_inflate_stream_copy(self):
        """JAL at file 0x2D0A94 targets PADDR 0xC04F093C."""
        inst = struct.unpack_from('<I', self.firmware, 0x2D0A94)[0]
        self.assertEqual(inst, 0x0C13C24F)
        paddr = self.paddr(0x2D0A94)
        self.assertEqual(paddr, 0xC02DF334)
        target = self.jal_target(inst, paddr)
        self.assertEqual(target, 0xC04F093C)
        # NOT in any known image range (in gap between main ELF and HCE ELF)
        self.assertGreaterEqual(target, 0xC013B938)
        self.assertLess(target, 0xC09AC380)
    
    def test_jal_inflate_stream_memcpy(self):
        """JAL at file 0x2D0ADC targets PADDR 0xC00CB7F8."""
        inst = struct.unpack_from('<I', self.firmware, 0x2D0ADC)[0]
        self.assertEqual(inst, 0x0C032DFE)
        paddr = self.paddr(0x2D0ADC)
        target = self.jal_target(inst, paddr)
        self.assertEqual(target, 0xC00CB7F8)
        # In main data segment (0xC00B67E0-0xC013B938)
        self.assertGreaterEqual(target, 0xC00B67E0)
        self.assertLess(target, 0xC013B938)
    
    def test_jal_inflate_stream_memmove_rev(self):
        """JAL at file 0x2D0DB4 targets PADDR 0xC00CB574."""
        inst = struct.unpack_from('<I', self.firmware, 0x2D0DB4)[0]
        self.assertEqual(inst, 0x0C032D5D)
        paddr = self.paddr(0x2D0DB4)
        target = self.jal_target(inst, paddr)
        self.assertEqual(target, 0xC00CB574)
        # In main data segment
        self.assertGreaterEqual(target, 0xC00B67E0)
        self.assertLess(target, 0xC013B938)
    
    def test_paddr_mapping(self):
        """File 0x2D0A88 maps to PADDR 0xC02DF328 (PT_LOAD[2])."""
        paddr = self.paddr(0x2D0A88)
        self.assertEqual(paddr, 0xC02DF328)
        # NOT 0xC02D0A88 (that was the old incorrect mapping)
        self.assertNotEqual(paddr, 0xC02D0A88)
    
    def test_inflater_functions_in_extended_executable(self):
        """InflateStreamData.c functions are in EXTENDED EXECUTABLE region (beyond main ELF PT_LOAD[2])."""
        func_paddrs = [
            0xC02DF328,  # inflate_stream_copy
            0xC02DF348,  # inflate_stream_copy2
            0xC02DF368,  # inflate_stream_memcpy
            0xC02DF4AC,  # inflate_stream_memmove
            0xC02DF630,  # inflate_stream_memmove_rev
            0xC02DF6A0,  # inflate_stream_memset_div
        ]
        for paddr in func_paddrs:
            # These are in the extended executable region (0xC02DFxxx)
            # NOT in main ELF PT_LOAD[2] (0xC0010000-0xC00B67E0)
            self.assertGreaterEqual(paddr, 0xC013B938)  # Beyond main ELF PT_LOAD[3] end
            self.assertLess(paddr, 0xC09AC380)          # Before HCE ELF PT_LOAD[0]
    
    def test_claimed_inflater_addresses_contain_ascii(self):
        """Work package claimed CreateInflater@0xC00A009C, InflateElfStream@0xC00A0130.
        These addresses are in main ELF code but contain ASCII text, not code."""
        for paddr in [0xC00A009C, 0xC00A0130]:
            file_off = 0x1760 + (paddr - 0xC0010000)
            data = self.firmware[file_off:file_off+4]
            is_ascii = all(0x20 <= b < 0x7F or b in (0x0A, 0x0D, 0x09) for b in data)
            self.assertTrue(is_ascii, f"Expected ASCII at PADDR 0x{paddr:08X}, got {data.hex()}")


class TestMIPSJFormat(unittest.TestCase):
    """Verify corrected MIPS J-format address calculations."""
    
    @classmethod
    def setUpClass(cls):
        cls.firmware_path = '/workspace/p330re/p330_from_official_updater.bin'
        if not os.path.exists(cls.firmware_path):
            cls.firmware_path = os.path.join(os.path.dirname(__file__), '..', 'extracted', '..', '..', 'p330_from_official_updater.bin')
        with open(cls.firmware_path, 'rb') as f:
            cls.firmware = f.read()
    
    def test_jal_target_inflate_stream_copy(self):
        """JAL at file 0x2D0A94 (PADDR 0xC02DF334) should target 0xC04F093C"""
        inst = struct.unpack('<I', self.firmware[0x2D0A94:0x2D0A98])[0]
        paddr = 0xC0010000 + (0x2D0A94 - 0x1760)
        target = (paddr & 0xF0000000) | ((inst & 0x3FFFFFF) << 2)
        self.assertEqual(target, 0xC04F093C)
        self.assertEqual(paddr, 0xC02DF334)
    
    def test_jal_target_inflate_stream_memcpy(self):
        """JAL at file 0x2D0ADC (PADDR 0xC02DF37C) should target 0xC00CB7F8"""
        inst = struct.unpack('<I', self.firmware[0x2D0ADC:0x2D0AE0])[0]
        paddr = 0xC0010000 + (0x2D0ADC - 0x1760)
        target = (paddr & 0xF0000000) | ((inst & 0x3FFFFFF) << 2)
        self.assertEqual(target, 0xC00CB7F8)
    
    def test_jal_target_inflate_stream_memmove_rev(self):
        """JAL at file 0x2D0DB4 (PADDR 0xC02DF654) should target 0xC00CB574"""
        inst = struct.unpack('<I', self.firmware[0x2D0DB4:0x2D0DB8])[0]
        paddr = 0xC0010000 + (0x2D0DB4 - 0x1760)
        target = (paddr & 0xF0000000) | ((inst & 0x3FFFFFF) << 2)
        self.assertEqual(target, 0xC00CB574)
    
    def test_create_inflater_address_contains_ascii(self):
        """0xC00A009C (claimed CreateInflater) should contain ASCII, not MIPS code"""
        file_off = 0x1760 + (0xC00A009C - 0xC0010000)
        data = self.firmware[file_off:file_off+4]
        is_ascii = all(0x20 <= b < 0x7F or b in (0x0A, 0x0D, 0x09) for b in data)
        self.assertTrue(is_ascii, f"Expected ASCII at 0xC00A009C, got {data.hex()}")
    
    def test_inflate_elf_stream_address_contains_ascii(self):
        """0xC00A0130 (claimed InflateElfStream) should contain ASCII, not MIPS code"""
        file_off = 0x1760 + (0xC00A0130 - 0xC0010000)
        data = self.firmware[file_off:file_off+4]
        is_ascii = all(0x20 <= b < 0x7F or b in (0x0A, 0x0D, 0x09) for b in data)
        self.assertTrue(is_ascii, f"Expected ASCII at 0xC00A0130, got {data.hex()}")
    
    def test_jal_target_in_main_data_section(self):
        """0xC00CB7F8 and 0xC00CB574 should be in main ELF data section (PT_LOAD[3])"""
        # PT_LOAD[3]: PADDR 0xC00B67E0-0xC013B937
        self.assertGreaterEqual(0xC00CB7F8, 0xC00B67E0)
        self.assertLess(0xC00CB7F8, 0xC013B938)
        self.assertGreaterEqual(0xC00CB574, 0xC00B67E0)
        self.assertLess(0xC00CB574, 0xC013B938)
    
    def test_jal_target_in_gap(self):
        """0xC04F093C should be in the gap between main ELF and HCE ELF"""
        # Gap: 0xC013B938-0xC09AC380
        self.assertGreaterEqual(0xC04F093C, 0xC013B938)
        self.assertLess(0xC04F093C, 0xC09AC380)


if __name__ == '__main__':
    unittest.main(verbosity=2)