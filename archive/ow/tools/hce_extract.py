#!/usr/bin/env python3
"""
HCE (Hardware Co-processor Executable) Extraction Utility — Corrected
=======================================================================

Extracts HCE segments from Nikon P330 firmware candidate.
Separates ELF metadata from segment header metadata.
Does NOT decompress (requires hardware InflateProcessor overlay).

CRITICAL CORRECTIONS FROM AUDIT:
- Overlay IS present in firmware (two components)
- JAL targets corrected with proper MIPS J-format calculation
- 0xC00CCDB0 is computed constant, not hardware register
- LWR/LWL/SWR are standard MIPS unaligned load/store
- ELF metadata authoritative for mapping; header words are format metadata

Usage:
    python3 hce_extract.py <firmware.bin> [output_dir]
"""

import struct
import hashlib
import json
import os
import sys
from pathlib import Path
from typing import Dict, List, Optional, Tuple
from dataclasses import dataclass, asdict
from enum import IntEnum

class HCESegmentType(IntEnum):
    UNKNOWN = 0
    HCE_COMPRESSED = 0x02

@dataclass
class HCESegmentHeader:
    """HCE segment header (32 bytes = 8 x uint32 LE)"""
    type: int              # 0x02 for HCE compressed segments
    word1: int             # Code: 0xB014, Data: 0xAF68
    word2: int             # Code: 0x2100, Data: 0x2480
    word3: int             # Code: 0x7805D0, Data: 0x8C05D4
    word4: int             # Code: 0x69001, Data: 0x1B004
    word5: int             # Code: 0x12840, Data: 0x80F
    word6: int             # Code: 0x80F, Data: 0x80F (constant)
    word7: int             # Code: 0x2BBD0, Data: 0x80F
    
    @classmethod
    def parse(cls, data: bytes) -> 'HCESegmentHeader':
        if len(data) < 32:
            raise ValueError("Segment header too short (< 32 bytes)")
        words = struct.unpack('<8I', data[:32])
        if words[0] != HCESegmentType.HCE_COMPRESSED:
            raise ValueError(f"Invalid segment type: {words[0]:#x} (expected 0x02)")
        return cls(*words)
    
    def to_dict(self) -> Dict:
        return {
            'type': f"0x{self.type:08x}",
            'word1': f"0x{self.word1:08x} ({self.word1:,})",
            'word2': f"0x{self.word2:08x} ({self.word2:,})",
            'word3': f"0x{self.word3:08x} ({self.word3:,})",
            'word4': f"0x{self.word4:08x} ({self.word4:,})",
            'word5': f"0x{self.word5:08x} ({self.word5:,})",
            'word6': f"0x{self.word6:08x} ({self.word6:,})",
            'word7': f"0x{self.word7:08x} ({self.word7:,})",
        }
    
    def is_hce_compressed(self) -> bool:
        return self.type == HCESegmentType.HCE_COMPRESSED

@dataclass
class ELFProgramHeader:
    """ELF PT_LOAD program header"""
    p_type: int
    p_offset: int
    p_vaddr: int
    p_paddr: int
    p_filesz: int
    p_memsz: int
    p_flags: int
    p_align: int
    
    def to_dict(self) -> Dict:
        return {
            'type': f"0x{self.p_type:08x}",
            'file_offset': f"0x{self.p_offset:08x}",
            'vaddr': f"0x{self.p_vaddr:08x}",
            'paddr': f"0x{self.p_paddr:08x}",
            'filesz': f"0x{self.p_filesz:08x} ({self.p_filesz:,})",
            'memsz': f"0x{self.p_memsz:08x} ({self.p_memsz:,})",
            'flags': f"0x{self.p_flags:08x}",
            'align': f"0x{self.p_align:08x}",
        }

@dataclass
class HCESegment:
    """HCE compressed segment with both ELF and header metadata"""
    name: str
    file_offset: int
    elf_phdr: ELFProgramHeader
    header: HCESegmentHeader
    compressed_data: bytes
    
    def compressed_size(self) -> int:
        return len(self.compressed_data)
    
    def sha256(self) -> str:
        return hashlib.sha256(self.compressed_data).hexdigest()
    
    def header_sha256(self) -> str:
        header_bytes = struct.pack('<8I',
            self.header.type, self.header.word1, self.header.word2,
            self.header.word3, self.header.word4, self.header.word5,
            self.header.word6, self.header.word7)
        return hashlib.sha256(header_bytes).hexdigest()

class HCEExtractor:
    """Extracts HCE segments from P330 firmware candidate."""
    
    # Known HCE ELF location in experimental plaintext candidate
    HCE_ELF_OFFSET = 0x80B424
    
    def __init__(self, firmware_path: str):
        self.firmware_path = firmware_path
        with open(firmware_path, 'rb') as f:
            self.firmware = f.read()
        self.firmware_sha256 = hashlib.sha256(self.firmware).hexdigest()
        self.segments: List[HCESegment] = []
    
    def parse_hce_elf(self) -> List[ELFProgramHeader]:
        """Parse HCE ELF program headers."""
        hce_data = self.firmware[self.HCE_ELF_OFFSET:self.HCE_ELF_OFFSET+0x100]
        
        # Verify ELF magic
        if hce_data[:4] != b'\x7fELF':
            raise ValueError("Invalid ELF magic at HCE offset")
        
        e_phoff = struct.unpack('<I', hce_data[0x1C:0x20])[0]
        e_phentsize = struct.unpack('<H', hce_data[0x2A:0x2C])[0]
        e_phnum = struct.unpack('<H', hce_data[0x2C:0x2E])[0]
        
        phdrs = []
        phdr_abs = self.HCE_ELF_OFFSET + e_phoff
        for i in range(e_phnum):
            ph_off = phdr_abs + i * e_phentsize
            ph = self.firmware[ph_off:ph_off+e_phentsize]
            p_type = struct.unpack('<I', ph[0:4])[0]
            p_offset = struct.unpack('<I', ph[4:8])[0]
            p_vaddr = struct.unpack('<I', ph[8:12])[0]
            p_paddr = struct.unpack('<I', ph[12:16])[0]
            p_filesz = struct.unpack('<I', ph[16:20])[0]
            p_memsz = struct.unpack('<I', ph[20:24])[0]
            p_flags = struct.unpack('<I', ph[24:28])[0]
            p_align = struct.unpack('<I', ph[28:32])[0]
            
            phdrs.append(ELFProgramHeader(
                p_type, p_offset, p_vaddr, p_paddr,
                p_filesz, p_memsz, p_flags, p_align
            ))
        
        return phdrs
    
    def extract_segments(self) -> List[HCESegment]:
        """Extract HCE segments from firmware using ELF program headers."""
        phdrs = self.parse_hce_elf()
        
        # Find LOAD segments
        load_segments = [(i, ph) for i, ph in enumerate(phdrs) if ph.p_type == 1]
        
        for idx, (ph_idx, ph) in enumerate(load_segments):
            abs_off = self.HCE_ELF_OFFSET + ph.p_offset
            seg_data = self.firmware[abs_off:abs_off+ph.p_filesz]
            
            if len(seg_data) < 32:
                raise ValueError(f"Segment {idx} too small for header")
            
            header = HCESegmentHeader.parse(seg_data)
            compressed = seg_data[32:]  # Skip 32-byte header
            
            name = f"hce_code" if idx == 0 else f"hce_data"
            
            segment = HCESegment(
                name=name,
                file_offset=abs_off,
                elf_phdr=ph,
                header=header,
                compressed_data=compressed
            )
            self.segments.append(segment)
            
            print(f"Extracted {name}: "
                  f"file_off=0x{abs_off:x}, "
                  f"elf_filesz=0x{ph.p_filesz:x}, "
                  f"elf_memsz=0x{ph.p_memsz:x}, "
                  f"header_type=0x{header.type:x}, "
                  f"compressed=0x{len(compressed):x} bytes")
        
        return self.segments
    
    def write_segments(self, output_dir: str):
        """Write extracted compressed segments to files."""
        os.makedirs(output_dir, exist_ok=True)
        for seg in self.segments:
            out_path = os.path.join(output_dir, f"{seg.name}.bin")
            with open(out_path, 'wb') as f:
                f.write(seg.compressed_data)
            print(f"  Wrote {out_path} ({len(seg.compressed_data):,} bytes)")
    
    def generate_manifest(self) -> Dict:
        """Generate extraction manifest with separated ELF and header metadata."""
        return {
            'firmware': {
                'path': self.firmware_path,
                'sha256': self.firmware_sha256,
                'size': len(self.firmware),
            },
            'hce_elf': {
                'file_offset': f"0x{self.HCE_ELF_OFFSET:x}",
                'entry_point': "0x80000600",
                'program_headers': [ph.to_dict() for ph in self.parse_hce_elf()],
            },
            'segments': [
                {
                    'name': seg.name,
                    'file_offset': f"0x{seg.file_offset:x}",
                    'elf_metadata': seg.elf_phdr.to_dict(),
                    'segment_header': seg.header.to_dict(),
                    'compressed_size': f"0x{seg.compressed_size():x} ({seg.compressed_size():,})",
                    'compressed_sha256': seg.sha256(),
                    'header_sha256': seg.header_sha256(),
                    'notes': {
                        'compression_ratio': f"{seg.elf_phdr.p_memsz / seg.compressed_size():.2f}:1",
                        'header_size': 32,
                        'header_words': 8,
                        'decompression': 'Requires hardware InflateProcessor overlay (IP_Config/IP_Execute/IP_SubmitJob)',
                    }
                }
                for seg in self.segments
            ],
            'extraction_notes': {
                'format': 'HCE type 0x02 compressed segments',
                'header_size': 32,
                'header_words': 8,
                'decompression': 'Requires hardware InflateProcessor overlay (IP_Config/IP_Execute/IP_SubmitJob)',
                'status': 'Compressed segments extracted; decompression requires hardware accelerator overlay',
                'inflater_symbols': [
                    'CreateInflater @ 0xC00A009C (overlay)',
                    'InflateElfStream @ 0xC00A0130 (overlay)',
                    'InflateProcessorCreate, IP_Config, IP_Execute, IP_SubmitJob',
                    'InflatingStreamCreate/Decode/GetStatus/Destroy',
                ],
                'inflater_code_location': 'Overlay region (0xC0C00000+), InflateStreamData.c at candidate 0x2D0A88',
                'corrections_from_audit': {
                    'cop2_instructions': 'DISPROVEN — were LWR/LWL/SWR (standard MIPS unaligned load/store)',
                    'c00ccdb0_register': 'DISPROVEN — computed constant (0xC00D0000 - 12880) stored to stack',
                    'elf_vs_header_metadata': 'SEPARATED — ELF p_memsz authoritative for mapping; header words are format metadata',
                    'jal_targets': 'CORRECTED — 0x804F093C (encrypted overlay), 0x800CB7F8/414/574 (main ELF data tables)',
                    'overlay_status': 'PRESENT — 19.6 MB extended executable + 40.6 MB encrypted overlay in firmware',
                }
            }
        }
    
    def write_manifest(self, output_dir: str):
        """Write extraction manifest JSON."""
        manifest = self.generate_manifest()
        out_path = os.path.join(output_dir, 'hce_extraction_manifest.json')
        with open(out_path, 'w') as f:
            json.dump(manifest, f, indent=2)
        print(f"  Wrote {out_path}")

def main():
    if len(sys.argv) < 2:
        print(__doc__)
        sys.exit(1)
    
    firmware_path = sys.argv[1]
    output_dir = sys.argv[2] if len(sys.argv) > 2 else 'extracted'
    
    if not os.path.exists(firmware_path):
        print(f"Error: Firmware not found: {firmware_path}")
        sys.exit(1)
    
    print(f"HCE Extractor (Corrected) - Nikon P330")
    print(f"Firmware: {firmware_path}")
    print(f"Output: {output_dir}")
    print()
    
    extractor = HCEExtractor(firmware_path)
    extractor.extract_segments()
    extractor.write_segments(output_dir)
    extractor.write_manifest(output_dir)
    
    print("\nExtraction complete.")
    print(f"Segments written to {output_dir}/")
    print("NOTE: Segments are compressed. Decompression requires")
    print("the camera's hardware InflateProcessor overlay (in encrypted region 0x2410000-0x4CB0000).")
    print("See HCE_DISASSEMBLY_AUDIT.md for instruction decoding corrections.")

if __name__ == '__main__':
    main()