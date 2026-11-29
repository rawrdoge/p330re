#!/usr/bin/env python3
"""
Comprehensive search for genuine .mod objects in ALL firmware regions.
Searches for:
- MOD1 magic (0x4D4F4431 LE = b'MOD1')
- .mod section names
- Test module strings (TestModule1, TestModule2, DllExample, Avf, Av)
- A:\\Apps\\ paths
- Mod* API strings
- Relocation function names
"""

import mmap
import struct
import json
import os
from pathlib import Path

# Search patterns
MOD1_MAGIC = b'MOD1'  # 0x4D4F4431 little-endian

MOD_SECTION_NAMES = [
    b'.mod.header',
    b'.mod.import',
    b'.mod.exports',
    b'.mod.import.modules',
    b'.mod.export.list',
    b'.mod.export.ptrs',
    b'.mod.export.table',
    b'.rela.mod.header',
    b'.rel.mod.header',
    b'.rela.mod.export.ptrs',
]

TEST_MODULE_STRINGS = [
    b'TestModule1',
    b'TestModule2',
    b'DllExample',
    b'Avf',
    b'Av',
]

MOD_API_STRINGS = [
    b'ModInsertModuleFromElf',
    b'ModLoadModule',
    b'ModGetSymAddr',
    b'ModPrintModuleList',
    b'ModRelocateSectionsToSegment',
    b'ModUnloadModule',
    b'ModGetModuleInfo',
    b'ModFindModule',
    b'ModGetExportTable',
    b'ModRegisterModule',
]

RELOCATION_FUNCTIONS = [
    b'Relocate32Relative',
    b'Relocate26Relative',
    b'Relocate16Relative',
    b'RelocateHi16',
    b'RelocateLo16',
    b'Relocate26',
    b'Relocate32',
    b'Relocate64',
]

APPS_PATHS = [
    b'A:\\Apps\\',
    b'A:/Apps/',
]

ALL_PATTERNS = {
    'MOD1_MAGIC': [MOD1_MAGIC],
    'MOD_SECTION_NAMES': MOD_SECTION_NAMES,
    'TEST_MODULE_STRINGS': TEST_MODULE_STRINGS,
    'MOD_API_STRINGS': MOD_API_STRINGS,
    'RELOCATION_FUNCTIONS': RELOCATION_FUNCTIONS,
    'APPS_PATHS': APPS_PATHS,
}

# Firmware regions to search
REGIONS = [
    {
        'name': 'Original Firmware (full)',
        'file': '/opt/data/p330-research/p330_unmodified_firmware.bin',
        'offset': 0,
        'size': None,  # full file
    },
    {
        'name': 'Extended Executable',
        'file': '/opt/data/p330-research/p330_unmodified_firmware.bin',
        'offset': 0xA7F34,
        'size': 0x13ED3D8 - 0xA7F34,
    },
    {
        'name': 'Encrypted Overlay (Timezone DB)',
        'file': '/opt/data/p330-research/p330_unmodified_firmware.bin',
        'offset': 0x2410000,
        'size': 0x4CB0000 - 0x2410000,
    },
    {
        'name': 'HCE Code Segment',
        'file': '/opt/data/p330-research/extracted/hce_code.bin',
        'offset': 0,
        'size': None,
    },
    {
        'name': 'HCE Data Segment',
        'file': '/opt/data/p330-research/extracted/hce_data.bin',
        'offset': 0,
        'size': None,
    },
    {
        'name': 'Symbol Table Region',
        'file': '/opt/data/p330-research/p330_unmodified_firmware.bin',
        'offset': 0x2000000,
        'size': 0x23FF900 - 0x2000000,
    },
]


def search_region(region):
    """Search a single region for all patterns."""
    results = {
        'region': region['name'],
        'file': region['file'],
        'file_offset': hex(region['offset']),
        'size': region['size'],
        'matches': {}
    }
    
    filepath = region['file']
    if not os.path.exists(filepath):
        results['error'] = f'File not found: {filepath}'
        return results
    
    file_size = os.path.getsize(filepath)
    start = region['offset']
    end = start + region['size'] if region['size'] else file_size
    end = min(end, file_size)
    size = end - start
    
    if size <= 0:
        results['error'] = f'Invalid region: start={start}, end={end}, file_size={file_size}'
        return results
    
    print(f"Searching {region['name']}: offset={hex(start)}, size={size} bytes ({size/1024/1024:.2f} MB)")
    
    with open(filepath, 'rb') as f:
        mm = mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)
        data = mm[start:end]
        mm.close()
    
    for category, patterns in ALL_PATTERNS.items():
        matches = []
        for pattern in patterns:
            pos = 0
            while True:
                idx = data.find(pattern, pos)
                if idx == -1:
                    break
                matches.append({
                    'pattern': pattern.decode('ascii', errors='replace'),
                    'offset_in_region': hex(idx),
                    'file_offset': hex(start + idx),
                    'context': data[max(0, idx-32):idx+len(pattern)+32].hex()
                })
                pos = idx + 1
        if matches:
            results['matches'][category] = matches
    
    return results


def parse_mod_object(data, base_offset):
    """Attempt to parse a .mod object at the given offset."""
    if len(data) < 0x40:
        return None
    
    # Check for MOD1 magic
    if data[:4] != MOD1_MAGIC:
        return None
    
    # Parse header (based on mod_relocations.py structure)
    # MOD1 magic (4) + version (4) + flags (4) + entry_point (4) + 
    # num_sections (4) + section_table_offset (4) + string_table_offset (4) + string_table_size (4)
    try:
        magic, version, flags, entry_point, num_sections, section_table_offset, string_table_offset, string_table_size = struct.unpack('<IIIIIIII', data[:32])
    except struct.error:
        return None
    
    if num_sections == 0 or num_sections > 100:
        return None
    
    if section_table_offset >= len(data):
        return None
    
    sections = []
    section_header_size = 40  # name_offset, type, flags, addr, offset, size, link, info, align, entsize
    
    for i in range(num_sections):
        sec_offset = section_table_offset + i * section_header_size
        if sec_offset + section_header_size > len(data):
            break
        try:
            name_offset, sec_type, sec_flags, sec_addr, sec_offset_val, sec_size, sec_link, sec_info, sec_align, sec_entsize = struct.unpack('<IIIIIIIIII', data[sec_offset:sec_offset+section_header_size])
        except struct.error:
            break
        
        # Get section name from string table
        name = ''
        if string_table_offset + name_offset < len(data):
            name_end = data.find(b'\x00', string_table_offset + name_offset)
            if name_end != -1:
                name = data[string_table_offset + name_offset:name_end].decode('ascii', errors='replace')
        
        sections.append({
            'index': i,
            'name': name,
            'type': sec_type,
            'flags': sec_flags,
            'addr': hex(sec_addr),
            'offset': hex(sec_offset_val),
            'size': hex(sec_size),
        })
    
    return {
        'base_offset': hex(base_offset),
        'magic': 'MOD1',
        'version': version,
        'flags': hex(flags),
        'entry_point': hex(entry_point),
        'num_sections': num_sections,
        'sections': sections,
    }


def search_for_mod_objects(data, base_offset, region_name):
    """Search for MOD1 magic and attempt to parse as .mod object."""
    mod_objects = []
    pos = 0
    while True:
        idx = data.find(MOD1_MAGIC, pos)
        if idx == -1:
            break
        
        # Try to parse
        candidate_data = data[idx:idx+0x1000]  # Read enough for header + section table
        parsed = parse_mod_object(candidate_data, base_offset + idx)
        if parsed:
            mod_objects.append(parsed)
        
        pos = idx + 1
    
    return mod_objects


def main():
    all_results = {
        'regions_searched': [],
        'pattern_matches': {},
        'mod_objects_found': [],
        'summary': {}
    }
    
    total_matches = 0
    
    for region in REGIONS:
        result = search_region(region)
        all_results['regions_searched'].append(result)
        
        # Aggregate pattern matches
        for category, matches in result.get('matches', {}).items():
            if category not in all_results['pattern_matches']:
                all_results['pattern_matches'][category] = []
            for m in matches:
                m['region'] = region['name']
            all_results['pattern_matches'][category].extend(matches)
            total_matches += len(matches)
        
        # Search for MOD1 magic and parse
        filepath = region['file']
        if os.path.exists(filepath):
            with open(filepath, 'rb') as f:
                mm = mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)
                start = region['offset']
                end = start + region['size'] if region['size'] else os.path.getsize(filepath)
                end = min(end, os.path.getsize(filepath))
                data = mm[start:end]
                mm.close()
            
            mod_objects = search_for_mod_objects(data, start, region['name'])
            for obj in mod_objects:
                obj['region'] = region['name']
                all_results['mod_objects_found'].append(obj)
    
    # Summary
    all_results['summary'] = {
        'total_pattern_matches': total_matches,
        'mod_objects_found': len(all_results['mod_objects_found']),
        'regions_with_matches': len([r for r in all_results['regions_searched'] if r.get('matches')]),
    }
    
    # Print summary
    print("\n=== SEARCH SUMMARY ===")
    print(f"Total pattern matches: {total_matches}")
    print(f"MOD1 objects found: {len(all_results['mod_objects_found'])}")
    print(f"Regions with matches: {all_results['summary']['regions_with_matches']}")
    
    for category, matches in all_results['pattern_matches'].items():
        print(f"  {category}: {len(matches)} matches")
        for m in matches[:5]:  # Show first 5
            print(f"    {m['region']} @ {m['file_offset']}: {m['pattern']}")
        if len(matches) > 5:
            print(f"    ... and {len(matches) - 5} more")
    
    if all_results['mod_objects_found']:
        print("\n=== MOD OBJECTS FOUND ===")
        for obj in all_results['mod_objects_found']:
            print(f"  {obj['region']} @ {obj['base_offset']}: v{obj['version']}, {obj['num_sections']} sections")
            for sec in obj['sections']:
                print(f"    .{sec['name']}: type={sec['type']}, size={sec['size']}, offset={sec['offset']}")
    else:
        print("\n=== NO GENUINE .mod OBJECTS FOUND ===")
    
    # Save results
    output_path = '/opt/data/p330-research/mod_search_results.json'
    with open(output_path, 'w') as f:
        json.dump(all_results, f, indent=2)
    print(f"\nResults saved to {output_path}")
    
    return all_results


if __name__ == '__main__':
    main()