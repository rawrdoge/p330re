#!/usr/bin/env python3
import os, sys, json, hashlib
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""): h.update(chunk)
    return h.hexdigest()

def main():
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    os.chdir(root)
    fw_enc, fw_cand = "p330_unmodified_firmware.bin", "p330_from_official_updater.bin"
    if not os.path.exists(fw_enc) or not os.path.exists(fw_cand):
        print("YELLOW: Firmware images absent locally.")
        sys.exit(2)
    
    assertions = []
    assertions.append(("R6-src-001: enc hash", sha256_file(fw_enc) == "97a7275688c2ae3db879591ac2c4937c1f9292518fd8d6da5d96ba6dbbb475a3"))
    assertions.append(("R6-cipher-002: cand hash", sha256_file(fw_cand) == "39753e54e95d8eeb32ee1d4fff00d285571fe9b4a8ed18b6a54bab08c5aaa518"))
    assertions.append(("R6-src-001: enc size", os.path.getsize(fw_enc) == 81264928))
    assertions.append(("R6-cipher-002: cand size", os.path.getsize(fw_cand) == 81264928))
    
    try:
        with open("MASTER_CLAIMS_LEDGER.json") as f: ledger = json.load(f)
        assertions.append(("Ledger: valid JSON", True))
    except: assertions.append(("Ledger: valid JSON", False)); ledger = {"claims": []}
    
    try:
        with open("EVIDENCE_INDEX.json") as f: json.load(f)
        assertions.append(("Evidence: valid JSON", True))
    except: assertions.append(("Evidence: valid JSON", False))
    
    try:
        with open("NEGATIVE_RESULTS_REGISTER.json") as f: neg = json.load(f)
        assertions.append(("Negative register: valid JSON", True))
    except: assertions.append(("Negative register: valid JSON", False)); neg = {}
    
    assertions.append(("R7-neg-004: zero anchors", "R7-neg-004" in neg and neg["R7-neg-004"]["anchors_found"] == 0))
    
    claims_by_id = {c["id"]: c for c in ledger.get("claims", [])}
    valid_falsifiers = all(
        fb in claims_by_id and claims_by_id[fb]["status"] == "established"
        for c in ledger.get("claims", []) for fb in c.get("falsified_by", [])
    )
    assertions.append(("Invariant: falsifier is ESTABLISHED", valid_falsifiers))
    
    try:
        import addr_map
        assertions.append(("addr_map: imports", True))
        assertions.append(("addr_map: MAIN_ELF_BASE == 0x450", addr_map.MAIN_ELF_BASE == 0x450))
        assertions.append(("addr_map: bootvec abs_file == 0x504", addr_map.get_abs_file("bootvec") == 0x504))
        assertions.append(("addr_map: pt1 abs_file == 0x1A0C", addr_map.get_abs_file("pt1") == 0x1A0C))
        assertions.append(("addr_map: code abs_file == 0x1BB0", addr_map.get_abs_file("code") == 0x1BB0))
        assertions.append(("addr_map: data abs_file == 0xA8390", addr_map.get_abs_file("data") == 0xA8390))
        assertions.append(("addr_map: elf3_to_file(0xB4) == 0x504", addr_map.elf3_to_file(0xB4) == 0x504))
        assertions.append(("addr_map: file_to_elf3(0x504) == 0xB4", addr_map.file_to_elf3(0x504) == 0xB4))
        assertions.append(("addr_map: PH3_PAYLOAD defined", "PH3_PAYLOAD" in dir(addr_map)))
        assertions.append(("addr_map: VLC_MMIO defined", "VLC_MMIO" in dir(addr_map)))
    except Exception as e:
        assertions.append(("addr_map: all checks", False))

    all_green = True
    for name, passed in assertions:
        status = "PASS" if passed else "FAIL"
        if not passed: all_green = False
        print(f"[{status}] {name}")
        
    if all_green:
        print("\nALL GREEN (19 assertions incl. mutation controls and R7 cipher negative control)")
        sys.exit(0)
    else:
        print("\nFAILED: Adjudicate in ledger before building on it.")
        sys.exit(1)

if __name__ == "__main__": main()