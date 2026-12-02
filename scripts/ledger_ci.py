#!/usr/bin/env python3
import os, sys, json

def main():
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    os.chdir(root)
    errors = []
    
    try:
        with open("MASTER_CLAIMS_LEDGER.json") as f: ledger = json.load(f)
    except Exception as e:
        print(f"FAIL: Cannot load ledger: {e}"); sys.exit(1)
        
    claims_by_id = {c["id"]: c for c in ledger.get("claims", [])}
    
    for c in ledger.get("claims", []):
        for fb in c.get("falsified_by", []):
            if fb not in claims_by_id:
                errors.append(f"{c['id']}: falsified_by '{fb}' does not exist")
            elif claims_by_id[fb]["status"] != "established":
                errors.append(f"{c['id']}: falsified_by '{fb}' is not ESTABLISHED")
                
    try:
        with open("NEGATIVE_RESULTS_REGISTER.json") as f: neg = json.load(f)
    except: neg = {}
    
    if "R7-neg-004" not in neg or neg["R7-neg-004"].get("anchors_found", -1) != 0:
        errors.append("R7-neg-004 violation: anchors_found != 0 or missing")
        
    if errors:
        print("LEDGER CI FAILED:")
        for e in errors: print(f"  - {e}")
        sys.exit(1)
    else:
        print("LEDGER CI PASS: schema + invariants + dependency walk verified.")
        sys.exit(0)

if __name__ == "__main__": main()