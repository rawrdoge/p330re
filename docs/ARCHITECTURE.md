# Connected architecture model (hand-authored; cite ledger IDs)

See scripts/addr_map.py for the tested coordinate/segment map.

- Boot/main: main ELF @0x450, ThreadX, entry 0x80010000 (R6-img-001).
- Runtime/loader: ph3 payload file[0x205eb4,0x35410c) @ KSEG0 0x80000800 (R6-img-002).
- HCE app + container chain: type-0x02 compressed containers (R6-img-004/005).
- VLC: hardware-accelerated-with-software-driver, KSEG1 MMIO 0xb9800000 (R6-vlc-001).
- Domains: fw_paddr=kseg0+0x40000000 is a field, not true phys; MMIO is KSEG1 (R6-addr-002).
