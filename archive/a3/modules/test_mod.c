/*
 * Nikon P330 Community Module Test - test_mod.c
 * ===============================================
 *
 * A minimal module that exercises the .mod ABI.
 * Compiles to a MIPS32 ELF shared object with .mod sections.
 *
 * Build:
 *   mips-musl-linux-gnu-gcc -shared -fPIC -mabi=32 \
 *     -o test_mod.elf test_mod.c -nostartfiles
 *
 * Or with the Nikon toolchain (if available):
 *   mips-nios2-gcc -shared -fPIC test_mod.c -o test_mod.elf
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Module version - placed in .mod.header section */
typedef struct {
    uint32_t magic;       /* 0x4D4F4431 "MOD1" */
    uint32_t version;     /* ABI version */
    uint32_t entry_addr;  /* offset to module_main */
    uint32_t export_count;
    uint32_t import_count;
} mod_header_t;

/* Export entry */
typedef struct {
    const char *name;     /* null-terminated */
    uint32_t offset;      /* relative to module base */
} mod_export_t;

/* Import entry */
typedef struct {
    const char *name;     /* null-terminated */
    uint32_t offset;      /* relative to module base */
} mod_import_t;

/* Place custom sections */
__attribute__((section(".mod.header")))
static mod_header_t mod_hdr = {
    .magic = 0x4D4F4431,
    .version = 1,
    .entry_addr = 0,  /* filled by linker */
    .export_count = 1,
    .import_count = 0,
};

__attribute__((section(".mod.import")))
static mod_import_t imports[] = {
    /* No imports for this minimal test */
};

/* Export table */
__attribute__((section(".mod.exports")))
static mod_export_t exports[] = {
    { "TestModMain", 0 },  /* offset filled by linker */
};

/* Camera API stubs that the module might import */
extern int SysPrint(const char *fmt, ...);
extern int SysPrintf(const char *fmt, ...);

/* Module main entry point */
int module_main(int argc, char **argv) {
    printf("[test_mod] Hello from Nikon P330 community module!\n");
    printf("[test_mod] argc=%d\n", argc);
    for (int i = 0; i < argc; i++) {
        printf("[test_mod] argv[%d] = %s\n", i, argv[i]);
    }
    printf("[test_mod] Module test complete.\n");
    return 0;
}

/* Export wrapper */
__attribute__((section(".mod.exports")))
int TestModMain(int argc, char **argv) {
    return module_main(argc, argv);
}
