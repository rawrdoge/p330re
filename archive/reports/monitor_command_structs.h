/*
 * monitor_command_structs.h
 * Hypothesized monitor command structures for Nikon P330 HCE/I43 interface
 * Based on firmware symbol metadata and descriptor data at 0xC00C5628/0xC00C56F0
 * STATUS: PREPARATORY — HCE code compressed; structures NOT validated against implementation
 */

#ifndef MONITOR_COMMAND_STRUCTS_H
#define MONITOR_COMMAND_STRUCTS_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ============================================================================
 * Command ID Definitions (from descriptor tables and symbol names)
 * ============================================================================ */

/* I43 Monitor Command IDs (from 0xC00C5628/0xC00C56F0 tables) */
#define MON_CMD_ZOOM_BASE              0xD3  /* 211 - start of contiguous range at 0xC00C56F0 */
#define MON_CMD_ZOOM_OPT_INDEX         0xD3  /* MON_ZOOM_OPT_INDEX @ 0xC00C5214 */
#define MON_CMD_ZOOM_VIEW_TBL          0xD5  /* MON_ZOOM_VIEW_TBL @ 0xC00C5264 */
#define MON_CMD_ZOOM_SPEED_TBL         0xD6  /* MON_ZOOM_SPEED_TBL @ 0xC00C5304 */
#define MON_CMD_ZOOM_MEMORY_CMD        0xDB  /* ucMON_Zoom_MemoryCsmCmd_ALLON @ 0xC00C5354 */
#define MON_CMD_EXPANDER_CONFIG        0xDC  /* g_byExpanderConfig @ 0xC00C5710 */
#define MON_CMD_ZOOM_END               0xDD  /* 221 - end of contiguous range */

#define MON_CMD_TABLE_A_BASE           0xD7  /* 215 - start at 0xC00C5628 */
#define MON_CMD_TABLE_A_1              0xD7  /* 215 */
#define MON_CMD_TABLE_A_2              0xD8  /* 216 - referenced in MonitorParseAndExec args */
#define MON_CMD_TABLE_A_3              0xDE  /* 222 */
#define MON_CMD_TABLE_A_4              0xDF  /* 223 */
#define MON_CMD_TABLE_A_5              0xE0  /* 224 - corrupt row */
#define MON_CMD_TABLE_A_6              0xE2  /* 226 */

/* HCE Monitor Callback Command IDs (from On* callback symbols) */
#define HCE_MON_CMD_REGISTER_CALLBACK  0x01  /* OnRegisterHceCallback */
#define HCE_MON_CMD_APP_LOAD_SECTION   0x02  /* OnAppLoadSection */
#define HCE_MON_CMD_APP_UNLOAD_SECTION 0x03  /* OnAppUnloadSection */
#define HCE_MON_CMD_SET_LONG           0x10  /* OnSetLong */
#define HCE_MON_CMD_GET_LONG_READ      0x11  /* OnGetLongRead */
#define HCE_MON_CMD_GET_LONG_WRITE     0x12  /* OnGetLongWrite */
#define HCE_MON_CMD_MONITOR_CMD        0x20  /* OnMonitorCmd - primary dispatch */
#define HCE_MON_CMD_SET_PARAM_ARRAY    0x30  /* OnSetParamArray */
#define HCE_MON_CMD_GET_PARAM_ARRAY    0x31  /* OnGetParamArray */
#define HCE_MON_CMD_UART_CONFIG        0x40  /* OnUartLibConfig */
#define HCE_MON_CMD_UART_CONFIG_EX     0x41  /* OnUartLibConfigEx */
#define HCE_MON_CMD_GET_CALLBACK_ADDR  0x50  /* OnGetCallbackAddress */

/* Nikon PTP Vendor Extension OpCodes (for reference - transport layer) */
#define PTP_OC_NIKON_GET_VENDOR_CODES  0x9439
#define PTP_OC_NIKON_GET_VENDOR_PROPS  0x90CA
#define PTP_OC_NIKON_DEVICE_READY      0x90C8
#define PTP_OC_NIKON_GET_EVENT         0x90C7
#define PTP_OC_NIKON_GET_LARGE_THUMB   0x90C4
#define PTP_OC_NIKON_START_LIVEVIEW    0x9201
#define PTP_OC_NIKON_GET_LIVEVIEW_IMG  0x9203
#define PTP_OC_NIKON_INIT_CAPTURE      0x9207

/* ============================================================================
 * Descriptor Table Record Formats (from 0xC00C5628 / 0xC00C56F0)
 * ============================================================================ */

/* Format A: 16-byte records at 0xC00C5628 (I43_MonitorCmd $a0 at first 2 JAL sites)
 * Word0: flags (0)
 * Word1: command_id (0xD7-0xE2)
 * Word2: param1 (often 1)
 * Word3: param2 (often 1)
 * Rows 2-3 appear corrupted (0x9F9F9F9E pattern)
 */
#pragma pack(push, 1)
typedef struct {
    uint32_t flags;        /* Word0: typically 0 */
    uint32_t cmd_id;       /* Word1: 0xD7-0xE2 range */
    uint32_t param1;       /* Word2: typically 1 */
    uint32_t param2;       /* Word3: typically 1 */
} MonitorCmdDescA_t;
#pragma pack(pop)

/* Format B: 16-byte records at 0xC00C56F0 (I43_MonitorCmd $a0 at latter 2 JAL sites)
 * Word0: flags (1)
 * Word1: flags (1)
 * Word2: reserved (0)
 * Word3: command_id (0xD3-0xDD contiguous)
 */
#pragma pack(push, 1)
typedef struct {
    uint32_t flags1;       /* Word0: 1 */
    uint32_t flags2;       /* Word1: 1 */
    uint32_t reserved;     /* Word2: 0 */
    uint32_t cmd_id;       /* Word3: 0xD3-0xDD */
} MonitorCmdDescB_t;
#pragma pack(pop)

/* Format C: MonitorParseAndExec argument blocks (0xC00C5684-0xC00C569C)
 * Four overlapping 16-byte blocks, each referencing cmd 0xD7 or 0xD8
 */
#pragma pack(push, 1)
typedef struct {
    uint32_t word0;
    uint32_t word1;
    uint32_t word2;
    uint32_t word3;
} MonitorParseExecArg_t;
#pragma pack(pop)

/* ============================================================================
 * HCE Monitor Command Request Structures
 * ============================================================================ */

/* Generic monitor command header */
#pragma pack(push, 1)
typedef struct {
    uint32_t cmd_id;       /* HCE_MON_CMD_* or MON_CMD_* */
    uint32_t sequence;     /* Transaction sequence number */
    uint32_t flags;        /* Command flags */
    uint32_t payload_len;  /* Length of variable payload following */
} MonitorCmdHeader_t;
#pragma pack(pop)

/* OnRegisterHceCallback - callback registration table */
#pragma pack(push, 1)
typedef struct {
    MonitorCmdHeader_t hdr;
    uint32_t num_callbacks;
    /* Followed by callback_entry_t[num_callbacks] */
} MonitorCmdRegisterCallback_t;
#pragma pack(pop)

#pragma pack(push, 1)
typedef struct {
    uint32_t callback_id;  /* HCE_MON_CMD_* sub-command */
    uint32_t handler_addr; /* Runtime address of handler (overlay) */
    uint32_t flags;        /* Callback flags */
    uint32_t reserved;
} CallbackEntry_t;
#pragma pack(pop)

/* OnAppLoadSection / OnAppUnloadSection */
#pragma pack(push, 1)
typedef struct {
    MonitorCmdHeader_t hdr;
    uint32_t section_id;   /* Section identifier */
    uint32_t load_addr;    /* Target load address (overlay) */
    uint32_t size;         /* Section size */
    uint32_t flags;        /* Load flags (compressed, encrypted, etc.) */
    uint32_t checksum;     /* CRC32 or similar */
    /* Followed by section data if inline */
} MonitorCmdAppSection_t;
#pragma pack(pop)

/* OnSetLong - write 32-bit register */
#pragma pack(push, 1)
typedef struct {
    MonitorCmdHeader_t hdr;
    uint32_t address;      /* Register address */
    uint32_t value;        /* Value to write */
    uint32_t mask;         /* Write mask (bits to modify) */
} MonitorCmdSetLong_t;
#pragma pack(pop)

/* OnGetLongRead - read 32-bit register (read path) */
#pragma pack(push, 1)
typedef struct {
    MonitorCmdHeader_t hdr;
    uint32_t address;      /* Register address to read */
    uint32_t reserved[3];  /* Padding/alignment */
} MonitorCmdGetLongRead_t;
#pragma pack(pop)

/* OnGetLongWrite - write 32-bit register (write path, e.g., memory-mapped) */
#pragma pack(push, 1)
typedef struct {
    MonitorCmdHeader_t hdr;
    uint32_t address;      /* Register address */
    uint32_t value;        /* Value to write */
    uint32_t mask;         /* Write mask */
    uint32_t reserved;
} MonitorCmdGetLongWrite_t;
#pragma pack(pop)

/* OnMonitorCmd - primary monitor command (variable payload) */
#pragma pack(push, 1)
typedef struct {
    MonitorCmdHeader_t hdr;
    uint32_t sub_cmd;      /* Sub-command within monitor */
    uint32_t argc;         /* Argument count */
    /* Followed by uint32_t argv[argc] */
} MonitorCmdMonitor_t;
#pragma pack(pop)

/* OnSetParamArray - write parameter array */
#pragma pack(push, 1)
typedef struct {
    MonitorCmdHeader_t hdr;
    uint32_t array_id;     /* Parameter array identifier */
    uint32_t count;        /* Number of elements */
    uint32_t elem_size;    /* Size of each element (4, 2, 1) */
    uint32_t flags;        /* Array flags */
    /* Followed by element data (count * elem_size bytes) */
} MonitorCmdSetParamArray_t;
#pragma pack(pop)

/* OnGetParamArray - read parameter array */
#pragma pack(push, 1)
typedef struct {
    MonitorCmdHeader_t hdr;
    uint32_t array_id;     /* Parameter array identifier */
    uint32_t offset;       /* Start offset in elements */
    uint32_t count;        /* Number of elements to read */
    uint32_t reserved;
} MonitorCmdGetParamArray_t;
#pragma pack(pop)

/* OnUartLibConfig / OnUartLibConfigEx - UART configuration */
#pragma pack(push, 1)
typedef struct {
    MonitorCmdHeader_t hdr;
    uint32_t port;         /* UART port (0/1) */
    uint32_t baud_rate;    /* Baud rate (e.g., 115200) */
    uint32_t data_bits;    /* Data bits (7/8) */
    uint32_t stop_bits;    /* Stop bits (1/2) */
    uint32_t parity;       /* Parity (0=none, 1=odd, 2=even) */
    uint32_t flow_control; /* Flow control (0=none, 1=RTS/CTS, 2=XON/XOFF) */
    uint32_t flags;        /* Config flags */
} MonitorCmdUartConfig_t;
#pragma pack(pop)

/* Extended UART config */
#pragma pack(push, 1)
typedef struct {
    MonitorCmdUartConfig_t base;
    uint32_t rx_fifo_size;
    uint32_t tx_fifo_size;
    uint32_t timeout_ms;
    uint32_t reserved[4];
} MonitorCmdUartConfigEx_t;
#pragma pack(pop)

/* OnGetCallbackAddress - query callback handler address */
#pragma pack(push, 1)
typedef struct {
    MonitorCmdHeader_t hdr;
    uint32_t callback_id;  /* HCE_MON_CMD_* to query */
    uint32_t reserved[3];
} MonitorCmdGetCallbackAddr_t;
#pragma pack(pop)

/* ============================================================================
 * Transport Layer Encapsulation
 * ============================================================================ */

/* USB PTP Vendor Extension container (Nikon extension ID 0x0A) */
#pragma pack(push, 1)
typedef struct {
    uint32_t length;       /* Total length */
    uint16_t type;         /* 0x0001 = Command */
    uint16_t code;         /* PTP_OC_NIKON_* (0x9439, 0x90CA, etc.) */
    uint32_t transaction_id;
    uint32_t params[5];    /* PTP params (opcode-specific) */
    /* Followed by vendor-specific data */
} PtpVendorContainer_t;
#pragma pack(pop)

/* UART Zburn protocol frame (hypothesized from Zburn/Download/Uart/Protocol.c) */
#pragma pack(push, 1)
typedef struct {
    uint8_t  sync[2];      /* 0xAA 0x55 or similar */
    uint8_t  version;      /* Protocol version */
    uint8_t  cmd;          /* Command type */
    uint16_t length;       /* Payload length */
    uint16_t crc16;        /* CRC16 of header + payload */
    /* Followed by payload */
} UartZburnFrame_t;
#pragma pack(pop)

/* ============================================================================
 * Descriptor Table Access (Main ELF Data Segment)
 * ============================================================================ */

/* Main ELF PT_LOAD[3] mapping: VADDR 0x800B67E0 -> PADDR 0xC00B67E0, fileoff 0xA8390 */
/* 0xC00C5628 -> file offset 0xB71D8 */
/* 0xC00C56F0 -> file offset 0xB72A0 */
/* 0xC00C5684 -> file offset 0xB7234 */

#define MON_DESC_A_ADDR        0xC00C5628
#define MON_DESC_A_FILE_OFF    0xB71D8
#define MON_DESC_B_ADDR        0xC00C56F0
#define MON_DESC_B_FILE_OFF    0xB72A0
#define MON_PARSE_EXEC_ADDR    0xC00C5684
#define MON_PARSE_EXEC_FILE_OFF 0xB7234

#define MON_DESC_A_MAX_ENTRIES  32
#define MON_DESC_B_MAX_ENTRIES  32
#define MON_PARSE_EXEC_ENTRIES  4

/* ============================================================================
 * Utility Macros
 * ============================================================================ */

#define MON_CMD_IS_I43(cmd)       ((cmd) >= 0xD3 && (cmd) <= 0xE2)
#define MON_CMD_IS_HCE_CALLBACK(cmd) ((cmd) >= 0x01 && (cmd) <= 0x50)
#define MON_CMD_IS_PTP_VENDOR(code) ((code) >= 0x9000 && (code) <= 0x95FF)

/* Byte order: firmware is little-endian MIPS */
#define MON_LE32(x)  (x)
#define MON_LE16(x)  (x)

#ifdef __cplusplus
}
#endif

#endif /* MONITOR_COMMAND_STRUCTS_H */