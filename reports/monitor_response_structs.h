/*
 * monitor_response_structs.h
 * Hypothesized monitor response structures for Nikon P330 HCE/I43 interface
 * Based on firmware symbol metadata and callback naming conventions
 * STATUS: PREPARATORY — HCE code compressed; structures NOT validated against implementation
 */

#ifndef MONITOR_RESPONSE_STRUCTS_H
#define MONITOR_RESPONSE_STRUCTS_H

#include <stdint.h>
#include "monitor_command_structs.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ============================================================================
 * Status/Error Codes
 * ============================================================================ */

typedef enum {
    MON_STATUS_OK                    = 0x00000000,
    MON_STATUS_ERR_UNKNOWN_CMD       = 0x80000001,
    MON_STATUS_ERR_INVALID_PARAM     = 0x80000002,
    MON_STATUS_ERR_ACCESS_DENIED     = 0x80000003,
    MON_STATUS_ERR_NOT_IMPLEMENTED   = 0x80000004,
    MON_STATUS_ERR_BUSY              = 0x80000005,
    MON_STATUS_ERR_CHECKSUM          = 0x80000006,
    MON_STATUS_ERR_OVERFLOW          = 0x80000007,
    MON_STATUS_ERR_HARDWARE          = 0x80000008,
    MON_STATUS_ERR_NOT_REGISTERED    = 0x80000009,
    MON_STATUS_ERR_INVALID_SECTION   = 0x8000000A,
    MON_STATUS_ERR_UART_CONFIG       = 0x80000010,
    MON_STATUS_ERR_CALLBACK_EXISTS   = 0x80000011,
    MON_STATUS_ERR_CALLBACK_NOT_FOUND = 0x80000012,
} MonitorStatus_t;

#define MON_STATUS_IS_ERROR(s)  ((s) & 0x80000000)
#define MON_STATUS_CODE(s)      ((s) & 0x7FFFFFFF)

/* ============================================================================
 * Generic Response Header
 * ============================================================================ */

#pragma pack(push, 1)
typedef struct {
    uint32_t status;         /* MonitorStatus_t */
    uint32_t cmd_id;         /* Echo of request cmd_id */
    uint32_t sequence;       /* Echo of request sequence */
    uint32_t payload_len;    /* Length of variable payload following */
} MonitorResponseHeader_t;
#pragma pack(pop)

/* ============================================================================
 * Specific Response Payloads
 * ============================================================================ */

/* OnRegisterHceCallback response */
#pragma pack(push, 1)
typedef struct {
    MonitorResponseHeader_t hdr;
    uint32_t registered_count;   /* Number of callbacks successfully registered */
    uint32_t failed_count;       /* Number of failed registrations */
    uint32_t callback_table_addr; /* Address of registered callback table (overlay) */
    uint32_t reserved;
} MonitorResponseRegisterCallback_t;
#pragma pack(pop)

/* OnAppLoadSection / OnAppUnloadSection response */
#pragma pack(push, 1)
typedef struct {
    MonitorResponseHeader_t hdr;
    uint32_t section_id;         /* Echo of request section_id */
    uint32_t load_addr;          /* Actual load address (overlay) */
    uint32_t actual_size;        /* Actual size loaded */
    uint32_t checksum;           /* Computed checksum */
} MonitorResponseAppSection_t;
#pragma pack(pop)

/* OnSetLong response */
#pragma pack(push, 1)
typedef struct {
    MonitorResponseHeader_t hdr;
    uint32_t address;            /* Echo of request address */
    uint32_t previous_value;     /* Value before write */
    uint32_t written_value;      /* Value after write (with mask applied) */
    uint32_t reserved;
} MonitorResponseSetLong_t;
#pragma pack(pop)

/* OnGetLongRead response */
#pragma pack(push, 1)
typedef struct {
    MonitorResponseHeader_t hdr;
    uint32_t address;            /* Echo of request address */
    uint32_t value;              /* Register value read */
    uint32_t reserved[2];
} MonitorResponseGetLongRead_t;
#pragma pack(pop)

/* OnGetLongWrite response */
#pragma pack(push, 1)
typedef struct {
    MonitorResponseHeader_t hdr;
    uint32_t address;            /* Echo of request address */
    uint32_t previous_value;     /* Value before write */
    uint32_t written_value;      /* Value after write */
    uint32_t reserved;
} MonitorResponseGetLongWrite_t;
#pragma pack(pop)

/* OnMonitorCmd response (variable payload based on sub-command) */
#pragma pack(push, 1)
typedef struct {
    MonitorResponseHeader_t hdr;
    uint32_t sub_cmd;            /* Echo of request sub_cmd */
    uint32_t result_count;       /* Number of result values */
    /* Followed by uint32_t results[result_count] */
} MonitorResponseMonitor_t;
#pragma pack(pop)

/* OnSetParamArray response */
#pragma pack(push, 1)
typedef struct {
    MonitorResponseHeader_t hdr;
    uint32_t array_id;           /* Echo of request array_id */
    uint32_t elements_written;   /* Number of elements actually written */
    uint32_t checksum;           /* Checksum of written data */
    uint32_t reserved;
} MonitorResponseSetParamArray_t;
#pragma pack(pop)

/* OnGetParamArray response */
#pragma pack(push, 1)
typedef struct {
    MonitorResponseHeader_t hdr;
    uint32_t array_id;           /* Echo of request array_id */
    uint32_t offset;             /* Echo of request offset */
    uint32_t count;              /* Number of elements returned */
    uint32_t elem_size;          /* Size of each element */
    /* Followed by element data (count * elem_size bytes) */
} MonitorResponseGetParamArray_t;
#pragma pack(pop)

/* OnUartLibConfig / OnUartLibConfigEx response */
#pragma pack(push, 1)
typedef struct {
    MonitorResponseHeader_t hdr;
    uint32_t port;               /* Echo of request port */
    uint32_t actual_baud;        /* Actual baud rate set */
    uint32_t actual_config;      /* Actual config bits applied */
    uint32_t reserved;
} MonitorResponseUartConfig_t;
#pragma pack(pop)

/* OnGetCallbackAddress response */
#pragma pack(push, 1)
typedef struct {
    MonitorResponseHeader_t hdr;
    uint32_t callback_id;        /* Echo of request callback_id */
    uint32_t handler_addr;       /* Runtime address of handler (overlay) */
    uint32_t flags;              /* Callback flags */
    uint32_t reserved;
} MonitorResponseGetCallbackAddr_t;
#pragma pack(pop)

/* ============================================================================
 * Asynchronous Event/Notification Structures
 * ============================================================================ */

/* Event types pushed from HCE to host (via USB interrupt EP or UART) */
typedef enum {
    MON_EVENT_NONE              = 0x00,
    MON_EVENT_USB_CONNECT       = 0x01,
    MON_EVENT_USB_DISCONNECT    = 0x02,
    MON_EVENT_UART_DATA         = 0x03,
    MON_EVENT_SECTION_LOADED    = 0x10,
    MON_EVENT_SECTION_UNLOADED  = 0x11,
    MON_EVENT_REGISTER_CHANGED  = 0x20,
    MON_EVENT_PARAM_ARRAY_CHANGED = 0x21,
    MON_EVENT_MONITOR_CMD_COMPLETE = 0x30,
    MON_EVENT_ERROR             = 0xFF,
} MonitorEventType_t;

#pragma pack(push, 1)
typedef struct {
    uint32_t event_type;         /* MonitorEventType_t */
    uint32_t timestamp;          /* System timestamp */
    uint32_t payload_len;        /* Length of event-specific payload */
    /* Followed by event-specific payload */
} MonitorEventHeader_t;
#pragma pack(pop)

#pragma pack(push, 1)
typedef struct {
    MonitorEventHeader_t hdr;
    uint32_t section_id;
    uint32_t load_addr;
    uint32_t size;
} MonitorEventSectionLoaded_t;
#pragma pack(pop)

#pragma pack(push, 1)
typedef struct {
    MonitorEventHeader_t hdr;
    uint32_t address;
    uint32_t old_value;
    uint32_t new_value;
} MonitorEventRegisterChanged_t;
#pragma pack(pop)

#pragma pack(push, 1)
typedef struct {
    MonitorEventHeader_t hdr;
    uint32_t array_id;
    uint32_t offset;
    uint32_t count;
} MonitorEventParamArrayChanged_t;
#pragma pack(pop)

#pragma pack(push, 1)
typedef struct {
    MonitorEventHeader_t hdr;
    uint32_t cmd_id;
    uint32_t status;
    uint32_t sequence;
} MonitorEventCmdComplete_t;
#pragma pack(pop)

#pragma pack(push, 1)
typedef struct {
    MonitorEventHeader_t hdr;
    uint32_t error_code;
    uint32_t context[3];
} MonitorEventError_t;
#pragma pack(pop)

/* ============================================================================
 * Transport-Specific Response Wrappers
 * ============================================================================ */

/* USB PTP Vendor Extension Response Container */
#pragma pack(push, 1)
typedef struct {
    uint32_t length;             /* Total length */
    uint16_t type;               /* 0x0003 = Response */
    uint16_t code;               /* Same as request code */
    uint32_t transaction_id;     /* Echo of request */
    uint32_t response_code;      /* PTP response code (0x2001 = OK) */
    /* Followed by monitor response payload */
} PtpVendorResponseContainer_t;
#pragma pack(pop)

/* UART Zburn Response Frame */
#pragma pack(push, 1)
typedef struct {
    uint8_t  sync[2];            /* 0xAA 0x55 */
    uint8_t  version;
    uint8_t  cmd;                /* Response command */
    uint16_t length;             /* Payload length */
    uint16_t crc16;              /* CRC16 */
    uint8_t  status;             /* 0 = OK, non-zero = error */
    /* Followed by monitor response payload */
} UartZburnResponseFrame_t;
#pragma pack(pop)

/* ============================================================================
 * Complete Response Unions (for parsing)
 * ============================================================================ */

#pragma pack(push, 1)
typedef union {
    MonitorResponseHeader_t              generic;
    MonitorResponseRegisterCallback_t    reg_cb;
    MonitorResponseAppSection_t          app_sec;
    MonitorResponseSetLong_t             set_long;
    MonitorResponseGetLongRead_t         get_long_read;
    MonitorResponseGetLongWrite_t        get_long_write;
    MonitorResponseMonitor_t             monitor;
    MonitorResponseSetParamArray_t       set_param_arr;
    MonitorResponseGetParamArray_t       get_param_arr;
    MonitorResponseUartConfig_t          uart_cfg;
    MonitorResponseGetCallbackAddr_t     get_cb_addr;
} MonitorResponsePayload_t;
#pragma pack(pop)

#pragma pack(push, 1)
typedef struct {
    MonitorResponseHeader_t hdr;
    MonitorResponsePayload_t payload;
} MonitorResponse_t;
#pragma pack(pop)

/* ============================================================================
 * Utility Functions (declarations - implementation in monitor_client.c)
 * ============================================================================ */

const char* mon_status_str(MonitorStatus_t status);
int mon_response_verify(const MonitorResponseHeader_t* hdr, uint32_t expected_cmd, uint32_t expected_seq);
size_t mon_response_size(const MonitorResponseHeader_t* hdr);
int mon_event_parse(const uint8_t* data, size_t len, MonitorEventHeader_t* out_event);

#ifdef __cplusplus
}
#endif

#endif /* MONITOR_RESPONSE_STRUCTS_H */