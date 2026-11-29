#!/usr/bin/env python3
"""
monitor_client.py — Nikon P330 HCE/I43 Monitor Protocol Client Skeleton
Transport: USB PTP (Nikon Vendor Extension 0x0A) + UART (Zburn/Debug)
STATUS: PREPARATORY — HCE code compressed; client NOT tested against hardware
"""

import struct
import sys
import time
import threading
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Optional, List, Dict, Any, Callable, Tuple
from enum import IntEnum
import logging

# ============================================================================
# Logging Setup
# ============================================================================

logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s [%(levelname)s] %(name)s: %(message)s'
)
log = logging.getLogger('monitor_client')

# ============================================================================
# Command/Status Definitions (mirroring monitor_command_structs.h)
# ============================================================================

class MonCmd(IntEnum):
    # I43 Monitor Commands (from descriptor tables 0xC00C5628/0xC00C56F0)
    I43_ZOOM_BASE              = 0xD3
    I43_ZOOM_OPT_INDEX         = 0xD3
    I43_ZOOM_VIEW_TBL          = 0xD5
    I43_ZOOM_SPEED_TBL         = 0xD6
    I43_ZOOM_MEMORY_CMD        = 0xDB
    I43_EXPANDER_CONFIG        = 0xDC
    I43_ZOOM_END               = 0xDD

    I43_TABLE_A_BASE           = 0xD7
    I43_TABLE_A_1              = 0xD7
    I43_TABLE_A_2              = 0xD8
    I43_TABLE_A_3              = 0xDE
    I43_TABLE_A_4              = 0xDF
    I43_TABLE_A_5              = 0xE0
    I43_TABLE_A_6              = 0xE2

    # HCE Callback Commands (from On* symbols)
    HCE_REGISTER_CALLBACK      = 0x01
    HCE_APP_LOAD_SECTION       = 0x02
    HCE_APP_UNLOAD_SECTION     = 0x03
    HCE_SET_LONG               = 0x10
    HCE_GET_LONG_READ          = 0x11
    HCE_GET_LONG_WRITE         = 0x12
    HCE_MONITOR_CMD            = 0x20
    HCE_SET_PARAM_ARRAY        = 0x30
    HCE_GET_PARAM_ARRAY        = 0x31
    HCE_UART_CONFIG            = 0x40
    HCE_UART_CONFIG_EX         = 0x41
    HCE_GET_CALLBACK_ADDR      = 0x50

class MonStatus(IntEnum):
    OK                    = 0x00000000
    ERR_UNKNOWN_CMD       = 0x80000001
    ERR_INVALID_PARAM     = 0x80000002
    ERR_ACCESS_DENIED     = 0x80000003
    ERR_NOT_IMPLEMENTED   = 0x80000004
    ERR_BUSY              = 0x80000005
    ERR_CHECKSUM          = 0x80000006
    ERR_OVERFLOW          = 0x80000007
    ERR_HARDWARE          = 0x80000008
    ERR_NOT_REGISTERED    = 0x80000009
    ERR_INVALID_SECTION   = 0x8000000A
    ERR_UART_CONFIG       = 0x80000010
    ERR_CALLBACK_EXISTS   = 0x80000011
    ERR_CALLBACK_NOT_FOUND = 0x80000012

    @classmethod
    def is_error(cls, status: int) -> bool:
        return (status & 0x80000000) != 0

    @classmethod
    def code(cls, status: int) -> int:
        return status & 0x7FFFFFFF

    @classmethod
    def str(cls, status: int) -> str:
        try:
            return cls(status).name
        except ValueError:
            return f"UNKNOWN(0x{status:08X})"

# Nikon PTP Vendor Extension OpCodes
class PtpVendorOp(IntEnum):
    GET_VENDOR_CODES      = 0x9439
    GET_VENDOR_PROPS      = 0x90CA
    DEVICE_READY          = 0x90C8
    GET_EVENT             = 0x90C7
    GET_LARGE_THUMB       = 0x90C4
    START_LIVEVIEW        = 0x9201
    GET_LIVEVIEW_IMG      = 0x9203
    INIT_CAPTURE          = 0x9207
    GET_DEVICE_PTPIP_INFO = 0x90E0

# PTP Container Types
class PtpContainerType(IntEnum):
    COMMAND      = 0x0001
    DATA         = 0x0002
    RESPONSE     = 0x0003
    EVENT        = 0x0004

# PTP Response Codes
class PtpResponseCode(IntEnum):
    OK                 = 0x2001
    GENERAL_ERROR      = 0x2002
    SESSION_NOT_OPEN   = 0x2003
    INVALID_TRANSACTION = 0x2004
    OPERATION_NOT_SUPPORTED = 0x2005
    PARAMETER_NOT_SUPPORTED = 0x2006

# ============================================================================
# Data Structures
# ============================================================================

@dataclass
class MonitorRequest:
    """Generic monitor command request"""
    cmd_id: int
    sequence: int = 0
    flags: int = 0
    payload: bytes = b''

    def pack(self) -> bytes:
        hdr = struct.pack('<IIII', self.cmd_id, self.sequence, self.flags, len(self.payload))
        return hdr + self.payload

@dataclass
class MonitorResponse:
    """Generic monitor command response"""
    status: int
    cmd_id: int
    sequence: int
    payload: bytes = b''

    @property
    def is_error(self) -> bool:
        return MonStatus.is_error(self.status)

    @classmethod
    def unpack(cls, data: bytes) -> 'MonitorResponse':
        if len(data) < 16:
            raise ValueError("Response too short for header")
        status, cmd_id, sequence, payload_len = struct.unpack('<IIII', data[:16])
        payload = data[16:16+payload_len]
        if len(payload) != payload_len:
            raise ValueError(f"Payload length mismatch: expected {payload_len}, got {len(payload)}")
        return cls(status, cmd_id, sequence, payload)

# Specific request builders
def build_register_callback(callbacks: List[Tuple[int, int, int]]) -> MonitorRequest:
    """callbacks = [(callback_id, handler_addr, flags), ...]"""
    payload = struct.pack('<I', len(callbacks))
    for cb_id, addr, flags in callbacks:
        payload += struct.pack('<IIII', cb_id, addr, flags, 0)  # + reserved
    return MonitorRequest(MonCmd.HCE_REGISTER_CALLBACK, payload=payload)

def build_app_load_section(section_id: int, load_addr: int, data: bytes, flags: int = 0, checksum: int = 0) -> MonitorRequest:
    payload = struct.pack('<IIIII', section_id, load_addr, len(data), flags, checksum)
    payload += data
    return MonitorRequest(MonCmd.HCE_APP_LOAD_SECTION, payload=payload)

def build_set_long(address: int, value: int, mask: int = 0xFFFFFFFF) -> MonitorRequest:
    payload = struct.pack('<III', address, value, mask)
    return MonitorRequest(MonCmd.HCE_SET_LONG, payload=payload)

def build_get_long_read(address: int) -> MonitorRequest:
    payload = struct.pack('<I', address) + b'\x00' * 12
    return MonitorRequest(MonCmd.HCE_GET_LONG_READ, payload=payload)

def build_get_long_write(address: int, value: int, mask: int = 0xFFFFFFFF) -> MonitorRequest:
    payload = struct.pack('<III', address, value, mask) + b'\x00' * 4
    return MonitorRequest(MonCmd.HCE_GET_LONG_WRITE, payload=payload)

def build_monitor_cmd(sub_cmd: int, args: List[int]) -> MonitorRequest:
    payload = struct.pack('<II', sub_cmd, len(args))
    for arg in args:
        payload += struct.pack('<I', arg)
    return MonitorRequest(MonCmd.HCE_MONITOR_CMD, payload=payload)

def build_set_param_array(array_id: int, elements: List[int], elem_size: int = 4, flags: int = 0) -> MonitorRequest:
    payload = struct.pack('<IIII', array_id, len(elements), elem_size, flags)
    if elem_size == 4:
        for e in elements:
            payload += struct.pack('<I', e)
    elif elem_size == 2:
        for e in elements:
            payload += struct.pack('<H', e)
    elif elem_size == 1:
        for e in elements:
            payload += struct.pack('<B', e)
    return MonitorRequest(MonCmd.HCE_SET_PARAM_ARRAY, payload=payload)

def build_get_param_array(array_id: int, offset: int, count: int) -> MonitorRequest:
    payload = struct.pack('<III', array_id, offset, count) + b'\x00' * 4
    return MonitorRequest(MonCmd.HCE_GET_PARAM_ARRAY, payload=payload)

def build_uart_config(port: int, baud: int = 115200, data_bits: int = 8, stop_bits: int = 1,
                      parity: int = 0, flow_control: int = 0, flags: int = 0) -> MonitorRequest:
    payload = struct.pack('<IIIIIII', port, baud, data_bits, stop_bits, parity, flow_control, flags)
    return MonitorRequest(MonCmd.HCE_UART_CONFIG, payload=payload)

def build_get_callback_addr(callback_id: int) -> MonitorRequest:
    payload = struct.pack('<I', callback_id) + b'\x00' * 12
    return MonitorRequest(MonCmd.HCE_GET_CALLBACK_ADDR, payload=payload)

# Specific response parsers
def parse_register_callback(resp: MonitorResponse) -> Dict[str, Any]:
    if len(resp.payload) < 16:
        return {}
    registered, failed, table_addr, _ = struct.unpack('<IIII', resp.payload[:16])
    return {'registered': registered, 'failed': failed, 'table_addr': table_addr}

def parse_set_long(resp: MonitorResponse) -> Dict[str, Any]:
    if len(resp.payload) < 12:
        return {}
    addr, prev, written, _ = struct.unpack('<IIII', resp.payload[:16])
    return {'address': addr, 'previous': prev, 'written': written}

def parse_get_long_read(resp: MonitorResponse) -> Dict[str, Any]:
    if len(resp.payload) < 8:
        return {}
    addr, value, _, _ = struct.unpack('<IIII', resp.payload[:16])
    return {'address': addr, 'value': value}

def parse_get_param_array(resp: MonitorResponse) -> Dict[str, Any]:
    if len(resp.payload) < 20:
        return {}
    array_id, offset, count, elem_size, _ = struct.unpack('<IIIII', resp.payload[:20])
    data = resp.payload[20:]
    elements = []
    if elem_size == 4:
        for i in range(0, len(data), 4):
            if i + 4 <= len(data):
                elements.append(struct.unpack('<I', data[i:i+4])[0])
    elif elem_size == 2:
        for i in range(0, len(data), 2):
            if i + 2 <= len(data):
                elements.append(struct.unpack('<H', data[i:i+2])[0])
    elif elem_size == 1:
        elements = list(data)
    return {'array_id': array_id, 'offset': offset, 'count': count, 'elem_size': elem_size, 'elements': elements}

def parse_uart_config(resp: MonitorResponse) -> Dict[str, Any]:
    if len(resp.payload) < 16:
        return {}
    port, actual_baud, actual_cfg, _ = struct.unpack('<IIII', resp.payload[:16])
    return {'port': port, 'actual_baud': actual_baud, 'actual_config': actual_cfg}

def parse_get_callback_addr(resp: MonitorResponse) -> Dict[str, Any]:
    if len(resp.payload) < 12:
        return {}
    cb_id, handler_addr, flags, _ = struct.unpack('<IIII', resp.payload[:16])
    return {'callback_id': cb_id, 'handler_addr': handler_addr, 'flags': flags}

# ============================================================================
# Transport Abstraction
# ============================================================================

class Transport(ABC):
    """Abstract transport layer"""

    @abstractmethod
    def open(self) -> bool:
        pass

    @abstractmethod
    def close(self) -> None:
        pass

    @abstractmethod
    def send(self, data: bytes) -> bool:
        pass

    @abstractmethod
    def recv(self, timeout: float = 5.0) -> Optional[bytes]:
        pass

    @abstractmethod
    def is_open(self) -> bool:
        pass

# ============================================================================
# USB PTP Transport (using libusb1 / pyusb)
# ============================================================================

class UsbPtpTransport(Transport):
    """
    USB PTP Transport with Nikon Vendor Extension (0x0A)
    Requires: pip install pyusb libusb1
    """

    VID = 0x04B0
    PID_PTP = 0x0227
    VENDOR_EXT_ID = 0x0A

    # Endpoint addresses (standard PTP)
    EP_BULK_OUT = 0x02   # Host -> Device
    EP_BULK_IN  = 0x81   # Device -> Host
    EP_INT_IN   = 0x83   # Events

    def __init__(self, vid: int = VID, pid: int = PID_PTP):
        self.vid = vid
        self.pid = pid
        self.dev = None
        self.handle = None
        self.interface = 0
        self.sequence = 0
        self._event_thread = None
        self._event_callback: Optional[Callable[[bytes], None]] = None
        self._stop_events = threading.Event()

    def open(self) -> bool:
        try:
            import usb.core
            import usb.util
        except ImportError:
            log.error("pyusb not installed: pip install pyusb")
            return False

        self.dev = usb.core.find(idVendor=self.vid, idProduct=self.pid)
        if self.dev is None:
            log.error(f"Device not found: {self.vid:04X}:{self.pid:04X}")
            return False

        try:
            # Detach kernel driver if attached
            if self.dev.is_kernel_driver_active(self.interface):
                self.dev.detach_kernel_driver(self.interface)
            self.dev.set_configuration()
            usb.util.claim_interface(self.dev, self.interface)
            self.handle = self.dev
            log.info(f"USB PTP device opened: {self.vid:04X}:{self.pid:04X}")
            return True
        except Exception as e:
            log.error(f"Failed to open USB device: {e}")
            return False

    def close(self) -> None:
        self.stop_event_listener()
        if self.handle:
            try:
                import usb.util
                usb.util.release_interface(self.handle, self.interface)
            except Exception:
                pass
        self.handle = None
        self.dev = None

    def is_open(self) -> bool:
        return self.handle is not None

    def _next_sequence(self) -> int:
        self.sequence = (self.sequence + 1) & 0xFFFFFFFF
        return self.sequence

    def _build_ptp_command(self, opcode: int, params: List[int] = None, data: bytes = b'') -> bytes:
        """Build PTP Command container (type=0x0001)"""
        params = params or [0, 0, 0, 0, 0]
        while len(params) < 5:
            params.append(0)
        params = params[:5]

        # PTP header: length(4) type(2) code(2) trans_id(4) params[5](20)
        header = struct.pack('<IHHIIIIII',
            12 + 20 + len(data),  # length (will fix)
            PtpContainerType.COMMAND,
            opcode,
            self._next_sequence(),
            *params
        )
        # Fix length
        length = 12 + 20 + len(data)
        header = struct.pack('<I', length) + header[4:]
        return header + data

    def _build_ptp_vendor_command(self, vendor_opcode: int, monitor_req: MonitorRequest) -> bytes:
        """Build PTP Vendor Extension command with monitor request as data"""
        # Nikon vendor extension uses standard PTP container with vendor opcode
        # Data phase contains monitor protocol request
        return self._build_ptp_command(vendor_opcode, data=monitor_req.pack())

    def _parse_ptp_response(self, data: bytes) -> Tuple[int, int, bytes]:
        """Parse PTP Response container (type=0x0003)"""
        if len(data) < 12:
            raise ValueError("PTP response too short")
        length, ctype, code, trans_id, resp_code = struct.unpack('<IHHIH', data[:14])
        if ctype != PtpContainerType.RESPONSE:
            raise ValueError(f"Expected response container, got type 0x{ctype:04X}")
        payload = data[14:]
        return resp_code, trans_id, payload

    def send(self, data: bytes) -> bool:
        if not self.handle:
            return False
        try:
            self.handle.write(self.EP_BULK_OUT, data, timeout=5000)
            return True
        except Exception as e:
            log.error(f"USB send failed: {e}")
            return False

    def recv(self, timeout: float = 5.0) -> Optional[bytes]:
        if not self.handle:
            return None
        try:
            data = self.handle.read(self.EP_BULK_IN, 4096, timeout=int(timeout * 1000))
            return bytes(data)
        except Exception as e:
            log.debug(f"USB recv timeout/error: {e}")
            return None

    def send_monitor_request(self, req: MonitorRequest, vendor_opcode: int = PtpVendorOp.GET_VENDOR_CODES) -> Optional[MonitorResponse]:
        """Send monitor request via PTP vendor extension and parse response"""
        cmd_data = self._build_ptp_vendor_command(vendor_opcode, req)
        if not self.send(cmd_data):
            return None

        # Read response
        resp_data = self.recv()
        if not resp_data:
            return None

        resp_code, trans_id, payload = self._parse_ptp_response(resp_data)
        if resp_code != PtpResponseCode.OK:
            log.warning(f"PTP response error: 0x{resp_code:04X}")
            return MonitorResponse(MonStatus.ERR_HARDWARE | resp_code, req.cmd_id, req.sequence)

        # Parse monitor response from payload
        return MonitorResponse.unpack(payload)

    def start_event_listener(self, callback: Callable[[bytes], None]) -> None:
        """Start interrupt endpoint listener for PTP events"""
        if self._event_thread and self._event_thread.is_alive():
            return
        self._event_callback = callback
        self._stop_events.clear()
        self._event_thread = threading.Thread(target=self._event_loop, daemon=True)
        self._event_thread.start()

    def stop_event_listener(self) -> None:
        self._stop_events.set()
        if self._event_thread:
            self._event_thread.join(timeout=2.0)
        self._event_thread = None

    def _event_loop(self) -> None:
        while not self._stop_events.is_set():
            try:
                data = self.handle.read(self.EP_INT_IN, 512, timeout=1000)
                if data and self._event_callback:
                    self._event_callback(bytes(data))
            except Exception:
                pass  # Timeout or error, continue

# ============================================================================
# UART Transport (Zburn / Debug)
# ============================================================================

class UartTransport(Transport):
    """
    UART Transport for Zburn protocol or debug monitor
    Requires: pip install pyserial
    """

    def __init__(self, port: str, baudrate: int = 115200, timeout: float = 1.0):
        self.port = port
        self.baudrate = baudrate
        self.timeout = timeout
        self.ser = None
        self._rx_buffer = bytearray()
        self._lock = threading.Lock()

    def open(self) -> bool:
        try:
            import serial
        except ImportError:
            log.error("pyserial not installed: pip install pyserial")
            return False

        try:
            self.ser = serial.Serial(
                port=self.port,
                baudrate=self.baudrate,
                bytesize=serial.EIGHTBITS,
                parity=serial.PARITY_NONE,
                stopbits=serial.STOPBITS_ONE,
                timeout=self.timeout,
                xonxoff=False,
                rtscts=False,
                dsrdtr=False
            )
            log.info(f"UART opened: {self.port} @ {self.baudrate}")
            return True
        except Exception as e:
            log.error(f"Failed to open UART: {e}")
            return False

    def close(self) -> None:
        if self.ser:
            self.ser.close()
            self.ser = None

    def is_open(self) -> bool:
        return self.ser is not None and self.ser.is_open

    def send(self, data: bytes) -> bool:
        if not self.ser:
            return False
        try:
            with self._lock:
                self.ser.write(data)
                self.ser.flush()
            return True
        except Exception as e:
            log.error(f"UART send failed: {e}")
            return False

    def recv(self, timeout: float = 5.0) -> Optional[bytes]:
        if not self.ser:
            return None
        try:
            # Read with timeout
            old_timeout = self.ser.timeout
            self.ser.timeout = timeout
            data = self.ser.read(4096)
            self.ser.timeout = old_timeout
            return data if data else None
        except Exception as e:
            log.debug(f"UART recv error: {e}")
            return None

    def send_zburn_frame(self, cmd: int, payload: bytes = b'') -> bool:
        """Send Zburn protocol frame (hypothesized format)"""
        # Frame: sync(2) version(1) cmd(1) length(2) crc16(2) payload
        sync = b'\xAA\x55'
        version = 0x01
        length = len(payload)
        frame = sync + bytes([version, cmd]) + struct.pack('<H', length)
        # CRC16 of header + payload
        crc_data = frame + payload
        crc = self._crc16(crc_data)
        frame += struct.pack('<H', crc) + payload
        return self.send(frame)

    def recv_zburn_frame(self, timeout: float = 5.0) -> Optional[Tuple[int, bytes]]:
        """Receive and parse Zburn frame"""
        # Simple implementation - read until sync found
        start_time = time.time()
        while time.time() - start_time < timeout:
            byte = self.ser.read(1)
            if not byte:
                continue
            if byte == b'\xAA':
                next_byte = self.ser.read(1)
                if next_byte == b'\x55':
                    # Got sync, read header
                    header = self.ser.read(5)  # version + cmd + length(2) + crc16(2)
                    if len(header) < 5:
                        continue
                    version, cmd, length, crc = struct.unpack('<BBHH', header)
                    payload = self.ser.read(length)
                    if len(payload) != length:
                        continue
                    # Verify CRC
                    calc_crc = self._crc16(b'\xAA\x55' + header + payload)
                    if calc_crc == crc:
                        return cmd, payload
        return None

    @staticmethod
    def _crc16(data: bytes) -> int:
        crc = 0xFFFF
        for b in data:
            crc ^= b
            for _ in range(8):
                if crc & 1:
                    crc = (crc >> 1) ^ 0xA001
                else:
                    crc >>= 1
        return crc & 0xFFFF

    def send_monitor_request(self, req: MonitorRequest) -> Optional[MonitorResponse]:
        """Send monitor request via raw UART (no Zburn framing)"""
        if not self.send(req.pack()):
            return None
        resp_data = self.recv()
        if not resp_data:
            return None
        return MonitorResponse.unpack(resp_data)

# ============================================================================
# Monitor Client (High-Level API)
# ============================================================================

class MonitorClient:
    """
    High-level monitor protocol client
    Supports both USB PTP and UART transports
    """

    def __init__(self, transport: Transport):
        self.transport = transport
        self.sequence = 0
        self._callbacks: Dict[int, Callable] = {}

    def open(self) -> bool:
        return self.transport.open()

    def close(self) -> None:
        self.transport.close()

    def _next_seq(self) -> int:
        self.sequence = (self.sequence + 1) & 0xFFFFFFFF
        return self.sequence

    def _send_recv(self, req: MonitorRequest) -> Optional[MonitorResponse]:
        req.sequence = self._next_seq()
        if hasattr(self.transport, 'send_monitor_request'):
            return self.transport.send_monitor_request(req)
        else:
            # Generic transport
            if not self.transport.send(req.pack()):
                return None
            resp_data = self.transport.recv()
            if not resp_data:
                return None
            return MonitorResponse.unpack(resp_data)

    # --- HCE Callback Commands ---

    def register_callbacks(self, callbacks: List[Tuple[int, int, int]]) -> Optional[Dict]:
        """Register HCE callback table"""
        req = build_register_callback(callbacks)
        resp = self._send_recv(req)
        if resp and not resp.is_error:
            return parse_register_callback(resp)
        return None

    def load_section(self, section_id: int, load_addr: int, data: bytes, flags: int = 0) -> Optional[Dict]:
        req = build_app_load_section(section_id, load_addr, data, flags)
        resp = self._send_recv(req)
        if resp and not resp.is_error:
            return {'status': 'ok'}
        return None

    def unload_section(self, section_id: int) -> Optional[Dict]:
        # Similar to load but with unload command
        req = MonitorRequest(MonCmd.HCE_APP_UNLOAD_SECTION, payload=struct.pack('<I', section_id))
        resp = self._send_recv(req)
        if resp and not resp.is_error:
            return {'status': 'ok'}
        return None

    def set_long(self, address: int, value: int, mask: int = 0xFFFFFFFF) -> Optional[Dict]:
        req = build_set_long(address, value, mask)
        resp = self._send_recv(req)
        if resp and not resp.is_error:
            return parse_set_long(resp)
        return None

    def get_long_read(self, address: int) -> Optional[int]:
        req = build_get_long_read(address)
        resp = self._send_recv(req)
        if resp and not resp.is_error:
            parsed = parse_get_long_read(resp)
            return parsed.get('value')
        return None

    def get_long_write(self, address: int, value: int, mask: int = 0xFFFFFFFF) -> Optional[Dict]:
        req = build_get_long_write(address, value, mask)
        resp = self._send_recv(req)
        if resp and not resp.is_error:
            return parse_set_long(resp)  # Same format
        return None

    def monitor_cmd(self, sub_cmd: int, args: List[int]) -> Optional[Dict]:
        req = build_monitor_cmd(sub_cmd, args)
        resp = self._send_recv(req)
        if resp and not resp.is_error:
            # Parse variable response
            if len(resp.payload) >= 12:
                sub, count = struct.unpack('<II', resp.payload[:8])
                results = []
                for i in range(count):
                    off = 8 + i * 4
                    if off + 4 <= len(resp.payload):
                        results.append(struct.unpack('<I', resp.payload[off:off+4])[0])
                return {'sub_cmd': sub, 'results': results}
        return None

    def set_param_array(self, array_id: int, elements: List[int], elem_size: int = 4) -> Optional[Dict]:
        req = build_set_param_array(array_id, elements, elem_size)
        resp = self._send_recv(req)
        if resp and not resp.is_error:
            return {'written': len(elements)}
        return None

    def get_param_array(self, array_id: int, offset: int, count: int) -> Optional[List[int]]:
        req = build_get_param_array(array_id, offset, count)
        resp = self._send_recv(req)
        if resp and not resp.is_error:
            parsed = parse_get_param_array(resp)
            return parsed.get('elements', [])
        return None

    def uart_config(self, port: int, baud: int = 115200, **kwargs) -> Optional[Dict]:
        req = build_uart_config(port, baud, **kwargs)
        resp = self._send_recv(req)
        if resp and not resp.is_error:
            return parse_uart_config(resp)
        return None

    def get_callback_address(self, callback_id: int) -> Optional[int]:
        req = build_get_callback_addr(callback_id)
        resp = self._send_recv(req)
        if resp and not resp.is_error:
            parsed = parse_get_callback_addr(resp)
            return parsed.get('handler_addr')
        return None

    # --- I43 Monitor Commands (via descriptor tables) ---

    def i43_monitor_cmd(self, cmd_id: int, arg: int = 0) -> Optional[Dict]:
        """Send command to I43_MonitorCmd via descriptor table format"""
        # Format B (0xC00C56F0): flags=1,1, reserved=0, cmd_id
        payload = struct.pack('<IIII', 1, 1, 0, cmd_id)
        req = MonitorRequest(cmd_id, payload=payload)
        resp = self._send_recv(req)
        if resp and not resp.is_error:
            return {'cmd_id': cmd_id, 'payload': resp.payload}
        return None

    # --- PTP Vendor Extension Pass-Through ---

    def ptp_vendor_command(self, opcode: int, params: List[int] = None, data: bytes = b'') -> Optional[Tuple[int, bytes]]:
        """Send raw PTP vendor command (bypass monitor protocol)"""
        if isinstance(self.transport, UsbPtpTransport):
            cmd_data = self.transport._build_ptp_command(opcode, params, data)
            if not self.transport.send(cmd_data):
                return None
            resp_data = self.transport.recv()
            if not resp_data:
                return None
            resp_code, trans_id, payload = self.transport._parse_ptp_response(resp_data)
            return resp_code, payload
        return None

    def ptp_get_vendor_codes(self) -> Optional[List[int]]:
        """PTP_OC_NIKON_GET_VENDOR_CODES (0x9439) - SAFE, enumerates all vendor ops"""
        result = self.ptp_vendor_command(PtpVendorOp.GET_VENDOR_CODES)
        if result:
            resp_code, payload = result
            if resp_code == PtpResponseCode.OK:
                # Parse vendor codes from payload
                codes = []
                for i in range(0, len(payload), 2):
                    if i + 2 <= len(payload):
                        codes.append(struct.unpack('<H', payload[i:i+2])[0])
                return codes
        return None

    def ptp_device_ready(self) -> bool:
        """PTP_OC_NIKON_DEVICE_READY (0x90C8) - SAFE query"""
        result = self.ptp_vendor_command(PtpVendorOp.DEVICE_READY)
        return result and result[0] == PtpResponseCode.OK


# ============================================================================
# Convenience Functions
# ============================================================================

def create_usb_client(vid: int = 0x04B0, pid: int = 0x0227) -> Optional[MonitorClient]:
    """Create MonitorClient with USB PTP transport"""
    transport = UsbPtpTransport(vid, pid)
    client = MonitorClient(transport)
    if client.open():
        return client
    return None

def create_uart_client(port: str, baudrate: int = 115200) -> Optional[MonitorClient]:
    """Create MonitorClient with UART transport"""
    transport = UartTransport(port, baudrate)
    client = MonitorClient(transport)
    if client.open():
        return client
    return None


# ============================================================================
# Example Usage / Demo
# ============================================================================

def demo_usb():
    """Demo: Connect via USB PTP and query vendor codes"""
    print("=== USB PTP Demo ===")
    client = create_usb_client()
    if not client:
        print("Failed to connect via USB")
        return

    try:
        # Safe query: GetVendorCodes (0x9439)
        print("Querying Nikon vendor codes via PTP 0x9439...")
        codes = client.ptp_get_vendor_codes()
        if codes:
            print(f"  Found {len(codes)} vendor opcodes:")
            for c in codes[:20]:
                print(f"    0x{c:04X}")
            if len(codes) > 20:
                print(f"    ... and {len(codes) - 20} more")
        else:
            print("  No vendor codes returned")

        # Safe query: DeviceReady (0x90C8)
        print("Querying DeviceReady via PTP 0x90C8...")
        ready = client.ptp_device_ready()
        print(f"  DeviceReady: {ready}")

        # Attempt monitor protocol via vendor extension (may not work on retail)
        print("Attempting monitor protocol via vendor extension...")
        val = client.get_long_read(0xC00C5628)  # Read descriptor table address
        if val is not None:
            print(f"  Read 0xC00C5628 = 0x{val:08X}")
        else:
            print("  Monitor protocol not accessible via PTP vendor extension")

    finally:
        client.close()

def demo_uart(port: str = '/dev/ttyUSB0'):
    """Demo: Connect via UART"""
    print(f"=== UART Demo ({port}) ===")
    client = create_uart_client(port)
    if not client:
        print("Failed to connect via UART")
        return

    try:
        # Try raw monitor command
        print("Attempting monitor command via UART...")
        val = client.get_long_read(0xC00C5628)
        if val is not None:
            print(f"  Read 0xC00C5628 = 0x{val:08X}")
        else:
            print("  No response")

    finally:
        client.close()


if __name__ == '__main__':
    import argparse

    parser = argparse.ArgumentParser(description='Nikon P330 Monitor Client')
    parser.add_argument('--usb', action='store_true', help='Use USB PTP transport')
    parser.add_argument('--uart', type=str, help='UART port (e.g., /dev/ttyUSB0)')
    parser.add_argument('--baud', type=int, default=115200, help='UART baud rate')
    args = parser.parse_args()

    if args.usb:
        demo_usb()
    elif args.uart:
        demo_uart(args.uart)
    else:
        parser.print_help()
        print("\nExample:")
        print("  python3 monitor_client.py --usb")
        print("  python3 monitor_client.py --uart /dev/ttyUSB0 --baud 115200")