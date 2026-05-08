# CANopen High Level Analyzer for Saleae Logic 2
#
# Consumes the output of the built-in CAN analyzer and decodes CANopen
# (CiA 301) packets:  NMT, SYNC, EMCY, TIME, TPDO/RPDO 1-4, SDO, Heartbeat,
# and LSS.  Each CAN message is emitted as a single AnalyzerFrame whose label
# describes the CANopen service and decoded payload.
#
# Drop this folder into Logic 2 via "Extensions -> Load Existing Extension"
# and add it as a High Level Analyzer on top of an existing CAN analyzer.

from saleae.analyzers import (
    HighLevelAnalyzer,
    AnalyzerFrame,
    ChoicesSetting,
)


# ---------------------------------------------------------------------------
# CANopen constants (CiA 301)
# ---------------------------------------------------------------------------

NMT_COMMANDS = {
    0x01: "Start",
    0x02: "Stop",
    0x80: "Pre-operational",
    0x81: "Reset Node",
    0x82: "Reset Communication",
}

NMT_STATES = {
    0x00: "Boot-up",
    0x04: "Stopped",
    0x05: "Operational",
    0x7F: "Pre-operational",
}

# High byte of an emergency code = error class (CiA 301).
EMCY_CLASSES = {
    0x00: "No error",
    0x10: "Generic error",
    0x20: "Current",
    0x30: "Voltage",
    0x40: "Temperature",
    0x50: "Hardware",
    0x60: "Software",
    0x61: "Internal software",
    0x62: "User software",
    0x63: "Data set",
    0x70: "Additional modules",
    0x80: "Monitoring",
    0x81: "Communication",
    0x82: "Protocol",
    0x90: "External error",
    0xF0: "Additional functions",
    0xFF: "Device specific",
}

# Specific emergency codes worth labelling.
EMCY_CODES = {
    0x0000: "No error",
    0x1000: "Generic error",
    0x8110: "CAN overrun",
    0x8120: "CAN error passive",
    0x8130: "Heartbeat error",
    0x8140: "Recovered from bus off",
    0x8150: "CAN-ID collision",
    0x8210: "PDO not processed (length error)",
    0x8220: "PDO length exceeded",
    0x8230: "DAM MPDO not processed",
    0x8240: "Sync data length error",
    0x8250: "RPDO timeout",
}

# CiA 301 SDO abort codes.
SDO_ABORT_CODES = {
    0x05030000: "Toggle bit not alternated",
    0x05040000: "SDO timeout",
    0x05040001: "Invalid command specifier",
    0x05040002: "Invalid block size",
    0x05040003: "Invalid sequence number",
    0x05040004: "CRC error",
    0x05040005: "Out of memory",
    0x06010000: "Unsupported access",
    0x06010001: "Read on write-only",
    0x06010002: "Write on read-only",
    0x06020000: "Object does not exist",
    0x06040041: "Object cannot be PDO mapped",
    0x06040042: "PDO length exceeded",
    0x06040043: "General parameter incompatibility",
    0x06040047: "General internal incompatibility",
    0x06060000: "Hardware error",
    0x06070010: "Data type / length mismatch",
    0x06070012: "Data type / length too high",
    0x06070013: "Data type / length too low",
    0x06090011: "Sub-index does not exist",
    0x06090030: "Value range exceeded",
    0x06090031: "Value too high",
    0x06090032: "Value too low",
    0x06090036: "Max < min",
    0x060A0023: "Resource not available",
    0x08000000: "General error",
    0x08000020: "Cannot transfer",
    0x08000021: "Cannot transfer (local control)",
    0x08000022: "Cannot transfer (state)",
    0x08000023: "OD generation failed",
    0x08000024: "No data available",
}


# ---------------------------------------------------------------------------
# COB-ID classification
# ---------------------------------------------------------------------------

def classify_cobid(cobid):
    """Return (service, node_id) for an 11-bit CANopen COB-ID."""
    if cobid == 0x000:
        return ("NMT", 0)
    if cobid == 0x080:
        return ("SYNC", 0)
    if cobid == 0x100:
        return ("TIME", 0)
    if cobid == 0x7E4:
        return ("LSS-Tx", 0)
    if cobid == 0x7E5:
        return ("LSS-Rx", 0)

    node = cobid & 0x7F
    base = cobid & 0x780  # function-code window

    if 0x081 <= cobid <= 0x0FF:
        return ("EMCY", node)
    if base == 0x180:
        return ("TPDO1", node)
    if base == 0x200:
        return ("RPDO1", node)
    if base == 0x280:
        return ("TPDO2", node)
    if base == 0x300:
        return ("RPDO2", node)
    if base == 0x380:
        return ("TPDO3", node)
    if base == 0x400:
        return ("RPDO3", node)
    if base == 0x480:
        return ("TPDO4", node)
    if base == 0x500:
        return ("RPDO4", node)
    if base == 0x580:
        return ("SDO-Tx", node)  # server -> client
    if base == 0x600:
        return ("SDO-Rx", node)  # client -> server
    if base == 0x700:
        return ("Heartbeat", node)
    return ("Unknown", node)


# ---------------------------------------------------------------------------
# Per-service decoders.
# ---------------------------------------------------------------------------

def _hex_bytes(data):
    return " ".join("{:02X}".format(b) for b in data)


def decode_nmt(data):
    if len(data) < 2:
        return ("NMT", "(short)")
    cmd = NMT_COMMANDS.get(data[0], "Cmd 0x{:02X}".format(data[0]))
    target = data[1]
    target_str = "all nodes" if target == 0 else "node {}".format(target)
    return ("NMT", "{} -> {}".format(cmd, target_str))


def decode_sync(data):
    if len(data) == 1:
        return ("SYNC", "counter {}".format(data[0]))
    return ("SYNC", "")


def decode_time(data):
    return ("TIME", _hex_bytes(data) if data else "")


def decode_emcy(data):
    if len(data) < 8:
        return ("EMCY", "(short) " + _hex_bytes(data))
    code = data[0] | (data[1] << 8)
    err_reg = data[2]
    name = EMCY_CODES.get(code)
    if name is None:
        name = EMCY_CLASSES.get(code >> 8, "Unknown")
    info = _hex_bytes(data[3:])
    return (
        "EMCY",
        "code 0x{:04X} ({}) reg 0x{:02X} info {}".format(code, name, err_reg, info),
    )


def decode_heartbeat(data):
    if len(data) < 1:
        return ("Heartbeat", "(empty)")
    state_byte = data[0] & 0x7F
    state = NMT_STATES.get(state_byte, "0x{:02X}".format(state_byte))
    if state_byte == 0x00:
        return ("Boot-up", state)
    return ("Heartbeat", state)


def _sdo_index(data):
    if len(data) < 4:
        return (0, 0)
    return (data[1] | (data[2] << 8), data[3])


def _sdo_value(cs, data):
    """Extract expedited value from initiate frames if e=1, s=1."""
    e = (cs >> 1) & 1
    s = cs & 1
    n = (cs >> 2) & 0x3
    if not (e and s) or len(data) < 8:
        return None
    size = 4 - n
    val = 0
    for i in range(size):
        val |= data[4 + i] << (8 * i)
    return (size, val)


def decode_sdo(data, is_response):
    """Decode an SDO frame.  is_response=True for 0x580 (server -> client).

    SCS table (server -> client):
        0 = upload-segment response
        1 = download-segment response
        2 = initiate-upload response (read response, expedited possible)
        3 = initiate-download response (write acknowledge)
        4 = abort

    CCS table (client -> server):
        0 = download-segment request
        1 = initiate-download request (write request, expedited possible)
        2 = initiate-upload request (read request)
        3 = upload-segment request
        4 = abort
    """
    if not data:
        return ("SDO", "(empty)")

    cs = data[0]
    code = (cs >> 5) & 0x07  # CCS or SCS depending on direction
    idx, sub = _sdo_index(data)
    od = "{:04X}:{:02X}".format(idx, sub)

    # Aborts share the same encoding in both directions.
    if code == 4:
        if len(data) >= 8:
            ac = (
                data[4]
                | (data[5] << 8)
                | (data[6] << 16)
                | (data[7] << 24)
            )
        else:
            ac = 0
        meaning = SDO_ABORT_CODES.get(ac, "Unknown")
        return ("SDO Abort", "{} code 0x{:08X} ({})".format(od, ac, meaning))

    if is_response:
        if code == 2:  # initiate-upload response = read response
            v = _sdo_value(cs, data)
            if v is not None:
                size, val = v
                return (
                    "SDO Read Resp",
                    "{} = 0x{:0{w}X} ({})".format(od, val, val, w=size * 2),
                )
            return ("SDO Read Resp", "{} (segmented/non-expedited)".format(od))
        if code == 3:  # initiate-download response = write ack
            return ("SDO Write Resp", "{} OK".format(od))
        if code == 0:  # upload-segment response
            return ("SDO Ul Seg Resp", od)
        if code == 1:  # download-segment response
            return ("SDO Dl Seg Resp", od)
        return ("SDO Resp", "scs={} {} {}".format(code, od, _hex_bytes(data)))

    # Client -> server (request).
    if code == 1:  # initiate-download = write request
        v = _sdo_value(cs, data)
        if v is not None:
            size, val = v
            return (
                "SDO Write Req",
                "{} = 0x{:0{w}X} ({})".format(od, val, val, w=size * 2),
            )
        return ("SDO Write Req", "{} (segmented/non-expedited)".format(od))
    if code == 2:  # initiate-upload = read request
        return ("SDO Read Req", od)
    if code == 0:  # download-segment request
        return ("SDO Dl Seg", od)
    if code == 3:  # upload-segment request
        return ("SDO Ul Seg Req", od)
    return ("SDO Req", "ccs={} {} {}".format(code, od, _hex_bytes(data)))


def decode_pdo(service, data):
    return (service, _hex_bytes(data) if data else "(empty)")


def decode_lss(service, data):
    return (service, _hex_bytes(data))


# ---------------------------------------------------------------------------
# Main HLA
# ---------------------------------------------------------------------------

class Hla(HighLevelAnalyzer):
    """Decodes CANopen messages on top of Saleae's CAN analyzer."""

    show_raw_bytes = ChoicesSetting(
        label="Append raw data bytes",
        choices=("No", "Yes"),
    )

    result_types = {
        "canopen": {
            "format": "{{data.summary}}",
        },
    }

    def __init__(self):
        self._reset()

    # ------------------------------------------------------------------
    # State machine helpers
    # ------------------------------------------------------------------
    def _reset(self):
        self._identifier = None
        self._extended = False
        self._dlc = None
        self._data = bytearray()
        self._start = None
        self._end = None
        self._is_remote = False

    def _append_byte(self, raw):
        # Saleae's CAN analyzer historically delivers data_field as either an
        # int or a bytes/bytearray of length 1.  Handle both.
        if isinstance(raw, (bytes, bytearray)):
            self._data.extend(raw)
        elif isinstance(raw, int):
            self._data.append(raw & 0xFF)
        else:
            try:
                self._data.append(int(raw) & 0xFF)
            except Exception:
                pass

    # ------------------------------------------------------------------
    # AnalyzerFrame entrypoint
    # ------------------------------------------------------------------
    def decode(self, frame: AnalyzerFrame):
        ftype = frame.type
        fdata = frame.data or {}

        if ftype == "identifier_field":
            self._reset()
            ident = fdata.get("identifier")
            if ident is None:
                ident = fdata.get("id")
            self._identifier = ident
            self._extended = bool(fdata.get("extended", False))
            self._is_remote = bool(fdata.get("remote", False))
            self._start = frame.start_time
            self._end = frame.end_time
            return None

        if self._identifier is None:
            return None

        self._end = frame.end_time

        if ftype == "control_field":
            self._dlc = fdata.get("num_data_bytes", fdata.get("dlc"))
            return None

        if ftype == "data_field":
            self._append_byte(fdata.get("data"))
            return None

        if ftype == "remote_frame":
            self._is_remote = True
            return None

        if ftype == "ack_field":
            return self._emit()
        if ftype == "crc_field":
            return None

        return None

    # ------------------------------------------------------------------
    # Final emit / decode
    # ------------------------------------------------------------------
    def _emit(self):
        if self._identifier is None or self._start is None:
            self._reset()
            return None

        cobid = self._identifier
        data = bytes(self._data)
        service, node = classify_cobid(cobid)

        if self._extended:
            label = "CAN ext"
            detail = "ID 0x{:08X}  {}".format(cobid, _hex_bytes(data))
        elif self._is_remote:
            label = service or "RTR"
            detail = "RTR (no data)"
        else:
            label, detail = self._decode_service(service, data)

        node_str = ""
        if node and service not in ("NMT", "SYNC", "TIME", "LSS-Tx", "LSS-Rx"):
            node_str = " node {}".format(node)

        summary = "{}{}".format(label, node_str)
        if detail:
            summary += "  " + detail

        if self.show_raw_bytes == "Yes" and not self._extended and not self._is_remote:
            raw = _hex_bytes(data)
            if raw and raw not in summary:
                summary += "  [{}]".format(raw)

        cobid_str = ("0x{:08X}".format(cobid) if self._extended
                     else "0x{:03X}".format(cobid))

        out = AnalyzerFrame(
            "canopen",
            self._start,
            self._end,
            {
                "summary": summary,
                "service": label,
                "node": str(node),
                "cobid": cobid_str,
                "data": _hex_bytes(data),
            },
        )

        self._reset()
        return out

    def _decode_service(self, service, data):
        if service == "NMT":
            return decode_nmt(data)
        if service == "SYNC":
            return decode_sync(data)
        if service == "TIME":
            return decode_time(data)
        if service == "EMCY":
            return decode_emcy(data)
        if service == "Heartbeat":
            return decode_heartbeat(data)
        if service in ("TPDO1", "TPDO2", "TPDO3", "TPDO4",
                       "RPDO1", "RPDO2", "RPDO3", "RPDO4"):
            return decode_pdo(service, data)
        if service == "SDO-Rx":
            return decode_sdo(data, is_response=False)
        if service == "SDO-Tx":
            return decode_sdo(data, is_response=True)
        if service in ("LSS-Tx", "LSS-Rx"):
            return decode_lss(service, data)
        return (service, _hex_bytes(data))
