# CANopen Analyzer

A Saleae Logic 2 High Level Analyzer (HLA) that decodes CANopen (CiA 301)
traffic from a digital CAN-bus capture.

## What it shows

For every CAN message on the bus, this extension emits one decoded
"canopen" frame whose summary is one of:

| Service                | Example summary                                              |
|------------------------|--------------------------------------------------------------|
| NMT (`0x000`)          | `NMT  Start -> node 5`                                       |
| SYNC (`0x080`)         | `SYNC` (or `SYNC  counter 3` if a counter byte is present)   |
| TIME (`0x100`)         | `TIME  ...`                                                  |
| EMCY (`0x081`-`0x0FF`) | `EMCY node 12  code 0x8130 (Heartbeat error) reg 0x01 info 00 00 00 00 00` |
| TPDOn / RPDOn          | `TPDO1 node 3  01 02 03 04`                                  |
| SDO request            | `SDO Read Req node 7  6041:00`                               |
| SDO response           | `SDO Read Resp node 7  6041:00 = 0x0027 (39)`                |
| SDO write              | `SDO Write Req node 7  607A:00 = 0x000003E8 (1000)`          |
| SDO abort              | `SDO Abort node 7  6041:00 code 0x06020000 (Object does not exist)` |
| Heartbeat (`0x700+`)   | `Heartbeat node 12  Operational`                             |
| Boot-up                | `Boot-up node 12  Boot-up`                                   |
| LSS (`0x7E4`/`0x7E5`)  | `LSS-Rx  ...`                                                |

11-bit standard IDs that don't match a CANopen service show up as
`Unknown node N  <bytes>`.  29-bit extended IDs are surfaced as
`CAN ext  ID 0x........  <bytes>` so unusual traffic is still visible.

## How to use it

1. In Logic 2, open your `.sal` capture and add the built-in **CAN** analyzer
   on the digital channel carrying CAN_H/CAN_L (or your transceiver's RX
   line). Set the bit-rate, sample point, etc. so the CAN analyzer is
   itself decoding cleanly.
2. *Extensions* panel -> three-dot menu -> **Load Existing Extension** ->
   point at this folder's `extension.json`.
3. *Analyzers* panel -> **+** -> **CANopen Analyzer**.  Choose the CAN
   analyzer you added in step 1 as its input.
4. The data table now shows decoded CANopen messages; the analyzer bubbles
   on the waveform display the same summary.

### Settings

- **Append raw data bytes** (`No` / `Yes`):  When `Yes`, every decoded
  bubble also includes the raw 0-8 data bytes in brackets, useful when you
  want to sanity-check the decode against the underlying CAN payload.

## What it decodes

- **NMT master commands** - start/stop/pre-op/reset, including target node.
- **SYNC / TIME** - including the optional 1-byte SYNC counter from CiA 301
  v4.x.
- **Emergency (EMCY)** - error code (with name lookup for the well-known
  CiA 301 codes), error register, manufacturer-specific info bytes.
- **PDOs (TPDO/RPDO 1-4)** - tagged by direction, mapping number, and
  source node.  PDO contents are not parsed (mappings are device-specific);
  the raw bytes are shown so you can correlate against your EDS.
- **SDOs (expedited)** - read/write requests and responses with index,
  sub-index, and the value.  Segmented transfers are tagged but not
  reassembled; their command bytes are shown.
- **SDO abort** - decoded with the standard CiA 301 abort-code dictionary.
- **Heartbeat / Boot-up** - state name (`Operational`, `Pre-operational`,
  `Stopped`, `Boot-up`) and originating node.
- **LSS** - identified by COB-ID; payload printed as raw bytes.

## What it does *not* do (yet)

- Reassemble multi-frame (segmented or block) SDO transfers into a single
  decoded value.
- Parse PDO mapping objects (`0x1A00`/`0x1600` etc.) and apply the mapping
  to TPDO/RPDO payloads.
- Validate the LSS sub-protocol command specifiers.

These are good follow-ups if you want to extend it.

## File layout

- `HighLevelAnalyzer.py` - the HLA entry point and all decoders.
- `extension.json` - Logic 2 extension manifest.
- `README.md` - this file.

## CANopen reference

The decoder follows CiA 301 v4.2 for COB-ID assignment, SDO command
specifiers, and emergency / abort code semantics.
