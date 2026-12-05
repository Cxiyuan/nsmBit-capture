"""Minimal, independent pcapng reader used by the end-to-end tests.

The probe has its own writer; this module deliberately does not import or
reuse any probe code. It only understands the three block types the stage-0
writer is required to emit (SHB, IDB, EPB) and rejects malformed files loudly.
"""

import struct

SHB = 0x0A0D0D0A
IDB = 1
EPB = 6

BYTE_ORDER_MAGIC = 0x1A2B3C4D
LINKTYPE_ETHERNET = 1


class PcapNgError(Exception):
    """Raised when the file is not a structurally valid pcapng file."""


def read_blocks(path):
    with open(path, "rb") as handle:
        data = handle.read()
    return parse_blocks(data)


def parse_blocks(data):
    blocks = []
    offset = 0
    while offset < len(data):
        if len(data) - offset < 12:
            raise PcapNgError(
                "truncated pcapng block header at offset {}".format(offset)
            )
        block_type, total_length = struct.unpack_from("<II", data, offset)
        if total_length < 12:
            raise PcapNgError(
                "pcapng block at offset {} has invalid length {}".format(
                    offset, total_length
                )
            )
        if total_length % 4 != 0:
            raise PcapNgError(
                "pcapng block at offset {} length {} is not a multiple of four".format(
                    offset, total_length
                )
            )
        if offset + total_length > len(data):
            raise PcapNgError(
                "pcapng block at offset {} overruns the file".format(offset)
            )
        trailing_length = struct.unpack_from(
            "<I", data, offset + total_length - 4
        )[0]
        if trailing_length != total_length:
            raise PcapNgError(
                "pcapng block at offset {} trailer {} does not match length {}".format(
                    offset, trailing_length, total_length
                )
            )
        blocks.append(
            (block_type, data[offset + 8 : offset + total_length - 4])
        )
        offset += total_length
    return blocks


def parse_blocks_prefix(data):
    """Parse blocks but tolerate one truncated block at the very end.

    A product write failure (for example ENOSPC while an Enhanced Packet Block
    is being written) can leave the last block incomplete. The complete blocks
    before it are still the captured data; this reader returns them plus a
    ``truncated`` flag instead of rejecting the whole file. Corruption inside a
    complete block is still an error.
    """
    blocks = []
    offset = 0
    truncated = False
    while offset < len(data):
        if len(data) - offset < 12:
            truncated = True
            break
        block_type, total_length = struct.unpack_from("<II", data, offset)
        if total_length < 12:
            raise PcapNgError(
                "pcapng block at offset {} has invalid length {}".format(
                    offset, total_length
                )
            )
        if total_length % 4 != 0:
            raise PcapNgError(
                "pcapng block at offset {} length {} is not a multiple of four".format(
                    offset, total_length
                )
            )
        if offset + total_length > len(data):
            truncated = True
            break
        trailing_length = struct.unpack_from(
            "<I", data, offset + total_length - 4
        )[0]
        if trailing_length != total_length:
            raise PcapNgError(
                "pcapng block at offset {} trailer {} does not match length {}".format(
                    offset, trailing_length, total_length
                )
            )
        blocks.append(
            (block_type, data[offset + 8 : offset + total_length - 4])
        )
        offset += total_length
    return blocks, truncated


def parse_idb_options(body, offset):
    """Parse the pcapng option list that follows the fixed IDB fields.

    Code 0 (opt_endofopt) terminates the list. Every option value is padded to
    a 4-byte boundary, so a malformed length would make the offsets drift; the
    caller rejects such a block instead of guessing.
    """
    options = {}
    while offset + 4 <= len(body):
        code, length = struct.unpack_from("<HH", body, offset)
        offset += 4
        if code == 0:
            break
        if offset + length > len(body):
            raise PcapNgError("interface description option overruns the block")
        options[code] = body[offset : offset + length]
        offset += (length + 3) & ~3
    return options


def info_from_blocks(blocks):
    result = {"has_shb": False, "interfaces": [], "packets": []}

    for index, (block_type, body) in enumerate(blocks):
        if block_type == SHB:
            if len(body) < 4:
                raise PcapNgError("section header block is truncated")
            magic = struct.unpack_from("<I", body, 0)[0]
            if magic != BYTE_ORDER_MAGIC:
                raise PcapNgError(
                    "section header block has byte-order magic 0x{:08x}".format(magic)
                )
            result["has_shb"] = True
        elif block_type == IDB:
            if len(body) < 8:
                raise PcapNgError("interface description block is truncated")
            link_type, _reserved, snaplen = struct.unpack_from("<HHI", body, 0)
            options = parse_idb_options(body, 8)
            tsresol = None
            if 9 in options and options[9]:
                raw = options[9][0]
                if raw & 0x80:
                    tsresol = ("negative-power-of-two", raw & 0x7F)
                else:
                    tsresol = ("power-of-ten", raw)
            result["interfaces"].append(
                {
                    "link_type": link_type,
                    "snaplen": snaplen,
                    "if_name": options.get(2, b"").decode("utf-8", "replace"),
                    "if_tsresol": tsresol,
                }
            )
        elif block_type == EPB:
            if len(body) < 20:
                raise PcapNgError("enhanced packet block is truncated")
            interface_id, ts_high, ts_low, captured, original = struct.unpack_from(
                "<IIIII", body, 0
            )
            if len(body) < 20 + captured:
                raise PcapNgError(
                    "enhanced packet block at index {} carries {} bytes but only {} are present".format(
                        index, captured, max(0, len(body) - 20)
                    )
                )
            result["packets"].append(
                {
                    "interface_id": interface_id,
                    "timestamp_us": (ts_high << 32) | ts_low,
                    "captured_len": captured,
                    "original_len": original,
                    "data": body[20 : 20 + captured],
                }
            )

    if not result["has_shb"]:
        raise PcapNgError("file has no section header block")
    if not result["interfaces"]:
        raise PcapNgError("file has no interface description block")
    return result


def parse_pcapng(path):
    """Strictly parse a finished pcapng; any truncated block is an error."""
    return info_from_blocks(read_blocks(path))


def parse_pcapng_prefix(path):
    """Parse complete blocks and report a tolerated trailing truncation.

    Returns ``(info, truncated)``. The failed-write test uses this to prove the
    packets that the product counted in stats/meta are present on disk even
    when the very last block was cut off by ENOSPC.
    """
    with open(path, "rb") as handle:
        data = handle.read()
    blocks, truncated = parse_blocks_prefix(data)
    return info_from_blocks(blocks), truncated
