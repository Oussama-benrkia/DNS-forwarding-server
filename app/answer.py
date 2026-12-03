"""DNS resource record parsing and serialization.

Handles the NAME, TYPE, CLASS, TTL, RDLENGTH and RDATA fields of a
resource record. Depends on :mod:`app.question` for name (de)coding and
on the Python standard library (``struct``, ``dataclasses``).
"""

import struct
from dataclasses import dataclass

from app.question import encode_name, parse_name


@dataclass
class Record:
    """A single DNS resource record.

    Attributes:
        name: Owner domain name as a dot-separated string.
        rtype: Resource record type (e.g. 1 for A).
        rclass: Resource record class (e.g. 1 for IN).
        ttl: Time-to-live in seconds.
        data: Raw RDATA bytes (length is ``len(data)``).
    """

    name: str
    rtype: int
    rclass: int
    ttl: int
    data: bytes


def parse_record(buf: bytes, offset: int) -> tuple[Record, int]:
    """Parse a resource record starting at ``offset``.

    Reads the (possibly compressed) owner name, then the fixed
    TYPE/CLASS/TTL/RDLENGTH fields and the RDATA slice.

    Args:
        buf: Raw packet bytes.
        offset: Byte position where the record begins.

    Returns:
        A tuple ``(record, end_offset)`` where ``end_offset`` is the
        position just past RDATA.

    Raises:
        ValueError: If the name is malformed, the 10-byte fixed section
            is truncated, or RDLENGTH runs past the end of the buffer.
    """

    # 1. Parse NAME
    name, offset = parse_name(buf, offset)

    # 2. Check fixed fields (10 bytes)
    if offset + 10 > len(buf):
        raise ValueError("packet too short")

    # 3. Parse TYPE, CLASS, TTL, RDLENGTH
    rtype, rclass, ttl, length = struct.unpack(
        "!HHIH",
        buf[offset:offset + 10]
    )

    offset += 10

    # 4. Check RDATA length
    if offset + length > len(buf):
        raise ValueError("packet too short")

    # 5. Extract RDATA
    data = buf[offset:offset + length]
    offset += length

    # 6. Build record
    record = Record(
        name=name,
        rtype=rtype,
        rclass=rclass,
        ttl=ttl,
        data=data
    )

    return record, offset


def build_record(record: Record) -> bytes:
    """Serialize a resource record to wire format.

    Encodes the name without compression, then packs TYPE, CLASS, TTL and
    RDLENGTH followed by the RDATA bytes.

    Args:
        record: Record to encode.

    Returns:
        The full wire-format resource record.
    """

    name = encode_name(record.name)

    fields = struct.pack(
        "!HHIH",
        record.rtype,
        record.rclass,
        record.ttl,
        len(record.data)
    )

    return name + fields + record.data
