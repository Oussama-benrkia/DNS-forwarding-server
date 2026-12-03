"""DNS message header definitions and (de)serialization helpers.

This module models the fixed 12-byte DNS header and the packed 16-bit
flags field. It depends only on the Python standard library
(``struct``, ``dataclasses``, ``enum``).
"""

from __future__ import annotations

import struct
from dataclasses import dataclass
from enum import IntEnum


class Rcode(IntEnum):
    """DNS response codes stored in the low 4 bits of the flags field.

    Values follow RFC 1035 section 4.1.1.
    """

    NOERROR = 0
    FORMERR = 1
    SERVFAIL = 2
    NXDOMAIN = 3
    NOTIMP = 4
    REFUSED = 5


@dataclass
class Header:
    """The fixed 12-byte DNS message header.

    Attributes:
        id: Transaction identifier (16-bit).
        flags: Packed 16-bit flags field decoded by :class:`Flag`.
        qdcount: Number of question entries.
        ancount: Number of answer resource records.
        nscount: Number of authority resource records.
        arcount: Number of additional resource records.
    """

    id: int
    flags: int
    qdcount: int
    ancount: int
    nscount: int
    arcount: int


@dataclass
class Flag:
    """Decoded view of the 16-bit DNS flags field.

    Attributes:
        qr: Query/response flag, bit 15. 0 = query, 1 = response.
        opcode: Operation code, 4-bit field starting at bit 11.
        aa: Authoritative answer flag, bit 10.
        tc: Truncation flag, bit 9.
        rd: Recursion desired flag, bit 8.
        ra: Recursion available flag, bit 7.
        z: Reserved bits, 3-bit field starting at bit 4.
        rcode: Response code, 4-bit field starting at bit 0.
    """

    qr: int
    opcode: int
    aa: int
    tc: int
    rd: int
    ra: int
    z: int
    rcode: int

    @classmethod
    def from_int(cls, value: int) -> Flag:
        """Decode a packed 16-bit flags value into a :class:`Flag`.

        Args:
            value: Packed 16-bit flags integer as found in the header.

        Returns:
            A :class:`Flag` with each field masked to its bit range.
        """

        return cls(
            qr=(value >> 15) & 0x1,
            opcode=(value >> 11) & 0xF,
            aa=(value >> 10) & 0x1,
            tc=(value >> 9) & 0x1,
            rd=(value >> 8) & 0x1,
            ra=(value >> 7) & 0x1,
            z=(value >> 4) & 0x7,
            rcode=value & 0xF,
        )

    def to_int(self) -> int:
        """Pack this flag object into a 16-bit integer.

        Returns:
            The 16-bit flags value with each field shifted to its bit
            position.
        """

        return (
            (self.qr << 15)
            | (self.opcode << 11)
            | (self.aa << 10)
            | (self.tc << 9)
            | (self.rd << 8)
            | (self.ra << 7)
            | (self.z << 4)
            | self.rcode
        )


def build_header(header: Header) -> bytes:
    """Serialize a :class:`Header` to its 12-byte network representation.

    Args:
        header: Header instance to encode.

    Returns:
        A 12-byte big-endian ``bytes`` object (six unsigned 16-bit
        fields).
    """

    return struct.pack(
        "!HHHHHH",
        header.id,
        header.flags,
        header.qdcount,
        header.ancount,
        header.nscount,
        header.arcount,
    )


def parse_header(buf: bytes) -> Header:
    """Parse the 12-byte DNS header from the start of a packet.

    Args:
        buf: Raw packet bytes; only the first 12 bytes are read.

    Returns:
        A :class:`Header` decoded from the first 12 bytes.

    Raises:
        ValueError: If ``buf`` is shorter than 12 bytes.
    """

    if len(buf) < 12:
        raise ValueError("packet shorter than 12 bytes")
    return Header(*struct.unpack("!HHHHHH", buf[:12]))


def build_response_flags(request: Flag, rcode: int) -> Flag:
    """Build the flags for a response derived from a request's flags.

    Sets ``qr`` to 1 and copies ``opcode`` and ``rd`` from the request;
    clears ``aa``, ``tc``, ``ra`` and ``z``.

    Args:
        request: Flags decoded from the incoming query.
        rcode: Response code to place in the low 4 bits.

    Returns:
        A new :class:`Flag` suitable for a response message.
    """

    return Flag(
        qr=1,
        opcode=request.opcode,
        aa=0,
        tc=0,
        rd=request.rd,
        ra=0,
        z=0,
        rcode=rcode,
    )
