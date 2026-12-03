"""DNS question section encoding, decoding, and name handling.

Implements domain-name label encoding with the 63-byte per-label and
255-byte total limits, plus compression-pointer aware parsing. Depends
only on the Python standard library (``struct``, ``dataclasses``).
"""

import struct
from dataclasses import dataclass


@dataclass
class Question:
    """A single DNS question entry.

    Attributes:
        name: Domain name as a dot-separated string.
        qtype: Question type (e.g. 1 for A).
        qclass: Question class (e.g. 1 for IN).
    """

    name: str
    qtype: int
    qclass: int


def encode_name(domain: str) -> bytes:
    """Encode a domain name into DNS wire format.

    Splits the name on ``.``, encodes each label, and appends the
    terminating zero-length label. Does not emit compression pointers.

    Args:
        domain: Dot-separated domain name.

    Returns:
        Wire-format name ending with a ``0x00`` terminator.

    Raises:
        ValueError: If any label is empty or longer than 63 bytes, or if
            the encoded name exceeds 255 bytes.
    """

    labels = domain.split(".")
    data = b"".join(_encode_label(label) for label in labels)
    result = data + b"\x00"
    if len(result) > 255:
        raise ValueError("domain name too long")
    return result


def build_question(question: Question) -> bytes:
    """Serialize a question entry (name + QTYPE + QCLASS).

    Args:
        question: Question to encode.

    Returns:
        The encoded name followed by big-endian QTYPE and QCLASS.
    """

    type_class = struct.pack("!HH", question.qtype, question.qclass)
    return encode_name(question.name) + type_class

def build_multi_question(questions: list[Question]) -> bytes:
    """Serialize several question entries back to back.

    Args:
        questions: Questions to encode, in order.

    Returns:
        Concatenated wire-format question entries.
    """

    return b"".join(build_question(q) for q in questions)


def parse_name(buf: bytes, offset: int) -> tuple[str, int]:
    """Parse a possibly compressed domain name starting at ``offset``.

    Compression pointers (top two bits ``0xC0``) redirect parsing to an
    earlier position in the packet. ``segment_start`` tracks the start of
    the current segment and acts as a loop guard: a pointer must target a
    position before ``segment_start`` (and at or after byte 12), which
    prevents infinite pointer loops and forward references. ``end_offset``
    records the position just past the first pointer encountered so the
    caller resumes after the pointer, not after the pointed-to data; when
    no pointer is seen it falls back to the final offset.

    Args:
        buf: Raw packet containing the name.
        offset: Byte position where the name begins.

    Returns:
        A tuple ``(name, end_offset)`` where ``name`` is the dotted string
        and ``end_offset`` is the position after the name (or after the
        first compression pointer).

    Raises:
        ValueError: If the packet is truncated, a pointer is invalid (out
            of range or not backwards), a label exceeds 63 bytes, or the
            reconstructed name exceeds 255 bytes.
    """

    labels = []
    end_offset = None
    segment_start = offset
    name_length = 0

    while True:
        if offset >= len(buf):
            raise ValueError("packet too short")

        length = buf[offset]

        # Compression pointer
        if length & 0xC0 == 0xC0:
            if offset + 1 >= len(buf):
                raise ValueError("packet too short")

            target = ((length & 0x3F) << 8) | buf[offset + 1]

            if target < 12 or target >= segment_start:
                raise ValueError("invalid compression pointer")

            if end_offset is None:
                end_offset = offset + 2

            offset = target
            segment_start = target
            continue

        # Normal label
        offset += 1

        if length == 0:
            break

        if length > 63:
            raise ValueError("invalid label length")

        if offset + length > len(buf):
            raise ValueError("label exceeds packet")

        name_length += length + 1

        if name_length > 255:
            raise ValueError("DNS name too long")

        labels.append(buf[offset:offset + length].decode("ascii"))
        offset += length

    return ".".join(labels), end_offset if end_offset is not None else offset


def parse_question(buf: bytes, offset: int) -> tuple[Question, int]:
    """Parse a question entry starting at ``offset``.

    Args:
        buf: Raw packet bytes.
        offset: Byte position where the question begins.

    Returns:
        A tuple ``(question, end_offset)`` where ``end_offset`` is the
        position just past QCLASS.

    Raises:
        ValueError: If the name is malformed or the 4-byte QTYPE/QCLASS
            fields are truncated.
    """

    name, offset = parse_name(buf, offset)

    if offset + 4 > len(buf):
        raise ValueError("packet too short")

    qtype, qclass = struct.unpack("!HH", buf[offset:offset + 4])
    return Question(name, qtype, qclass), offset + 4


def _encode_label(label: str) -> bytes:
    """Encode a single label as a length byte followed by ASCII bytes.

    Args:
        label: One label of a domain name (contains no dots).

    Returns:
        ``bytes([length]) + label_bytes``.

    Raises:
        ValueError: If the encoded label is empty or longer than 63
            bytes.
        UnicodeEncodeError: If the label contains non-ASCII characters.
    """

    label_bytes = label.encode("ascii")
    length = len(label_bytes)
    if length < 1 or length > 63:
        raise ValueError("invalid label length")
    return bytes([length]) + label_bytes
