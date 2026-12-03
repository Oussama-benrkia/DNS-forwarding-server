"""Resolve a question by forwarding it to an upstream DNS resolver.

Builds a query with a random 16-bit transaction ID, sends it over UDP,
and waits for a matching response. Depends on :mod:`app.header` for the
header and flags and :mod:`app.question` for question encoding, plus the
standard library (``secrets``).
"""

import secrets

from app.header import Flag, Header, build_header, parse_header
from app.question import build_question


def forward_query(sock, resolver, question, rd) -> bytes | None:
    """Send a query upstream and return the matching response packet.

    A fresh random transaction ID is generated with
    ``secrets.randbits(16)`` to make off-path spoofing harder. Replies
    are validated before acceptance: the sender address must equal
    ``resolver``, the response ID must equal the generated ``query_id``,
    and the QR flag must be 1 (i.e. the packet is a response, not a
    query). Non-matching packets (wrong sender, wrong ID, stray queries,
    or unparseable headers) are ignored and reading continues. A socket
    timeout makes the function return ``None``.

    Args:
        sock: UDP socket used to send the query and receive the reply.
        resolver: Upstream resolver address as ``(host, port)``.
        question: :class:`~app.question.Question` to forward.
        rd: Recursion-desired flag value (0 or 1) copied into the query.

    Returns:
        The raw response packet ``bytes`` from the resolver, or ``None``
        if the wait timed out or a socket error occurred.
    """

    query_id = secrets.randbits(16)

    flags = Flag(
        qr=0,
        opcode=0,
        aa=0,
        tc=0,
        rd=rd,
        ra=0,
        z=0,
        rcode=0,
    )

    header = build_header(
        Header(query_id, flags.to_int(), 1, 0, 0, 0)
    )

    question_bytes = build_question(question)

    try:
        sock.sendto(header + question_bytes, resolver)

        while True:
            buf, addr = sock.recvfrom(512)

            # Ignore unexpected sender
            if addr != resolver:
                continue

            try:
                response_header = parse_header(buf)
            except ValueError:
                continue
            response_flags = Flag.from_int(response_header.flags)

            # Ignore unexpected ID
            if response_header.id != query_id:
                continue

            # Ignore packets that are queries
            if response_flags.qr != 1:
                continue

            return buf

    except TimeoutError:
        print("Timeout waiting for response.")
        return None

    except OSError as e:
        print(f"Socket error: {e}")
        return None
