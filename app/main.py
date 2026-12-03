"""Entry point for the DNS server.

Listens on UDP ``127.0.0.1:2053``, parses incoming queries, optionally
forwards them to an upstream resolver, and sends back responses. Depends
on the other :mod:`app` modules plus the standard library (``socket``,
``sys``, ``ipaddress``).
"""

import socket
import sys
from ipaddress import ip_address

from app.answer import Record, build_record, parse_record
from app.forwarder import forward_query
from app.header import Flag, Header, Rcode, build_header, build_response_flags, parse_header
from app.question import build_multi_question, parse_question



def main():
    """Run the DNS server receive loop.

    Binds a UDP socket on ``127.0.0.1:2053``, reads queries, builds
    answers either locally (a fixed ``8.8.8.8`` A record) or by forwarding
    to the upstream resolver, then sends the response. Malformed packets
    and per-request socket errors are logged and the loop continues; a
    fatal socket error breaks the loop.
    """

    resolver = check_option(sys.argv[1:])

    udp_socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp_socket.bind(("127.0.0.1", 2053))

    if resolver is not None:
        upstream_socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        upstream_socket.settimeout(2)
    else:
        upstream_socket = None

    while True:
        try:
            buf, source = udp_socket.recvfrom(512)

            request = parse_header(buf)
            request_flags = Flag.from_int(request.flags)

            if request_flags.qr == 1:
                continue

            if request.qdcount == 0:
                raise ValueError("packet has no question")

            list_question = []
            list_record = []
            end = 12
            rcode = Rcode.NOERROR

            for _ in range(request.qdcount):
                parsed, end = parse_question(buf, end)
                list_question.append(parsed)

                if request_flags.opcode != 0:
                    rcode = Rcode.NOTIMP
                    continue

                if resolver is None:
                    list_record.append(
                        Record(parsed.name, 1, 1, 60, bytes([8, 8, 8, 8]))
                    )
                    continue

                reply = forward_query(
                    upstream_socket,
                    resolver,
                    parsed,
                    request_flags.rd
                )

                if reply is None:
                    rcode = Rcode.SERVFAIL
                    continue

                try:
                    resolver_header = parse_header(reply)
                    resolver_flags = Flag.from_int(resolver_header.flags)
                    if rcode == Rcode.NOERROR and resolver_flags.rcode != 0:
                        rcode = resolver_flags.rcode

                    offset = 12
                    if resolver_header.qdcount != 0:
                        _, offset = parse_question(reply, 12)

                    parsed_records = []
                    for _ in range(resolver_header.ancount):
                        record, offset = parse_record(reply, offset)
                        parsed_records.append(record)

                    list_record.extend(parsed_records)
                except ValueError:
                    rcode = Rcode.SERVFAIL
                    continue

            response_header = Header(
                id=request.id,
                flags=build_response_flags(request_flags, rcode).to_int(),
                qdcount=len(list_question),
                ancount=len(list_record),
                nscount=0,
                arcount=0,
            )

            header = build_header(response_header)
            question_bytes = build_multi_question(list_question)

            answer = b"".join(
                build_record(record)
                for record in list_record
            )

            try:
                udp_socket.sendto(
                    header + question_bytes + answer,
                    source
                )
            except OSError as e:
                print(f"Send error: {e}")
                continue

        except ValueError as e:
            print(f"Invalid DNS packet: {e}")

        except OSError as e:
            print(f"Socket error: {e}")
            break

def usage_exit() -> None:
    """Print usage text and exit with status code 2."""

    print("Usage: --resolver <ip:port>")
    sys.exit(2)

def check_option(argv: list[str]) -> tuple[str, int] | None:
    """Parse the optional ``--resolver <ip:port>`` argument.

    Args:
        argv: Command-line arguments (without the program name).

    Returns:
        ``(host, port)`` when ``--resolver`` is present and valid, or
        ``None`` when the flag is absent.

    Raises:
        SystemExit: Via :func:`usage_exit` when the value is malformed,
            the host is not an IP address, or the port is out of range.
    """

    if "--resolver" not in argv:
        return None
    idx = argv.index("--resolver")
    if idx + 1 >= len(argv):
        usage_exit()

    target = argv[idx + 1]
    if ":" not in target:
        usage_exit()

    host, port_str = target.rsplit(":", 1)
    if not host or not port_str.isdigit():
        usage_exit()

    try:
        ip_address(host)
    except ValueError:
        usage_exit()

    port = int(port_str)
    if not (1 <= port <= 65535):
        usage_exit()
    return host, port


if __name__ == "__main__":
    main()
