# dns-server-python

A small DNS forwarding server written in pure Python with only the standard library.

## What it does

The server listens for DNS queries on UDP `127.0.0.1:2053` and sends back a reply.

- Without a resolver, it answers every question with a fixed A record: `8.8.8.8`, TTL `60`.
- With `--resolver <ip>:<port>`, it forwards each question to that resolver, parses the returned records, and sends a reply to the client using the client's transaction ID.

It is a learning project. It is built stage by stage: header, question, answer, parsing, compression, forwarding.

## How DNS works here

A DNS message is a sequence of bytes. In this project a message has three parts: a fixed header, a question section, and an answer section.

### Header (12 bytes)

The header is six unsigned 16-bit big-endian fields:

| Field | Bytes | Meaning |
| --- | --- | --- |
| ID | 2 | Transaction identifier |
| Flags | 2 | QR, opcode, AA, TC, RD, RA, Z, rcode |
| QDCOUNT | 2 | Number of questions |
| ANCOUNT | 2 | Number of answer records |
| NSCOUNT | 2 | Number of authority records |
| ARCOUNT | 2 | Number of additional records |

The flags field is packed into 16 bits. `Flag.from_int` decodes it, and `Flag.to_int` packs it back. For example, a query with RD set (`0x0100`) has flags byte pair `01 00`.

### Question section

A question is a domain name, then QTYPE (2 bytes), then QCLASS (2 bytes). For an A/IN question the last four bytes are `00 01 00 01`.

### Names and labels

A domain name is written as length-prefixed labels. Each label starts with one byte giving its length, then the label bytes. A zero-length label (`0x00`) ends the name. A label is at most 63 bytes, and the whole encoded name is at most 255 bytes.

Example: `google.com`

```
06 67 6f 6f 67 6c 65 03 63 6f 6d 00
```

- `06` = length 6, then `google` (`67 6f 6f 67 6c 65`)
- `03` = length 3, then `com` (`63 6f 6d`)
- `00` = end of name

### Compression pointers

To avoid repeating a name, a message can use a compression pointer. A pointer is 2 bytes. The top two bits are `11` (`0xC0`), and the low 14 bits are an offset into the message. For example, if `google.com` starts at offset 12, the pointer `c0 0c` points back to it.

`parse_name` follows pointers only when the target is at or after byte 12 and before the current segment start. This blocks forward references and infinite loops. The encoder in this project does not emit pointers; only the parser accepts them.

### A complete query example

Query for `google.com` A/IN, ID `0x1a2b`, RD set:

```
1a 2b 01 00 00 01 00 00 00 00 00 00
06 67 6f 6f 67 6c 65 03 63 6f 6d 00
00 01 00 01
```

- First 12 bytes are the header (`ID=1a2b`, `flags=0100`, `QDCOUNT=0001`, other counts `0000`).
- Next 12 bytes are the encoded name.
- Last 4 bytes are QTYPE `0001` (A) and QCLASS `0001` (IN).

The whole query is 28 bytes.

## Project structure

```
dns-server-python/
├── app/
│   ├── main.py       # Entry point: socket loop, option parsing, builds replies.
│   ├── header.py     # 12-byte header, flags, and Rcode encode/decode.
│   ├── question.py   # Label encoding, name parsing, compression pointers.
│   ├── answer.py     # Resource record parsing and building.
│   └── forwarder.py  # Sends a query upstream and waits for the matching reply.
├── pyproject.toml    # Project metadata; requires Python >= 3.15, no dependencies.
├── uv.lock           # Lock file used by uv.
├── .python-version   # Pins Python 3.15 for uv.
├── .gitignore        # Ignores caches and virtual environments.
└── README.md         # This file.
```

## How a request flows

1. A client sends a UDP datagram to `127.0.0.1:2053`.
2. `main` reads it with `recvfrom(512)`, so at most 512 bytes.
3. `parse_header` reads the first 12 bytes and returns the ID, flags, and counts.
4. The server ignores messages that are responses (`qr == 1`) and messages with no question (`qdcount == 0`).
5. For each question, `parse_question` reads the name (following compression pointers) and the QTYPE/QCLASS fields.
6. If the opcode is not `0`, the server sets `NOTIMP` and skips the question.
7. Local mode (no `--resolver`): it builds one A record for the question's name, class IN, TTL `60`, data `8.8.8.8`.
8. Forward mode: `forward_query` builds a new query with a random 16-bit ID, sends it to the resolver, and waits up to 2 seconds for a reply from the same address with the same ID and `qr == 1`. If none arrives, the server uses `SERVFAIL`.
9. It parses the upstream header, keeps the first non-zero upstream rcode, skips the upstream question if present, and calls `parse_record` for each answer record.
10. It builds the response header with the client's ID, sets `qr = 1`, copies opcode and RD, sets the rcode, then serializes the header, every question, and every record.
11. It sends the reply to the client. Malformed packets print an error and the loop continues; socket errors print an error and stop the server.

## Requirements

- Python 3.15 or newer, as declared in `pyproject.toml` (`requires-python = ">=3.15"`) and `.python-version`.
- Only the Python standard library. No third-party packages.

The code uses `from __future__ import annotations`, modern type hints such as `X | Y`, `dataclasses`, `enum`, `struct`, `socket`, and `ipaddress`. It does not depend on anything outside the standard library.

## Run with python

Run from the repository root so the `app` package can be imported. There is no `app/__init__.py`; this relies on implicit namespace packages, which Python 3.3+ supports.

Start in local mode:

```bash
python3 -m app.main
```

Start in forward mode:

```bash
python3 -m app.main --resolver 8.8.8.8:53
```

## Run with uv

Run from the repository root:

```bash
uv run python -m app.main --resolver 8.8.8.8:53
```

uv helps here because the repository already has `pyproject.toml`, `uv.lock`, and `.python-version`. uv reads the pinned interpreter (3.15), prepares an environment, and runs the command without you creating or activating a virtual environment by hand. No `pyproject.toml` edit is needed: the project has no dependencies, and `dependencies = []` is already set.

## Test with dig

With the server running on `127.0.0.1:2053`, send a query:

```bash
dig @127.0.0.1 -p 2053 +noedns google.com
```

`+noedns` turns off EDNS(0) for this query. Without it, `dig` adds an OPT record in the additional section and may advertise a larger UDP size. This server only handles the header, question, and answer sections and sets `arcount = 0`, so a plain query keeps the exchange simple and matches what the server reads.

In local mode the answer is a fixed A record: `google.com. 60 IN A 8.8.8.8`.

## Command line options

| Option | Meaning |
| --- | --- |
| `--resolver <ip>:<port>` | Forward each question to this resolver instead of answering locally. |

`--resolver` must be followed by an `ip:port` value. The host must parse as an IP address and the port must be an integer from 1 to 65535. A missing value, missing `:`, non-numeric port, invalid IP, or out-of-range port prints usage and exits with code 2.

## Error handling

- **Bad packet:** `parse_header` and the parsers raise `ValueError` for truncated or malformed data. `main` prints `Invalid DNS packet: ...` and keeps serving.
- **Upstream timeout:** the upstream socket has a 2-second timeout. A timeout makes `forward_query` return `None`, and the server replies with `SERVFAIL` (RCODE 2).
- **Unsupported opcode:** when the request opcode is not `0`, the server replies with `NOTIMP` (RCODE 4) and adds no records for that question.
- **Upstream rcode:** a non-zero rcode from the resolver is kept and copied into the reply (the first non-zero one wins).
- **Unexpected upstream packets:** replies from another address, with another ID, or with `qr == 0` are ignored until a matching reply arrives or the timeout fires.
- **Socket errors:** an error while reading the main socket prints `Socket error: ...` and stops the loop. An error while sending prints `Send error: ...` and continues.

## Limits

- **A records only:** local replies always use type A (1), class IN (1), even if the question asked for another type.
- **IPv4 resolver only:** the upstream socket is `AF_INET` UDP.
- **512-byte messages:** incoming and upstream datagrams are read with `recvfrom(512)`.
- **One query at a time:** the server is single-threaded and handles each request before reading the next.
- **Root query rejected:** the root name encodes to an empty label, which the encoder refuses, so a root query is not answered.

## Security

The server binds to `127.0.0.1` only. Keep it that way.

**Warning:** do not expose this server to a public network. It answers from a fixed address or forwards freely, which makes it an open resolver. Open resolvers are abused for DNS amplification attacks. This is a learning project and is not hardened for production.

## Tests

There is no `tests/` directory yet. Tests are planned. Until then, use `dig` as shown above to check local and forwarding behavior.

## Contributing

Contributions are welcome. Keep changes small and within the standard library. Run the server and check it with `dig` before opening a pull request.

## License

No `LICENSE` file exists in the repository yet. Until one is added, default copyright applies. If the project is meant to be MIT, add a `LICENSE` file with the MIT text.

## References

- RFC 1035, section 4: Messages. https://www.rfc-editor.org/rfc/rfc1035#section-4
