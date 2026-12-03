# dns-server-python API

Reference for the modules under `app/`. Every signature matches the
source; types use the hints present in the code.

---

## app/header.py

Defines the fixed 12-byte DNS header and the packed 16-bit flags field.
It provides dataclasses plus encode/decode helpers used by the server and
the forwarder. No dependencies outside the standard library.

### class Rcode(IntEnum)

DNS response codes stored in the low 4 bits of the flags field, per RFC
1035 section 4.1.1.

| Member | Value |
| --- | --- |
| `NOERROR` | 0 |
| `FORMERR` | 1 |
| `SERVFAIL` | 2 |
| `NXDOMAIN` | 3 |
| `NOTIMP` | 4 |
| `REFUSED` | 5 |

### class Header

Dataclass holding the six 16-bit header fields.

| Field | Type | Description |
| --- | --- | --- |
| `id` | `int` | Transaction identifier (16-bit). |
| `flags` | `int` | Packed 16-bit flags decoded by `Flag`. |
| `qdcount` | `int` | Number of question entries. |
| `ancount` | `int` | Number of answer resource records. |
| `nscount` | `int` | Number of authority resource records. |
| `arcount` | `int` | Number of additional resource records. |

Example:

```python
header = Header(id=1, flags=0x0100, qdcount=1, ancount=0, nscount=0, arcount=0)
```

### class Flag

Dataclass holding the decoded flags. Bit layout:

| Field | Type | Bits | Description |
| --- | --- | --- | --- |
| `qr` | `int` | 15 | Query/response; 0 = query, 1 = response. |
| `opcode` | `int` | 11-14 | Operation code (4-bit field starting at bit 11). |
| `aa` | `int` | 10 | Authoritative answer. |
| `tc` | `int` | 9 | Truncation. |
| `rd` | `int` | 8 | Recursion desired. |
| `ra` | `int` | 7 | Recursion available. |
| `z` | `int` | 4-6 | Reserved (3-bit field starting at bit 4). |
| `rcode` | `int` | 0-3 | Response code (4-bit field starting at bit 0). |

#### `Flag.from_int(value: int) -> Flag` (classmethod)

Decode a packed 16-bit flags integer, masking each field to its range.

| Parameter | Type | Description |
| --- | --- | --- |
| `value` | `int` | Packed 16-bit flags integer from the header. |

Returns: a `Flag` instance.

Raises: nothing.

Example:

```python
flags = Flag.from_int(0x8180)
# flags.qr == 1, flags.rd == 1, flags.rcode == 0
```

#### `Flag.to_int(self) -> int`

Pack the fields back into a 16-bit integer using their bit positions.

Parameters: none.

Returns: the 16-bit flags `int`.

Raises: nothing.

Example:

```python
packed = Flag(1, 0, 0, 0, 1, 0, 0, 0).to_int()  # 0x8100
```

### `build_header(header: Header) -> bytes`

Serialize a `Header` to its 12-byte big-endian network form (six unsigned
16-bit fields via `struct.pack("!HHHHHH", ...)`).

| Parameter | Type | Description |
| --- | --- | --- |
| `header` | `Header` | Header instance to encode. |

Returns: 12-byte `bytes`.

Raises: nothing (values are expected to fit 16 bits).

Example:

```python
raw = build_header(Header(1, 0x0100, 1, 0, 0, 0))
```

### `parse_header(buf: bytes) -> Header`

Parse the first 12 bytes of a packet into a `Header`.

| Parameter | Type | Description |
| --- | --- | --- |
| `buf` | `bytes` | Raw packet bytes; only the first 12 bytes are read. |

Returns: a `Header` decoded from the first 12 bytes.

Raises: `ValueError` if `buf` is shorter than 12 bytes.

Example:

```python
header = parse_header(packet)
```

### `build_response_flags(request: Flag, rcode: int) -> Flag`

Build response flags from a request: sets `qr` to 1, copies `opcode` and
`rd`, and clears `aa`, `tc`, `ra`, `z`.

| Parameter | Type | Description |
| --- | --- | --- |
| `request` | `Flag` | Flags decoded from the incoming query. |
| `rcode` | `int` | Response code placed in the low 4 bits. |

Returns: a new `Flag` for the response.

Raises: nothing.

Example:

```python
resp = build_response_flags(request_flags, Rcode.NOERROR)
```

---

## app/question.py

Encodes and parses the DNS question section, including domain-name label
handling and compression pointers. Enforces the 63-byte per-label and
255-byte total name limits. Depends only on the standard library.

### class Question

Dataclass for one question entry.

| Field | Type | Description |
| --- | --- | --- |
| `name` | `str` | Domain name as a dot-separated string. |
| `qtype` | `int` | Question type (e.g. 1 for A). |
| `qclass` | `int` | Question class (e.g. 1 for IN). |

Example:

```python
q = Question("example.com", 1, 1)
```

### `encode_name(domain: str) -> bytes`

Encode a domain name to wire format: split on `.`, encode each label, and
append the `0x00` terminator. No compression pointers are emitted.

| Parameter | Type | Description |
| --- | --- | --- |
| `domain` | `str` | Dot-separated domain name. |

Returns: wire-format name ending with `0x00`.

Raises: `ValueError` if a label is empty or longer than 63 bytes, or the
encoded name exceeds 255 bytes.

Example:

```python
encode_name("example.com")  # b'\x07example\x03com\x00'
```

### `build_question(question: Question) -> bytes`

Serialize one question: encoded name followed by big-endian QTYPE and
QCLASS.

| Parameter | Type | Description |
| --- | --- | --- |
| `question` | `Question` | Question to encode. |

Returns: wire-format question `bytes`.

Raises: `ValueError` propagated from `encode_name`.

Example:

```python
build_question(Question("example.com", 1, 1))
```

### `build_multi_question(questions: list[Question]) -> bytes`

Serialize several questions back to back.

| Parameter | Type | Description |
| --- | --- | --- |
| `questions` | `list[Question]` | Questions to encode, in order. |

Returns: concatenated wire-format question entries.

Raises: `ValueError` propagated from `build_question`.

Example:

```python
build_multi_question([Question("a.test", 1, 1), Question("b.test", 1, 1)])
```

### `parse_name(buf: bytes, offset: int) -> tuple[str, int]`

Parse a possibly compressed domain name starting at `offset`.

Compression pointers use the top two bits `0xC0`; the remaining bits plus
the next byte give the target position. `segment_start` tracks the start
of the current segment and acts as a loop guard: a pointer must target a
position before `segment_start` (and at or after byte 12), preventing
infinite loops and forward references. `end_offset` records the position
just past the first pointer encountered, so the caller resumes after the
pointer rather than after the pointed-to data; when no pointer appears it
defaults to the final offset.

| Parameter | Type | Description |
| --- | --- | --- |
| `buf` | `bytes` | Raw packet containing the name. |
| `offset` | `int` | Byte position where the name begins. |

Returns: `(name, end_offset)` where `name` is the dotted string and
`end_offset` is the position after the name or after the first pointer.

Raises: `ValueError` if the packet is truncated, a pointer is invalid (out
of range or not backwards), a label exceeds 63 bytes, or the reconstructed
name exceeds 255 bytes.

Example:

```python
name, end = parse_name(packet, 12)
```

### `parse_question(buf: bytes, offset: int) -> tuple[Question, int]`

Parse one question entry at `offset` using `parse_name`, then the 4-byte
QTYPE/QCLASS pair.

| Parameter | Type | Description |
| --- | --- | --- |
| `buf` | `bytes` | Raw packet bytes. |
| `offset` | `int` | Byte position where the question begins. |

Returns: `(question, end_offset)` with `end_offset` just past QCLASS.

Raises: `ValueError` if the name is malformed or QTYPE/QCLASS are
truncated.

Example:

```python
question, end = parse_question(packet, 12)
```

### `_encode_label(label: str) -> bytes`

Encode a single label as a length byte followed by ASCII bytes.

| Parameter | Type | Description |
| --- | --- | --- |
| `label` | `str` | One label (no dots). |

Returns: `bytes([length]) + label_bytes`.

Raises: `ValueError` if the encoded label is empty or longer than 63
bytes; `UnicodeEncodeError` if the label contains non-ASCII characters.

Example:

```python
_encode_label("www")  # b'\x03www'
```

---

## app/answer.py

Parses and serializes DNS resource records: NAME, TYPE, CLASS, TTL,
RDLENGTH and RDATA. Depends on `app.question` for name coding and the
standard library for `struct`/`dataclasses`.

### class Record

Dataclass for one resource record.

| Field | Type | Description |
| --- | --- | --- |
| `name` | `str` | Owner domain name as a dot-separated string. |
| `rtype` | `int` | Record type (e.g. 1 for A). |
| `rclass` | `int` | Record class (e.g. 1 for IN). |
| `ttl` | `int` | Time-to-live in seconds. |
| `data` | `bytes` | Raw RDATA; length is `len(data)`. |

Example:

```python
record = Record("example.com", 1, 1, 60, bytes([8, 8, 8, 8]))
```

### `parse_record(buf: bytes, offset: int) -> tuple[Record, int]`

Parse a record at `offset`: owner name, then the fixed 10-byte
TYPE/CLASS/TTL/RDLENGTH section, then the RDATA slice.

| Parameter | Type | Description |
| --- | --- | --- |
| `buf` | `bytes` | Raw packet bytes. |
| `offset` | `int` | Byte position where the record begins. |

Returns: `(record, end_offset)` with `end_offset` just past RDATA.

Raises: `ValueError` if the name is malformed, the 10-byte section is
truncated, or RDLENGTH runs past the buffer.

Example:

```python
record, end = parse_record(packet, offset)
```

### `build_record(record: Record) -> bytes`

Serialize a record: uncompressed name, then `struct.pack("!HHIH", ...)`
for TYPE/CLASS/TTL/RDLENGTH, then RDATA.

| Parameter | Type | Description |
| --- | --- | --- |
| `record` | `Record` | Record to encode. |

Returns: full wire-format record `bytes`.

Raises: `ValueError` propagated from `encode_name`.

Example:

```python
raw = build_record(Record("example.com", 1, 1, 60, b"\x08\x08\x08\x08"))
```

---

## app/forwarder.py

Forwards a question to an upstream resolver over UDP and returns the
matching response. Depends on `app.header` for header/flags, `app.question`
for question encoding, and the standard library `secrets`.

### `forward_query(sock, resolver, question, rd) -> bytes | None`

Send a query upstream and wait for the matching response.

A fresh random transaction ID is generated with `secrets.randbits(16)`.
Replies are validated before acceptance: the sender address must equal
`resolver`, the response ID must equal `query_id`, and the QR flag must be
1. Packets with the wrong sender, wrong ID, a stray query (`qr != 1`), or
an unparseable header are ignored and reading continues. A socket timeout
makes the function return `None`; an `OSError` also returns `None`.

| Parameter | Type | Description |
| --- | --- | --- |
| `sock` | socket | UDP socket used to send and receive. |
| `resolver` | tuple | Upstream address as `(host, port)`. |
| `question` | `Question` | Question to forward. |
| `rd` | int | Recursion-desired value (0 or 1) copied into the query. |

Returns: the raw response `bytes`, or `None` on timeout or socket error.

Raises: nothing; timeout and `OSError` are caught.

Example:

```python
reply = forward_query(upstream_socket, ("8.8.8.8", 53), question, 1)
if reply is None:
    ...  # timeout or socket error
```

---

## app/main.py

Entry point. Listens on UDP `127.0.0.1:2053`, parses queries, answers
locally or via the upstream resolver, and sends responses. Depends on the
other `app` modules and `socket`, `sys`, `ipaddress`.

### `main()`

Run the server receive loop. Binds UDP `127.0.0.1:2053`, reads up to 512
bytes per datagram, parses the header and questions, and builds answers.
With no resolver it returns a fixed `8.8.8.8` A record; otherwise it
forwards each question. Malformed packets and per-request socket errors
are logged and the loop continues; a fatal socket error breaks the loop.

Parameters: none.

Returns: `None` (runs until a fatal socket error).

Raises: nothing outward; `ValueError` and `OSError` are handled inside.

Example:

```python
if __name__ == "__main__":
    main()
```

### `usage_exit() -> None`

Print `Usage: --resolver <ip:port>` and exit.

Parameters: none.

Returns: `None` (does not return normally).

Raises: `SystemExit` with status code 2.

Example:

```python
usage_exit()
```

### `check_option(argv: list[str]) -> tuple[str, int] | None`

Parse the optional `--resolver <ip:port>` argument.

| Parameter | Type | Description |
| --- | --- | --- |
| `argv` | `list[str]` | Command-line arguments without the program name. |

Returns: `(host, port)` when `--resolver` is present and valid, or `None`
when the flag is absent.

Raises: `SystemExit` via `usage_exit` when the value is malformed, the
host is not an IP address, or the port is outside 1-65535.

Example:

```python
resolver = check_option(["--resolver", "8.8.8.8:53"])  # ("8.8.8.8", 53)
```

---

## Data flow

Call relationships, by function:

- `main` calls `check_option`, `parse_header`, `Flag.from_int`,
  `parse_question`, `forward_query`, `build_response_flags`,
  `build_header`, `build_multi_question`, `build_record`, `Header`, and
  the socket `recvfrom`/`sendto` methods.
- `forward_query` calls `Flag`, `Flag.to_int`, `build_header`,
  `build_question`, `parse_header`, `Flag.from_int`, and the socket
  `sendto`/`recvfrom` methods.
- `parse_question` calls `parse_name`.
- `parse_record` calls `parse_name`.
- `build_question` calls `encode_name`.
- `encode_name` calls `_encode_label` once per label.
- `build_multi_question` calls `build_question`.
- `build_record` calls `encode_name`.
- `build_response_flags` constructs a `Flag`.
- `build_header` and `parse_header` use `struct.pack`/`struct.unpack`.

Parsing path: `main` -> `parse_header` -> `parse_question` ->
`parse_name`, then `parse_record` -> `parse_name` for upstream answers.
Building path: `main` -> `build_header` + `build_multi_question` ->
`build_question` -> `encode_name` -> `_encode_label`, plus `build_record`
-> `encode_name`.

---

## Constants and magic values

| Value | Meaning | Location |
| --- | --- | --- |
| `0xC0` | Compression pointer mask; `length & 0xC0 == 0xC0` marks a pointer. Remaining pointer bits use `0x3F`. | `app/question.py` (`parse_name`) |
| `63` | Maximum length of a single label in bytes. | `app/question.py` (`parse_name`, `_encode_label`) |
| `255` | Maximum length of an encoded domain name in bytes. | `app/question.py` (`encode_name`, `parse_name`) |
| `512` | Maximum UDP payload size read per receive (`recvfrom(512)`). | `app/main.py`, `app/forwarder.py` |
| `12` | Size of the fixed DNS header in bytes; also the minimum valid offset for a compression-pointer target. | `app/header.py` (`parse_header`), `app/main.py`, `app/question.py` (`parse_name`) |

Additional fixed values:

| Value | Meaning | Location |
| --- | --- | --- |
| `0x3F` | Mask for the low 6 bits of a compression pointer. | `app/question.py` (`parse_name`) |
| `10` | Fixed size of TYPE/CLASS/TTL/RDLENGTH fields. | `app/answer.py` (`parse_record`) |
| `4` | Size of QTYPE/QCLASS. | `app/question.py` (`parse_question`) |
| `2053` | Listening UDP port. | `app/main.py` (`main`) |
| `2` | Upstream socket timeout in seconds. | `app/main.py` (`main`) |
| `60` | TTL of the local fixed A record. | `app/main.py` (`main`) |
