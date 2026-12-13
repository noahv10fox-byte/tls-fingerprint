"""Parser for the TLS record layer and the ClientHello / ServerHello messages.

Only what the fingerprints need is decoded. The record stream is read from the
beginning of the TCP payload; records of other types stop the parse.
"""

from __future__ import annotations

from dataclasses import dataclass

from .errors import TlsParseError

CONTENT_TYPE_HANDSHAKE = 22
HANDSHAKE_CLIENT_HELLO = 1
HANDSHAKE_SERVER_HELLO = 2
HANDSHAKE_NEW_SESSION_TICKET = 4

EXT_SERVER_NAME = 0
EXT_SUPPORTED_GROUPS = 10
EXT_EC_POINT_FORMATS = 11
EXT_SIGNATURE_ALGORITHMS = 13
EXT_ALPN = 16
EXT_SESSION_TICKET = 35
EXT_SUPPORTED_VERSIONS = 43

#: Longest handshake message we try to assemble. A ClientHello is much smaller.
MAX_HANDSHAKE_LEN = 64 * 1024


@dataclass(frozen=True)
class Extension:
    type: int
    data: bytes


@dataclass(frozen=True)
class Hello:
    """Fields shared by ClientHello and ServerHello."""

    legacy_version: int
    random: bytes
    session_id: bytes
    extensions: tuple[Extension, ...]

    @property
    def extension_types(self) -> tuple[int, ...]:
        return tuple(extension.type for extension in self.extensions)

    def extension_data(self, ext_type: int) -> bytes | None:
        for extension in self.extensions:
            if extension.type == ext_type:
                return extension.data
        return None

    def supported_versions(self) -> tuple[int, ...]:
        """Versions announced in extension 43, in the order they appear."""
        data = self.extension_data(EXT_SUPPORTED_VERSIONS)
        if not data:
            return ()
        return _u8_pairs(data)

    def negotiated_version(self) -> int:
        """Version used for JA4: extension 43 wins over the legacy field."""
        versions = [value for value in self.supported_versions() if not is_grease(value)]
        if versions:
            return max(versions)
        return self.legacy_version

    def server_name(self) -> str | None:
        data = self.extension_data(EXT_SERVER_NAME)
        if not data or len(data) < 2:
            return None
        return _first_host_name(data)

    def alpn_protocols(self) -> tuple[bytes, ...]:
        data = self.extension_data(EXT_ALPN)
        if not data:
            return ()
        return _alpn_values(data)

    def signature_algorithms(self) -> tuple[int, ...]:
        data = self.extension_data(EXT_SIGNATURE_ALGORITHMS)
        if not data:
            return ()
        return _u16_pairs(data)

    def supported_groups(self) -> tuple[int, ...]:
        data = self.extension_data(EXT_SUPPORTED_GROUPS)
        if not data:
            return ()
        return _u16_pairs(data)

    def point_formats(self) -> tuple[int, ...]:
        data = self.extension_data(EXT_EC_POINT_FORMATS)
        if not data or len(data) < 2:
            return ()
        length = data[0]
        return tuple(data[1 : 1 + length])


@dataclass(frozen=True)
class ClientHello(Hello):
    ciphers: tuple[int, ...] = ()
    compression: tuple[int, ...] = ()


@dataclass(frozen=True)
class ServerHello(Hello):
    cipher: int = 0
    compression: int = 0


def is_grease(value: int) -> bool:
    """True for the RFC 8701 GREASE values (0x0a0a, 0x1a1a, ... 0xfafa)."""
    return (value & 0x0F0F) == 0x0A0A and (value >> 8) == (value & 0xFF)


class _Reader:
    """Small bounds-checked cursor."""

    __slots__ = ("data", "pos")

    def __init__(self, data: bytes) -> None:
        self.data = data
        self.pos = 0

    def take(self, size: int) -> bytes:
        if size < 0 or self.pos + size > len(self.data):
            raise TlsParseError("truncated TLS handshake message")
        chunk = self.data[self.pos : self.pos + size]
        self.pos += size
        return chunk

    def u8(self) -> int:
        return self.take(1)[0]

    def u16(self) -> int:
        return int.from_bytes(self.take(2), "big")

    def u24(self) -> int:
        return int.from_bytes(self.take(3), "big")

    def u16_list(self) -> tuple[int, ...]:
        block = self.take(self.u16())
        return tuple(int.from_bytes(block[i : i + 2], "big") for i in range(0, len(block) - 1, 2))

    def u8_list(self) -> tuple[int, ...]:
        return tuple(self.take(self.u8()))

    @property
    def eof(self) -> bool:
        return self.pos >= len(self.data)


def new_session_ticket_length(data: bytes) -> int | None:
    """Ticket length of the first NewSessionTicket in a record stream.

    Only TLS 1.2 and older send this message in clear. In TLS 1.3 it is
    encrypted, so a TLS 1.3 stream returns ``None``.
    """
    buffer = bytearray()
    offset = 0
    while offset + 5 <= len(data):
        if data[offset] != CONTENT_TYPE_HANDSHAKE:
            return None
        record_len = int.from_bytes(data[offset + 3 : offset + 5], "big")
        end = offset + 5 + record_len
        if end > len(data):
            return None
        buffer += data[offset + 5 : end]
        offset = end
        while len(buffer) >= 4:
            message_len = int.from_bytes(buffer[1:4], "big")
            if message_len > MAX_HANDSHAKE_LEN:
                return None
            if len(buffer) < 4 + message_len:
                break
            message_type = buffer[0]
            body = bytes(buffer[4 : 4 + message_len])
            if message_type == HANDSHAKE_NEW_SESSION_TICKET:
                return _ticket_length(body)
            del buffer[: 4 + message_len]
    return None


def _ticket_length(body: bytes) -> int | None:
    """Ticket length from a TLS 1.2 NewSessionTicket body."""
    if len(body) < 6:
        return None
    length = int.from_bytes(body[4:6], "big")
    if 6 + length > len(body):
        return None
    return length


def parse_handshake(data: bytes) -> ClientHello | ServerHello | None:
    """Parse the first handshake message of a TLS record stream.

    Return ``None`` when the stream does not start with a complete ClientHello
    or ServerHello, which is the normal case for non-TLS traffic.
    """
    buffer = bytearray()
    offset = 0
    while offset + 5 <= len(data):
        content_type = data[offset]
        record_len = int.from_bytes(data[offset + 3 : offset + 5], "big")
        if content_type != CONTENT_TYPE_HANDSHAKE:
            return None
        end = offset + 5 + record_len
        if end > len(data):
            return None
        buffer += data[offset + 5 : end]
        offset = end
        if len(buffer) >= 4:
            message_len = int.from_bytes(buffer[1:4], "big")
            if message_len > MAX_HANDSHAKE_LEN:
                return None
            if len(buffer) >= 4 + message_len:
                body = bytes(buffer[4 : 4 + message_len])
                if buffer[0] == HANDSHAKE_CLIENT_HELLO:
                    return parse_client_hello(body)
                if buffer[0] == HANDSHAKE_SERVER_HELLO:
                    return parse_server_hello(body)
                return None
    return None


def parse_client_hello(body: bytes) -> ClientHello:
    reader = _Reader(body)
    legacy_version = reader.u16()
    random = reader.take(32)
    session_id = reader.take(reader.u8())
    ciphers = reader.u16_list()
    compression = reader.u8_list()
    extensions = _parse_extensions(reader)
    return ClientHello(
        legacy_version=legacy_version,
        random=random,
        session_id=session_id,
        ciphers=ciphers,
        compression=compression,
        extensions=extensions,
    )


def parse_server_hello(body: bytes) -> ServerHello:
    reader = _Reader(body)
    legacy_version = reader.u16()
    random = reader.take(32)
    session_id = reader.take(reader.u8())
    cipher = reader.u16()
    compression = reader.u8()
    extensions = _parse_extensions(reader)
    return ServerHello(
        legacy_version=legacy_version,
        random=random,
        session_id=session_id,
        cipher=cipher,
        compression=compression,
        extensions=extensions,
    )


def _parse_extensions(reader: _Reader) -> tuple[Extension, ...]:
    if reader.eof:
        return ()
    block = reader.take(reader.u16())
    extensions: list[Extension] = []
    index = 0
    while index + 4 <= len(block):
        ext_type = int.from_bytes(block[index : index + 2], "big")
        ext_len = int.from_bytes(block[index + 2 : index + 4], "big")
        start = index + 4
        if start + ext_len > len(block):
            raise TlsParseError("truncated TLS extension")
        extensions.append(Extension(type=ext_type, data=block[start : start + ext_len]))
        index = start + ext_len
    return tuple(extensions)


def _u16_pairs(data: bytes) -> tuple[int, ...]:
    """Read a 2-byte length prefix followed by 2-byte values."""
    if len(data) < 2:
        return ()
    length = int.from_bytes(data[0:2], "big")
    body = data[2 : 2 + length]
    return tuple(int.from_bytes(body[i : i + 2], "big") for i in range(0, len(body) - 1, 2))


def _u8_pairs(data: bytes) -> tuple[int, ...]:
    """Read a 1-byte length prefix followed by 2-byte values."""
    if not data:
        return ()
    body = data[1 : 1 + data[0]]
    return tuple(int.from_bytes(body[i : i + 2], "big") for i in range(0, len(body) - 1, 2))


def _first_host_name(data: bytes) -> str | None:
    list_len = int.from_bytes(data[0:2], "big")
    end = min(len(data), 2 + list_len)
    index = 2
    while index + 3 <= end:
        name_type = data[index]
        name_len = int.from_bytes(data[index + 1 : index + 3], "big")
        start = index + 3
        stop = start + name_len
        if stop > end:
            return None
        if name_type == 0 and name_len:
            return data[start:stop].decode("utf-8", "backslashreplace")
        index = stop
    return None


def _alpn_values(data: bytes) -> tuple[bytes, ...]:
    if len(data) < 2:
        return ()
    end = min(len(data), 2 + int.from_bytes(data[0:2], "big"))
    values: list[bytes] = []
    index = 2
    while index < end:
        value_len = data[index]
        start = index + 1
        stop = start + value_len
        if stop > end:
            break
        values.append(data[start:stop])
        index = stop
    return tuple(values)
