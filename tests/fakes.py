class FakeReader:
    def __init__(self, data: bytes) -> None:
        self._data = data
        self._index = 0

    async def read(self, count: int) -> bytes:
        if self._index >= len(self._data):
            return b""
        chunk = self._data[self._index : self._index + count]
        self._index += len(chunk)
        return chunk


class FakeWriter:
    def __init__(self, extra: object | None = None) -> None:
        self.written = bytearray()
        self.closed = False
        self._extra = extra

    def write(self, data: bytes) -> None:
        self.written.extend(data)

    async def drain(self) -> None:
        return None

    def close(self) -> None:
        self.closed = True

    async def wait_closed(self) -> None:
        return None

    def get_extra_info(self, name: str, default=None):
        if name == "ssl_object":
            return self._extra
        return default


class FakeSSL:
    def __init__(self, der: bytes) -> None:
        self._der = der

    def getpeercert(self, binary_form: bool = False):
        return self._der if binary_form else None

    def version(self) -> str:
        return "TLSv1.3"

    def cipher(self) -> tuple[str, str, int]:
        return ("TLS_AES_128_GCM_SHA256", "TLSv1.3", 128)
