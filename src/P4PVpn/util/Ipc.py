import asyncio
import pickle
import socket

MSG_DATA_IN = 1
MSG_DATA_OUT = 2
MSG_SESSION_ADD = 3
MSG_SESSION_REMOVE = 4
MSG_PACKET_TO_COMM = 5
MSG_SECURE_OUT = 6
MSG_SESSION_ACK = 7
MSG_SESSION_READY = 8

_DATA_MESSAGE_TYPES = {
    MSG_DATA_IN,
    MSG_DATA_OUT,
    MSG_PACKET_TO_COMM,
    MSG_SECURE_OUT,
}

_RECV_BUFFER_SIZE = 262144
_SOCKET_BUFFER_SIZE = 4194304


def _packAddr(addr:tuple[str, int]) -> bytes:
    host = addr[0].encode("utf-8")
    return bytes((len(host),)) + host + addr[1].to_bytes(2, "big")


def _unpackAddr(data:bytes, offset:int) -> tuple[tuple[str, int], int]:
    hostLength = data[offset]
    offset += 1
    host = data[offset:offset + hostLength].decode("utf-8")
    offset += hostLength
    port = int.from_bytes(data[offset:offset + 2], "big")
    offset += 2
    return (host, port), offset


class IpcChannel:
    def __init__(self, sock:socket.socket, spinLoops:int = 0):
        self._sock = sock
        self._sock.setblocking(False)
        self._spinLoops = spinLoops
        self.sendDropCount = 0
        for option in (socket.SO_RCVBUF, socket.SO_SNDBUF):
            try:
                self._sock.setsockopt(socket.SOL_SOCKET, option, _SOCKET_BUFFER_SIZE)
            except OSError:
                pass

    @property
    def socket(self) -> socket.socket:
        return self._sock

    def close(self) -> None:
        try:
            self._sock.close()
        except OSError:
            pass

    def sendData(self, msgType:int, addr:tuple[str, int], packet:bytes) -> bool:
        try:
            self._sock.send(bytes((msgType,)) + _packAddr(addr) + packet)
            return True
        except (BlockingIOError, OSError):
            self.sendDropCount += 1
            return False

    def sendDataTo(
        self,
        msgType:int,
        addr:tuple[str, int],
        packet:bytes,
        targetAddress:str | bytes,
    ) -> bool:
        try:
            self._sock.sendto(
                bytes((msgType,)) + _packAddr(addr) + packet,
                targetAddress,
            )
            return True
        except (BlockingIOError, OSError):
            self.sendDropCount += 1
            return False

    def sendControl(self, msgType:int, payload:dict) -> bool:
        try:
            self._sock.send(bytes((msgType,)) + pickle.dumps(payload))
            return True
        except (BlockingIOError, OSError):
            self.sendDropCount += 1
            return False

    def _parse(self, data:bytes) -> tuple[int, tuple[str, int] | None, bytes | dict | None]:
        msgType = data[0]
        if msgType in _DATA_MESSAGE_TYPES:
            addr, offset = _unpackAddr(data, 1)
            return msgType, addr, data[offset:]
        return msgType, None, pickle.loads(data[1:])

    async def recv(self) -> tuple[int, tuple[str, int] | None, bytes | dict | None]:
        data = await asyncio.get_running_loop().sock_recv(self._sock, _RECV_BUFFER_SIZE)
        if not data:
            raise ConnectionError("IPC channel closed.")
        return self._parse(data)

    def _drain(self) -> list[tuple[int, tuple[str, int] | None, bytes | dict | None]]:
        messages = []
        while True:
            try:
                data = self._sock.recv(_RECV_BUFFER_SIZE)
            except (BlockingIOError, OSError):
                break
            if not data:
                raise ConnectionError("IPC channel closed.")
            messages.append(self._parse(data))
        return messages

    async def recvBatch(self) -> list[tuple[int, tuple[str, int] | None, bytes | dict | None]]:
        messages = [await self.recv()]
        messages.extend(self._drain())
        for _ in range(self._spinLoops):
            await asyncio.sleep(0)
            drained = self._drain()
            if not drained:
                break
            messages.extend(drained)
        return messages
