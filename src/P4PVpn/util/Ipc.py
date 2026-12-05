import asyncio
import pickle
import socket

MSG_DATA_IN = 1
MSG_DATA_OUT = 2
MSG_SESSION_ADD = 3
MSG_SESSION_REMOVE = 4

_RECV_BUFFER_SIZE = 262144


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
    def __init__(self, sock:socket.socket):
        self._sock = sock
        self._sock.setblocking(False)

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
            return False

    def sendControl(self, msgType:int, payload:dict) -> bool:
        try:
            self._sock.send(bytes((msgType,)) + pickle.dumps(payload))
            return True
        except (BlockingIOError, OSError):
            return False

    async def recv(self) -> tuple[int, tuple[str, int] | None, bytes | dict | None]:
        data = await asyncio.get_running_loop().sock_recv(self._sock, _RECV_BUFFER_SIZE)
        if not data:
            raise ConnectionError("IPC channel closed.")
        msgType = data[0]
        if msgType in (MSG_DATA_IN, MSG_DATA_OUT):
            addr, offset = _unpackAddr(data, 1)
            return msgType, addr, data[offset:]
        return msgType, None, pickle.loads(data[1:])
