import asyncio

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

from P4PCore.common.model.HashableEd25519PublicKey import HashableEd25519PublicKey
from P4PCore.common.model.NodeIdentify import NodeIdentify
from P4PCore.core.model.X25519AndAesEncrypter import X25519AndAesgcmEncrypter
from P4PCore.core.protocol.Protocol import ModeFlag, PacketElementSize, PacketFlag, SecurePacketElementSize

from P4PVpn.util.Ipc import IpcChannel, MSG_DATA_IN, MSG_DATA_OUT, MSG_SESSION_ADD, MSG_SESSION_REMOVE


class NullTunDevice:
    def begin(self) -> None:
        pass

    def end(self) -> None:
        pass

    def write(self, data:bytes) -> None:
        pass


def exportEncrypterState(encrypter:X25519AndAesgcmEncrypter) -> dict:
    return {
        "amIFirstNodeToHello": encrypter._amIFirstNodeToHello,
        "encryptSeqWindowSize": encrypter._encryptSeqWindowSize,
        "salt": encrypter._salt,
        "myX25519PrivateKeyBytes": encrypter._myX25519PrivateKey.private_bytes_raw(),
        "otherPartyX25519PublicKeyBytes": encrypter._otherPartyX25519PublicKeyBytes,
    }


def importEncrypterState(state:dict) -> X25519AndAesgcmEncrypter:
    encrypter = X25519AndAesgcmEncrypter(
        state["amIFirstNodeToHello"],
        state["encryptSeqWindowSize"]
    )
    encrypter._myX25519PrivateKey = X25519PrivateKey.from_private_bytes(
        state["myX25519PrivateKeyBytes"]
    )
    encrypter._myX25519PublicKeyBytes = (
        encrypter._myX25519PrivateKey.public_key().public_bytes_raw()
    )
    encrypter.salt = state["salt"]
    encrypter.otherPartyX25519PublicKeyBytes = state["otherPartyX25519PublicKeyBytes"]
    encrypter.derive()
    return encrypter


class SessionDistributor:
    def __init__(self, vpn, channels:list[IpcChannel]):
        self._vpn = vpn
        self._channels = channels
        self._assignments:dict[tuple[str, int], int] = {}
        self._exported:dict[tuple[str, int], tuple[object, str | None]] = {}
        self._reportedDropCount = 0

    @property
    def _secureNet(self):
        return self._vpn._runner.secureNet

    def _nodeForAddr(self, addr:tuple[str, int]) -> tuple[str | None, NodeIdentify | None]:
        for virtualIp, node in self._vpn._virtualIpToNode.items():
            if node.addr == addr:
                return virtualIp, node
        return None, None

    def _sendSessionAdd(self, addr:tuple[str, int]) -> None:
        secureNet = self._secureNet
        encrypter = secureNet._encrypters[addr]
        virtualIp, node = self._nodeForAddr(addr)
        payload = {
            "addr": addr,
            "publicKeyBytes": secureNet._confirmedAddrsToEd25519PublicKeys[addr].publicKeyBytes,
            "virtualIp": virtualIp,
            "node": None if node is None else (
                node.ip,
                node.port,
                node.hashableEd25519PublicKey.publicKeyBytes
            ),
            "encrypterState": exportEncrypterState(encrypter),
        }
        self._channels[self._assignments[addr]].sendControl(MSG_SESSION_ADD, payload)
        self._exported[addr] = (encrypter, virtualIp)

    def _assign(self, addr:tuple[str, int]) -> int:
        counts = [0] * len(self._channels)
        for slot in self._assignments.values():
            counts[slot] += 1
        slot = counts.index(min(counts))
        self._assignments[addr] = slot
        self._sendSessionAdd(addr)
        return slot

    def intercept(self, data:bytes, addr:tuple[str, int]) -> bool:
        if len(data) < PacketElementSize.PACKET_FLAG + SecurePacketElementSize.MODE_FLAG:
            return False
        elif data[0] != PacketFlag.SECURE or data[1] != ModeFlag.MAIN_DATA:
            return False
        slot = self._assignments.get(addr)
        if slot is None:
            if addr not in self._secureNet._encrypters:
                return False
            slot = self._assign(addr)
        self._channels[slot].sendData(MSG_DATA_IN, addr, data)
        return True

    async def syncLoop(self, intervalSeconds:float) -> None:
        while True:
            await asyncio.sleep(intervalSeconds)
            secureNet = self._secureNet
            for addr, encrypter in list(secureNet._encrypters.items()):
                exported = self._exported.get(addr)
                if exported is None:
                    self._assign(addr)
                    continue
                virtualIp, _ = self._nodeForAddr(addr)
                if exported[0] is not encrypter or (
                    virtualIp is not None and exported[1] != virtualIp
                ):
                    self._sendSessionAdd(addr)
            for addr in list(self._exported):
                if addr not in secureNet._encrypters:
                    slot = self._assignments.pop(addr, None)
                    self._exported.pop(addr, None)
                    if slot is not None:
                        self._channels[slot].sendControl(
                            MSG_SESSION_REMOVE,
                            {"addr": addr}
                        )
            dropCount = sum(channel.sendDropCount for channel in self._channels)
            if dropCount > self._reportedDropCount:
                self._reportedDropCount = dropCount
                self._vpn._logger.warning(
                    "Dropped IPC packets (comm to data): %d", dropCount
                )

    async def dataOutLoop(self, channel:IpcChannel) -> None:
        while True:
            for msgType, addr, payload in await channel.recvBatch():
                if msgType == MSG_DATA_OUT:
                    self._vpn._runner.net.sendTo(payload, addr)


def installSession(vpn, payload:dict) -> None:
    secureNet = vpn._runner.secureNet
    addr = payload["addr"]
    secureNet._encrypters[addr] = importEncrypterState(payload["encrypterState"])
    secureNet._confirmedAddrsToEd25519PublicKeys[addr] = HashableEd25519PublicKey(
        payload["publicKeyBytes"]
    )
    nodeTuple = payload["node"]
    if nodeTuple is not None and payload["virtualIp"] is not None:
        ip, port, publicKeyBytes = nodeTuple
        vpn._virtualIpToNode[payload["virtualIp"]] = NodeIdentify(
            ip=ip,
            port=port,
            hashableEd25519PublicKey=HashableEd25519PublicKey(publicKeyBytes)
        )


def removeSession(vpn, payload:dict) -> None:
    secureNet = vpn._runner.secureNet
    addr = payload["addr"]
    secureNet._encrypters.pop(addr, None)
    secureNet._confirmedAddrsToEd25519PublicKeys.pop(addr, None)
    for virtualIp, node in list(vpn._virtualIpToNode.items()):
        if node.addr == addr:
            vpn._virtualIpToNode.pop(virtualIp, None)


async def dataWorkerIpcLoop(vpn, channel:IpcChannel) -> None:
    reportedDropCount = 0
    while True:
        for msgType, addr, payload in await channel.recvBatch():
            if msgType == MSG_DATA_IN:
                await vpn._runner.baseUserNet.handle(payload, addr)
            elif msgType == MSG_SESSION_ADD:
                installSession(vpn, payload)
            elif msgType == MSG_SESSION_REMOVE:
                removeSession(vpn, payload)
        if channel.sendDropCount > reportedDropCount:
            reportedDropCount = channel.sendDropCount
            vpn._logger.warning(
                "Dropped IPC packets (data to comm): %d", reportedDropCount
            )
