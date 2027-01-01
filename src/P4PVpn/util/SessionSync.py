import asyncio
from collections.abc import Sequence

from cryptography.hazmat.primitives.hashes import SHA256
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

from P4PCore.common.model.HashableMLDSA65PublicKey import HashableMLDSA65PublicKey
from P4PCore.common.model.NodeIdentify import NodeIdentify
from P4PCore.core.model.Encrypter import Encrypter
from P4PCore.core.protocol.Protocol import (
    CHACHA20_POLY1305_KEY_INFO,
    ModeFlag,
    PacketFlag,
    SecurePacketElementSize,
)

from P4PVpn.util.Ipc import (
    IpcChannel,
    MSG_DATA_IN,
    MSG_DATA_OUT,
    MSG_PACKET_TO_COMM,
    MSG_SECURE_OUT,
    MSG_SESSION_ACK,
    MSG_SESSION_ADD,
    MSG_SESSION_READY,
    MSG_SESSION_REMOVE,
)


class NullTunDevice:
    def begin(self) -> None:
        pass

    def end(self) -> None:
        pass

    def write(self, data:bytes) -> None:
        pass


def exportEncrypterState(encrypter:Encrypter) -> dict:
    if encrypter._sharedSecret is None:
        raise ValueError("Cannot export an Encrypter before key derivation.")
    return {
        "format": "P4PCore-Encrypter-v1",
        "amIFirstNodeToHello": encrypter._amIFirstNodeToHello,
        "encryptSeqWindowSize": encrypter._encryptSeqWindowSize,
        "encryptSeqLimits": encrypter._encryptSeqLimits,
        "salt": encrypter._salt,
        "sharedSecret": encrypter._sharedSecret,
        "seq": encrypter._seq,
        "otherPartySeq": encrypter._otherPartySeq,
        "otherPartySeqBitmap": encrypter._otherPartySeqBitmap,
        "encryptNoncePrefix": encrypter._encryptNoncePrefix,
        "decryptNoncePrefix": encrypter._decryptNoncePrefix,
    }


def importEncrypterState(state:dict) -> Encrypter:
    if state.get("format") != "P4PCore-Encrypter-v1":
        raise ValueError("Unsupported or legacy Encrypter state.")
    encrypter = Encrypter(
        state["amIFirstNodeToHello"],
        state["encryptSeqWindowSize"],
        state["encryptSeqLimits"],
    )
    encrypter._salt = state["salt"]
    encrypter._sharedSecret = state["sharedSecret"]
    encrypter._chachaKey = ChaCha20Poly1305(
        HKDF(
            algorithm=SHA256(),
            length=32,
            salt=encrypter._salt,
            info=CHACHA20_POLY1305_KEY_INFO,
        ).derive(encrypter._sharedSecret)
    )
    encrypter._seq = state["seq"]
    encrypter._otherPartySeq = state["otherPartySeq"]
    encrypter._otherPartySeqBitmap = state["otherPartySeqBitmap"]
    encrypter._encryptNoncePrefix = state["encryptNoncePrefix"]
    encrypter._decryptNoncePrefix = state["decryptNoncePrefix"]
    encrypter._encryptSeqWindowMask = (1 << state["encryptSeqWindowSize"]) - 1
    return encrypter


def secureMainDataSequence(data:bytes) -> int | None:
    if (
        len(data) < 2 + SecurePacketElementSize.SEQ
        or data[0] != PacketFlag.SECURE
        or data[1] != ModeFlag.MAIN_DATA
    ):
        return None
    return int.from_bytes(data[2:2 + SecurePacketElementSize.SEQ], "big")


def dataWorkerPacketInterceptor(
    data:bytes,
    addr:tuple[str, int],
    channel:IpcChannel,
    peerChannel:IpcChannel | None,
    peerAddresses:Sequence[str | bytes],
    sessionGenerations:dict[tuple[str, int], int],
    readyGenerations:dict[tuple[str, int], int],
    workerSlot:int,
    workerCount:int,
) -> bool:
    if workerCount <= 0 or not 0 <= workerSlot < workerCount:
        raise ValueError("workerSlot must identify a data worker.")
    seq = secureMainDataSequence(data)
    if seq is not None:
        addrGeneration = sessionGenerations.get(addr)
        if addrGeneration is None or readyGenerations.get(addr) != addrGeneration:
            channel.sendData(MSG_PACKET_TO_COMM, addr, data)
            return True
        targetSlot = seq % workerCount
        if targetSlot == workerSlot:
            return False
        if peerChannel is None or targetSlot >= len(peerAddresses):
            raise RuntimeError(f"No direct IPC channel for data worker {targetSlot}.")
        peerChannel.sendDataTo(
            MSG_DATA_IN,
            addr,
            data,
            peerAddresses[targetSlot],
        )
        return True
    channel.sendData(MSG_PACKET_TO_COMM, addr, data)
    return True


class SessionDistributor:
    def __init__(self, vpn, channels:list[IpcChannel]):
        self._vpn = vpn
        self._channels = channels
        self._exported:dict[tuple[str, int], tuple[object, str | None]] = {}
        self._sessionPayloads:dict[tuple[str, int], dict] = {}
        self._pendingSessionAcks:dict[tuple[str, int], tuple[int, set[int]]] = {}
        self._pendingSessionAdds:dict[tuple[str, int], set[int]] = {}
        self._readySessions:dict[tuple[str, int], int] = {}
        self._pendingReadyMessages:dict[tuple[str, int], set[int]] = {}
        self._nextSessionGeneration = 0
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
        self._nextSessionGeneration += 1
        generation = self._nextSessionGeneration
        payload = {
            "addr": addr,
            "generation": generation,
            "publicKeyBytes": secureNet.confirmedAddrsToPublicKeys[addr].publicKeyBytes,
            "virtualIp": virtualIp,
            "node": None if node is None else (
                node.ip,
                node.port,
                node.publicKey.publicKeyBytes
            ),
            "encrypterState": exportEncrypterState(encrypter),
        }
        self._sessionPayloads[addr] = payload
        self._pendingSessionAcks[addr] = (
            generation,
            set(range(len(self._channels))),
        )
        self._pendingSessionAdds[addr] = set()
        self._readySessions.pop(addr, None)
        self._pendingReadyMessages.pop(addr, None)
        for slot, channel in enumerate(self._channels):
            if not channel.sendControl(MSG_SESSION_ADD, payload):
                self._pendingSessionAdds[addr].add(slot)
        self._exported[addr] = (encrypter, virtualIp)

    def _ackSession(self, payload:dict, channel:IpcChannel) -> None:
        addr = payload["addr"]
        generation = payload["generation"]
        workerSlot = self._channels.index(channel)
        if payload["workerSlot"] != workerSlot:
            raise ValueError("Session acknowledgement came from the wrong worker.")
        pending = self._pendingSessionAcks.get(addr)
        if (
            pending is None
            or pending[0] != generation
            or workerSlot not in pending[1]
        ):
            return
        pending[1].remove(workerSlot)
        if pending[1]:
            return

        self._pendingSessionAcks.pop(addr, None)
        self._readySessions[addr] = generation
        pendingMessages = set(range(len(self._channels)))
        self._pendingReadyMessages[addr] = pendingMessages
        readyPayload = {"addr": addr, "generation": generation}
        for slot, channel in enumerate(self._channels):
            if channel.sendControl(MSG_SESSION_READY, readyPayload):
                pendingMessages.discard(slot)
        if not pendingMessages:
            self._pendingReadyMessages.pop(addr, None)

    def _retrySessionMessages(self) -> None:
        for addr, slots in list(self._pendingSessionAdds.items()):
            payload = self._sessionPayloads[addr]
            for slot in tuple(slots):
                if self._channels[slot].sendControl(MSG_SESSION_ADD, payload):
                    slots.discard(slot)
            if not slots:
                self._pendingSessionAdds.pop(addr, None)
        for addr, slots in list(self._pendingReadyMessages.items()):
            payload = {
                "addr": addr,
                "generation": self._readySessions[addr],
            }
            for slot in tuple(slots):
                if self._channels[slot].sendControl(MSG_SESSION_READY, payload):
                    slots.discard(slot)
            if not slots:
                self._pendingReadyMessages.pop(addr, None)

    def _routeMainData(self, data:bytes, addr:tuple[str, int]) -> bool:
        seq = secureMainDataSequence(data)
        if (
            seq is None
            or not self._channels
            or addr not in self._secureNet._encrypters
        ):
            return False
        exported = self._exported.get(addr)
        virtualIp, _ = self._nodeForAddr(addr)
        if exported is None or exported[0] is not self._secureNet._encrypters[addr] or (
            virtualIp is not None and exported[1] != virtualIp
        ):
            self._sendSessionAdd(addr)
        slot = seq % len(self._channels)
        if slot in self._pendingSessionAdds.get(addr, set()):
            payload = self._sessionPayloads[addr]
            if not self._channels[slot].sendControl(MSG_SESSION_ADD, payload):
                return True
            self._pendingSessionAdds[addr].discard(slot)
            if not self._pendingSessionAdds[addr]:
                self._pendingSessionAdds.pop(addr, None)
        self._channels[slot].sendData(MSG_DATA_IN, addr, data)
        return True

    def intercept(self, data:bytes, addr:tuple[str, int]) -> bool:
        return self._routeMainData(data, addr)

    async def syncLoop(self, intervalSeconds:float) -> None:
        while True:
            await asyncio.sleep(intervalSeconds)
            secureNet = self._secureNet
            for addr, encrypter in list(secureNet._encrypters.items()):
                exported = self._exported.get(addr)
                if exported is None:
                    self._sendSessionAdd(addr)
                    continue
                virtualIp, _ = self._nodeForAddr(addr)
                if exported[0] is not encrypter or (
                    virtualIp is not None and exported[1] != virtualIp
                ):
                    self._sendSessionAdd(addr)
            for addr in list(self._exported):
                if addr not in secureNet._encrypters:
                    self._exported.pop(addr, None)
                    self._sessionPayloads.pop(addr, None)
                    self._pendingSessionAcks.pop(addr, None)
                    self._pendingSessionAdds.pop(addr, None)
                    self._readySessions.pop(addr, None)
                    self._pendingReadyMessages.pop(addr, None)
                    for channel in self._channels:
                        channel.sendControl(MSG_SESSION_REMOVE, {"addr": addr})
            self._retrySessionMessages()
            dropCount = sum(channel.sendDropCount for channel in self._channels)
            if dropCount > self._reportedDropCount:
                self._reportedDropCount = dropCount
                self._vpn._logger.warning(
                    "Dropped IPC packets (comm to data): %d", dropCount
                )

    async def dataOutLoop(self, channel:IpcChannel) -> None:
        while True:
            for msgType, addr, payload in await channel.recvBatch():
                if msgType == MSG_SESSION_ACK:
                    if addr is not None or not isinstance(payload, dict):
                        raise ValueError("Invalid session acknowledgement over IPC.")
                    self._ackSession(payload, channel)
                    continue
                if addr is None or not isinstance(payload, bytes):
                    raise ValueError("Invalid message received over IPC.")
                if msgType == MSG_DATA_OUT:
                    self._vpn._runner.net.sendTo(payload, addr)
                elif msgType == MSG_PACKET_TO_COMM:
                    if not self._routeMainData(payload, addr):
                        await self._vpn._runner.baseUserNet.handle(payload, addr)
                elif msgType == MSG_SECURE_OUT:
                    result = self._vpn._runner.secureNet.sendToSecure(payload, addr)
                    if result != self._vpn._runner.secureNet.SendToSecureResult.SUCCESS:
                        self._vpn._logger.warning(
                            "Failed to send secure packet to %s:%s: %s.",
                            addr[0],
                            addr[1],
                            result.name,
                        )
                else:
                    raise ValueError(f"Unexpected IPC message type: {msgType}.")


def installSession(vpn, payload:dict) -> None:
    secureNet = vpn._runner.secureNet
    addr = payload["addr"]
    secureNet._encrypters[addr] = importEncrypterState(payload["encrypterState"])
    secureNet._confirmedAddrsToMLDSA65PublicKeys[addr] = HashableMLDSA65PublicKey(
        payload["publicKeyBytes"]
    )
    nodeTuple = payload["node"]
    if nodeTuple is not None and payload["virtualIp"] is not None:
        ip, port, publicKeyBytes = nodeTuple
        vpn._virtualIpToNode[payload["virtualIp"]] = NodeIdentify(
            ip=ip,
            port=port,
            publicKey=HashableMLDSA65PublicKey(publicKeyBytes)
        )


def removeSession(vpn, payload:dict) -> None:
    secureNet = vpn._runner.secureNet
    addr = payload["addr"]
    secureNet._encrypters.pop(addr, None)
    secureNet._confirmedAddrsToMLDSA65PublicKeys.pop(addr, None)
    for virtualIp, node in list(vpn._virtualIpToNode.items()):
        if node.addr == addr:
            vpn._virtualIpToNode.pop(virtualIp, None)


async def dataWorkerIpcLoop(
    vpn,
    channels:list[IpcChannel],
    communicationChannel:IpcChannel,
    workerSlot:int,
    sessionGenerations:dict[tuple[str, int], int],
    readyGenerations:dict[tuple[str, int], int],
) -> None:
    reportedDropCount = 0

    async def readLoop(channel:IpcChannel) -> None:
        nonlocal reportedDropCount
        while True:
            for msgType, addr, payload in await channel.recvBatch():
                if msgType == MSG_DATA_IN:
                    if addr is None or not isinstance(payload, bytes):
                        raise ValueError("Invalid data packet received over IPC.")
                    await vpn._runner.baseUserNet.handle(payload, addr)
                    generation = sessionGenerations.get(addr)
                    if (
                        generation is not None
                        and readyGenerations.get(addr) != generation
                    ):
                        communicationChannel.sendControl(
                            MSG_SESSION_ACK,
                            {
                                "addr": addr,
                                "generation": generation,
                                "workerSlot": workerSlot,
                            },
                        )
                elif msgType == MSG_SESSION_ADD:
                    if channel is not communicationChannel or not isinstance(payload, dict):
                        raise ValueError("Invalid session addition over IPC.")
                    addr = payload["addr"]
                    generation = payload["generation"]
                    if sessionGenerations.get(addr) != generation:
                        installSession(vpn, payload)
                        sessionGenerations[addr] = generation
                        readyGenerations.pop(addr, None)
                    communicationChannel.sendControl(
                        MSG_SESSION_ACK,
                        {
                            "addr": addr,
                            "generation": generation,
                            "workerSlot": workerSlot,
                        },
                    )
                elif msgType == MSG_SESSION_READY:
                    if channel is not communicationChannel or not isinstance(payload, dict):
                        raise ValueError("Invalid session readiness message over IPC.")
                    addr = payload["addr"]
                    generation = payload["generation"]
                    if sessionGenerations.get(addr) == generation:
                        readyGenerations[addr] = generation
                elif msgType == MSG_SESSION_REMOVE:
                    if channel is not communicationChannel or not isinstance(payload, dict):
                        raise ValueError("Invalid session removal over IPC.")
                    addr = payload["addr"]
                    removeSession(vpn, payload)
                    sessionGenerations.pop(addr, None)
                    readyGenerations.pop(addr, None)
                else:
                    raise ValueError(f"Unexpected IPC message type: {msgType}.")
            dropCount = sum(channel.sendDropCount for channel in channels)
            if dropCount > reportedDropCount:
                reportedDropCount = dropCount
                vpn._logger.warning(
                    "Dropped IPC packets (data workers): %d", reportedDropCount
                )

    tasks = [asyncio.create_task(readLoop(channel)) for channel in channels]
    try:
        await asyncio.gather(*tasks)
    finally:
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
