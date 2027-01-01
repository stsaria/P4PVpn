import os
import socket
from types import SimpleNamespace

import pytest

from P4PCore.P4PRunner import P4PRunner
from P4PCore.core.model.Encrypter import EncrypterOnFirstNode, EncrypterOnSecondNode
from P4PCore.core.protocol.Protocol import ModeFlag, PacketFlag

from P4PVpn.util.Ipc import (
    IpcChannel,
    MSG_DATA_IN,
    MSG_PACKET_TO_COMM,
    MSG_SECURE_OUT,
    MSG_SESSION_READY,
)
from P4PVpn.util.MultiProc import createReusePortSockets, createWorkerIpcSockets
from P4PVpn.util.SessionSync import (
    SessionDistributor,
    dataWorkerPacketInterceptor,
    exportEncrypterState,
    importEncrypterState,
)


def _secureDataPacket(seq:int) -> bytes:
    return (
        bytes((PacketFlag.SECURE, ModeFlag.MAIN_DATA))
        + seq.to_bytes(8, "big")
        + b"encrypted"
    )


class _FakeChannel:
    def __init__(self):
        self.data = []
        self.controls = []
        self.sendDropCount = 0

    def sendData(self, msgType:int, addr:tuple[str, int], packet:bytes) -> bool:
        self.data.append((msgType, addr, packet))
        return True

    def sendControl(self, msgType:int, payload:dict) -> bool:
        self.controls.append((msgType, payload))
        return True

    def sendDataTo(
        self,
        msgType:int,
        addr:tuple[str, int],
        packet:bytes,
        targetAddress:str | bytes,
    ) -> bool:
        self.data.append((msgType, addr, packet, targetAddress))
        return True


def testSessionDistributorRoutesBySequenceModuloDataWorkerCount():
    addr = ("127.0.0.1", 4000)
    encrypter = object()
    channels = [_FakeChannel() for _ in range(3)]
    distributor = SessionDistributor(
        SimpleNamespace(
            _runner=SimpleNamespace(
                secureNet=SimpleNamespace(_encrypters={addr: encrypter})
            ),
            _virtualIpToNode={},
        ),
        channels,
    )
    distributor._exported[addr] = (encrypter, None)

    for seq in range(1, 13):
        assert distributor.intercept(_secureDataPacket(seq), addr)
        slot = seq % len(channels)
        assert channels[slot].data[-1] == (
            1,
            addr,
            _secureDataPacket(seq),
        )


def testSessionIsMarkedReadyAfterEveryWorkerAcknowledges():
    addr = ("127.0.0.1", 4000)
    encrypter = EncrypterOnFirstNode(32)
    peerEncrypter = EncrypterOnSecondNode(encrypter.salt, 32)
    encrypter.derive(peerEncrypter.derive(encrypter.myHybridKEMPublicKeyBytes))
    publicKeyBytes = b"\x33" * 1952
    channels = [_FakeChannel(), _FakeChannel()]
    vpn = SimpleNamespace(
        _runner=SimpleNamespace(
            secureNet=SimpleNamespace(
                _encrypters={addr: encrypter},
                confirmedAddrsToPublicKeys={
                    addr: SimpleNamespace(publicKeyBytes=publicKeyBytes)
                },
                _confirmedAddrsToMLDSA65PublicKeys={
                    addr: SimpleNamespace(publicKeyBytes=publicKeyBytes)
                },
            )
        ),
        _virtualIpToNode={},
    )
    distributor = SessionDistributor(vpn, channels)
    distributor._sendSessionAdd(addr)
    generation = distributor._sessionPayloads[addr]["generation"]

    distributor._ackSession(
        {"addr": addr, "generation": generation, "workerSlot": 0},
        channels[0],
    )
    assert all(
        all(msgType != MSG_SESSION_READY for msgType, _ in channel.controls)
        for channel in channels
    )

    distributor._ackSession(
        {"addr": addr, "generation": generation, "workerSlot": 1},
        channels[1],
    )

    assert all(
        channel.controls[-1][0] == MSG_SESSION_READY
        for channel in channels
    )


@pytest.mark.parametrize("workerSlot", range(3))
def testDataWorkerKeepsOnlyItsSequenceResidue(workerSlot:int):
    channel = _FakeChannel()
    peerChannel = _FakeChannel()
    addr = ("127.0.0.1", 4000)
    packet = _secureDataPacket(7)
    sessionGenerations = {addr: 1}
    readyGenerations = {addr: 1}
    peerAddresses = [f"worker-{slot}" for slot in range(3)]

    intercepted = dataWorkerPacketInterceptor(
        packet,
        addr,
        channel,
        peerChannel,
        peerAddresses,
        sessionGenerations,
        readyGenerations,
        workerSlot,
        3,
    )

    assert intercepted is (7 % 3 != workerSlot)
    assert bool(peerChannel.data) is intercepted
    if intercepted:
        assert channel.data == []
        assert peerChannel.data == [(
            MSG_DATA_IN,
            addr,
            packet,
            peerAddresses[7 % 3],
        )]
    else:
        assert peerChannel.data == []


def testDataWorkerForwardsStatefulPacketsToCommunicationWorker():
    channel = _FakeChannel()
    addr = ("127.0.0.1", 4000)
    packet = bytes((PacketFlag.USER,)) + b"gossip"

    assert dataWorkerPacketInterceptor(
        packet,
        addr,
        channel,
        None,
        {},
        {},
        {},
        0,
        2,
    )
    assert channel.data == [(MSG_PACKET_TO_COMM, addr, packet)]


def testDataWorkerWaitsForSessionReadinessBeforeDirectRouting():
    channel = _FakeChannel()
    peerChannel = _FakeChannel()
    addr = ("127.0.0.1", 4000)
    packet = _secureDataPacket(7)

    assert dataWorkerPacketInterceptor(
        packet,
        addr,
        channel,
        peerChannel,
        ["worker-0", "worker-1"],
        {},
        {},
        0,
        2,
    )

    assert channel.data == [(MSG_PACKET_TO_COMM, addr, packet)]
    assert peerChannel.data == []


def testEncrypterIpcSnapshotPreservesSequenceState():
    first = EncrypterOnFirstNode(32)
    second = EncrypterOnSecondNode(first.salt, 32)
    first.derive(second.derive(first.myHybridKEMPublicKeyBytes))
    first._seq = 12
    first._otherPartySeq = 9
    first._otherPartySeqBitmap = 0b10101

    imported = importEncrypterState(exportEncrypterState(first))

    assert imported._otherPartySeq == 9
    assert imported._otherPartySeqBitmap == 0b10101
    assert imported._salt == first.salt
    assert imported._sharedSecret == first._sharedSecret
    assert imported._encryptNoncePrefix == first._encryptNoncePrefix
    assert imported._decryptNoncePrefix == first._decryptNoncePrefix
    assert imported.encrypt(b"payload") == first.encrypt(b"payload")


def testEncrypterIpcSnapshotRejectsLegacyState():
    with pytest.raises(ValueError, match="Unsupported or legacy"):
        importEncrypterState({
            "myX25519PrivateKeyBytes": b"\x00" * 32,
            "otherPartyX25519PublicKeyBytes": b"\x00" * 32,
        })


def testEncrypterIpcSnapshotPreservesReplayWindowAndNoncePrefix():
    first = EncrypterOnFirstNode(32)
    second = EncrypterOnSecondNode(first.salt, 32)
    first.derive(second.derive(first.myHybridKEMPublicKeyBytes))
    first._otherPartySeq = 10
    first._otherPartySeqBitmap = 0b10101

    imported = importEncrypterState(exportEncrypterState(first))

    assert imported._decryptNoncePrefix == first._decryptNoncePrefix
    assert imported._otherPartySeqBitmap == 0b10101
    assert imported.decrypt(b"invalid", 10) is None


@pytest.mark.asyncio
@pytest.mark.parametrize("msgType", (MSG_PACKET_TO_COMM, MSG_SECURE_OUT))
async def testIpcParsesAdditionalPacketMessageTypes(msgType:int):
    senderSocket, receiverSocket = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
    sender = IpcChannel(senderSocket)
    receiver = IpcChannel(receiverSocket)
    addr = ("127.0.0.1", 4000)
    packet = b"data"
    try:
        assert sender.sendData(msgType, addr, packet)
        assert await receiver.recv() == (msgType, addr, packet)
    finally:
        sender.close()
        receiver.close()


@pytest.mark.asyncio
async def testIpcSendsDirectlyToAnotherWorker():
    addresses, sockets = createWorkerIpcSockets(2, os.getpid())
    senderSocket, receiverSocket = sockets
    sender = IpcChannel(senderSocket)
    receiver = IpcChannel(receiverSocket)
    addr = ("127.0.0.1", 4000)
    packet = _secureDataPacket(5)
    try:
        assert sender.sendDataTo(MSG_DATA_IN, addr, packet, addresses[1])
        assert await receiver.recv() == (MSG_DATA_IN, addr, packet)
    finally:
        sender.close()
        receiver.close()


def testInitialReusePortSocketsShareAnEphemeralPort():
    port, sockV4, sockV6 = createReusePortSockets("127.0.0.1", "::1")
    try:
        assert sockV4.getsockname()[1] == port
        assert sockV6.getsockname()[1] == port
        assert port > 0
    finally:
        sockV4.close()
        sockV6.close()


def testWorkerIpcSocketsAreUniquelyAddressed():
    addresses, sockets = createWorkerIpcSockets(3, 12345)
    try:
        assert len(addresses) == 3
        assert len(set(addresses)) == 3
        assert len(sockets) == 3
        assert all(sock.getsockname() == address for sock, address in zip(sockets, addresses))
    finally:
        for sock in sockets:
            sock.close()


@pytest.mark.asyncio
async def testRunnersBindSeedAndSharedReusePortSockets():
    port, sockV4, sockV6 = createReusePortSockets("127.0.0.1", "::1")
    firstRunner = P4PRunner(
        netV4ListeningAddr=("127.0.0.1", port),
        netV6ListeningAddr=("::1", port),
        netReusePort=True,
    )
    secondRunner = P4PRunner(
        netV4ListeningAddr=("127.0.0.1", port),
        netV6ListeningAddr=("::1", port),
        netReusePort=True,
    )
    socketsByFamily = {socket.AF_INET: sockV4, socket.AF_INET6: sockV6}

    def useInitialSocket(family:int, addr:tuple[str, int]) -> socket.socket:
        initialSocket = socketsByFamily.pop(family)
        assert initialSocket.getsockname()[1] == addr[1]
        return initialSocket

    firstRunner.net._makeSocket = useInitialSocket
    try:
        await firstRunner.begin()
        await secondRunner.begin()
        assert firstRunner.net._protocolV4.transport.get_extra_info("sockname")[1] == port
        assert secondRunner.net._protocolV4.transport.get_extra_info("sockname")[1] == port
    finally:
        await firstRunner.end()
        await secondRunner.end()
        for initialSocket in socketsByFamily.values():
            initialSocket.close()
