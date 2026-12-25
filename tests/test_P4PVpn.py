import asyncio
from unittest.mock import AsyncMock

import pytest

from P4PCore.P4PRunner import P4PRunner
from P4PCore.common.model.NodeIdentify import NodeIdentify
from P4PCore.plugin.append.nodeDht.NodeDHT import NodeDHT
from P4PCore.plugin.append.nodeGossiper.NodeGossiper import NodeGossiper
from P4PCore.plugin.append.nodeGossiper.event.NodeAddedToGossiperEvent import NodeAddedToGossiperEvent

from P4PVpn.P4PVpn import VPN_PACKET_FLAG, P4PVpn
from P4PVpn.util import AddrConverter


class MockTunDevice:
    def __init__(self):
        self.started = False
        self.ended = False
        self.writes = []

    def begin(self):
        self.started = True

    def end(self):
        self.ended = True

    def write(self, data: bytes):
        self.writes.append(data)


def _makeRealVpn(keySet=None, tunDevice=None):
    runner = P4PRunner()
    nodeDht = NodeDHT(runner,)
    nodeGossiper = NodeGossiper(runner, syncIntervalSeconds=0.05)
    tun = tunDevice or MockTunDevice()
    vpn = P4PVpn(
        runner,
        nodeDht,
        nodeGossiper,
        heartbeatIntervalSeconds=0.1,
        heartbeatTimeoutSeconds=0.1,
        networksNodePublicKeys=set(keySet or ()),
        tunDevice=tun,
    )
    return runner, nodeDht, nodeGossiper, vpn, tun

@pytest.mark.asyncio
async def testNodeDiscoveryEventStartsSecureHelloForAllowedPeer():
    seedRunner, seedDht, seedGossiper, seedVpn, _ = _makeRealVpn()
    joiningRunner, joiningDht, joiningGossiper, joiningVpn, _ = _makeRealVpn({seedRunner.ed25519Signer.publicKey})
    seedVpn._networksNodePublicKeyBytes.add(joiningRunner.ed25519Signer.publicKey.publicKeyBytes)
    joiningVpn._networksNodePublicKeyBytes.add(seedRunner.ed25519Signer.publicKey.publicKeyBytes)

    await seedVpn.begin()
    await joiningVpn.begin()

    remoteNode = NodeIdentify(
        ip="127.0.0.1",
        port=seedRunner.net._protocolV4.transport.get_extra_info("sockname")[1],
        hashableEd25519PublicKey=seedRunner.ed25519Signer.publicKey,
    )
    event = NodeAddedToGossiperEvent(remoteNode)

    joiningVpn.onNodeAddedToGossiper(event)
    await asyncio.sleep(0.3)

    assert joiningRunner.secureNet.confirmedAddrsToEd25519PublicKeys
    assert AddrConverter.ed25519PublicKeyToIp(seedRunner.ed25519Signer.publicKey) in joiningVpn._virtualIpToNode

    await joiningVpn.end()
    await seedVpn.end()


@pytest.mark.asyncio
async def testNodeDiscoveryEventCancelsDhtFindForAllowedPeer():
    runner, dht, nodeGossiper, vpn, _ = _makeRealVpn()
    publicKey = runner.ed25519Signer.publicKey
    vpn.networksNodePublicKeyBytes.add(publicKey.publicKeyBytes)
    node = NodeIdentify(
        ip="127.0.0.1",
        port=4000,
        hashableEd25519PublicKey=publicKey,
    )
    findNodeStarted = asyncio.Event()

    async def waitForFindNode(*args):
        findNodeStarted.set()
        await asyncio.Future()

    dht.findNodeDirectly = AsyncMock(side_effect=waitForFindNode)
    vpn._connectToNode = AsyncMock()
    dhtTask = asyncio.create_task(
        vpn._findNodeDHTAndPutConnectQueue(publicKey, 1.0)
    )
    vpn._dhtFindNodeTasks[publicKey.publicKeyBytes] = dhtTask
    await findNodeStarted.wait()

    vpn.onNodeAddedToGossiper(NodeAddedToGossiperEvent(node))

    with pytest.raises(asyncio.CancelledError):
        await dhtTask

    connectionTask = vpn._secureConnectionTasks[node.addr]
    await connectionTask
    vpn._connectToNode.assert_awaited_once_with(node)


@pytest.mark.asyncio
async def testCompletedDhtFindTaskIsRemoved():
    runner, dht, nodeGossiper, vpn, _ = _makeRealVpn()
    publicKey = runner.ed25519Signer.publicKey
    vpn.networksNodePublicKeyBytes.add(publicKey.publicKeyBytes)
    node = NodeIdentify(
        ip="127.0.0.1",
        port=4000,
        hashableEd25519PublicKey=publicKey,
    )
    runner.begin = AsyncMock()
    dht.begin = AsyncMock()
    dht.findNodeDirectly = AsyncMock(return_value=node)
    nodeGossiper.begin = AsyncMock()
    vpn._connectToNode = AsyncMock()

    await vpn.begin()
    await asyncio.sleep(0)
    await asyncio.sleep(0)

    assert publicKey.publicKeyBytes not in vpn._dhtFindNodeTasks
    vpn._connectToNode.assert_awaited_once_with(node)

    await vpn.end()


@pytest.mark.asyncio
async def testSecurePacketFromTunIsRoutedOverRealSecureNet():
    seedRunner, seedDht, seedGossiper, seedVpn, seedTun = _makeRealVpn()
    joiningRunner, joiningDht, joiningGossiper, joiningVpn, _ = _makeRealVpn(
        {seedRunner.ed25519Signer.publicKey}
    )
    seedVpn._heartbeatIntervalSeconds = 1.0
    seedVpn._heartbeatTimeoutSeconds = 1.0
    joiningVpn._heartbeatIntervalSeconds = 1.0
    joiningVpn._heartbeatTimeoutSeconds = 1.0
    seedVpn._networksNodePublicKeyBytes.add(joiningRunner.ed25519Signer.publicKey.publicKeyBytes)
    joiningVpn._networksNodePublicKeyBytes.add(seedRunner.ed25519Signer.publicKey.publicKeyBytes)

    await seedVpn.begin()
    await joiningVpn.begin()

    remoteNode = NodeIdentify(
        ip="127.0.0.1",
        port=seedRunner.net._protocolV4.transport.get_extra_info("sockname")[1],
        hashableEd25519PublicKey=seedRunner.ed25519Signer.publicKey,
    )
    assert await joiningRunner.secureNet.hello(remoteNode) == joiningRunner.secureNet.HelloResult.SUCCESS
    await asyncio.sleep(0.2)

    destIp = AddrConverter.ed25519PublicKeyToIp(seedRunner.ed25519Signer.publicKey)
    joiningVpn._virtualIpToNode[destIp] = remoteNode
    payload = b"hello-from-vpn"

    joiningVpn._onTunPacket(destIp, payload)
    await asyncio.sleep(0.2)

    assert seedTun.writes == [payload]

    await joiningVpn.end()
    await seedVpn.end()


@pytest.mark.asyncio
async def testHeartbeatFailureRemovesMappingAndDisconnects():
    seedRunner, seedDht, seedGossiper, seedVpn, _ = _makeRealVpn()
    joiningRunner, joiningDht, joiningGossiper, joiningVpn, _ = _makeRealVpn({seedRunner.ed25519Signer.publicKey})
    seedVpn._networksNodePublicKeyBytes.add(joiningRunner.ed25519Signer.publicKey.publicKeyBytes)
    joiningVpn._networksNodePublicKeyBytes.add(seedRunner.ed25519Signer.publicKey.publicKeyBytes)

    await seedVpn.begin()
    await joiningVpn.begin()

    remoteNode = NodeIdentify(
        ip="127.0.0.1",
        port=seedRunner.net._protocolV4.transport.get_extra_info("sockname")[1],
        hashableEd25519PublicKey=seedRunner.ed25519Signer.publicKey,
    )
    assert await joiningRunner.secureNet.hello(remoteNode) == joiningRunner.secureNet.HelloResult.SUCCESS
    await asyncio.sleep(0.2)

    joiningRunner.pingPongNet.ping = AsyncMock(return_value=None)
    joiningVpn._virtualIpToNode[AddrConverter.ed25519PublicKeyToIp(remoteNode.hashableEd25519PublicKey)] = remoteNode

    await joiningVpn._heartbeat(remoteNode)

    assert AddrConverter.ed25519PublicKeyToIp(seedRunner.ed25519Signer.publicKey) not in joiningVpn._virtualIpToNode

    await joiningVpn.end()
    await seedVpn.end()