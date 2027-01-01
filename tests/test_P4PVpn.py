import asyncio
from unittest.mock import AsyncMock

import pytest

from P4PCore.P4PRunner import P4PRunner
from P4PCore.common.model.NodeIdentify import NodeIdentify
from P4PCore.plugin.append.nodeDht.NodeDHT import NodeDHT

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
    tun = tunDevice or MockTunDevice()
    vpn = P4PVpn(
        runner,
        nodeDht,
        heartbeatIntervalSeconds=0.1,
        heartbeatTimeoutSeconds=0.1,
        networksNodePublicKeys=set(keySet or ()),
        tunDevice=tun,
    )
    return runner, nodeDht, vpn, tun

@pytest.mark.asyncio
async def testDhtFindStartsSecureHelloForAllowedPeer():
    seedRunner, seedDht, seedVpn, _ = _makeRealVpn()
    joiningRunner, joiningDht, joiningVpn, _ = _makeRealVpn({seedRunner.signer.publicKey})
    seedVpn._networksNodePublicKeyBytes.add(joiningRunner.signer.publicKey.publicKeyBytes)
    joiningVpn._networksNodePublicKeyBytes.add(seedRunner.signer.publicKey.publicKeyBytes)

    await seedVpn.begin()
    await joiningVpn.begin()

    seedDht.addNode(NodeIdentify(
        ip="127.0.0.1",
        port=joiningRunner.net._protocolV4.transport.get_extra_info("sockname")[1],
        publicKey=joiningRunner.signer.publicKey,
    ))
    joiningDht.addNode(NodeIdentify(
        ip="127.0.0.1",
        port=seedRunner.net._protocolV4.transport.get_extra_info("sockname")[1],
        publicKey=seedRunner.signer.publicKey,
    ))
    await asyncio.sleep(0.3)

    assert joiningRunner.secureNet.confirmedAddrsToPublicKeys
    assert AddrConverter.publicKeyToIp(seedRunner.signer.publicKey) in joiningVpn._virtualIpToNode

    await joiningVpn.end()
    await seedVpn.end()


@pytest.mark.asyncio
async def testDhtFindCanBeCancelled():
    runner, dht, vpn, _ = _makeRealVpn()
    publicKey = runner.signer.publicKey
    vpn.networksNodePublicKeyBytes.add(publicKey.publicKeyBytes)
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

    with pytest.raises(asyncio.CancelledError):
        dhtTask.cancel()
        await dhtTask


@pytest.mark.asyncio
async def testCompletedDhtFindTaskIsRemoved():
    runner, dht, vpn, _ = _makeRealVpn()
    publicKey = runner.signer.publicKey
    vpn.networksNodePublicKeyBytes.add(publicKey.publicKeyBytes)
    node = NodeIdentify(
        ip="127.0.0.1",
        port=4000,
        publicKey=publicKey,
    )
    runner.begin = AsyncMock()
    dht.begin = AsyncMock()
    dht.findNodeDirectly = AsyncMock(return_value=node)
    vpn._connectToNode = AsyncMock()

    await vpn.begin()
    await asyncio.sleep(0)
    await asyncio.sleep(0)

    assert publicKey.publicKeyBytes not in vpn._dhtFindNodeTasks
    vpn._connectToNode.assert_awaited_once_with(node)

    await vpn.end()


@pytest.mark.asyncio
async def testSecurePacketFromTunIsRoutedOverRealSecureNet():
    seedRunner, seedDht, seedVpn, seedTun = _makeRealVpn()
    joiningRunner, joiningDht, joiningVpn, _ = _makeRealVpn(
        {seedRunner.signer.publicKey}
    )
    seedVpn._heartbeatIntervalSeconds = 1.0
    seedVpn._heartbeatTimeoutSeconds = 1.0
    joiningVpn._heartbeatIntervalSeconds = 1.0
    joiningVpn._heartbeatTimeoutSeconds = 1.0
    seedVpn._networksNodePublicKeyBytes.add(joiningRunner.signer.publicKey.publicKeyBytes)
    joiningVpn._networksNodePublicKeyBytes.add(seedRunner.signer.publicKey.publicKeyBytes)

    await seedVpn.begin()
    await joiningVpn.begin()

    remoteNode = NodeIdentify(
        ip="127.0.0.1",
        port=seedRunner.net._protocolV4.transport.get_extra_info("sockname")[1],
        publicKey=seedRunner.signer.publicKey,
    )
    assert await joiningRunner.secureNet.hello(remoteNode) == joiningRunner.secureNet.HelloResult.SUCCESS
    await asyncio.sleep(0.2)

    destIp = AddrConverter.publicKeyToIp(seedRunner.signer.publicKey)
    joiningVpn._virtualIpToNode[destIp] = remoteNode
    payload = b"hello-from-vpn"

    joiningVpn._onTunPacket(destIp, payload)
    await asyncio.sleep(0.2)

    assert seedTun.writes == [payload]

    await joiningVpn.end()
    await seedVpn.end()


@pytest.mark.asyncio
async def testHeartbeatFailureRemovesMappingAndDisconnects():
    seedRunner, seedDht, seedVpn, _ = _makeRealVpn()
    joiningRunner, joiningDht, joiningVpn, _ = _makeRealVpn({seedRunner.signer.publicKey})
    seedVpn._networksNodePublicKeyBytes.add(joiningRunner.signer.publicKey.publicKeyBytes)
    joiningVpn._networksNodePublicKeyBytes.add(seedRunner.signer.publicKey.publicKeyBytes)

    await seedVpn.begin()
    await joiningVpn.begin()

    remoteNode = NodeIdentify(
        ip="127.0.0.1",
        port=seedRunner.net._protocolV4.transport.get_extra_info("sockname")[1],
        publicKey=seedRunner.signer.publicKey,
    )
    assert await joiningRunner.secureNet.hello(remoteNode) == joiningRunner.secureNet.HelloResult.SUCCESS
    await asyncio.sleep(0.2)

    joiningRunner.pingPongNet.ping = AsyncMock(return_value=None)
    joiningVpn._virtualIpToNode[AddrConverter.publicKeyToIp(remoteNode.publicKey)] = remoteNode

    await joiningVpn._heartbeat(remoteNode)

    assert AddrConverter.publicKeyToIp(seedRunner.signer.publicKey) not in joiningVpn._virtualIpToNode

    await joiningVpn.end()
    await seedVpn.end()