import asyncio
from asyncio import Task
import random
from logging import Logger
import struct
import uuid

from P4PCore.P4PRunner import P4PRunner
from P4PCore.plugin.append.nodeDht.NodeDHT import NodeDHT
from P4PCore.plugin.append.nodeGossiper.NodeGossiper import NodeGossiper
from P4PCore.core.abstract.NetHandler import NetHandler
from P4PCore.common.model.HashableEd25519PublicKey import HashableEd25519PublicKey
from P4PCore.common.model.NodeIdentify import NodeIdentify
from P4PCore.common.manager.Events import EventListener
from P4PCore.core.event.SecureNetStartedToHelloOnRecver import SecureNetStartedToHelloOnRecver
from P4PCore.core.event.SecureNetFinishedToHelloOnRecverEvent import SecureNetFinishedToHelloOnRecverEvent, SecureNetFinishedToHelloOnRecverEventResult
from P4PCore.plugin.append.nodeGossiper.event.NodeAddedToGossiperEvent import NodeAddedToGossiperEvent
from P4PCore.core.protocol.Protocol import MAX_DATA_SIZE_ON_ENCRYPTED_AES_EXCLUDING_MAGIC

from P4PVpn.kernel.LinuxTunDevice import LinuxTunDevice
from P4PVpn.util import AddrConverter

VPN_PACKET_FLAG = uuid.UUID("c0f6b6cf-04d6-4f4a-9c95-4f770f7a8d1d").bytes
VPN_FRAGMENT_FLAG = b"\x01"
VPN_FRAGMENT_HEADER_SIZE = 13

class P4PVpn(NetHandler):
    def __init__(
        self,
        runner:P4PRunner,
        nodeDht:NodeDHT,
        nodeGossiper:NodeGossiper,
        heartbeatIntervalSeconds:float=5.0,
        heartbeatTimeoutSeconds:float=5.0,
        heartbeatAcceptFailureCount:int=3,
        dhtFindNodeRetryIntervalSeconds:float=1.0,
        connectRetryIntervalSeconds:float=10.0,
        networksNodePublicKeys:set[HashableEd25519PublicKey] | None=None,
        tunDevice:LinuxTunDevice | None=None,
        tunName:str="tun0",
        logger:Logger | None=None
    ):
        if heartbeatIntervalSeconds <= 0:
            raise ValueError("heartbeatIntervalSeconds > 0")
        if heartbeatTimeoutSeconds <= 0:
            raise ValueError("heartbeatTimeoutSeconds > 0")
        if heartbeatAcceptFailureCount <= 0:
            raise ValueError("heartbeatAcceptFailureCount > 0")
        if dhtFindNodeRetryIntervalSeconds < 0:
            raise ValueError("dhtFindNodeRetryIntervalSeconds >= 0")
        if connectRetryIntervalSeconds <= 0:
            raise ValueError("connectRetryIntervalSeconds > 0")

        self._runner:P4PRunner = runner
        self._dht = nodeDht
        self._nodeGossiper:NodeGossiper = nodeGossiper
        self._networksNodePublicKeyBytes:set[bytes] = set([k.publicKeyBytes for k in networksNodePublicKeys] or ())
        self._heartbeatIntervalSeconds:float = heartbeatIntervalSeconds
        self._heartbeatTimeoutSeconds:float = heartbeatTimeoutSeconds
        self._heartbeatAcceptFailureCount:int = heartbeatAcceptFailureCount
        self._dhtFindNodeRetryIntervalSeconds:float = dhtFindNodeRetryIntervalSeconds
        self._connectRetryIntervalSeconds:float = connectRetryIntervalSeconds
        self._heartbeatTasks:dict[tuple[str, int], Task[None]] = {}
        self._secureConnectionTasks:dict[tuple[str, int], Task[None]] = {}
        self._dhtFindNodeTasks:dict[bytes, Task[None]] = {}
        self._virtualIpToNode:dict[str, NodeIdentify] = {}
        self._receivedFragments:dict[
            tuple[tuple[str, int], bytes],
            tuple[int, dict[int, bytes]]
        ] = {}
        self._logger = logger or self._runner.getLogger("P4PVpn")

        self._tunDevice:LinuxTunDevice = tunDevice or LinuxTunDevice(
            AddrConverter.ed25519PublicKeyToIp(self._runner.ed25519Signer.publicKey),
            self._onTunPacket,
            ifname=tunName
        )
        self._runner.eventsManager.registerListener(self)
        if not self._runner.secureNet.registerHandler(self):
            raise Exception("Cannot register secure packet handler.")

    @property
    def networksNodePublicKeyBytes(self) -> set[bytes]:
        return self._networksNodePublicKeyBytes

    @EventListener
    async def onSecureNetStartedToHello(self, e:SecureNetStartedToHelloOnRecver) -> None:
        if e.hashableEd25519PublicKey.publicKeyBytes not in self._networksNodePublicKeyBytes:
            e.cancel()

    @EventListener
    def onNodeAddedToGossiper(self, e:NodeAddedToGossiperEvent) -> None:
        node = e.addedNodeIdentify
        if node is None or node.hashableEd25519PublicKey.publicKeyBytes not in self._networksNodePublicKeyBytes:
            return
        if node.addr in self._secureConnectionTasks:
            return

        self._logger.info(
            "Node added to gossiper. Connecting to %s:%s (%s).",
            node.ip,
            node.port,
            node.hashableEd25519PublicKey.publicKeyBytes.hex(),
        )
        if dhtTask := self._dhtFindNodeTasks.get(node.hashableEd25519PublicKey.publicKeyBytes):
            dhtTask.cancel()
        task = asyncio.create_task(self._connectToNode(node))
        self._secureConnectionTasks[node.addr] = task
        task.add_done_callback(
            lambda completedTask, addr=node.addr: self._secureConnectionTasks.pop(addr, None)
            if self._secureConnectionTasks.get(addr) is completedTask
            else None
        )

    @EventListener
    async def onSecureNetFinishedToHello(self, e:SecureNetFinishedToHelloOnRecverEvent) -> None:
        if e.result != SecureNetFinishedToHelloOnRecverEventResult.SUCCESS:
            self._logger.warning(
                "Incoming secure connection failed from %s:%s: %s.",
                e.addr[0],
                e.addr[1],
                e.result.name,
            )
            return

        publicKey = self._runner.secureNet.confirmedAddrsToEd25519PublicKeys.get(e.addr)
        if publicKey is None or publicKey.publicKeyBytes not in self._networksNodePublicKeyBytes:
            self._logger.warning(
                "Incoming secure connection from %s:%s is not allowed.",
                e.addr[0],
                e.addr[1],
            )
            self._runner.secureNet.bye(NodeIdentify(e.addr[0], e.addr[1], publicKey))
            return
        node = NodeIdentify(
            ip=e.addr[0],
            port=e.addr[1],
            hashableEd25519PublicKey=publicKey
        )
        self._logger.info(
            "Secure connection established with %s:%s (%s).",
            node.ip,
            node.port,
            publicKey.publicKeyBytes.hex(),
        )
        self._virtualIpToNode[AddrConverter.ed25519PublicKeyToIp(publicKey)] = node

        if e.addr in self._heartbeatTasks:
            return
        task = asyncio.create_task(self._heartbeat(node))
        self._heartbeatTasks[e.addr] = task
        task.add_done_callback(
            lambda completedTask, addr=e.addr: self._heartbeatTasks.pop(addr, None)
            if self._heartbeatTasks.get(addr) is completedTask
            else None
        )

    async def _connectToNode(self, node:NodeIdentify) -> None:
        while True:
            result = await self._runner.secureNet.hello(node)
            if result in (
                self._runner.secureNet.HelloResult.SUCCESS,
                self._runner.secureNet.HelloResult.ALREADY_CONNECTED,
            ):
                self._logger.info(
                    "Secure connection established with %s:%s (%s).",
                    node.ip,
                    node.port,
                    node.hashableEd25519PublicKey.publicKeyBytes.hex(),
                )
                self._virtualIpToNode[
                    AddrConverter.ed25519PublicKeyToIp(node.hashableEd25519PublicKey)
                ] = node
                if node.addr not in self._heartbeatTasks:
                    task = asyncio.create_task(self._heartbeat(node))
                    self._heartbeatTasks[node.addr] = task
                    task.add_done_callback(
                        lambda completedTask, addr=node.addr: self._heartbeatTasks.pop(addr, None)
                        if self._heartbeatTasks.get(addr) is completedTask
                        else None
                    )
                return
            self._logger.warning(
                "Secure connection failed for %s:%s (%s): %s. Retrying.",
                node.ip,
                node.port,
                node.hashableEd25519PublicKey.publicKeyBytes.hex(),
                result.name,
            )
            await asyncio.sleep(
                self._connectRetryIntervalSeconds
                + random.uniform(0, self._connectRetryIntervalSeconds)
            )

    async def _heartbeat(self, node:NodeIdentify) -> None:
        i = 0
        while (i < self._heartbeatAcceptFailureCount) and (node.addr in self._heartbeatTasks):
            i += 1
            if await self._runner.pingPongNet.ping(
                node.addr,
                timeoutSeconds=self._heartbeatTimeoutSeconds
            ) is not None:
                await asyncio.sleep(self._heartbeatIntervalSeconds)
                i = 0

        virtualIp = AddrConverter.ed25519PublicKeyToIp(node.hashableEd25519PublicKey)
        if self._virtualIpToNode.get(virtualIp) == node:
            self._virtualIpToNode.pop(virtualIp, None)
        self._logger.warning(
            "Secure connection lost with %s:%s (%s).",
            node.ip,
            node.port,
            node.hashableEd25519PublicKey.publicKeyBytes.hex(),
        )
        self._runner.secureNet.bye(node)
        if (
            node.hashableEd25519PublicKey.publicKeyBytes in self._networksNodePublicKeyBytes
            and node.addr not in self._secureConnectionTasks
        ):
            task = asyncio.create_task(self._connectToNode(node))
            self._secureConnectionTasks[node.addr] = task
            task.add_done_callback(
                lambda completedTask, addr=node.addr: self._secureConnectionTasks.pop(addr, None)
                if self._secureConnectionTasks.get(addr) is completedTask
                else None
            )

    def _onTunPacket(self, destIp:str, packet:bytes) -> None:
        node = self._virtualIpToNode.get(destIp)

        self._logger.debug(
            "VPN TX: dest=%s, node=%s, size=%d",
            destIp,
            node,
            len(packet),
        )

        if node is None:
            self._logger.debug("No VPN peer for destination %s", destIp)
            return
            
        maxPayloadSize = (
            MAX_DATA_SIZE_ON_ENCRYPTED_AES_EXCLUDING_MAGIC
            -len(self._runner.magic)
        )
        if len(VPN_PACKET_FLAG) + len(packet) <= maxPayloadSize:
            self._runner.secureNet.sendToSecure(VPN_PACKET_FLAG + packet, node)
            return

        blockSize = maxPayloadSize - len(VPN_PACKET_FLAG) - VPN_FRAGMENT_HEADER_SIZE
        if blockSize <= 0:
            raise ValueError("SecureNet payload is too small for VPN fragments.")
        fragmentId = uuid.uuid4().bytes[:8]
        fragmentCount = (len(packet) + blockSize - 1) // blockSize
        if fragmentCount > 0xffff:
            raise ValueError("TUN packet has too many fragments.")
        for fragmentIndex in range(fragmentCount):
            block = packet[
                fragmentIndex * blockSize:(fragmentIndex + 1) * blockSize
            ]
            fragmentHeader = (
                VPN_FRAGMENT_FLAG
                +fragmentId
                +struct.pack(">HH", fragmentIndex, fragmentCount)
            )
            self._runner.secureNet.sendToSecure(
                VPN_PACKET_FLAG + fragmentHeader + block,
                node
            )

    async def handle(self, data:bytes, addr:tuple[str, int]) -> None:
        try:
            if data.startswith(VPN_PACKET_FLAG):
                data = data[len(VPN_PACKET_FLAG):]
            if data.startswith(VPN_FRAGMENT_FLAG):
                if len(data) < VPN_FRAGMENT_HEADER_SIZE:
                    return
                fragmentId = data[1:9]
                fragmentIndex, fragmentCount = struct.unpack(">HH", data[9:13])
                if fragmentCount == 0 or fragmentIndex >= fragmentCount:
                    return
                fragmentKey = (addr, fragmentId)
                receivedCount, fragments = self._receivedFragments.get(
                    fragmentKey,
                    (fragmentCount, {}),
                )
                if receivedCount != fragmentCount:
                    self._receivedFragments.pop(fragmentKey, None)
                    return
                fragments[fragmentIndex] = data[VPN_FRAGMENT_HEADER_SIZE:]
                if len(fragments) < fragmentCount:
                    self._receivedFragments[fragmentKey] = (fragmentCount, fragments)
                    return
                data = b"".join(fragments[index] for index in range(fragmentCount))
                self._receivedFragments.pop(fragmentKey, None)
            self._tunDevice.write(data)
        except Exception as e:
            self._logger.debug("Error handling VPN packet from %s:%s: %s" % (addr[0], addr[1], e))

    async def _findNodeDHTAndPutConnectQueue(self, publicKey:HashableEd25519PublicKey, retryIntervalSeconds:float) -> None:
        node = await self._dht.findNodeDirectly(publicKey, retryIntervalSeconds)
        if node.addr in self._secureConnectionTasks:
            return
        task = asyncio.create_task(self._connectToNode(node))
        self._secureConnectionTasks[node.addr] = task
        task.add_done_callback(
            lambda completedTask, addr=node.addr: self._secureConnectionTasks.pop(addr, None)
            if self._secureConnectionTasks.get(addr) is completedTask
            else None
        )

    async def begin(self) -> None:
        await self._runner.begin()
        await self._dht.begin()
        await self._nodeGossiper.begin()
        self._tunDevice.begin()

        for pKB in self._networksNodePublicKeyBytes:
            task = asyncio.create_task(self._findNodeDHTAndPutConnectQueue(HashableEd25519PublicKey(pKB), self._dhtFindNodeRetryIntervalSeconds))
            self._dhtFindNodeTasks[pKB] = task
            task.add_done_callback(
                lambda completedTask, pKB=pKB: self._dhtFindNodeTasks.pop(pKB, None)
                if self._dhtFindNodeTasks.get(pKB) is completedTask
                else None
            )

    async def end(self) -> None:
        tasks = tuple(self._heartbeatTasks.values()) + tuple(self._secureConnectionTasks.values()) + tuple(self._dhtFindNodeTasks.values())
        self._heartbeatTasks.clear()
        self._secureConnectionTasks.clear()
        for task in tasks:
            task.cancel()
        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)
        self._tunDevice.end()
        await self._nodeGossiper.end()
        await self._dht.end()
        await self._runner.end()
