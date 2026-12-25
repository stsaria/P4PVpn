import argparse
import asyncio
import json
import logging
import os
import secrets
import signal
import socket
import traceback
from pathlib import Path
from collections.abc import Callable

from P4PCore.P4PRunner import P4PRunner
from P4PCore.common.model.Ed25519Signer import Ed25519Signer
from P4PCore.common.model.HashableEd25519PublicKey import HashableEd25519PublicKey
from P4PCore.common.model.NodeIdentify import NodeIdentify
from P4PCore.core.SecureNet import SecureNet
from P4PCore.plugin.append.nodeDht.NodeDHT import NodeDHT
from P4PCore.plugin.append.nodeGossiper.NodeGossiper import NodeGossiper
from P4PCore.plugin.append.nodeGossiper.util.NodeIdentifyConverter import bytesToNodeIdentify, nodeIdentifyToBytes

from P4PVpn.P4PVpn import P4PVpn
from P4PVpn.kernel.LinuxRouteManager import LinuxRouteManager
from P4PVpn.util import AddrConverter
from P4PVpn.util.Ipc import IpcChannel, MSG_SECURE_OUT
from P4PVpn.util.MultiProc import (
    createReusePortSockets,
    createWorkerIpcSockets,
    routeSyncLoop,
)
from P4PVpn.util.SessionSync import (
    NullTunDevice,
    SessionDistributor,
    dataWorkerIpcLoop,
    dataWorkerPacketInterceptor,
)


def _parseAddr(value:str) -> tuple[str, int]:
    if value.startswith("["):
        host, separator, port = value[1:].partition("]:")
        if not separator:
            raise argparse.ArgumentTypeError("Use [ipv6]:port for IPv6 addresses.")
    else:
        host, separator, port = value.rpartition(":")
        if not separator or ":" in host:
            raise argparse.ArgumentTypeError("Use host:port or [ipv6]:port.")
    if not host:
        raise argparse.ArgumentTypeError("The address host cannot be empty.")
    try:
        portNumber = int(port)
    except ValueError as e:
        raise argparse.ArgumentTypeError("The address port must be an integer.") from e
    if not 1 <= portNumber <= 65535:
        raise argparse.ArgumentTypeError("The address port must be between 1 and 65535.")
    return host, portNumber


def _parsePublicKey(value:str) -> HashableEd25519PublicKey:
    try:
        publicKeyBytes = bytes.fromhex(value)
        if len(publicKeyBytes) != 32:
            raise ValueError
        return HashableEd25519PublicKey(publicKeyBytes)
    except ValueError as e:
        raise argparse.ArgumentTypeError(
            "The public key must be 32 bytes encoded as hexadecimal."
        ) from e


def _loadOrGeneratePrivateKey(path:Path) -> Ed25519Signer:
    if path.exists():
        try:
            privateKey = bytes.fromhex(path.read_text(encoding="ascii").strip())
            if len(privateKey) != 32:
                raise ValueError
            return Ed25519Signer(privateKey)
        except (OSError, UnicodeError, ValueError) as e:
            raise ValueError(f"{path} must contain a 32-byte hexadecimal private key.") from e

    privateKey = secrets.token_bytes(32)
    signer = Ed25519Signer(privateKey)
    path.parent.mkdir(parents=True, exist_ok=True)
    temporaryPath = path.with_suffix(path.suffix + ".tmp")
    temporaryPath.write_text(
        privateKey.hex() + "\n",
        encoding="ascii",
    )
    os.chmod(temporaryPath, 0o600)
    temporaryPath.replace(path)
    return signer


def _parsePrivateKey(value:str) -> Ed25519Signer:
    try:
        privateKeyBytes = bytes.fromhex(value)
        if len(privateKeyBytes) != 32:
            raise ValueError
        return Ed25519Signer(privateKeyBytes)
    except ValueError as e:
        raise argparse.ArgumentTypeError(
            "The private key must be 32 bytes encoded as hexadecimal."
        ) from e


def _parseBootstrapNode(value:object) -> tuple[str, int]:
    if (
        not isinstance(value, (list, tuple))
        or len(value) != 2
        or not isinstance(value[0], str)
        or not value[0]
        or isinstance(value[1], bool)
        or not isinstance(value[1], int)
        or not 1 <= value[1] <= 65535
    ):
        raise ValueError("Invalid bootstrap node. Expected [host, port].")
    return value[0], value[1]


def _loadJson(path:Path) -> dict:
    if not path.exists():
        return {}
    with path.open(encoding="utf-8") as file:
        value = json.load(file)
    if not isinstance(value, dict):
        raise ValueError(f"{path} must contain a JSON object.")
    return value


def _ensureConfigFile(path:Path) -> None:
    if path.exists():
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    temporaryPath = path.with_suffix(path.suffix + ".tmp")
    with temporaryPath.open("w", encoding="utf-8") as file:
        json.dump(
            {
                "privateKeyFile": "p4pvpn-private-key",
                "tunName": "tun0",
                "workers": 0,
                "nodeStateFile": "p4pvpn-nodes.json",
                "nodeStateIntervalSeconds": 10,
                "sessionSyncIntervalSeconds": 0.2,
                "ipcSpinLoops": 0,
                "heartbeatIntervalSeconds": 5,
                "heartbeatTimeoutSeconds": 2,
                "heartbeatAcceptFailureCount": 3,
                "listenHostV4": "0.0.0.0",
                "listenHostV6": "::",
                "listenPort": 0,
                "logLevel": "INFO",
                "magicStr": "P4P6",
                "bootstrapNodes": [],
                "vpnPeerNodes": [],
            },
            file,
            indent=2,
        )
        file.write("\n")
    os.chmod(temporaryPath, 0o600)
    temporaryPath.replace(path)


def _loadNodes(path:Path) -> set[NodeIdentify]:
    value = _loadJson(path)
    nodes = set()
    for encodedNode in value.get("nodes", []):
        node = bytesToNodeIdentify(bytes.fromhex(encodedNode))
        if node is not None and node.ip and node.port:
            nodes.add(node)
    return nodes


def _saveNodes(path:Path, nodes:set[NodeIdentify]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporaryPath = path.with_suffix(path.suffix + ".tmp")
    value = {
        "nodes": sorted(
            nodeIdentifyToBytes(node).hex()
            for node in nodes
            if node.ip and node.port
        )
    }
    with temporaryPath.open("w", encoding="utf-8") as file:
        json.dump(value, file, indent=2)
        file.write("\n")
    temporaryPath.replace(path)


def createArgumentParser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Run a P4P IPv6 overlay VPN.")
    parser.add_argument("--configFile", type=Path, default=Path("p4pvpn-config.json"))
    parser.add_argument("--nodeStateFile", type=Path, default=Path("p4pvpn-nodes.json"))
    parser.add_argument("--privateKeyFile", type=Path, default=Path("p4pvpn-private-key"))
    parser.add_argument("--tunName", default="tun0")
    parser.add_argument("--workers", type=int, default=0)
    parser.add_argument("--workerIndex", type=int, default=-1, help=argparse.SUPPRESS)
    parser.add_argument("--routeSyncIntervalSeconds", type=float, default=0.5)
    parser.add_argument("--sessionSyncIntervalSeconds", type=float, default=0.2)
    parser.add_argument("--ipcSpinLoops", type=int, default=0)
    parser.add_argument("--nodeStateIntervalSeconds", type=float, default=10.0)
    parser.add_argument("--bootstrapNode", action="append", type=_parseAddr, default=[])
    parser.add_argument("--peerPublicKey", action="append", type=_parsePublicKey, default=[])
    parser.add_argument("--privateKey", type=_parsePrivateKey, default=None)
    parser.add_argument("--listenHostV4", default="0.0.0.0")
    parser.add_argument("--listenHostV6", default="::")
    parser.add_argument("--listenPort", type=int, default=0)
    parser.add_argument("--heartbeatIntervalSeconds", type=float, default=5.0)
    parser.add_argument("--heartbeatTimeoutSeconds", type=float, default=5.0)
    parser.add_argument("--heartbeatAcceptFailureCount", type=int, default=3)
    parser.add_argument("--magicStr", default="P4P6")
    parser.add_argument("--logLevel", default="INFO", choices=("DEBUG", "INFO", "WARNING", "ERROR"))
    return parser


def _applyConfig(args:argparse.Namespace) -> argparse.Namespace:
    if args.configFile is None:
        return args
    config = _loadJson(args.configFile)
    for name in (
        "nodeStateFile",
        "privateKeyFile",
        "tunName",
        "workers",
        "routeSyncIntervalSeconds",
        "sessionSyncIntervalSeconds",
        "ipcSpinLoops",
        "nodeStateIntervalSeconds",
        "privateKey",
        "listenHostV4",
        "listenHostV6",
        "listenPort",
        "heartbeatIntervalSeconds",
        "heartbeatTimeoutSeconds",
        "heartbeatAcceptFailureCount",
        "logLevel",
        "magicStr"
    ):
        if name in config:
            setattr(args, name, config[name])
    if "privateKey" in config:
        args.privateKey = _parsePrivateKey(config["privateKey"])
    if "privateKeyFile" in config:
        args.privateKeyFile = Path(config["privateKeyFile"])
    if "nodeStateFile" in config:
        args.nodeStateFile = Path(config["nodeStateFile"])
    args.bootstrapNodes = [
        _parseBootstrapNode(addr)
        for addr in config.get("bootstrapNodes", [])
    ]
    args.peerPublicKey = [
        _parsePublicKey(publicKey)
        for publicKey in config.get("vpnPeerNodes", [])
    ]
    return args


async def _saveNodesLoop(nodeGossiper:NodeGossiper, path:Path, intervalSeconds:float) -> None:
    while True:
        await asyncio.sleep(intervalSeconds)
        _saveNodes(path, nodeGossiper.nodeIdentifies)


def _resolveWorkerCount(workers:int) -> int:
    if workers < 0:
        raise ValueError("workers >= 0")
    elif workers > 0:
        return workers
    try:
        return len(os.sched_getaffinity(0))
    except (AttributeError, OSError):
        return os.cpu_count() or 1


def _workerTunName(baseTunName:str, parentPid:int, workerIndex:int) -> str:
    base = baseTunName.rstrip("0123456789") or "tun"
    suffix = f"{parentPid:x}{workerIndex:x}"
    suffix = suffix[-14:]
    return base[:15 - len(suffix)] + suffix


def _commMain(
    args:argparse.Namespace,
    channels:list[IpcChannel],
    initialSockets:tuple[socket.socket, socket.socket] | None,
) -> None:
    if args.sessionSyncIntervalSeconds <= 0:
        raise ValueError("sessionSyncIntervalSeconds > 0")

    def onVpnCreated(vpn:P4PVpn) -> None:
        if initialSockets is not None:
            socketsByFamily = {
                socket.AF_INET: initialSockets[0],
                socket.AF_INET6: initialSockets[1],
            }

            def useInitialSocket(family:int, addr:tuple[str, int]) -> socket.socket:
                try:
                    initialSocket = socketsByFamily.pop(family)
                except KeyError as e:
                    raise RuntimeError(f"No initial socket for address family {family}.") from e
                if initialSocket.getsockname()[1] != addr[1]:
                    raise RuntimeError("Initial socket is bound to an unexpected port.")
                return initialSocket

            vpn._runner.net._makeSocket = useInitialSocket
        vpn._runner.getLogger("P4PVpn").info(
            "Multi-process mode: %d workers (1 communication + %d data).",
            len(channels) + 1,
            len(channels),
        )
        distributor = SessionDistributor(vpn, channels)
        vpn._runner.net.packetInterceptor = distributor.intercept
        asyncio.create_task(distributor.syncLoop(args.sessionSyncIntervalSeconds))
        for channel in channels:
            asyncio.create_task(distributor.dataOutLoop(channel))

    asyncio.run(amain(
        args,
        tunDevice=NullTunDevice(),
        onVpnCreated=onVpnCreated,
        netReusePort=True,
    ))


def _dataWorkerMain(
    args:argparse.Namespace,
    channel:IpcChannel,
    peerChannel:IpcChannel,
    peerAddresses:list[bytes],
    workerIndex:int,
) -> None:
    if args.routeSyncIntervalSeconds <= 0:
        raise ValueError("routeSyncIntervalSeconds > 0")
    args.workerIndex = workerIndex
    tunName = _workerTunName(args.tunName, os.getppid(), workerIndex)
    asyncio.run(_dataWorkerRun(args, channel, peerChannel, peerAddresses, tunName))


async def _dataWorkerRun(
    args:argparse.Namespace,
    channel:IpcChannel,
    peerChannel:IpcChannel,
    peerAddresses:list[bytes],
    tunName:str,
) -> None:
    if args.privateKey is None:
        args.privateKey = _loadOrGeneratePrivateKey(args.privateKeyFile)
    handler = logging.StreamHandler()
    handler.setFormatter(logging.Formatter(
        f"%(asctime)s %(levelname)s %(name)s [worker{args.workerIndex}]: %(message)s"
    ))
    runner = P4PRunner(
        ed25519Signer=args.privateKey,
        loggerHandlers=[handler],
        netV4ListeningAddr=(args.listenHostV4, args.listenPort),
        netV6ListeningAddr=(args.listenHostV6, args.listenPort),
        netReusePort=True,
        magic=args.magicStr.encode("UTF-8")
    )
    logger = runner.getLogger("P4PVpn", level=getattr(logging, args.logLevel))
    nodeDht = NodeDHT(runner, set())
    nodeGossiper = NodeGossiper(runner, bootstrapNodes=set())
    vpn = P4PVpn(
        runner,
        nodeDht,
        nodeGossiper,
        networksNodePublicKeys=set(args.peerPublicKey),
        tunName=tunName,
        logger=logger
    )

    workerCount = args.workers - 1
    workerSlot = args.workerIndex - 1
    sessionGenerations:dict[tuple[str, int], int] = {}
    readyGenerations:dict[tuple[str, int], int] = {}
    runner.net.packetInterceptor = lambda data, addr: dataWorkerPacketInterceptor(
        data,
        addr,
        channel,
        peerChannel,
        peerAddresses,
        sessionGenerations,
        readyGenerations,
        workerSlot,
        workerCount,
    )

    def ipcSendSecure(
        data:bytes,
        node:NodeIdentify | tuple[str, int],
    ) -> SecureNet.SendToSecureResult:
        addr = node.addr if isinstance(node, NodeIdentify) else node
        if channel.sendData(MSG_SECURE_OUT, addr, data):
            return SecureNet.SendToSecureResult.SUCCESS
        return SecureNet.SendToSecureResult.LOW_LEVEL_ERROR

    runner.secureNet.sendToSecure = ipcSendSecure
    await runner.begin()
    vpn._tunDevice.begin()
    routeTask = asyncio.create_task(
        routeSyncLoop(vpn, LinuxRouteManager(tunName), args.routeSyncIntervalSeconds)
    )
    try:
        await dataWorkerIpcLoop(
            vpn,
            [channel, peerChannel],
            channel,
            workerSlot,
            sessionGenerations,
            readyGenerations,
        )
    finally:
        routeTask.cancel()
        await asyncio.gather(routeTask, return_exceptions=True)
        vpn._tunDevice.end()
        await runner.end()


def _parentMain(args:argparse.Namespace) -> None:
    if args.privateKey is None:
        _loadOrGeneratePrivateKey(args.privateKeyFile)

    spinLoops = getattr(args, "ipcSpinLoops", 0)
    initialSockets = None
    peerAddresses:list[bytes] = []
    peerSockets:list[socket.socket] = []
    channelPairs:list[tuple[socket.socket, socket.socket]] = []

    childPids:list[int] = []
    try:
        if args.listenPort == 0:
            port, sockV4, sockV6 = createReusePortSockets(
                args.listenHostV4,
                args.listenHostV6,
            )
            args.listenPort = port
            initialSockets = (sockV4, sockV6)
        peerAddresses, peerSockets = createWorkerIpcSockets(
            args.workers - 1,
            os.getpid(),
        )
        channelPairs = [
            socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
            for _ in range(args.workers - 1)
        ]
        pid = os.fork()
        if pid == 0:
            try:
                for peerSocket in peerSockets:
                    peerSocket.close()
                channels = []
                for commSock, dataSock in channelPairs:
                    dataSock.close()
                    channels.append(IpcChannel(commSock, spinLoops=spinLoops))
                args.workerIndex = 0
                _commMain(args, channels, initialSockets)
            except BaseException:
                traceback.print_exc()
                os._exit(1)
            os._exit(0)
        childPids.append(pid)
        for index, (commSock, dataSock) in enumerate(channelPairs, start=1):
            pid = os.fork()
            if pid == 0:
                try:
                    if initialSockets is not None:
                        for initialSocket in initialSockets:
                            initialSocket.close()
                    workerSlot = index - 1
                    peerChannel = IpcChannel(
                        peerSockets[workerSlot],
                        spinLoops=spinLoops,
                    )
                    for peerSlot, peerSocket in enumerate(peerSockets):
                        if peerSlot != workerSlot:
                            peerSocket.close()
                    for otherCommSock, otherDataSock in channelPairs:
                        otherCommSock.close()
                        if otherDataSock is not dataSock:
                            otherDataSock.close()
                    args.workerIndex = index
                    _dataWorkerMain(
                        args,
                        IpcChannel(dataSock, spinLoops=spinLoops),
                        peerChannel,
                        peerAddresses,
                        index,
                    )
                except BaseException:
                    traceback.print_exc()
                    os._exit(1)
                os._exit(0)
            childPids.append(pid)
        for commSock, dataSock in channelPairs:
            commSock.close()
            dataSock.close()
        for peerSocket in peerSockets:
            peerSocket.close()
        while childPids:
            pid, status = os.wait()
            if pid not in childPids:
                continue
            childPids.remove(pid)
            if status != 0 and childPids:
                raise RuntimeError(f"Worker exited with status {status}.")
    except KeyboardInterrupt:
        pass
    finally:
        if initialSockets is not None:
            for initialSocket in initialSockets:
                initialSocket.close()
        for peerSocket in peerSockets:
            peerSocket.close()
        for commSock, dataSock in channelPairs:
            commSock.close()
            dataSock.close()
        for pid in childPids:
            try:
                os.kill(pid, signal.SIGTERM)
            except ProcessLookupError:
                pass
        while childPids:
            try:
                pid, _ = os.wait()
                if pid in childPids:
                    childPids.remove(pid)
            except ChildProcessError:
                break


async def amain(
    args:argparse.Namespace,
    tunDevice=None,
    externalStopEvent=None,
    onVpnCreated:Callable[[P4PVpn], None] | None=None,
    netReusePort:bool=False,
) -> None:
    _ensureConfigFile(args.configFile)
    args = _applyConfig(args)
    if args.nodeStateIntervalSeconds <= 0:
        raise ValueError("nodeStateIntervalSeconds > 0")
    if args.privateKey is None:
        args.privateKey = _loadOrGeneratePrivateKey(args.privateKeyFile)
    configBootstrapNodes = getattr(args, "bootstrapNodes", [])
    stateNodes = _loadNodes(args.nodeStateFile)
    bootstrapNodes = set(configBootstrapNodes) | set(args.bootstrapNode)

    handler = logging.StreamHandler()
    logFormat = "%(asctime)s %(levelname)s %(name)s: %(message)s"
    if getattr(args, "workerIndex", -1) >= 0:
        logFormat = f"%(asctime)s %(levelname)s %(name)s [worker{args.workerIndex}]: %(message)s"
    handler.setFormatter(logging.Formatter(logFormat))

    runner = P4PRunner(
        ed25519Signer=args.privateKey,
        loggerHandlers=[handler],
        netV4ListeningAddr=(args.listenHostV4, args.listenPort),
        netV6ListeningAddr=(args.listenHostV6, args.listenPort),
        netReusePort=netReusePort,
        magic=args.magicStr.encode("UTF-8")
    )
    p4pVpnLogger = runner.getLogger("P4PVpn", level=getattr(logging, args.logLevel))

    p4pVpnLogger.info(
        "Ed25519 public key: %s",
        args.privateKey.publicKey.publicKeyBytes.hex(),
    )
    p4pVpnLogger.info(
        "Virtual IP: %s",
        AddrConverter.ed25519PublicKeyToIp(args.privateKey.publicKey),
    )

    dht = NodeDHT(
        runner,
        bootstrapNodes
    )
    nodeGossiper = NodeGossiper(
        runner,
        bootstrapNodes=bootstrapNodes
    )
    for node in stateNodes:
        nodeGossiper.addNode(node, pingAndAddCallback=lambda: None)
    vpn = P4PVpn(
        runner,
        dht,
        nodeGossiper,
        heartbeatIntervalSeconds=args.heartbeatIntervalSeconds,
        heartbeatTimeoutSeconds=args.heartbeatTimeoutSeconds,
        networksNodePublicKeys=args.peerPublicKey,
        tunDevice=tunDevice,
        tunName=args.tunName,
        logger=p4pVpnLogger
    )
    if onVpnCreated is not None:
        onVpnCreated(vpn)
    stopped = asyncio.Event()
    loop = asyncio.get_running_loop()
    if externalStopEvent is None:
        for stopSignal in (signal.SIGINT, signal.SIGTERM):
            try:
                loop.add_signal_handler(stopSignal, stopped.set)
            except NotImplementedError:
                pass
    saveTask = asyncio.create_task(
        _saveNodesLoop(nodeGossiper, args.nodeStateFile, args.nodeStateIntervalSeconds)
    )
    try:
        await vpn.begin()
        if externalStopEvent is None:
            await stopped.wait()
        else:
            while not externalStopEvent.is_set():
                await asyncio.sleep(0.1)
    finally:
        saveTask.cancel()
        await asyncio.gather(saveTask, return_exceptions=True)
        _saveNodes(args.nodeStateFile, nodeGossiper.nodeIdentifies)
        await vpn.end()

def main() -> None:
    args = createArgumentParser().parse_args()
    _ensureConfigFile(args.configFile)
    appliedArgs = _applyConfig(args)
    appliedArgs.workers = _resolveWorkerCount(appliedArgs.workers)
    if appliedArgs.workers <= 1:
        asyncio.run(amain(args))
        return
    _parentMain(appliedArgs)

if __name__ == "__main__":
    main()
