import asyncio
import errno
import socket
from socket import AF_INET, AF_INET6, IPPROTO_IPV6, IPV6_V6ONLY, SOCK_DGRAM
from typing import TYPE_CHECKING

from P4PVpn.kernel.LinuxRouteManager import LinuxRouteManager

if TYPE_CHECKING:
    from P4PVpn.P4PVpn import P4PVpn


async def routeSyncLoop(vpn:"P4PVpn", routeManager:LinuxRouteManager, intervalSeconds:float) -> None:
    known:set[str] = set()
    warned:set[str] = set()
    try:
        while True:
            await asyncio.sleep(intervalSeconds)
            current = set(vpn._virtualIpToNode.keys())
            for ip in current - known:
                try:
                    routeManager.add(ip)
                    known.add(ip)
                    warned.discard(ip)
                except OSError as e:
                    if ip not in warned:
                        warned.add(ip)
                        vpn._logger.warning(
                            "Failed to add route for %s via %s: %s",
                            ip,
                            routeManager._ifname,
                            e,
                        )
            for ip in known - current:
                try:
                    routeManager.remove(ip)
                except OSError:
                    pass
                known.discard(ip)
    finally:
        for ip in known:
            try:
                routeManager.remove(ip)
            except OSError:
                pass


def findFreeUdpPort(hostV4:str, hostV6:str) -> int:
    for _ in range(100):
        with socket.socket(AF_INET, SOCK_DGRAM) as sockV4:
            sockV4.bind((hostV4, 0))
            port = sockV4.getsockname()[1]
        try:
            with socket.socket(AF_INET6, SOCK_DGRAM) as sockV6:
                sockV6.setsockopt(IPPROTO_IPV6, IPV6_V6ONLY, 1)
                sockV6.bind((hostV6, port))
            return port
        except OSError:
            continue
    raise RuntimeError("Could not find a UDP port free on both IPv4 and IPv6.")


def createReusePortSockets(
    hostV4:str,
    hostV6:str,
    rcvBufBytes:int = 4 * 1024 * 1024,
) -> tuple[int, socket.socket, socket.socket]:
    if rcvBufBytes <= 0:
        raise ValueError("rcvBufBytes > 0")

    for _ in range(1024, 65536):
        sockV4 = socket.socket(AF_INET, SOCK_DGRAM)
        sockV6 = None
        try:
            sockV4.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sockV4.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
            sockV4.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, rcvBufBytes)
            sockV4.bind((hostV4, 0))
            port = sockV4.getsockname()[1]

            sockV6 = socket.socket(AF_INET6, SOCK_DGRAM)
            sockV6.setsockopt(IPPROTO_IPV6, IPV6_V6ONLY, 1)
            sockV6.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sockV6.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
            sockV6.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, rcvBufBytes)
            try:
                sockV6.bind((hostV6, port))
            except OSError as e:
                if e.errno != errno.EADDRINUSE:
                    raise
                sockV4.close()
                sockV6.close()
                continue
            sockV4.setblocking(False)
            sockV6.setblocking(False)
            return port, sockV4, sockV6
        except BaseException:
            sockV4.close()
            if sockV6 is not None:
                sockV6.close()
            raise
    raise RuntimeError("Could not find a UDP port free on both IPv4 and IPv6.")


def createWorkerIpcSockets(
    workerCount:int,
    processId:int,
) -> tuple[list[bytes], list[socket.socket]]:
    if workerCount < 0:
        raise ValueError("workerCount >= 0")
    addresses = [
        b"\x00p4pvpn-" + str(processId).encode("ascii") + b"-" + str(slot).encode("ascii")
        for slot in range(workerCount)
    ]
    sockets = []
    try:
        for address in addresses:
            sock = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
            sockets.append(sock)
            sock.bind(address)
            sock.setblocking(False)
        return addresses, sockets
    except BaseException:
        for sock in sockets:
            sock.close()
        raise
