import asyncio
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
