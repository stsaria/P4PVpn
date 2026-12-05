import os
import socket
import struct

NETLINK_ROUTE = 0
NLMSG_ERROR = 2
NLMSG_DONE = 3
RTM_NEWROUTE = 26
RTM_DELROUTE = 27
NLM_F_REQUEST = 0x0001
NLM_F_CREATE = 0x0400
NLM_F_ACK = 0x0004
NLM_F_REPLACE = 0x0100
AF_INET6 = 10
RT_TABLE_MAIN = 254
RT_PROTO_STATIC = 4
RT_SCOPE_UNIVERSE = 0
RTN_UNICAST = 1
RTA_DST = 1
RTA_OIF = 4


class LinuxRouteManager:
    def __init__(self, ifname:str):
        self._ifname:str = ifname
        self._ifindex:int = socket.if_nametoindex(ifname)
        self._seq:int = 0

    def _request(self, msgType:int, flags:int, ip:str) -> None:
        self._seq += 1
        seq = self._seq
        ipBytes = socket.inet_pton(socket.AF_INET6, ip)
        rtmsg = struct.pack(
            "B B B B B B B B I",
            AF_INET6, 128, 0, 0,
            RT_TABLE_MAIN, RT_PROTO_STATIC, RT_SCOPE_UNIVERSE, RTN_UNICAST,
            0,
        )
        rtaDst = struct.pack("H H", 4 + len(ipBytes), RTA_DST) + ipBytes
        rtaOif = struct.pack("H H I", 8, RTA_OIF, self._ifindex)
        body = rtmsg + rtaDst + rtaOif
        header = struct.pack("I H H I I", 16 + len(body), msgType, NLM_F_REQUEST | NLM_F_ACK | flags, seq, 0)
        with socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, NETLINK_ROUTE) as ns:
            ns.bind((0, 0))
            ns.settimeout(2.0)
            ns.sendall(header + body)
            while True:
                data = ns.recv(65535)
                offset = 0
                while offset + 16 <= len(data):
                    length, resType, resFlags, resSeq, resPid = struct.unpack_from("I H H I I", data, offset)
                    if length < 16 or offset + length > len(data):
                        break
                    if resSeq == seq:
                        if resType == NLMSG_ERROR:
                            err = struct.unpack_from("i", data, offset + 16)[0]
                            if err == 0:
                                return
                            raise OSError(-err, os.strerror(-err))
                        elif resType == msgType or resType == NLMSG_DONE:
                            return
                    offset += (length + 3) & ~3

    def add(self, ip:str) -> None:
        self._request(RTM_NEWROUTE, NLM_F_CREATE | NLM_F_REPLACE, ip)

    def remove(self, ip:str) -> None:
        self._request(RTM_DELROUTE, 0, ip)
