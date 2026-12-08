from contextlib import contextmanager
from ipaddress import IPv4Address, IPv4Interface, IPv4Network, ip_address
import logging
import re
import socket

import psutil


LOOPBACK = IPv4Network("127.0.0.0/8")
PRIVATE_NETWORKS = tuple(IPv4Network(cidr) for cidr in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))
LOG = logging.getLogger(__name__)


def private_address(address):
    return isinstance(address, IPv4Address) and any(address in net for net in PRIVATE_NETWORKS)


def lan_interfaces():
    stats = psutil.net_if_stats()
    interfaces = {}
    for name, addresses in psutil.net_if_addrs().items():
        if name not in stats or not stats[name].isup:
            continue
        for address in addresses:
            if address.family == socket.AF_INET and address.netmask and private_address(ip_address(address.address)):
                interface = IPv4Interface(f"{address.address}/{address.netmask}")
                interfaces[str(interface.ip)] = interface.network
    return interfaces


def select_listener(host=None):
    if host == "127.0.0.1":
        return host, LOOPBACK
    interfaces = lan_interfaces()
    if host is None:
        return next(iter(interfaces.items())) if len(interfaces) == 1 else ("127.0.0.1", LOOPBACK)
    if host not in interfaces:
        choices = ", ".join(interfaces) or "none detected"
        raise ValueError(f"Choose 127.0.0.1 or an active private IPv4 address on this server ({choices}).")
    return host, interfaces[host]


def allowed_peer(address, subnet):
    try:
        peer = ip_address(address)
    except ValueError:
        return False
    if subnet == LOOPBACK:
        return peer in LOOPBACK
    return private_address(peer) and peer in subnet


def mdns_hostname(label):
    if not re.fullmatch(r"[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?", label):
        raise ValueError("Choose a hostname with letters, numbers, or interior hyphens.")
    return label.lower() + ".local"


@contextmanager
def advertise(host, port, hostname):
    if not hostname:
        yield None
        return
    from zeroconf import IPVersion, ServiceInfo, Zeroconf

    zeroconf = None
    info = None
    registered = False
    try:
        zeroconf = Zeroconf(interfaces=[host], ip_version=IPVersion.V4Only)
        label = hostname.split(".", 1)[0]
        info = ServiceInfo(
            "_http._tcp.local.", f"{label}._http._tcp.local.",
            addresses=[socket.inet_aton(host)], port=port, server=f"{hostname}.",
            properties={"path": "/"},
        )
        zeroconf.register_service(info)
        registered = True
    except Exception:
        LOG.exception("Local discovery could not start. Use the printed IPv4 URL.")
    try:
        yield f"http://{hostname}:{port}" if registered else None
    finally:
        if zeroconf is not None:
            try:
                if registered:
                    zeroconf.unregister_service(info)
            finally:
                zeroconf.close()
