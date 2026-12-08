import socket
from zeroconf import Zeroconf, ServiceInfo


def get_local_ip():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.connect(("8.8.8.8", 80))
        return s.getsockname()[0]


def start_mdns(port=8000):
    ip = get_local_ip()

    info = ServiceInfo(
        "_http._tcp.local.",
        "Host It Anyware._http._tcp.local.",
        addresses=[socket.inet_aton(ip)],
        port=port,
        server="hostit.local."
    )

    zeroconf = Zeroconf()
    zeroconf.register_service(info)

    print(f"Local IP: http://{ip}:{port}")
    print(f"Local URL: http://hostitanyware.local:{port}")

    return zeroconf, info