"""Exercise real UDP/IP via each client's SOCKS5 UDP ASSOCIATE listener."""
import socket
import threading


def associate(port, echo_port):
    with socket.create_connection(('127.0.0.1', port), timeout=3) as control:
        stream = control.makefile('rb')
        control.sendall(b'\x05\x01\x00')
        assert stream.read(2) == b'\x05\x00'
        control.sendall(bytes.fromhex('05 03 00 01 00 00 00 00 00 00'))
        reply = stream.read(4)
        assert reply[:3] == b'\x05\x00\x00', reply
        addr_size = {1: 4, 4: 16}[reply[3]]
        stream.read(addr_size)
        relay_port = int.from_bytes(stream.read(2), 'big')
        prefix = b'\0\0\0\x01' + socket.inet_aton('100.112.77.1') + echo_port.to_bytes(2, 'big')
        payload = b'meshscale-udp' * 64
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
            client.settimeout(3)
            client.sendto(prefix + payload, ('127.0.0.1', relay_port))
            assert client.recv(2048) == prefix + payload
        print(f'SOCKS {port} -> UDP/IP -> TUN: echo OK')


with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as echo:
    echo.bind(('100.112.77.1', 0))

    def serve():
        for _ in range(2):
            data, addr = echo.recvfrom(2048)
            echo.sendto(data, addr)

    threading.Thread(target=serve, daemon=True).start()
    for port in (1081, 1082):
        associate(port, echo.getsockname()[1])
