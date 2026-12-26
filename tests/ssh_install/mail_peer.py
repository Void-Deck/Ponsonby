"""Serve a TLS connection without accessing any mailbox or account."""

import socket
import ssl
import sys


def serve(port):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain("/fixture/server.pem", "/fixture/server.key")
    with socket.create_server(("0.0.0.0", port)) as listener:
        while True:
            connection, _ = listener.accept()
            with connection:
                connection.settimeout(3)
                try:
                    with context.wrap_socket(connection, server_side=True) as client:
                        if port == 993:
                            client.sendall(b"* OK fixture ready\r\n")
                        elif client.recv(4096):
                            client.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                except OSError:
                    continue


if __name__ == "__main__":
    serve(int(sys.argv[1]))
