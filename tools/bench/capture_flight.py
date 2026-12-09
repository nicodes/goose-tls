"""Record a real server's first flight for the deterministic ClientHello of tools/bench/handshake.goose.

usage: capture_flight.py hello.bin cert.pem key.pem flight.bin
Runs `openssl s_server` offering TLS_CHACHA20_POLY1305_SHA256 only and saves everything it sends before it waits.
"""
import socket, subprocess, sys, time

hello, cert, key, out = sys.argv[1:5]
port = 24000 + (hash(cert) % 1000)
srv = subprocess.Popen(["openssl", "s_server", "-accept", str(port), "-cert", cert, "-key", key, "-tls1_3",
                        "-ciphersuites", "TLS_CHACHA20_POLY1305_SHA256", "-www", "-num_tickets", "0"],
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
time.sleep(0.5)
try:
    s = socket.create_connection(("127.0.0.1", port))
    s.sendall(open(hello, "rb").read())
    s.settimeout(1.0)
    data = b""
    try:
        while True:
            chunk = s.recv(65536)
            if not chunk:
                break
            data += chunk
    except socket.timeout:
        pass
    open(out, "wb").write(data)
    print(f"captured {len(data)} bytes")
finally:
    srv.kill()
