"""Record a real server's first flight for the deterministic ClientHello of tools/bench/handshake.goose.

usage: capture_flight.py hello.bin cert.pem key.pem flight.bin [TLS_CHACHA20_POLY1305_SHA256|TLS_AES_128_GCM_SHA256]
Runs `openssl s_server` offering one TLS 1.3 suite (ChaCha20-Poly1305 by default) and saves everything it sends before
it waits. The ClientHello must be one made by tools/bench/handshake.goose for the same suite.
"""
import socket, subprocess, sys, time

hello, cert, key, out = sys.argv[1:5]
suite = sys.argv[5] if len(sys.argv) > 5 else "TLS_CHACHA20_POLY1305_SHA256"
port = 24000 + (hash(cert) % 1000)
srv = subprocess.Popen(["openssl", "s_server", "-accept", str(port), "-cert", cert, "-key", key, "-tls1_3",
                        "-ciphersuites", suite, "-www", "-num_tickets", "0"],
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
