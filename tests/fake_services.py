"""Deliberately vulnerable-looking fake services on localhost, for testing the scanner.

They only speak enough protocol to be fingerprinted; nothing here is a real vulnerable service.
Run standalone to leave them up:  python3 tests/fake_services.py   (then: netscan -A 127.0.0.1 -p 20000-20400)
"""
from __future__ import annotations

import asyncio
import shutil
import ssl
import subprocess
import tempfile

PORTS = {"ftp": 20021, "ssh": 20022, "telnet": 20023, "http": 20080, "tls": 20443, "redis": 20379,
         "mysql": 20306, "vnc": 20900, "memcached": 20211, "elastic": 20200, "docker": 20375, "smtp": 20025}


def _ssh_kexinit() -> bytes:
    def nl(items):
        s = ",".join(items).encode()
        return len(s).to_bytes(4, "big") + s
    payload = bytes([20]) + b"\x00" * 16 + b"".join(nl(x) for x in [
        ["curve25519-sha256", "diffie-hellman-group14-sha1"], ["ssh-ed25519", "ssh-rsa"],
        ["chacha20-poly1305@openssh.com", "aes128-cbc"], ["chacha20-poly1305@openssh.com", "aes128-cbc"],
        ["hmac-sha2-256-etm@openssh.com"], ["hmac-sha2-256-etm@openssh.com"], ["none"], ["none"], [], []]) + b"\x00" + b"\x00" * 4
    pad = 8 - ((len(payload) + 5) % 8)
    pad = pad + 8 if pad < 4 else pad
    return (len(payload) + pad + 1).to_bytes(4, "big") + bytes([pad]) + payload + b"\x00" * pad


def _http(body: str, server: str = "", extra: str = "", status: str = "200 OK") -> bytes:
    head = f"HTTP/1.1 {status}\r\nContent-Type: text/html\r\n" + (f"Server: {server}\r\n" if server else "") + extra
    return (head + f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n" + body).encode()


async def _finish(w) -> None:
    try:
        await w.drain()
        w.close()
    except OSError:
        pass


async def ftp(r, w):
    w.write(b"220 (vsFTPd 2.3.4)\r\n")
    for _ in range(4):
        line = await r.readline()
        if not line:
            break
        cmd = line.strip().upper()
        w.write(b"331 Please specify the password.\r\n" if cmd.startswith(b"USER") else
                b"230 Login successful.\r\n" if cmd.startswith(b"PASS") else b"221 Goodbye.\r\n")
        await w.drain()
        if cmd.startswith(b"QUIT"):
            break
    await _finish(w)


async def ssh(r, w):
    w.write(b"SSH-2.0-OpenSSH_8.2p1\r\n" + _ssh_kexinit())
    await w.drain()
    try:
        await asyncio.wait_for(r.read(256), 1)
    except asyncio.TimeoutError:
        pass
    await _finish(w)


async def telnet(r, w):
    w.write(b"\xff\xfd\x18\xff\xfd\x20login: ")
    await _finish(w)


async def http(r, w):
    req = (await r.read(2048)).decode("latin-1")
    path = req.split(" ", 2)[1] if " " in req else "/"
    if req.startswith("OPTIONS"):
        w.write(_http("", "Apache/2.4.49 (Unix)", "Allow: GET, HEAD, OPTIONS, TRACE\r\n"))
    elif path == "/robots.txt":
        w.write(_http("User-agent: *\nDisallow: /admin\nDisallow: /backup\n"))
    elif path == "/go":
        w.write(_http("", "Apache/2.4.49 (Unix)", "Location: /welcome\r\n", "302 Found"))
    elif path == "/away":
        w.write(_http("", "Apache/2.4.49 (Unix)", "Location: http://example.org/x\r\n", "302 Found"))
    elif path == "/welcome":
        w.write(_http("<title>Welcome home</title><script src='/wp-content/x.js'></script>", "Apache/2.4.49 (Unix)"))
    elif path == "/.git/HEAD":
        w.write(_http("ref: refs/heads/main\n"))
    elif path == "/phpinfo.php":
        w.write(_http("<h1>PHP Version 7.0.1</h1>", "Apache/2.4.49 (Unix)"))
    else:
        w.write(_http("<html><head><title>Index of /</title></head></html>", "Apache/2.4.49 (Unix)",
                      "Set-Cookie: sid=abc123; Path=/\r\nX-Powered-By: PHP/8.2.5\r\n"))
    await _finish(w)


async def smtp(r, w):
    w.write(b"220 mail.example.test ESMTP Postfix\r\n")
    await w.drain()
    data = await r.read(1024)
    if data.upper().startswith(b"EHLO"):
        w.write(b"250-mail.example.test\r\n250-SIZE 10240000\r\n250-VRFY\r\n250 8BITMIME\r\n")
        await w.drain()
    await _finish(w)


async def https(r, w):
    await r.read(2048)
    w.write(_http("<title>Welcome to nginx!</title>", "nginx/1.18.0"))
    await _finish(w)


async def redis(r, w):
    while True:
        line = await r.readline()
        if not line:
            break
        if line.upper().startswith(b"PING"):
            w.write(b"+PONG\r\n")
        elif line.upper().startswith(b"INFO"):
            body = b"# Server\r\nredis_version:5.0.7\r\nos:Linux 5.4.0 x86_64\r\n"
            w.write(b"$%d\r\n" % len(body) + body + b"\r\n")
        else:
            w.write(b"-ERR unknown command\r\n")      # real Redis answers garbage with an error, never silence
        await w.drain()
    await _finish(w)


async def mysql(r, w):
    payload = b"\x0a5.7.12-log\x00" + b"\x01\x00\x00\x00" + b"A" * 20
    w.write(len(payload).to_bytes(3, "little") + b"\x00" + payload)
    await _finish(w)


async def vnc(r, w):
    w.write(b"RFB 003.008\n")
    await w.drain()
    await r.read(12)
    w.write(b"\x01\x01")
    await _finish(w)


async def memcached(r, w):
    await r.readline()
    w.write(b"VERSION 1.4.25\r\n")
    await _finish(w)


async def elastic(r, w):
    await r.read(2048)
    body = '{"name":"n1","cluster_name":"prod","version":{"number":"1.4.2"},"tagline":"You Know, for Search"}'
    w.write(_http(body).replace(b"text/html", b"application/json"))
    await _finish(w)


async def docker(r, w):
    await r.read(2048)
    w.write(_http('{"Version":"20.10.7","ApiVersion":"1.41","GoVersion":"go1.13.15"}'))
    await _finish(w)


def make_cert(directory: str) -> tuple[str, str] | None:
    if not shutil.which("openssl"):
        return None
    cert, key = f"{directory}/c.pem", f"{directory}/k.pem"
    res = subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", key, "-out", cert,
                          "-days", "30", "-subj", "/CN=fake.test"], capture_output=True)
    return (cert, key) if res.returncode == 0 else None


async def start_all(host: str = "127.0.0.1") -> tuple[list, tempfile.TemporaryDirectory]:
    tmp = tempfile.TemporaryDirectory()
    handlers = {"ftp": ftp, "ssh": ssh, "telnet": telnet, "http": http, "redis": redis, "mysql": mysql,
                "vnc": vnc, "memcached": memcached, "elastic": elastic, "docker": docker,
                "smtp": smtp}
    servers = [await asyncio.start_server(h, host, PORTS[k]) for k, h in handlers.items()]
    pair = make_cert(tmp.name)
    if pair:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(*pair)
        servers.append(await asyncio.start_server(https, host, PORTS["tls"], ssl=ctx))
    return servers, tmp


if __name__ == "__main__":
    async def main():
        servers, _tmp = await start_all()
        print("fake services listening:", ", ".join(f"{k}={v}" for k, v in PORTS.items()), flush=True)
        await asyncio.gather(*(s.serve_forever() for s in servers))
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        pass
