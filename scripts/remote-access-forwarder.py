#!/usr/bin/env python3
"""다른 기기의 접속을 AegisLoop 원격 접속 리스너로 넘기는 포워더.

컨테이너 안의 서버는 게시 포트로 들어온 연결의 실제 출발지를 볼 수 없다(Docker Desktop 은 출발지를
가상 머신 주소로 바꾼다). 그래서 이 포워더를 호스트에서 띄워, 연결마다 첫 줄에 PROXY protocol v1 로
실제 접속 주소를 적어 보낸다. 서버는 그 주소가 허용 목록에 있을 때만 응답한다.

인증서를 주면(--cert, --key) 접속을 HTTPS 로 받아 암호를 풀고 서버에는 평문으로 넘긴다. 서버는 같은
기기의 127.0.0.1 에 있으므로 암호화되지 않은 구간은 이 기기 안뿐이다. 같은 포트에 평문 HTTP 로 온
요청은 https 주소로 돌려보낸다.

이 프로그램은 바이트를 옮기기만 한다. 누구를 통과시킬지는 서버가 정한다.
직접 실행하기보다 scripts/remote-access-start.sh 를 쓴다. 그 스크립트는 기본으로 이 프로그램을
컨테이너로 띄운다(Dockerfile.remote-access).

컨테이너로 띄울 때 알아 둘 점: Docker Desktop(macOS·Windows)은 게시 포트로 들어온 연결의 출발지를
내부 주소 하나로 바꾼다. 그러면 이 프로그램에도 실제 접속 주소가 보이지 않아, 서버는 모든 원격 접속을
같은 주소로 본다. 기기별로 허용·차단하려면 호스트에서 직접 실행해야 한다(ARTEX_REMOTE_MODE=host).
"""
import argparse
import asyncio
import ipaddress
import json
import os
import platform
import re
import signal
import socket
import ssl
import sys
import time

MAX_CONNECTIONS = 256
INTERNAL_KEEP = 8
CONNECT_TIMEOUT = 5
FIRST_BYTE_TIMEOUT = 10
HANDSHAKE_TIMEOUT = 10
REDIRECT_READ_TIMEOUT = 5
HEARTBEAT_EVERY = 20
CHUNK = 65536
TLS_HANDSHAKE_RECORD = 0x16
HEARTBEAT_PATH = "/api/remote-access/forwarder"
HOST_HEADER = re.compile(r"^([A-Za-z0-9.-]{1,253}|\[[0-9A-Fa-f:.]{2,45}\])(?::([0-9]{1,5}))?$")
REQUEST_TARGET = re.compile(r"^/[\x21-\x7e]*$")


def endpoint(value):
    host, _, port = value.rpartition(":")
    if not host or not port.isdigit() or not 0 < int(port) < 65536:
        raise argparse.ArgumentTypeError(f"주소:포트 형식이 아닙니다: {value}")
    return host, int(port)


def tls_context(cert, key):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, key)
    try:
        context.minimum_version = ssl.TLSVersion.TLSv1_2
    except (AttributeError, ValueError, ssl.SSLError):
        # 오래된 TLS 라이브러리는 최소 버전을 지정하지 못한다. 옛 버전을 하나씩 끈다.
        context.options |= ssl.OP_NO_TLSv1 | ssl.OP_NO_TLSv1_1
    return context


def certificate_expiry(cert):
    """인증서가 끝나는 시각(유닉스 초). 알아내지 못하면 None 이다. 화면에 보여 줄 값일 뿐이다."""
    try:
        return int(ssl.cert_time_to_seconds(ssl._ssl._test_decode_cert(cert)["notAfter"]))
    except Exception:  # 표준 라이브러리의 비공개 함수라 없거나 달라질 수 있다
        return None


def onlink_networks():
    """이 컨테이너가 직접 붙어 있는 네트워크(Docker 의 브리지)들.

    밖에서 온 접속의 출발지가 이 안의 주소로 보이면 Docker 가 출발지를 바꾼 것이다(서버 자신에서 게시 포트로
    접속했을 때도 그렇다). 실제 접속 주소가 넘어오는 환경에서는 밖의 기기가 이 대역으로 보일 일이 없다.
    """
    networks = []
    try:
        with open("/proc/net/route", encoding="ascii") as routes:
            for line in list(routes)[1:]:
                fields = line.split()
                if len(fields) < 8 or fields[2] != "00000000" or fields[1] == "00000000":
                    continue
                address = socket.inet_ntoa(bytes.fromhex(fields[1])[::-1])
                mask = socket.inet_ntoa(bytes.fromhex(fields[7])[::-1])
                networks.append(ipaddress.ip_network(f"{address}/{mask}", strict=False))
    except (OSError, ValueError):
        pass
    return networks


class Peers:
    """Docker 내부 주소로 보인 접속 주소를 기억한다. 서버에 알려 화면이 경고하게 한다."""

    def __init__(self, masked, networks):
        self.masked = masked
        self.networks = networks
        self.internal = {}

    def note(self, address):
        if not self.masked:
            try:
                ip = ipaddress.ip_address(address)
            except ValueError:
                return
            if not any(ip in network for network in self.networks):
                return
        self.internal[address] = time.monotonic()
        while len(self.internal) > INTERNAL_KEEP:
            del self.internal[min(self.internal, key=self.internal.get)]

    def addresses(self):
        return sorted(self.internal)


async def first_byte(loop, sock):
    """연결에서 첫 바이트를 꺼내지 않고 들여다본다. TLS 인지 평문인지 가르는 데 쓴다."""
    seen = loop.create_future()

    def ready():
        if seen.done():
            return
        try:
            data = sock.recv(1, socket.MSG_PEEK)
        except (BlockingIOError, InterruptedError):
            return
        except OSError as error:
            seen.set_exception(error)
            return
        seen.set_result(data)

    loop.add_reader(sock.fileno(), ready)
    try:
        return await asyncio.wait_for(seen, FIRST_BYTE_TIMEOUT)
    finally:
        loop.remove_reader(sock.fileno())


async def streams(loop, sock, context=None):
    """받아 둔 소켓을 읽고 쓰는 스트림으로 바꾼다. context 가 있으면 TLS 로 받는다."""
    reader = asyncio.StreamReader(limit=CHUNK, loop=loop)
    protocol = asyncio.StreamReaderProtocol(reader, loop=loop)
    options = {"ssl": context, "ssl_handshake_timeout": HANDSHAKE_TIMEOUT} if context else {}
    transport, _ = await loop.connect_accepted_socket(lambda: protocol, sock, **options)
    return reader, asyncio.StreamWriter(transport, protocol, reader, loop)


async def redirect_to_https(loop, sock, port):
    """HTTPS 포트에 평문으로 온 요청을 https 주소로 돌려보낸다."""
    reader, writer = await streams(loop, sock)
    try:
        head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), REDIRECT_READ_TIMEOUT)
        lines = head.decode("latin-1").split("\r\n")
        parts = lines[0].split(" ")
        host = next((line.split(":", 1)[1].strip() for line in lines[1:] if line.lower().startswith("host:")), "")
        named = HOST_HEADER.match(host)
        if len(parts) == 3 and named and REQUEST_TARGET.match(parts[1]):
            location = f"https://{named.group(1)}:{named.group(2) or port}{parts[1]}"
            body = "HTTPS 로 다시 접속합니다.\n".encode("utf-8")
            status = f"HTTP/1.1 307 Temporary Redirect\r\nLocation: {location}\r\n"
        else:
            body = "이 포트는 HTTPS 로만 받습니다. 주소를 https:// 로 시작해 주세요.\n".encode("utf-8")
            status = "HTTP/1.1 400 Bad Request\r\n"
        writer.write(
            (
                f"{status}Content-Type: text/plain; charset=utf-8\r\n"
                f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n"
            ).encode("ascii")
            + body
        )
        await writer.drain()
    except (OSError, asyncio.IncompleteReadError, asyncio.LimitOverrunError, asyncio.TimeoutError):
        pass
    finally:
        writer.close()


async def pump(reader, writer):
    """한 방향으로 옮긴다. 보내는 쪽이 끝나면 받는 쪽에도 끝을 알린다."""
    try:
        while True:
            data = await reader.read(CHUNK)
            if not data:
                break
            writer.write(data)
            await writer.drain()
    except (OSError, asyncio.IncompleteReadError):
        pass
    finally:
        try:
            if writer.can_write_eof():
                writer.write_eof()
        except OSError:
            pass


async def handle(loop, sock, peer, upstream, slots, context, public_port, peers):
    peers.note(peer[0])
    if slots.locked():
        sock.close()
        return
    async with slots:
        local = sock.getsockname()
        client_writer = upstream_writer = None
        try:
            encrypted = False
            if context is not None:
                head = await first_byte(loop, sock)
                if not head:
                    sock.close()
                    return
                if head[0] != TLS_HANDSHAKE_RECORD:
                    await redirect_to_https(loop, sock, public_port)
                    return
                encrypted = True
            client_reader, client_writer = await streams(loop, sock, context if encrypted else None)
            upstream_reader, upstream_writer = await asyncio.wait_for(
                asyncio.open_connection(*upstream), CONNECT_TIMEOUT
            )
            header = f"PROXY TCP4 {peer[0]} {local[0]} {peer[1]} {local[1]}\r\n"
            upstream_writer.write(header.encode("ascii"))
            to_upstream = asyncio.ensure_future(pump(client_reader, upstream_writer))
            # 서버가 연결을 끝내면 더 옮길 것이 없다. 접속한 쪽이 먼저 끝내면 서버가 마저 답하게 둔다.
            await pump(upstream_reader, client_writer)
            to_upstream.cancel()
            await asyncio.gather(to_upstream, return_exceptions=True)
        except (OSError, asyncio.TimeoutError):
            # TLS 가 아닌 것을 보냈거나 인증서 경고에서 돌아선 접속도 여기로 온다.
            pass
        finally:
            for writer in (client_writer, upstream_writer):
                if writer is not None:
                    writer.close()
            if client_writer is None:
                sock.close()


async def heartbeat(upstream, info, peers):
    """서버에 포워더가 살아 있음을 알린다. 관리 화면이 포워더 상태를 보여 주는 데 쓴다."""
    while True:
        body = json.dumps(dict(info, internal=peers.addresses())).encode("ascii")
        request = (
            f"PROXY TCP4 127.0.0.1 127.0.0.1 1 {upstream[1]}\r\n"
            f"POST {HEARTBEAT_PATH} HTTP/1.1\r\nHost: forwarder\r\nContent-Type: application/json\r\n"
            f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n"
        ).encode("ascii") + body
        writer = None
        try:
            reader, writer = await asyncio.wait_for(asyncio.open_connection(*upstream), CONNECT_TIMEOUT)
            writer.write(request)
            await writer.drain()
            await asyncio.wait_for(reader.read(1024), CONNECT_TIMEOUT)
        except (OSError, asyncio.TimeoutError):
            pass  # 서버가 다시 뜨는 중일 수 있다. 다음 차례에 다시 알린다.
        finally:
            if writer is not None:
                writer.close()
        await asyncio.sleep(HEARTBEAT_EVERY)


async def serve(listen, upstream, context, public_port, in_container, cert_expires):
    loop = asyncio.get_running_loop()
    slots = asyncio.Semaphore(MAX_CONNECTIONS)
    # IPv4 로만 받는다. 서버에 넘기는 주소 표기를 한 가지로 유지한다.
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(listen)
    listener.listen(128)
    listener.setblocking(False)
    scheme = "https" if context else "http"
    print(f"원격 접속 포워더({scheme}): {listen[0]}:{listen[1]} -> {upstream[0]}:{upstream[1]}", flush=True)

    connections = set()
    # Docker Desktop 의 가상 머신(커널 이름에 linuxkit)과 rootless Docker 는 게시 포트로 들어온 연결의
    # 출발지를 내부 주소로 바꾼다. 그 안에서 돌면 실제 접속 주소를 볼 수 없으므로 서버에 알려 화면이
    # 경고하게 한다. rootless 인지는 컨테이너 안에서 알 수 없어 시작 스크립트가 환경 변수로 알려 준다.
    masked = in_container and (
        "linuxkit" in platform.release().lower() or os.environ.get("ARTEX_REMOTE_MASKED") == "1"
    )
    peers = Peers(masked, onlink_networks() if in_container else [])
    info = {"tls": context is not None, "port": public_port, "container": in_container, "masked": masked}
    if cert_expires:
        info["cert_expires"] = cert_expires

    async def accept():
        while True:
            try:
                sock, peer = await loop.sock_accept(listener)
            except OSError:
                await asyncio.sleep(0.1)  # 열린 파일이 가득 찼을 때 등. 잠깐 쉬고 다시 받는다.
                continue
            task = asyncio.ensure_future(handle(loop, sock, peer, upstream, slots, context, public_port, peers))
            connections.add(task)
            task.add_done_callback(connections.discard)

    background = [asyncio.ensure_future(accept()), asyncio.ensure_future(heartbeat(upstream, info, peers))]
    stop = asyncio.Event()
    for sig in (signal.SIGTERM, signal.SIGINT):
        loop.add_signal_handler(sig, stop.set)
    await stop.wait()
    for task in background + list(connections):
        task.cancel()
    await asyncio.gather(*background, *connections, return_exceptions=True)
    listener.close()
    print("원격 접속 포워더를 멈췄습니다.", flush=True)


def daemonize(log_path, pid_path):
    """터미널을 닫아도 살아 있도록 분리한다."""
    if os.fork() > 0:
        os._exit(0)
    os.setsid()
    if os.fork() > 0:
        os._exit(0)
    log = os.open(log_path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    null = os.open(os.devnull, os.O_RDONLY)
    os.dup2(null, 0)
    os.dup2(log, 1)
    os.dup2(log, 2)
    with open(pid_path, "w", encoding="ascii") as handle_:
        handle_.write(f"{os.getpid()}\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--listen", type=endpoint, required=True, help="다른 기기가 접속할 주소:포트")
    parser.add_argument("--upstream", type=endpoint, required=True, help="서버의 원격 접속 리스너 주소:포트")
    parser.add_argument("--cert", help="HTTPS 로 받을 때 쓸 인증서(PEM). --key 와 함께 준다")
    parser.add_argument("--key", help="인증서의 개인 키(PEM)")
    parser.add_argument("--tls-dir", help="cert.pem 과 key.pem 이 있는 폴더. 비어 있거나 파일이 없으면 HTTP 로 받는다")
    parser.add_argument("--public-port", type=int, help="다른 기기가 접속하는 포트. 받는 포트와 다를 때 준다")
    parser.add_argument("--container", action="store_true", help="컨테이너에서 실행 중임을 서버에 알린다")
    parser.add_argument("--daemon", action="store_true", help="백그라운드로 분리해 실행")
    parser.add_argument("--log", default="remote-access.log")
    parser.add_argument("--pid", default="remote-access.pid")
    args = parser.parse_args()
    if bool(args.cert) != bool(args.key):
        parser.error("--cert 와 --key 는 함께 줘야 합니다")
    if args.tls_dir and not args.cert:
        cert, key = os.path.join(args.tls_dir, "cert.pem"), os.path.join(args.tls_dir, "key.pem")
        if os.path.isfile(cert) and os.path.isfile(key):
            args.cert, args.key = cert, key
    context = None
    cert_expires = None
    if args.cert:
        # 분리하기 전에 읽어, 인증서가 잘못됐으면 호출한 쪽이 바로 알게 한다.
        try:
            context = tls_context(os.path.abspath(args.cert), os.path.abspath(args.key))
        except (OSError, ssl.SSLError) as error:
            print(f"인증서를 읽지 못했습니다: {error}", file=sys.stderr)
            return 1
        cert_expires = certificate_expiry(os.path.abspath(args.cert))
    if args.daemon:
        # 분리하기 전에 포트를 쓸 수 있는지 확인해, 실패를 호출한 쪽이 바로 알게 한다.
        probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            probe.bind(args.listen)
        except OSError as error:
            print(f"{args.listen[0]}:{args.listen[1]} 에서 받을 수 없습니다: {error}", file=sys.stderr)
            return 1
        finally:
            probe.close()
        daemonize(args.log, args.pid)
    asyncio.run(
        serve(args.listen, args.upstream, context, args.public_port or args.listen[1], args.container, cert_expires)
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
