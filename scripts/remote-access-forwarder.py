#!/usr/bin/env python3
"""다른 기기의 접속을 AegisLoop 원격 접속 리스너로 넘기는 포워더.

컨테이너 안의 서버는 게시 포트로 들어온 연결의 실제 출발지를 볼 수 없다(Docker Desktop 은 출발지를
가상 머신 주소로 바꾼다). 그래서 이 포워더를 호스트에서 띄워, 연결마다 첫 줄에 PROXY protocol v1 로
실제 접속 주소를 적어 보낸다. 서버는 그 주소가 허용 목록에 있을 때만 응답한다.

이 프로그램은 바이트를 그대로 옮기기만 한다. 누구를 통과시킬지는 서버가 정한다.
직접 실행하기보다 scripts/remote-access-start.sh 를 쓴다.
"""
import argparse
import asyncio
import os
import signal
import socket
import sys

MAX_CONNECTIONS = 256
CONNECT_TIMEOUT = 5
CHUNK = 65536


def endpoint(value):
    host, _, port = value.rpartition(":")
    if not host or not port.isdigit() or not 0 < int(port) < 65536:
        raise argparse.ArgumentTypeError(f"주소:포트 형식이 아닙니다: {value}")
    return host, int(port)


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


async def handle(client_reader, client_writer, upstream, slots):
    peer = client_writer.get_extra_info("peername")
    local = client_writer.get_extra_info("sockname")
    upstream_writer = None
    if slots.locked():
        client_writer.close()
        return
    async with slots:
        try:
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
            pass
        finally:
            for writer in (client_writer, upstream_writer):
                if writer is not None:
                    writer.close()


async def serve(listen, upstream):
    slots = asyncio.Semaphore(MAX_CONNECTIONS)
    # IPv4 로만 받는다. 서버에 넘기는 주소 표기를 한 가지로 유지한다.
    server = await asyncio.start_server(
        lambda r, w: handle(r, w, upstream, slots),
        host=listen[0], port=listen[1], family=socket.AF_INET, reuse_address=True,
    )
    print(f"원격 접속 포워더: {listen[0]}:{listen[1]} -> {upstream[0]}:{upstream[1]}", flush=True)
    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGTERM, signal.SIGINT):
        loop.add_signal_handler(sig, stop.set)
    async with server:
        await stop.wait()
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
    parser.add_argument("--daemon", action="store_true", help="백그라운드로 분리해 실행")
    parser.add_argument("--log", default="remote-access.log")
    parser.add_argument("--pid", default="remote-access.pid")
    args = parser.parse_args()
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
    asyncio.run(serve(args.listen, args.upstream))
    return 0


if __name__ == "__main__":
    sys.exit(main())
