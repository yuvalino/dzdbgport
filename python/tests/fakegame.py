"""A fake DayZ game, and the servers of dzdbgport on free ports."""
from __future__ import annotations

import asyncio
import functools
import json
import struct

from pathlib import Path

import websockets

import dzdbgport as z


def async_test(func):
    @functools.wraps(func)
    def wrapper(*args, **kwargs):
        return asyncio.run(asyncio.wait_for(func(*args, **kwargs), 30))
    return wrapper


# === Messages the game sends ===

def u32(*values: int) -> bytes:
    return struct.pack(f"<{len(values)}I", *values)


def string(text: str) -> bytes:
    data = text.encode()
    return u32(len(data)) + data


def hello(pid: int = 1234) -> bytes:
    return u32(z.PROTO_DZ_HELLO, 4, pid)


def block(block_id: int, files: list[str], lines: int = 3, breakpoints: int = 0) -> bytes:
    return (
        u32(z.PROTO_DZ_BLOCK, 0) + struct.pack("<Q", block_id) + u32(len(files), lines, breakpoints)
        + b"".join(string(f) for f in files)
        + bytes(8 * lines + 4 * breakpoints)
    )


def unblock(block_id: int) -> bytes:
    return u32(z.PROTO_DZ_UNBLOCK, 0) + struct.pack("<Q", block_id)


def log(text: str) -> bytes:
    return u32(z.PROTO_DZ_LOG, 0) + string(text + "\n")


def exec_done() -> bytes:
    return u32(z.PROTO_DZ_EXECDONE, 0, 0)


def paused(frames: int = 2) -> bytes:
    size = 24 + 144 * frames
    return u32(z.PROTO_DZ_BREAK, size) + bytes(size)


def variables(*texts: str) -> bytes:
    return u32(z.PROTO_DZ_VARIABLES, 0, len(texts)) + b"".join(
        struct.pack("<7H", 1, i, 0, 0, len(t), 0, 0) + t.encode() for i, t in enumerate(texts)
    )


def exit_() -> bytes:
    return u32(z.PROTO_DZ_EXIT, 0)


EXEC_OK = log("SCRIPT       : " + z.EXEC_OK_LOG)
RECOMPILE_OK = log("SCRIPT       : ScriptDebugger: remote re-compilation was successful.")


class Game:
    def __init__(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
        self.reader = reader
        self.writer = writer

    def send(self, *messages: bytes):
        self.writer.write(b"".join(messages))

    async def recv(self, size: int, timeout: float | None = 3) -> bytes:
        return await asyncio.wait_for(self.reader.readexactly(size), timeout)

    async def recv_message(self, timeout: float | None = 3) -> tuple:
        """The next message the debugger sent: ("exec", module, code), ("recompile", block_id, file_index) or ("resume",)."""
        tag, _ = struct.unpack("<2I", await self.recv(8, timeout))
        if tag == z.PROTO_DZ_EXEC:
            module = await self.recv(*struct.unpack("<I", await self.recv(4)))
            assert u32(0) == await self.recv(4)
            code = await self.recv(*struct.unpack("<I", await self.recv(4)))
            return "exec", module.decode(), code.decode()
        if tag == z.PROTO_DZ_RECOMPILE:
            count, block_id, file_index = struct.unpack("<IQI", await self.recv(16))
            assert count == 1
            return "recompile", block_id, file_index
        if tag == z.PROTO_DZ_RESUME:
            return ("resume",)
        raise AssertionError(f"unexpected tag {tag:#x}")

    async def got_nothing(self, timeout: float = 0.3) -> bool:
        try:
            await asyncio.wait_for(self.reader.read(1), timeout)
            return False
        except asyncio.TimeoutError:
            return True

    def close(self):
        self.writer.close()


class Client:
    """A websocket client, like the VSCode extension."""

    def __init__(self, websocket: websockets.ClientConnection):
        self.websocket = websocket

    async def send(self, **message):
        await self.websocket.send(json.dumps(message))

    async def recv(self, type: str, timeout: float = 3) -> dict:
        """The next message of this type, skipping the others."""
        async def find():
            while True:
                message = json.loads(await self.websocket.recv())
                if message["type"] == type:
                    return message
        return await asyncio.wait_for(find(), timeout)


class Stack:
    def __init__(self, log_dir: Path | str | None = None):
        self.log_dir = log_dir
        self.games: list[Game] = []

    async def __aenter__(self) -> Stack:
        self.shutdown = asyncio.Event()
        self.ws_server = z.WebSocketServer("127.0.0.1", 0)
        self.listener = z.DayZDebugWebSocketServer(self.ws_server)
        self.ws_server.add_listener(self.listener)
        self.ws = await self.ws_server.serve()
        self.url = f"ws://127.0.0.1:{self.ws.sockets[0].getsockname()[1]}"

        self.tcp = {}
        for kind in z.DZDEBUGPORTS:
            self.tcp[kind] = await asyncio.start_server(
                lambda r, w, _kind=kind: z.handle_client(
                    r, w, listener=self.listener, server_port=_kind, shutdown_evt=self.shutdown, log_dir=self.log_dir),
                "127.0.0.1", 0)
        return self

    async def __aexit__(self, *exc):
        self.shutdown.set()
        for game in self.games:
            game.close()
        for server in self.tcp.values():
            server.close()
        self.ws.close()
        await self.ws.wait_closed()

    async def game(self, *messages: bytes, pid: int = 1234, server: bool = False) -> Game:
        """Connects a game, that says hello and sends these messages."""
        kind = z.DZDEBUGPORT_SERVER if server else z.DZDEBUGPORT_CLIENT
        port = self.tcp[kind].sockets[0].getsockname()[1]
        game = Game(*await asyncio.open_connection("127.0.0.1", port))
        game.send(hello(pid), *messages)
        self.games.append(game)
        return game

    async def client(self) -> Client:
        return Client(await websockets.connect(self.url, max_size=None))
