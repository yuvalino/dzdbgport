"""MCP server for the DayZ Debug Port.

Talks to the same websocket server as the VSCode extension, so both can be used
at once. If the server isn't running, it is started. It stops when nobody uses it.
"""
from __future__ import annotations

import argparse
import asyncio
import json
import subprocess
import sys
import time

from collections import deque
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Literal

import websockets

from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from mcp.types import ToolAnnotations

import dzdbgport

MIN_SERVER_VERSION = [0, 4, 0]
MAX_LOGS = 10000

EXEC_OK = dzdbgport.EXEC_OK_LOG
RECOMPILE_OK = dzdbgport.RECOMPILE_OK_LOG

Module = Literal["Core", "GameLib", "Game", "World", "Mission"]


@dataclass
class Game:
    tcp_port: int
    pid: int
    peer_type: str
    blocks: dict[int, list[str]] = field(default_factory=dict)
    execs_done: int = 0
    last_exec_ok: bool = False
    recompiles_done: int = 0
    last_recompile: str = ""

    @property
    def files(self) -> list[str]:
        return [f for block in self.blocks.values() for f in block]

    @property
    def kind(self) -> str:
        return "server" if self.peer_type == dzdbgport.PEERTYPE_SERVER else "client"


@dataclass
class Log:
    seq: int
    pid: int
    text: str


def normalize(path: str) -> str:
    return path.replace("\\", "/").strip("/").lower()


def match_files(query: str, files: list[str]) -> list[str]:
    """Loaded files that `query` refers to. It can be shorter than the loaded
    path ("playerbase.c") or longer ("P:/MyMod/scripts/4_World/playerbase.c")."""
    q = normalize(query)
    if not q:
        return []
    exact = [f for f in files if normalize(f) == q]
    if exact:
        return exact
    inside = [f for f in files if q.endswith("/" + normalize(f))]
    if inside:
        return [max(inside, key=len)]
    return [f for f in files if normalize(f).endswith("/" + q)]


class Hub:
    """Connection to the websocket server, and what it told us so far."""

    def __init__(self, url: str = f"ws://127.0.0.1:{dzdbgport.WSPORT}", game_wait: float = 5):
        self.url = url
        self.game_wait = game_wait  # a running game retries every few seconds
        self.errors = 0
        self.last_error = ""
        self.websocket: websockets.ClientConnection | None = None
        self.server_version: list[int] | None = None
        self.games: dict[int, Game] = {}
        self.logs: deque[Log] = deque(maxlen=MAX_LOGS)
        self.next_seq = 1
        self.last_block_time = 0.0
        self.changed = asyncio.Condition()
        self.connect_lock = asyncio.Lock()
        self.command_lock = asyncio.Lock()
        self.reader: asyncio.Task | None = None
        self.process: subprocess.Popen | None = None

    async def close(self):
        if self.reader:
            self.reader.cancel()
        if self.websocket:
            await self.websocket.close()

    async def wait_for(self, predicate: Callable[[], bool], timeout: float) -> bool:
        async with self.changed:
            try:
                await asyncio.wait_for(self.changed.wait_for(predicate), timeout)
                return True
            except asyncio.TimeoutError:
                return False

    # === Connection ===

    def _start_server(self):
        flags = 0
        if sys.platform == "win32":
            flags = subprocess.CREATE_NO_WINDOW | subprocess.CREATE_NEW_PROCESS_GROUP
        self.process = subprocess.Popen(
            [sys.executable, str(Path(dzdbgport.__file__).resolve()), "--ws", "--exit-when-unused"],
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            creationflags=flags, start_new_session=True,
        )

    async def _try_connect(self) -> bool:
        try:
            # the list of loaded files can be larger than the default limit
            self.websocket = await websockets.connect(self.url, max_size=None, open_timeout=2)
            return True
        except (OSError, TimeoutError, websockets.WebSocketException):
            return False

    async def ensure_connected(self):
        async with self.connect_lock:
            if self.websocket:
                return

            if not await self._try_connect():
                self._start_server()
                deadline = time.monotonic() + 10
                while not await self._try_connect():
                    if self.process.poll() is not None or time.monotonic() > deadline:
                        raise ToolError(
                            "Could not start the debug port server. Ports "
                            f"{dzdbgport.DZDEBUGPORTS} or {dzdbgport.WSPORT} may be in use, "
                            "for example by Workbench.")
                    await asyncio.sleep(0.2)

            self.server_version = None
            self.games.clear()
            self.reader = asyncio.create_task(self._read(self.websocket))
            await self.wait_for(lambda: self.server_version is not None or not self.websocket, 5)

            if (self.server_version or [0]) < MIN_SERVER_VERSION:
                version = ".".join(map(str, self.server_version or [])) or "unknown"
                await self.close()
                self.websocket = None
                raise ToolError(
                    f"The running debug port server is too old (version {version}, need "
                    f"{'.'.join(map(str, MIN_SERVER_VERSION))}). Update the VSCode extension, "
                    "or close dzdbgport.exe and try again.")

            await self.wait_for(lambda: bool(self.games), self.game_wait)

    async def _read(self, websocket: websockets.ClientConnection):
        try:
            async for raw in websocket:
                async with self.changed:
                    self._handle(json.loads(raw))
                    self.changed.notify_all()
        except websockets.WebSocketException:
            pass
        finally:
            if self.websocket is websocket:
                self.websocket = None
                self.games.clear()
            async with self.changed:
                self.changed.notify_all()

    def _handle(self, msg: dict[str, Any]):
        if msg["type"] == "hello":
            self.server_version = msg["version"]
            return
        if msg["type"] == "error":
            self.errors += 1
            self.last_error = msg["message"]
            return
        if msg["type"] == "connect":
            self.games[msg["tcp_port"]] = Game(msg["tcp_port"], msg["pid"], msg["peer_type"])
            return

        game = self.games.get(msg.get("tcp_port"))
        if not game:
            return

        match msg["type"]:
            case "disconnect":
                del self.games[game.tcp_port]
            case "block_load":
                self.last_block_time = time.monotonic()
                if msg["filenames"] != ["execCode"]:
                    game.blocks[msg["block_id"]] = msg["filenames"]
            case "block_unload":
                self.last_block_time = time.monotonic()
                game.blocks.pop(msg["block_id"], None)
            case "exec_result":
                game.last_exec_ok = msg["ok"]
                game.execs_done += 1
            case "recompile_result":
                game.last_recompile = msg["status"]
                game.recompiles_done += 1
            case "log":
                self.logs.append(Log(self.next_seq, game.pid, msg["data"].rstrip()))
                self.next_seq += 1

    async def send(self, msg: dict[str, Any]):
        if not self.websocket:
            raise ToolError("Lost the connection to the debug port server, try again.")
        try:
            await self.websocket.send(json.dumps(msg))
        except websockets.WebSocketException:
            raise ToolError("Lost the connection to the debug port server, try again.")

    # === Queries ===

    async def get_games(self, pid: int | None) -> list[Game]:
        """All connected games, or only the one with this pid. Never empty."""
        await self.ensure_connected()
        # the game sends its files right after connecting, wait for them to stop coming
        await self.wait_for(lambda: all(g.blocks for g in self.games.values()), 3)
        while (left := self.last_block_time + 0.3 - time.monotonic()) > 0:
            await asyncio.sleep(left)

        games = [g for g in self.games.values() if pid is None or g.pid == pid]
        if not games and pid is not None and self.games:
            raise ToolError(f"No connected game with pid {pid}. Connected: {self.describe_games()}")
        if not games:
            raise ToolError(
                "No game is connected. Start DayZDiag_x64.exe (not DayZ_x64.exe), "
                "it connects by itself within a few seconds.")
        return games

    async def get_one_game(self, pid: int | None) -> Game:
        games = await self.get_games(pid)
        if len(games) > 1:
            raise ToolError(f"Several games are connected, choose one with pid: {self.describe_games()}")
        return games[0]

    def describe_games(self) -> str:
        return ", ".join(f"{g.pid} ({g.kind})" for g in self.games.values())

    def logs_after(self, seq: int, pid: int | None = None) -> list[Log]:
        return [l for l in self.logs if l.seq > seq and (pid is None or l.pid == pid)]


hub: Hub


@asynccontextmanager
async def lifespan(_server: MCPServer):
    global hub
    hub = Hub()
    try:
        yield
    finally:
        await hub.close()


mcp = MCPServer(
    "dzdbgport",
    version=".".join(map(str, dzdbgport.VERSION)),
    instructions=(
        "Controls a running DayZ game (DayZDiag_x64.exe) through its script debug port: "
        "run Enforce script, recompile script files after editing them, and read the script log. "
        "Every tool takes an optional pid, only needed when several games are connected."),
    lifespan=lifespan,
)

READ_ONLY = ToolAnnotations(read_only_hint=True)
CHANGES_GAME = ToolAnnotations(read_only_hint=False, destructive_hint=True)


@mcp.tool(annotations=READ_ONLY)
async def status() -> dict[str, Any]:
    """List the connected DayZ games, clients and servers."""
    try:
        await hub.get_games(None)
    except ToolError:
        if not hub.websocket:
            raise
    return {
        "games": [
            {"pid": g.pid, "type": g.kind, "loaded_files": len(g.files)}
            for g in hub.games.values()
        ],
    }


@mcp.tool(annotations=CHANGES_GAME)
async def exec_code(code: str, module: Module = "World", pid: int | None = None, timeout: float = 10) -> dict[str, Any]:
    """Run Enforce script in the game, and return what was logged while it ran.

    The code is a function body, there is no return value: use Print() to get
    values out. It sees the classes of `module` and the ones before it, in the
    order Core, GameLib, Game, World, Mission.

    status is "ok" when the code compiled and ran, "compile_error", or "timeout".
    Other scripts running at the same time can add their own lines to the log.
    """
    async with hub.command_lock:
        game = await hub.get_one_game(pid)
        start, execs, errors = hub.next_seq - 1, game.execs_done, hub.errors
        await hub.send({"type": "execCode", "tcp_port": game.tcp_port, "module": module, "code": code})
        await hub.wait_for(lambda: game.execs_done > execs or hub.errors > errors or game.tcp_port not in hub.games, timeout)

        logs = [l.text for l in hub.logs_after(start, game.pid)]
        if hub.errors > errors:
            raise ToolError(hub.last_error)
        if game.execs_done > execs:
            status = "ok" if game.last_exec_ok else "compile_error"
        elif game.tcp_port not in hub.games:
            raise ToolError("The game disconnected while running the code. Log:\n" + "\n".join(logs))
        else:
            status = "timeout"
        return {"status": status, "pid": game.pid, "log": [l for l in logs if EXEC_OK not in l]}


@mcp.tool(annotations=CHANGES_GAME)
async def recompile(file: str, pid: int | None = None, timeout: float = 20) -> list[dict[str, Any]]:
    """Reload a script file in the running game after editing it.

    `file` is a path on disk, or the end of a loaded path such as "playerbase.c".
    Without a pid, every connected game that loaded the file recompiles it.

    The game must run with -filePatching to see changes on disk. Only the code is
    replaced: anything that already ran, such as mission start, doesn't run again.

    status is "ok", "compile_error" (see the log), or "timeout". The game doesn't
    report a failure, so an error that another script logs at that moment can
    be taken for a compile error.
    """
    async with hub.command_lock:
        targets = []
        for game in await hub.get_games(pid):
            matches = match_files(file, game.files)
            if len(matches) > 1:
                raise ToolError(f'"{file}" matches several loaded files:\n' + "\n".join(matches[:20]))
            if matches:
                targets.append((game, matches[0]))
        if not targets:
            raise ToolError(f'"{file}" is not loaded by any connected game. Use find_files to search.')

        results = []
        for game, filename in targets:
            results.append(await _recompile_one(game, filename, timeout))
        return results


async def _recompile_one(game: Game, filename: str, timeout: float) -> dict[str, Any]:
    start, errors, done = hub.next_seq - 1, hub.errors, game.recompiles_done

    def gone() -> bool:
        return game.tcp_port not in hub.games

    await hub.send({"type": "recompile", "tcp_port": game.tcp_port, "filename": filename})
    await hub.wait_for(lambda: game.recompiles_done > done or hub.errors > errors or gone(), timeout)

    logs = [l.text for l in hub.logs_after(start, game.pid)]
    if hub.errors > errors:
        raise ToolError(hub.last_error)
    if game.recompiles_done > done:
        status = game.last_recompile
    elif gone():
        raise ToolError("The game disconnected while recompiling. Log:\n" + "\n".join(logs))
    else:
        status = "timeout"
    return {"status": status, "pid": game.pid, "file": filename, "log": [l for l in logs if RECOMPILE_OK not in l]}


@mcp.tool(annotations=READ_ONLY)
async def find_files(query: str, pid: int | None = None, limit: int = 50) -> list[dict[str, Any]]:
    """Search the script files loaded by the game, by any part of their path."""
    q = normalize(query)
    results = []
    for game in await hub.get_games(pid):
        matches = [f for f in game.files if q in normalize(f)]
        results.append({"pid": game.pid, "total": len(matches), "files": matches[:max(0, limit)]})
    return results


@mcp.tool(annotations=READ_ONLY)
async def get_logs(contains: str = "", after: int = 0, limit: int = 100, pid: int | None = None) -> dict[str, Any]:
    """Read the script log, the most recent lines last.

    Only holds what was logged since this MCP server connected, which happens on
    the first tool call. Pass the returned "last" as `after` to get only new lines.
    """
    await hub.ensure_connected()
    last = hub.next_seq - 1
    matches = [l for l in hub.logs_after(after, pid) if contains.lower() in l.text.lower()]
    shown = matches[-limit:] if limit > 0 else []
    return {
        "last": last,
        "omitted": len(matches) - len(shown),
        "log": [l.text for l in shown],
    }


def main():
    parser = argparse.ArgumentParser(
        prog="dzdbgport-mcp",
        description="MCP server for the DayZ debug port. An AI agent starts it and talks to it over stdio.",
    )
    parser.add_argument("--version", action="version", version=".".join(map(str, dzdbgport.VERSION)))
    parser.parse_args()
    mcp.run()


if __name__ == "__main__":
    main()
