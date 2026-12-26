import asyncio

import pytest

pytest.importorskip("mcp")

from mcp.server.mcpserver.exceptions import ToolError

import dzdbgport_mcp as m

from fakegame import EXEC_OK, RECOMPILE_OK, Game, Stack, async_test, block, exec_done, log, unblock

FILES = ["scripts/4_World/good.c", "scripts/4_World/broken.c", "MyMod/scripts/4_World/good.c"]


async def play(game: Game):
    """Answers requests like the game does."""
    while True:
        request = await game.recv_message(timeout=None)
        if request[0] == "exec":
            if "bad" in request[2]:
                game.send(log("SCRIPT    (E): execCode(1): error: Unknown type 'bad'"), exec_done())
            else:
                game.send(log("SCRIPT       : ran " + request[2]), EXEC_OK, exec_done())
        elif request[0] == "recompile":
            _, block_id, file_index = request
            if FILES[file_index].endswith("broken.c"):
                game.send(log("SCRIPT    (E): broken.c(3): error: Broken expression"))
            else:
                game.send(unblock(block_id), block(block_id, FILES), RECOMPILE_OK)


class Session:
    """The MCP tools, connected to a game that answers."""

    def __init__(self, games: int = 1):
        self.count = games

    async def __aenter__(self) -> Stack:
        self.stack = await Stack().__aenter__()
        self.players = []
        for i in range(self.count):
            game = await self.stack.game(block(7, FILES), pid=100 + i)
            self.players.append(asyncio.create_task(play(game)))
        m.hub = m.Hub(self.stack.url, game_wait=0.2)
        return self.stack

    async def __aexit__(self, *exc):
        for player in self.players:
            player.cancel()
        await m.hub.close()
        await self.stack.__aexit__(*exc)


@pytest.mark.parametrize("query, expected", [
    ("scripts/4_World/broken.c", ["scripts/4_World/broken.c"]),
    ("SCRIPTS\\4_world\\BROKEN.C", ["scripts/4_World/broken.c"]),
    ("broken.c", ["scripts/4_World/broken.c"]),
    ("P:/scripts/4_World/broken.c", ["scripts/4_World/broken.c"]),
    ("P:\\MyMod\\scripts\\4_World\\good.c", ["MyMod/scripts/4_World/good.c"]),
    ("scripts/4_World/good.c", ["scripts/4_World/good.c"]),
    ("good.c", ["scripts/4_World/good.c", "MyMod/scripts/4_World/good.c"]),
    ("oken.c", []),
    ("", []),
])
def test_match_files(query, expected):
    assert m.match_files(query, FILES) == expected


@async_test
async def test_status_lists_games():
    async with Session():
        assert await m.status() == {"games": [{"pid": 100, "type": "client", "loaded_files": 3}]}


@async_test
async def test_exec_returns_the_log():
    async with Session():
        assert await m.exec_code("Print(1);") == {"status": "ok", "pid": 100, "log": ["SCRIPT       : ran Print(1);"]}


@async_test
async def test_exec_reports_compile_errors():
    async with Session():
        result = await m.exec_code("bad;")

        assert result["status"] == "compile_error"
        assert "Unknown type 'bad'" in result["log"][0]


@async_test
async def test_exec_refuses_too_long_code():
    async with Session():
        with pytest.raises(ToolError, match="too long"):
            await m.exec_code("x" * 70000)


@async_test
async def test_exec_needs_a_pid_with_several_games():
    async with Session(games=2):
        with pytest.raises(ToolError, match="Several games"):
            await m.exec_code("x")

        assert (await m.exec_code("x", pid=101))["pid"] == 101


@async_test
async def test_tools_fail_without_a_game():
    async with Session(games=0):
        with pytest.raises(ToolError, match="No game is connected"):
            await m.exec_code("x")


@async_test
async def test_recompile_by_disk_path():
    async with Session():
        assert await m.recompile("P:\\MyMod\\scripts\\4_World\\good.c") == [
            {"status": "ok", "pid": 100, "file": "MyMod/scripts/4_World/good.c", "log": []},
        ]


@async_test
async def test_recompile_reports_compile_errors():
    async with Session():
        result, = await m.recompile("broken.c")

        assert result["status"] == "compile_error"
        assert result["log"] == ["SCRIPT    (E): broken.c(3): error: Broken expression"]


@async_test
async def test_recompile_refuses_ambiguous_and_unknown_files():
    async with Session():
        with pytest.raises(ToolError, match="matches several"):
            await m.recompile("good.c")
        with pytest.raises(ToolError, match="not loaded"):
            await m.recompile("missing.c")


@async_test
async def test_find_files():
    async with Session():
        assert await m.find_files("mymod") == [{"pid": 100, "total": 1, "files": ["MyMod/scripts/4_World/good.c"]}]


@async_test
async def test_get_logs_returns_only_new_lines():
    async with Session():
        await m.exec_code("one")
        last = (await m.get_logs())["last"]
        await m.exec_code("two")

        logs = await m.get_logs(after=last, contains="ran")
        assert logs["log"] == ["SCRIPT       : ran two"]
