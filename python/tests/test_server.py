import asyncio
import struct

import dzdbgport as z

from fakegame import EXEC_OK, RECOMPILE_OK, Stack, async_test, block, exec_done, exit_, hello, log, paused, u32, unblock

FILES = ["scripts/4_World/a.c", "scripts/4_World/b.c"]


@async_test
async def test_game_is_announced_to_clients():
    async with Stack() as stack:
        client = await stack.client()
        await stack.game(block(7, FILES), pid=42)

        connect = await client.recv("connect")
        assert (connect["pid"], connect["peer_type"]) == (42, "C")
        loaded = await client.recv("block_load")
        assert (loaded["block_id"], loaded["filenames"]) == (7, FILES)


@async_test
async def test_game_on_the_server_port_is_a_server():
    async with Stack() as stack:
        client = await stack.client()
        await stack.game(server=True)

        assert (await client.recv("connect"))["peer_type"] == "S"


@async_test
async def test_late_client_gets_the_current_state():
    async with Stack() as stack:
        first = await stack.client()
        await stack.game(block(7, FILES), block(8, ["c.c"]), unblock(8), log("marker"))
        await first.recv("log")

        late = await stack.client()
        assert (await late.recv("hello"))["version"] == z.VERSION
        assert (await late.recv("connect"))["pid"] == 1234
        assert (await late.recv("block_load"))["filenames"] == FILES


@async_test
async def test_unload_names_the_files():
    async with Stack() as stack:
        client = await stack.client()
        await stack.game(block(7, FILES), unblock(7))

        assert (await client.recv("block_unload"))["filenames"] == FILES


@async_test
async def test_exec_reports_if_the_code_ran():
    async with Stack() as stack:
        client = await stack.client()
        game = await stack.game()
        await client.recv("connect")

        await client.send(type="execCode", module="World", code="Print(1);")
        assert await game.recv_message() == ("exec", "World", "Print(1);")
        game.send(log("SCRIPT       : 1"), EXEC_OK, exec_done())
        assert (await client.recv("exec_result"))["ok"] is True

        await client.send(type="execCode", module="World", code="nope;")
        await game.recv_message()
        game.send(log("SCRIPT    (E): execCode(1): error: Unknown type 'nope'"), exec_done())
        assert (await client.recv("exec_result"))["ok"] is False


@async_test
async def test_too_long_code_is_refused():
    async with Stack() as stack:
        client = await stack.client()
        game = await stack.game()
        await client.recv("connect")

        await client.send(type="execCode", module="World", code="x" * 70000)

        error = await client.recv("error")
        assert error["request"] == "execCode" and "too long" in error["message"]
        assert await game.got_nothing()


@async_test
async def test_exec_without_a_game_is_an_error():
    async with Stack() as stack:
        client = await stack.client()

        await client.send(type="execCode", module="World", code="x")

        assert "not connected" in (await client.recv("error"))["message"]


@async_test
async def test_recompile_goes_only_to_games_that_loaded_the_file():
    async with Stack() as stack:
        client = await stack.client()
        has_file = await stack.game(block(7, FILES), pid=1)
        other = await stack.game(block(9, ["other.c"]), pid=2)
        await client.recv("block_load")
        await client.recv("block_load")

        await client.send(type="recompile", filename="scripts/4_World/b.c")

        assert await has_file.recv_message() == ("recompile", 7, 1)
        assert await other.got_nothing()


@async_test
async def test_recompile_of_unknown_file_is_an_error():
    async with Stack() as stack:
        client = await stack.client()
        game = await stack.game(block(7, FILES))
        await client.recv("block_load")

        await client.send(type="recompile", filename="missing.c")

        assert "not loaded" in (await client.recv("error"))["message"]
        assert await game.got_nothing()


async def recompiling(stack: Stack):
    """A client and a game, that just got a request to recompile b.c."""
    client = await stack.client()
    game = await stack.game(block(7, FILES))
    await client.recv("block_load")
    await client.send(type="recompile", filename="scripts/4_World/b.c")
    await game.recv_message()
    return client, game


@async_test
async def test_recompile_reports_success():
    async with Stack() as stack:
        client, game = await recompiling(stack)
        game.send(unblock(7), block(7, FILES), RECOMPILE_OK)

        result = await client.recv("recompile_result")
        assert (result["status"], result["filename"], result["errors"]) == ("ok", "scripts/4_World/b.c", [])


@async_test
async def test_recompile_reports_compile_errors():
    async with Stack() as stack:
        client, game = await recompiling(stack)
        game.send(log("SCRIPT    (E): b.c(3): error: Broken expression"))

        result = await client.recv("recompile_result")
        assert result["status"] == "compile_error"
        assert result["errors"] == ["SCRIPT    (E): b.c(3): error: Broken expression"]


@async_test
async def test_error_of_another_script_does_not_fail_a_recompile():
    async with Stack() as stack:
        client, game = await recompiling(stack)
        game.send(log("SCRIPT    (E): NULL pointer to instance"))
        await asyncio.sleep(0.05)
        game.send(unblock(7), block(7, FILES), RECOMPILE_OK)

        assert (await client.recv("recompile_result"))["status"] == "ok"


@async_test
async def test_recompile_without_an_answer_times_out():
    async with Stack() as stack:
        client, game = await recompiling(stack)

        assert (await client.recv("recompile_result"))["status"] == "timeout"


@async_test
async def test_recompile_ends_when_the_game_disconnects():
    async with Stack() as stack:
        client, game = await recompiling(stack)
        game.close()

        assert (await client.recv("recompile_result"))["status"] == "disconnected"


@async_test
async def test_unused_server_stops():
    server = z.WebSocketServer("127.0.0.1", 0)

    server.clients.add("client")
    waiting = asyncio.create_task(z.wait_until_unused(server, 0.2))
    await asyncio.sleep(0.6)
    assert not waiting.done()

    server.clients.clear()
    await asyncio.wait_for(waiting, 2)


@async_test
async def test_paused_game_is_resumed():
    async with Stack() as stack:
        game = await stack.game(paused())

        assert await game.recv_message() == ("resume",)


@async_test
async def test_exit_and_crash_are_told_apart():
    async with Stack() as stack:
        client = await stack.client()

        await stack.game(exit_(), pid=1)
        assert (await client.recv("disconnect"))["reason"] == "exit"

        crashing = await stack.game(pid=2)
        await client.recv("connect")
        crashing.close()
        gone = await client.recv("disconnect")
        assert (gone["pid"], gone["reason"]) == (2, "crash")


@async_test
async def test_vanishing_clients_do_not_drop_the_game():
    async with Stack() as stack:
        game = await stack.game()

        async def spam():
            while True:
                game.send(log("x" * 200) * 20)
                await game.writer.drain()
                await asyncio.sleep(0)

        spamming = asyncio.create_task(spam())
        for _ in range(30):
            client = await stack.client()
            await asyncio.sleep(0.01)
            client.websocket.transport.abort()
        spamming.cancel()

        client = await stack.client()
        await client.send(type="execCode", module="World", code="still here")
        assert await game.recv_message() == ("exec", "World", "still here")


@async_test
async def test_sniff_dir_records_what_the_game_sent(tmp_path):
    async with Stack(log_dir=str(tmp_path)) as stack:
        client = await stack.client()
        await stack.game(pid=5)
        await client.recv("connect")

        assert (tmp_path / "data.bin.txt").read_bytes() == hello(5)


class FakeConsole:
    def register_command(self, name, handler):
        pass


class FakeWriter:
    closed = False

    def close(self):
        self.closed = True


def make_port(pid: int) -> z.DayZDebugPort:
    port = z.DayZDebugPort(("127.0.0.1", 1), z.DayZProtocol(z.SocketBuffer(None, FakeWriter())), z.PEERTYPE_CLIENT)
    port.pid = pid
    return port


@async_test
async def test_console_keeps_the_newer_connection_of_a_game():
    console = z.DayZDebugConsole(FakeConsole())
    old, new = make_port(42), make_port(42)

    await console.on_port_connected(old)
    await console.on_port_connected(new)
    assert old.protocol.buffer.writer.closed

    await console.on_port_disconnected(old)
    assert console._ports[42] is new
    assert console.selected_port() is new
