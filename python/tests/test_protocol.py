import asyncio
import struct

import pytest

import dzdbgport as z

from fakegame import async_test, block, exec_done, exit_, hello, log, paused, u32, unblock, variables


class Writer:
    def __init__(self):
        self.data = b""

    def write(self, data: bytes):
        self.data += data

    async def drain(self):
        pass


async def parse(data: bytes) -> list[z.DZBaseMsg]:
    reader = asyncio.StreamReader()
    reader.feed_data(data)
    reader.feed_eof()
    buffer = z.SocketBuffer(reader, Writer())
    await buffer.start()

    protocol = z.DayZProtocol(buffer)
    messages = []
    while buffer.buffer:
        messages.append(await protocol.parse_next())
    return messages


async def encode(message: z.DZBaseMsg) -> bytes:
    writer = Writer()
    await z.DayZProtocol(z.SocketBuffer(None, writer)).send(message)
    return writer.data


@async_test
async def test_parses_every_message_of_the_game():
    messages = await parse(
        hello(42)
        + block(0x1F1F3360890, ["scripts/3_Game/a.c", "P:\\mod\\b.c"], lines=5)
        + log("SCRIPT       : hi")
        + exec_done()
        + paused(frames=3)
        + variables("this", "count = 3")
        + unblock(0x1F1F3360890)
        + exit_()
    )

    assert [type(m) for m in messages] == [
        z.DZHelloMsg, z.DZBlockLoadMsg, z.DZLogMsg, z.DZExecResultMsg,
        z.DZBreakMsg, z.DZVariablesMsg, z.DZBlockUnloadMsg, z.DZExitMsg,
    ]
    assert messages[0].game_pid == 42
    assert messages[1].block_id == 0x1F1F3360890
    assert messages[1].filenames == ["scripts/3_Game/a.c", "P:\\mod\\b.c"]
    assert messages[2].data == "SCRIPT       : hi\n"
    assert messages[6].block_id == 0x1F1F3360890


@async_test
async def test_block_with_breakpoints_does_not_shift_the_stream():
    messages = await parse(block(1, ["a.c"], lines=4, breakpoints=2) + log("after"))

    assert messages[1].data == "after\n"


@async_test
async def test_unknown_tag_is_an_error():
    with pytest.raises(ValueError, match="Unknown tag 0x63"):
        await parse(u32(0x63, 0))


@async_test
async def test_exec_encoding():
    assert await encode(z.DZExecCodeMsg(module="World", code="Print(1);")) == (
        u32(0x0B, 0) + u32(5) + b"World" + u32(0) + u32(9) + b"Print(1);"
    )


@async_test
async def test_recompile_encoding():
    assert await encode(z.DZRecompileMsg(block_id=0x123A890A730, file_index=3)) == (
        u32(0x0C, 0, 1) + struct.pack("<Q", 0x123A890A730) + u32(3)
    )


@async_test
async def test_resume_encoding():
    assert await encode(z.DZResumeMsg()) == u32(0x15, 0)


@async_test
async def test_exec_rejects_code_the_game_would_cut():
    assert await encode(z.DZExecCodeMsg(module="World", code="x" * z.MAX_STRING_SIZE))

    with pytest.raises(ValueError, match="code is too long"):
        await encode(z.DZExecCodeMsg(module="World", code="x" * (z.MAX_STRING_SIZE + 1)))
