<div align="center">

<img alt="DayZ Debug Port" src="vscode/media/logo.png" width="96" height="96" />

# DayZ Debug Port

**Debug DayZ mods from VSCode and AI agents - no Workbench required.**

Run Enforce script in the running game, recompile files on the fly, and read the script log.

[![License: GPL v3](https://img.shields.io/badge/license-GPLv3-blue.svg)](LICENSE)
[![Release](https://img.shields.io/github/v/release/yuvalino/dzdbgport?sort=semver)](https://github.com/yuvalino/dzdbgport/releases)
[![PyPI](https://img.shields.io/pypi/v/dzdbgport.svg?logo=pypi&logoColor=white)](https://pypi.org/project/dzdbgport/)

[VSCode extension](https://marketplace.visualstudio.com/items?itemName=yuval.dzdbgport) ·
[Python package](https://pypi.org/project/dzdbgport/) ·
[Quickstart video](https://www.youtube.com/watch?v=PI5-3fOhSI4)

<a href="https://discord.gg/BVSeTgAgJw"><img alt="Join the DayZ Debug Port Discord" src="https://img.shields.io/badge/Discord-5865F2?logo=discord&amp;logoColor=white" /></a>

</div>

DayZ Debug Port is an unofficial project for DayZ modders to enable debugging outside the Workbench app that ships with DayZ tools.

## 🔧 Initial setup

To have the game connect to the DayZ Debug Port, you'll need to run the **DayZDiag_x64.exe** executable instead of the vanilla **DayZ_x64.exe** binary. Once the game runs, it will auto-connect to the extension. DayZ 1.30 or newer is required.

![dayzdiag](resources/screen-dayzdiag.jpg)

### Setup **Recompile on Host (Ctrl+F7)**

For **Recompile on Host (Ctrl+F7)** to work, you'll need to run **DayZDiag_x64.exe** with `-filePatching` flag and setup shortcuts from the game's installation folder to the projects to enable filePatching on as explained in [DayZ: Modding Basics - Preparing FilePatching](https://community.bistudio.com/wiki/DayZ:Modding_Basics?useskin=vector#Preparing_FilePatching).

Here's an example command to create a shortcut:

`mklink /J "DayZInstallationFolder\FirstMod" "P:\FirstMod"`

**NOTE:** Recompile only reloads the code! If your recompiled code doesn't run make sure it isn't something that runs once on game startup / mission startup / player connection.

### (YouTube) VSCode DayZ Debug Port Quickstart Guide
[![VSCode DayZ Debug Port Quickstart Guide](https://img.youtube.com/vi/PI5-3fOhSI4/0.jpg)](https://www.youtube.com/watch?v=PI5-3fOhSI4 "VSCode DayZ Debug Port Quickstart Guide")

## 🧩 VSCode Extension

1. **Active Game Connection:** Maintains a connection to the game with realtime notifications for game connections, game exit and game crashes.

![statusbar](resources/screen-statusbar.jpg)

Also an output channel for the debug port logs themselves.

2. **Live Logs:** Output channel for logs from the connected game, streamed live.

![logs](resources/screen-logs.jpg)

3. **Code Exec**: Convenient window with script input to execute on the connected game.

4. **Recompile on Host**: Same old `Ctrl+F7` shortcut to recompile files loaded by the game. Loaded files are colored and makred with a **Z** badge beside their filename in the explorer and editor. Right click in the explorer also allows recompiling the file.

![sidebar](resources/screen-sidebar.jpg)

5. **And other commands**: Plugin is as versatile as possible.

![cmdpallette](resources/screen-cmdpallette.jpg)

## 📟 Python Package & Debug Console

The foundation for this extension is the Python package that can connect to the game and talk to it in the right protocol.

This package is bundled as an exe with the extension and talks to it using a websocket. The package also has a debug console that provides lower-level access to the functionality exposed via the VSCode extension.

![console](resources/screen-console.jpg)

## 🤖 MCP Server

The Python package also has an [MCP](https://modelcontextprotocol.io) server, so AI assistants can work with the running game:

- `status`: list connected games
- `exec_code`: run Enforce script and get what it logged
- `recompile`: recompile a loaded file and get the compile errors
- `find_files`: search the files loaded by the game
- `get_logs`: read the script log

Install it once (needs [uv](https://docs.astral.sh/uv/), or use `pipx install dzdbgport`):

```
uv tool install dzdbgport
```

Then add it to your AI agent:

```
claude mcp add dzdbgport -- dzdbgport-mcp
codex mcp add dzdbgport -- dzdbgport-mcp
gemini mcp add dzdbgport -- dzdbgport-mcp
```

For Cursor and other agents with a JSON config:

```json
{
  "mcpServers": {
    "dzdbgport": { "command": "dzdbgport-mcp" }
  }
}
```

`dzdbgport-mcp --version` checks the install. To install from a clone of this repository, run `uv tool install` with the path of the `python` folder instead.

It works alongside the VSCode extension, and starts the debug port server by itself if needed. The server stops when neither of them uses it.

**NOTE:** `exec_code` runs any script the assistant writes in your game.
