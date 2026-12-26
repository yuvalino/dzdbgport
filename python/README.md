# DayZ Debug Port (Python)

DayZ Debug Port is an unofficial project for DayZ modders to enable debugging outside the Workbench app that ships with DayZ tools.

## 🔧 Initial setup

To have the game connect to the DayZ Debug Port, you'll need to run the **DayZDiag_x64.exe** executable instead of the vanilla **DayZ_x64.exe** binary. Once the game runs, it will auto-connect to the extension. DayZ 1.30 or newer is required.

![dayzdiag](https://raw.githubusercontent.com/yuvalino/dzdbgport/refs/heads/main/resources/screen-dayzdiag.jpg)

### Setup **Recompile on Host (Ctrl+F7)**

For **Recompile on Host (Ctrl+F7)** to work, you'll need to run **DayZDiag_x64.exe** with `-filePatching` flag and setup shortcuts from the game's installation folder to the projects to enable filePatching on as explained in [DayZ: Modding Basics - Preparing FilePatching](https://community.bistudio.com/wiki/DayZ:Modding_Basics?useskin=vector#Preparing_FilePatching).

Here's an example command to create a shortcut:

`mklink /J "DayZInstallationFolder\FirstMod" "P:\FirstMod"`

**NOTE:** Recompile only reloads the code! If your recompiled code doesn't run make sure it isn't something that runs once on game startup / mission startup / player connection.

### (YouTube) VSCode DayZ Debug Port Quickstart Guide
[![VSCode DayZ Debug Port Quickstart Guide](https://img.youtube.com/vi/PI5-3fOhSI4/0.jpg)](https://www.youtube.com/watch?v=PI5-3fOhSI4 "VSCode DayZ Debug Port Quickstart Guide")

## 📟 Python Package & Debug Console

The foundation for this extension is the Python package that can connect to the game and talk to it in the right protocol.

This package is bundled as an exe with the extension and talks to it using a websocket. The package also has a debug console that provides lower-level access to the functionality exposed via the VSCode extension.

![console](https://raw.githubusercontent.com/yuvalino/dzdbgport/refs/heads/main/resources/screen-console.jpg)

## 🤖 MCP Server

The Python package also has an [MCP](https://modelcontextprotocol.io) server, so AI assistants can work with the running game:

- `status`: list connected games
- `exec_code`: run Enforce script and get what it logged
- `recompile`: recompile a loaded file and get the compile errors
- `find_files`: search the files loaded by the game
- `get_logs`: read the script log

To add it to Claude Code (needs [uv](https://docs.astral.sh/uv/)):

`claude mcp add dzdbgport -- uvx --python 3.12 --from "dzdbgport[mcp]" dzdbgport-mcp`

To run it from a clone of this repository, replace `dzdbgport[mcp]` with the full path of the `python` folder, for example `C:\dzdbgport\python[mcp]`.

It works alongside the VSCode extension. If the extension isn't running, it starts the debug port server by itself and stops it on exit. If VSCode was using that server, run **DayZ Debug Port: Restart Server** to reconnect.

**NOTE:** `exec_code` runs any script the assistant writes in your game.
