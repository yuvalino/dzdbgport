# Changelog

## [0.4.0] - 2026-12-26
### Changed
- The debug port server stops when VSCode is closed.
- Support DayZ 1.30, which changed the debug port protocol. Older game versions are no longer supported.

### Added
- MCP server in the Python package, to control the game from AI assistants.
- Notification that tells if executed code ran or failed to compile.
- Recompile saves the file first.
- Notification that tells if a recompile worked, with the first compile error if not.
- Files opened from outside the data path are recognized as loaded, for example from the folder a link on `P:` points to.
- An outdated debug port server, left running by an older version, is restarted.
- A debug port server that stopped is started again.

### Fixed
- Recompiling a file that only some of the connected games loaded.
- The game no longer hangs when it stops on a breakpoint.
- A closing VSCode window could disconnect the game from all windows.
- The module list of the exec view was empty after the view was hidden.
- Slow file explorer while a game is connected.
- The debug port log file grew without limit.

## [0.3.0] - 2025-09-15
### Added
- Support for multiple DayZ instances (including server).
- Added "Select Target Port" command to change preferred connected port for code exec.
- First connected port is selected automatically.
- Recompile will recompile for all connected instances.
- Code execution can now be executed on all script modules (not only "World").

### Fixed
- Game disconnection wasn't handled properly, causing "zombie" connected ports.
- Non-critical notifications will now disappear after a few seconds.

## [0.2.2] - 2025-05-12
### Fixed
- Support for multiple VSCode windows: All windows will use the same debug port instance.

### Fixed
- Prevent duplicate WebSocket connections during restart
- WebView errors when plugin is toggled off

## [0.1.0] - 2025-05-06
- Initial release with code execution, recompile, and sidebar tools.