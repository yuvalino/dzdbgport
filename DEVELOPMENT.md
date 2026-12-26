poetry install -C python && poetry run -C python pytest
poetry publish -C python --build
poetry run -C python python -m build_exe
pushd vscode ; npm install && npm run compile && npx vsce package ; popd
pushd vscode ; npx vsce publish ; popd
pushd vscode ; ovsx publish <VSIX> -p <YOUR_OVSX_PAT>