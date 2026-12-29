#!/usr/bin/env python3
"""Smoke-test an unpacked Next debug preview with only loopback networking."""
import argparse
import contextlib
import importlib.util
import json
from pathlib import Path
import socket
import sys

sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location("wallet_linux", Path(__file__).with_name("wallet-linux.py"))
wallet = importlib.util.module_from_spec(spec)
spec.loader.exec_module(wallet)
wait = wallet.linux.wait


def exercise(app):
    # Synthetic pre-upgrade state. A production binary must leave this
    # selection unavailable even when a local Next node starts successfully.
    root = app.root / "app-data" / "org.hacash.desktop"
    root.mkdir(parents=True, exist_ok=True)
    registry = root / "node-sources.json"
    saved = json.dumps({"version": 1, "activeId": "1", "sources": [
        {"id": "1", "kind": "embedded-devkit", "label": "Old test chain", "createdAt": 1}
    ]})
    registry.write_text(saved)
    process, view = app.launch('online')

    def call(command, **args):
        return app.evaluate(view, f'return await window.__TAURI_INTERNALS__.invoke({json.dumps(command)},{json.dumps(args)});')

    def running():
        state = call("node_snapshot")
        if state.get("error"):
            raise RuntimeError(state["error"])
        return state if state["phase"] == "running" and state["tip"] else None

    app.language(view, "en-US")
    app.evaluate(view, "location.hash = '#/wallet/txcenter'; return true;")
    app.text(view, "The previous source is unavailable.")
    assert not app.evaluate(view, "return !!document.querySelector('[data-tx-source-enable]');")
    for request in [{}, {"id": "1"}, {"kind": "embedded-devkit"}]:
        result = app.evaluate(view, f"""
            try {{
                await window.__TAURI_INTERNALS__.invoke("wallet_source_save", {{config: {json.dumps(request)}}});
                return "accepted";
            }} catch (error) {{ return error.code; }}
        """)
        assert result == "unsupported_format", (request, result)
    assert call("node_snapshot")["phase"] == "stopped"
    call("node_start")
    node = wait(running, "managed node failed to start")
    assert node["height"] == "0" and node["stable"] == 0
    status = call("wallet_source_status")
    assert status["activeId"] == "1" and not status["sources"] and status["snapshot"] is None
    assert registry.read_text() == saved and not (root / "wallet-node").exists()
    draft = call("explorer_settings")["draft"]
    assert draft["fullnode_url"] == node["url"]
    explorer = call("start_explorer")
    assert explorer["identity"] == "verified" and explorer["height_at_start"] == 0
    call("launch_embedded_explorer", query=None, detail={"kind": "block", "value": "0", "expected": draft})
    child = wait(lambda: next((path for url, path in app.targets().items()
                              if url.startswith(explorer["origin"] + "/block/0")), None), "missing genesis detail")
    wallet.linux.check_fences(app, child)
    wait(lambda: app.evaluate(child, 'return document.documentElement.innerHTML.includes("000000077790ba2f");'),
         "genesis page did not load")
    call("stop_explorer")
    for mode in ("light", "full"):
        call("save_explorer_settings", settings=draft | {"mode": mode})
        call("start_explorer")
        wait(lambda: call("explorer_status")["phase"] == "caught_up", mode + " scan")
        call("set_index_paused", paused=True)
        wait(lambda: call("explorer_status")["phase"] == "paused", mode + " pause")
        call("set_index_paused", paused=False)
        wait(lambda: call("explorer_status")["phase"] == "caught_up", mode + " resume")
        call("stop_explorer")
    call("node_stop")
    wait(lambda: call("node_snapshot")["phase"] == "stopped", "node did not stop")
    call("node_start")
    assert wait(running, "restart failed")["tip"] == node["tip"]
    app.process_close(process, wallet.ONLINE)
    _, offline = app.launch("offline")
    wallet.linux.check_fences(app, offline)
    result = app.evaluate(offline, """
        try {
            await window.__TAURI_INTERNALS__.invoke("wallet_tx_inspect", {rawHex:"00"});
            return "accepted";
        } catch (error) { return error.code; }
    """)
    assert result == "unsupported_format", result
    app.record(genesis=node["tip"], light=True, full=True, restart=True, isolated=True)
    print("Next packaged UI smoke passed", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, required=True)
    parser.add_argument("--support", type=Path)
    parser.add_argument("--node", default="node")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    args.binary = args.binary.resolve()
    if socket.if_nameindex() != [(1, "lo")] or args.output.exists():
        parser.error("Use a loopback-only namespace and a new output directory")
    with contextlib.ExitStack() as cleanup:
        exercise(wallet.WalletHarness(args, cleanup))
