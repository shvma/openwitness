#!/usr/bin/env python3
"""Serve the OpenWitness Assess editor with the pinned engine's native API."""

import argparse
import hashlib
import json
import re
import shlex
import shutil
import tempfile
from pathlib import Path

import uvicorn
from fastapi.staticfiles import StaticFiles
from starlette.routing import Mount


PRODUCT = "OpenWitness Assess"
MODIFICATION_NOTICE = (
    "OpenWitness Assess adapts this editor asset. Based on Keel (https://github.com/roselis-lab/keel), "
    "copyright 2026 Aleksandr Goncharov, Apache-2.0. The installed engine retains its license and notices."
)
APP_LABELS = (
    ('==="Overview"?"Keel":', f'==="Overview"?"{PRODUCT}":', 1),
    (" · Keel`", f" · {PRODUCT}`", 1),
    ('className:"mark",to:"/",children:"Keel"', f'className:"mark",to:"/",children:"{PRODUCT}"', 1),
    ("Is the Keel server running?", f"Is {PRODUCT} running?", 1),
    (
        "The team does not need Keel. Give them the page and the tickets in the tools they already use.",
        "Share the page and tickets in the tools your team already uses.",
        1,
    ),
    (
        "Opens for anyone who can reach this Keel server. If Keel runs on your own machine, that is only you: "
        "send the file instead.",
        "The link opens wherever this editor is reachable. For a loopback editor, share the file instead.",
        1,
    ),
    (
        "Run an assessment with the Keel skill and its report shows up here.",
        "Run an assessment with the configured skill to add a report.",
        2,
    ),
    ("what Keel can assess against this ", "what the catalog covers for this ", 1),
    ("Outside Keel: ", "Outside catalog coverage: ", 2),
)
LEGACY_LABELS = (
    ("<title>Keel · GenAI threat model</title>", f"<title>{PRODUCT} · GenAI threat model</title>", 1),
    ('<span class="brand">Keel</span>', f'<span class="brand">{PRODUCT}</span>', 1),
    ("nothing Keel tracks &mdash; this one is ours", "no external catalog entries refer to this record", 1),
    ('Where Keel stands<span class="n">', 'Catalog coverage<span class="n">', 1),
)


def patch_text(text, path, replacements):
    for original, revised, count in replacements:
        if text.count(original) != count:
            raise ValueError(f"unexpected branding markers in the pinned editor asset {path.name}")
        text = text.replace(original, revised)
    return text


def prepare_assets(source, destination):
    shutil.copytree(source, destination)
    shell = destination / "app/index.html"
    html = shell.read_text(encoding="utf-8")
    scripts = re.findall(r' src="/assets/(index-[A-Za-z0-9_-]+\.js)"', html)
    if len(scripts) != 1:
        raise ValueError("the pinned editor must have one app entry script")
    original_name, = scripts
    script = destination / "app/assets" / original_name
    launcher = Path(__file__).with_name("openwitness-assess.py").resolve()
    prefix = shlex.join(("python3", str(launcher), "run", "--workspace", str(Path.cwd()), "--"))
    share_commands = tuple(
        (f"text:`keel {action} ${{c}}", f"text:{json.dumps(f'{prefix} {action} ')}+`${{c}}", 1)
        for action in ("export", "publish")
    )
    branded_js = patch_text(script.read_text(encoding="utf-8"), script, APP_LABELS + share_commands)
    branded = f"/* {MODIFICATION_NOTICE} */\n{branded_js}".encode("utf-8")
    fingerprint = hashlib.sha256(branded).hexdigest()[:16]
    script_name = f"index-assess-{fingerprint}.js"
    script.with_name(script_name).write_bytes(branded)
    script.unlink()
    html = patch_text(html, shell, (
        ("<title>Keel</title>", f"<title>{PRODUCT}</title>", 1),
        (f'"/assets/{original_name}"', f'"/assets/{script_name}"', 1),
    ))
    shell.write_text(f"<!-- {MODIFICATION_NOTICE} -->\n{html}", encoding="utf-8")

    legacy = destination / "index.html"
    html = patch_text(legacy.read_text(encoding="utf-8"), legacy, LEGACY_LABELS)
    legacy.write_text(f"<!-- {MODIFICATION_NOTICE} -->\n{html}", encoding="utf-8")


def editor_app(upstream, static_root):
    # Keep upstream routing, including its loopback host and origin guards.
    routes = upstream.app.router.routes
    mounts = [
        index for index, route in enumerate(routes)
        if isinstance(route, Mount) and route.path == "/assets" and route.name == "assets"
    ]
    if len(mounts) != 1:
        raise ValueError("the pinned editor must have one static assets mount")
    upstream._APP = static_root / "app"
    upstream._EDITOR = static_root / "index.html"
    routes[mounts[0]] = Mount(
        "/assets", app=StaticFiles(directory=upstream._APP / "assets"), name="assets"
    )
    upstream.app.title = PRODUCT
    upstream.app.description = "Local editor and assessment API for OpenWitness Assess."
    return upstream.app


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, required=True)
    args = parser.parse_args()
    if not 1 <= args.port <= 65535:
        parser.error("port must be between 1 and 65535")

    from keel import main as upstream

    with tempfile.TemporaryDirectory(prefix="openwitness-assess-editor-") as directory:
        static_root = Path(directory) / "static"
        try:
            prepare_assets(upstream._STATIC, static_root)
            app = editor_app(upstream, static_root)
        except (OSError, ValueError) as error:
            parser.exit(2, f"{PRODUCT}: {error}\n")
        uvicorn.run(app, host="127.0.0.1", port=args.port)


if __name__ == "__main__":
    main()
