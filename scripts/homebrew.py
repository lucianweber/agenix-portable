#!/usr/bin/env python3
"""Render and publish the source-built Homebrew formula using only the stdlib."""

import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import sys
import urllib.error
import urllib.request

SOURCE = "lucianweber/agenix-portable"
TAP = "lucianweber/homebrew-tap"
FORMULA = "Formula/agenix-portable.rb"
TEMPLATE = Path(__file__).resolve().parents[1] / "packaging/homebrew/agenix-portable.rb.in"
VERSION = re.compile(r"v?(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)")


def version_tuple(version):
    match = VERSION.fullmatch(version)
    if not match:
        raise ValueError(f"Expected a stable version, got {version!r}")
    return tuple(map(int, match.groups()))


def api(path, token=None, data=None):
    headers = {"Accept": "application/vnd.github+json", "User-Agent": "agenix-homebrew"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    body = None if data is None else json.dumps(data).encode()
    if body is not None:
        headers["Content-Type"] = "application/json"
    request = urllib.request.Request(
        f"https://api.github.com/repos/{path}", data=body, headers=headers,
        method="GET" if data is None else "PUT",
    )
    with urllib.request.urlopen(request, timeout=60) as response:
        return json.load(response)


def render(metadata):
    version_tuple(metadata["version"])
    content = TEMPLATE.read_text()
    for key in ("url", "version", "sha256"):
        content = content.replace(f"@{key.upper()}@", metadata[key])
    return content


def prepare(tag, output):
    version_tuple(tag)
    release = api(f"{SOURCE}/releases/tags/{tag}", os.environ.get("GITHUB_TOKEN"))
    if release["draft"] or release["prerelease"]:
        print("Skipping draft or prerelease")
        return
    if release["tag_name"] != tag:
        raise ValueError("Release tag does not match the requested tag")
    url = f"https://github.com/{SOURCE}/archive/refs/tags/{tag}.tar.gz"
    digest = hashlib.sha256()
    with urllib.request.urlopen(url, timeout=60) as response:
        for chunk in iter(lambda: response.read(1024 * 1024), b""):
            digest.update(chunk)
    metadata = {"version": tag.removeprefix("v"), "url": url, "sha256": digest.hexdigest()}
    output.mkdir(parents=True, exist_ok=True)
    (output / "agenix-portable.rb").write_text(render(metadata))
    (output / "release.json").write_text(json.dumps(metadata) + "\n")
    if os.environ.get("GITHUB_OUTPUT"):
        with open(os.environ["GITHUB_OUTPUT"], "a") as stream:
            stream.write("ready=true\n")
    print(f"Prepared agenix-portable {metadata['version']}")


def publish(output):
    token = os.environ.get("HOMEBREW_TAP_TOKEN")
    if not token:
        raise ValueError("Set HOMEBREW_TAP_TOKEN with Contents write access to " + TAP)
    metadata = json.loads((output / "release.json").read_text())
    content = (output / "agenix-portable.rb").read_text()
    if content != render(metadata):
        raise ValueError("Formula does not match the prepared release metadata")
    path = f"{TAP}/contents/{FORMULA}"
    # Refetch on a concurrent update; never overwrite a newer formula.
    for attempt in range(3):
        current = None
        try:
            current = api(path + "?ref=main", token)
        except urllib.error.HTTPError as error:
            if error.code != 404:
                raise
        if current:
            previous = base64.b64decode(current["content"]).decode()
            match = re.search(
                r'^  url "https://github\.com/lucianweber/agenix-portable/archive/refs/tags/'
                r'v?([0-9]+\.[0-9]+\.[0-9]+)\.tar\.gz"$', previous, re.MULTILINE,
            )
            if not match:
                raise ValueError("Cannot determine the tap's current version")
            if version_tuple(match[1]) > version_tuple(metadata["version"]):
                print("Tap already contains a newer version; skipping")
                return
            if previous == content:
                print("Tap is already up to date")
                return
        payload = {
            "message": f"Update agenix-portable to {metadata['version']}",
            "content": base64.b64encode(content.encode()).decode(),
            "branch": "main",
        }
        if current:
            payload["sha"] = current["sha"]
        try:
            api(path, token, payload)
            print(f"Published agenix-portable {metadata['version']} to {TAP}")
            return
        except urllib.error.HTTPError as error:
            if error.code not in (409, 422) or attempt == 2:
                raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    prepare_parser = commands.add_parser("prepare")
    prepare_parser.add_argument("tag")
    prepare_parser.add_argument("output", type=Path)
    publish_parser = commands.add_parser("publish")
    publish_parser.add_argument("output", type=Path)
    args = parser.parse_args()
    try:
        if args.command == "prepare":
            prepare(args.tag, args.output)
        else:
            publish(args.output)
    except (ValueError, OSError, urllib.error.URLError) as error:
        parser.exit(1, f"Homebrew update failed: {error}\n")


if __name__ == "__main__":
    main()
