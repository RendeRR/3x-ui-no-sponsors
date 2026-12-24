#!/usr/bin/env python3
"""Disable the sponsor slots and the Sponsors menu item in a stock 3x-ui binary.

3x-ui does not bake sponsors into the binary: the panel fetches
https://raw.githubusercontent.com/MHSanaei/sponsors/.../sponsors.json
(and logos from the same repo) server-side and serves them at
<webBasePath>/sponsors. The login page, dashboard and Sponsors page
render whatever that endpoint returns, and render nothing when the
fetch fails.

So the whole feature can be switched off by breaking the scheme of
those two URLs in place: https:// -> httpx://. Same length, no other
bytes touched, Go's HTTP client rejects the scheme before any network
request is made, and the panel silently serves an empty sponsor list.

The sidebar Sponsors item comes from the frontend's PANEL_ROUTES list
embedded in the binary (the same list drives the router and the
command palette). Its entry object is replaced, at the same length,
with an empty spread `...[]` plus a comment recording the minified
icon/component names, so `restore` can rebuild the entry byte for
byte. Removing the entry removes the menu item, the /sponsors page
route and the command-palette entry together.

Verified against the official v3.12.0 and v3.13.0 linux-amd64
binaries: exactly two sponsor URLs and exactly one menu entry. The
script refuses to patch anything else, so a future upstream change
fails loudly instead of half-patching. A binary patched by an older
version of this script (URLs only) is recognised as partially
patched and only the menu entry is patched on the next run.

Panel JS assets are served with a one-year cache lifetime under
hashed names, so after patching, hard-reload the panel page
(Ctrl+Shift+R) or the browser may keep showing the old menu.

Usage (on the server, as root):
    python3 3x-ui-no-sponsors.py status
    python3 3x-ui-no-sponsors.py patch --restart
    python3 3x-ui-no-sponsors.py restore --restart

Re-run `patch` after every 3x-ui update: the updater replaces the
binary and the sponsor slots come back.
"""

from __future__ import annotations

import argparse
import os
import re
import stat
import subprocess
import sys
import tempfile
import time
from pathlib import Path

OLD = b"https://raw.githubusercontent.com/MHSanaei/sponsors"
NEW = b"httpx://raw.githubusercontent.com/MHSanaei/sponsors"
if len(OLD) != len(NEW):  # a length change would corrupt every offset after it
    raise RuntimeError("OLD and NEW must have the same length")
EXPECTED = 2  # sponsors.json URL + logo base URL
DEFAULT_BINARY = "/usr/local/x-ui/x-ui"

# The Sponsors entry in the minified PANEL_ROUTES array. Icon/component
# are minified identifiers that change between builds, hence capture
# groups; everything else must match exactly.
MENU_RE = re.compile(
    rb"\{path:`/sponsors`,titleKey:`menu\.sponsors`,"
    rb"icon:([A-Za-z_$][\w$]*),component:([A-Za-z_$][\w$]*)\}"
)
# What patch leaves behind: an empty spread (valid array element that
# contributes nothing) and a comment with the captured names, padded
# with spaces to the entry's original length.
MENU_REMOVED_RE = re.compile(rb"\.\.\.\[\]/\*([A-Za-z_$][\w$]*),([A-Za-z_$][\w$]*)\*/ *")


def sponsor_state(data: bytes) -> str:
    old, new = data.count(OLD), data.count(NEW)
    if old == EXPECTED and new == 0:
        return "unpatched"
    if old == 0 and new == EXPECTED:
        return "patched"
    return f"unknown (pattern x{old}, patched x{new}, expected {EXPECTED})"


def menu_state(data: bytes) -> str:
    present = len(MENU_RE.findall(data))
    removed = len(MENU_REMOVED_RE.findall(data))
    if present == 1 and removed == 0:
        return "present"
    if present == 0 and removed == 1:
        return "removed"
    return f"unknown (entry x{present}, removed-marker x{removed}, expected 1)"


def state(data: bytes) -> str:
    sponsors, menu = sponsor_state(data), menu_state(data)
    if sponsors.startswith("unknown") or menu.startswith("unknown"):
        return f"unknown (sponsors: {sponsors}, menu: {menu})"
    if sponsors == "patched" and menu == "removed":
        return "patched"
    if sponsors == "unpatched" and menu == "present":
        return "unpatched"
    return f"partially patched (sponsors: {sponsors}, menu: {menu})"


def _same_length(original: bytes, replacement: bytes) -> bytes:
    if len(replacement) > len(original):
        raise RuntimeError("replacement longer than the original entry; refusing")
    return replacement + b" " * (len(original) - len(replacement))


def patch_menu(data: bytes) -> bytes:
    def repl(m: re.Match[bytes]) -> bytes:
        marker = b"...[]/*" + m.group(1) + b"," + m.group(2) + b"*/"
        return _same_length(m.group(), marker)

    return MENU_RE.sub(repl, data, count=1)


def restore_menu(data: bytes) -> bytes:
    def repl(m: re.Match[bytes]) -> bytes:
        entry = (
            b"{path:`/sponsors`,titleKey:`menu.sponsors`,icon:"
            + m.group(1)
            + b",component:"
            + m.group(2)
            + b"}"
        )
        if len(entry) != len(m.group()):
            raise RuntimeError("rebuilt menu entry has the wrong length; refusing")
        return entry

    return MENU_REMOVED_RE.sub(repl, data, count=1)


def copy_xattrs(src: Path, dst: str) -> None:
    """Carry extended attributes (incl. file capabilities, SELinux context)
    over to the replacement inode.

    Losing security.capability could stop a non-root panel from binding
    ports below 1024, so that one failure aborts the patch; anything else
    is a warning. Must run after chown/chmod, which clear capabilities.
    """
    if not hasattr(os, "listxattr"):
        return
    try:
        names = os.listxattr(src)
    except OSError as e:
        print(f"warning: cannot list xattrs of {src}: {e}", file=sys.stderr)
        return
    for name in names:
        try:
            os.setxattr(dst, name, os.getxattr(src, name))
        except OSError as e:
            if name == "security.capability":
                raise RuntimeError(
                    f"cannot preserve file capabilities of {src} ({e}); refusing to replace it"
                ) from e
            print(f"warning: cannot copy xattr {name}: {e}", file=sys.stderr)


def replace_atomically(path: Path, data: bytes) -> None:
    st = path.stat()
    if st.st_nlink > 1:
        print(
            f"warning: {path} has {st.st_nlink} hard links; replacing it breaks "
            "the link and the other names keep the old binary",
            file=sys.stderr,
        )
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".x-ui-patch-")
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        try:
            os.chown(tmp, st.st_uid, st.st_gid)
        except PermissionError as e:
            print(f"warning: cannot chown replacement to {st.st_uid}:{st.st_gid}: {e}", file=sys.stderr)
        os.chmod(tmp, stat.S_IMODE(st.st_mode))
        copy_xattrs(path, tmp)
        # Rename over the running binary is safe: the old inode keeps
        # serving until the service restarts.
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    try:  # make the rename itself durable
        dfd = os.open(path.parent, os.O_RDONLY)
        try:
            os.fsync(dfd)
        finally:
            os.close(dfd)
    except OSError:
        pass


def _systemctl(*args: str) -> subprocess.CompletedProcess | None:
    try:
        return subprocess.run(["systemctl", *args], capture_output=True, text=True)
    except OSError:
        return None


def restart(timeout: float = 15.0, stable: float = 2.0) -> int:
    print("restarting x-ui service...")
    r = _systemctl("restart", "x-ui")
    if r is None:
        print("systemctl not found; restart the panel manually", file=sys.stderr)
        return 1
    if r.returncode != 0:
        print(f"systemctl restart failed: {r.stderr.strip()}; restart the panel manually", file=sys.stderr)
        return r.returncode
    # Type=simple: `systemctl restart` returns as soon as the process is
    # forked, so a binary that crashes a moment later still looks fine.
    # Require the same MainPID to stay active for a couple of seconds.
    deadline = time.monotonic() + timeout
    pid: str | None = None
    stable_since: float | None = None
    while time.monotonic() < deadline:
        active = _systemctl("is-active", "x-ui")
        show = _systemctl("show", "-p", "MainPID", "--value", "x-ui")
        now = time.monotonic()
        if (
            active is not None
            and active.stdout.strip() == "active"
            and show is not None
            and show.stdout.strip() not in ("", "0")
        ):
            if pid == show.stdout.strip():
                if stable_since is not None and now - stable_since >= stable:
                    print(f"x-ui service: active (MainPID {pid})")
                    return 0
            else:
                pid = show.stdout.strip()
                stable_since = now
        else:
            pid = None
            stable_since = None
            if active is not None and active.stdout.strip() == "failed":
                break
        time.sleep(0.25)
    print(
        "x-ui did not stay active after restart; check: journalctl -u x-ui -n 50",
        file=sys.stderr,
    )
    return 1


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("command", choices=["status", "patch", "restore"])
    ap.add_argument("--binary", default=DEFAULT_BINARY, help=f"path to x-ui binary (default {DEFAULT_BINARY})")
    ap.add_argument("--restart", action="store_true", help="systemctl restart x-ui after patch/restore")
    args = ap.parse_args()

    # Resolve symlinks: patch the target, never replace the link itself.
    path = Path(args.binary).resolve()
    if not path.is_file():
        print(f"not found: {path}", file=sys.stderr)
        return 2
    data = path.read_bytes()
    st = state(data)
    print(f"{path}: {st}")

    if args.command == "status":
        return 0 if not st.startswith("unknown") else 1
    if st.startswith("unknown"):
        print("refusing to touch an unrecognised binary; upstream layout may have changed", file=sys.stderr)
        return 1

    want_after = "patched" if args.command == "patch" else "unpatched"
    if st == want_after:
        print(f"already {st}, nothing to do")
        # Still honour --restart: the running process may be the old
        # inode from before an earlier patch without restart.
        return restart() if args.restart else 0

    # Patch or restore each part that is not already in the target
    # state, so a binary patched by an older script version (sponsor
    # URLs only, menu still present) is completed, not rejected.
    if args.command == "patch":
        if sponsor_state(data) == "unpatched":
            data = data.replace(OLD, NEW)
        if menu_state(data) == "present":
            data = patch_menu(data)
    else:
        if sponsor_state(data) == "patched":
            data = data.replace(NEW, OLD)
        if menu_state(data) == "removed":
            data = restore_menu(data)
    replace_atomically(path, data)
    after = state(path.read_bytes())
    print(f"after {args.command}: {after}")
    if after != want_after:
        print(f"verification failed: expected {want_after}", file=sys.stderr)
        return 1
    return restart() if args.restart else 0


if __name__ == "__main__":
    sys.exit(main())
