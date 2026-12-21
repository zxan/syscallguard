# watch.py: re-capture kernel objects whose inode changes under a stable path.
#
# Two lapses with the same shape. `protected_inodes` holds .env by inode, and
# `agent_cg` holds a reference to the agent's cgroup. Rename a new file over
# .env (an editor save, `sed -i`) or recreate the slice, and the path still
# resolves while the object the kernel holds is gone. Nothing errors; the guard
# reports healthy and protects nothing.
#
# This module only decides what changed. guard.py owns the map writes, so this
# stays stdlib-only and importable without bcc or root.
#
# inotify is used for the protected files and NOT for the cgroup. Measured on
# 7.2.11 cgroup v2: inotify_add_watch on a cgroup directory SUCCEEDS and then
# delivers nothing when a child cgroup is created (teardown does arrive). A
# watch there would look healthy and miss the recreation it exists to catch, so
# the cgroup is polled.
#
# The race is real and cannot be closed from userspace: between the rename and
# the map write the new file is unprotected. inotify narrows that to the time
# this loop takes to notice; polling narrows it to the interval. Neither is zero.

from __future__ import annotations

import ctypes
import ctypes.util
import json
import os
import select
import struct

__all__ = ["changed_inodes", "Inotify", "Watcher", "write_scope_state", "read_scope_state", "clear_scope_state"]

IN_CLOSE_WRITE = 0x00000008
IN_MOVED_FROM = 0x00000040
IN_MOVED_TO = 0x00000080
IN_CREATE = 0x00000100
IN_DELETE = 0x00000200
# A rename over the file shows up as IN_MOVED_TO on the parent; a plain write
# as IN_CLOSE_WRITE. The rest are cheap and keep the net wide.
WATCH_MASK = IN_CLOSE_WRITE | IN_MOVED_FROM | IN_MOVED_TO | IN_CREATE | IN_DELETE
_HEADER = struct.Struct("iIII")


def changed_inodes(expected, stat=os.stat):
    """Which of `expected` ({path: inode}) no longer has that inode.

    Returns {path: new_inode}, with None where the path cannot be stat'd. A path
    that is merely missing is reported too: the caller decides whether to drop
    the old inode or keep protecting it.
    """
    changes = {}
    for path, inode in expected.items():
        try:
            now = stat(path).st_ino
        except OSError:
            changes[path] = None
            continue
        if now != inode:
            changes[path] = now
    return changes


class Inotify:
    """A non-blocking inotify fd watching directories. Best effort: if the
    syscalls are unavailable the object is falsy and the caller polls instead."""

    def __init__(self, directories, log=None):
        self.fd = None
        self._log = log
        libc_name = ctypes.util.find_library("c") or "libc.so.6"
        try:
            libc = ctypes.CDLL(libc_name, use_errno=True)
            fd = libc.inotify_init1(os.O_NONBLOCK | os.O_CLOEXEC)
        except (OSError, AttributeError) as exc:
            self._note(f"inotify unavailable ({exc}); polling only")
            return
        if fd < 0:
            self._note(f"inotify_init1 failed ({os.strerror(ctypes.get_errno())}); polling only")
            return
        self.fd = fd
        self._libc = libc
        watched = 0
        for directory in sorted(set(directories)):
            if libc.inotify_add_watch(fd, os.fsencode(directory), WATCH_MASK) < 0:
                self._note(f"cannot watch {directory} "
                           f"({os.strerror(ctypes.get_errno())}); it will be polled")
            else:
                watched += 1
        if not watched:
            os.close(fd)
            self.fd = None
            self._note("no directory could be watched; polling only")

    def _note(self, message):
        if self._log:
            self._log(message)

    def __bool__(self):
        return self.fd is not None

    def pending(self):
        """True if anything happened since the last call. Drains the queue."""
        if self.fd is None:
            return False
        seen = False
        while True:
            ready, _, _ = select.select([self.fd], [], [], 0)
            if not ready:
                return seen
            try:
                data = os.read(self.fd, 8192)
            except BlockingIOError:
                return seen
            except OSError:
                return seen
            if not data:
                return seen
            seen = True
            # The queue can overflow (IN_Q_OVERFLOW); that is fine, because any
            # event at all only triggers a re-stat, which is the real check.

    def close(self):
        if self.fd is not None:
            os.close(self.fd)
            self.fd = None


# The guard writes this as root, so the temp file is created with O_EXCL|O_NOFOLLOW: a
# plain open(..., "w") follows a symlink planted at that path and truncates whatever it
# points at. The agent this tool exists to contain runs as the unprivileged user, so that
# is exactly the attacker who could plant one. O_EXCL alone already refuses a symlink;
# O_NOFOLLOW states the intent. A leftover temp from a crash is unlinked first, which is
# safe because unlink does not follow symlinks either. The directory itself must be
# root-owned (up.sh puts it under /run, not under /tmp) so the final name cannot be
# swapped between the write and the read.
_TMP_FLAGS = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW


def write_scope_state(path, cgroup, inode, watch_interval):
    """Publish the cgroup the guard holds RIGHT NOW, for `up.sh status` to compare against.

    Called on the first capture and on every re-capture. Before this existed, status
    parsed the startup line out of guard.err, so a legitimate re-capture left it
    comparing the live cgroup against the dead inode and reporting a false stale scope.
    os.replace is atomic, so a reader never sees a half-written file.
    """
    tmp = f"{path}.tmp"
    try:
        os.unlink(tmp)
    except FileNotFoundError:
        pass
    fd = os.open(tmp, _TMP_FLAGS, 0o644)
    with os.fdopen(fd, "w") as f:
        json.dump({"cgroup": cgroup, "ino": inode, "watch_interval": watch_interval}, f)
        f.write("\n")
    os.replace(tmp, path)


def clear_scope_state(path):
    """Remove the published state. The file says what the guard holds RIGHT NOW, and an
    exited guard holds nothing, so leaving it would contradict the thing it exists to say.
    Both names go: a crash can leave the temp behind."""
    for name in (path, f"{path}.tmp"):
        try:
            os.unlink(name)
        except FileNotFoundError:
            pass


def read_scope_state(path):
    """The inverse, for tests and for anything that would otherwise grep a log."""
    with open(path) as f:
        return json.load(f)


class Watcher:
    """Notices inode changes and hands them to the callbacks guard.py supplies.

    `on_file` and `on_cgroup` take (path, old_inode, new_inode) and are called
    only when the inode really changed. A path that cannot be stat'd is reported
    once, through `log`, and its old inode is left in place: a missing .env means
    an editor is mid-save far more often than it means the file is gone.
    """

    def __init__(self, protected, cgroup, on_file, on_cgroup, log,
                 interval=2.0, use_inotify=True, clock=None):
        self.protected = dict(protected)          # {path: inode}
        self.cgroup = cgroup                      # (path, inode) or None
        self._on_file = on_file
        self._on_cgroup = on_cgroup
        self._log = log
        self.interval = interval
        self._clock = clock or (lambda: __import__("time").monotonic())
        self._next_poll = self._clock()
        self._missing = set()
        self.inotify = None
        if use_inotify and protected:
            parents = [os.path.dirname(p) or "." for p in protected]
            self.inotify = Inotify(parents, log=log)

    def tick(self):
        """Called from the guard's poll loop. Returns the number of re-captures."""
        due = self._clock() >= self._next_poll
        nudged = bool(self.inotify) and self.inotify.pending()
        if not (due or nudged):
            return 0
        if due:
            self._next_poll = self._clock() + self.interval
        recaptured = self._check_files()
        # Polled every interval, never on an inotify nudge: cgroupfs does not
        # report creation, so there is no nudge to wait for (see the header).
        if due:
            recaptured += self._check_cgroup()
        return recaptured

    def _check_files(self):
        done = 0
        for path, new in changed_inodes(self.protected).items():
            old = self.protected[path]
            if new is None:
                if path not in self._missing:
                    self._missing.add(path)
                    self._log(f"protected path vanished, still protecting inode {old}: {path}")
                continue
            self._missing.discard(path)
            self._log(f"protected file re-captured: {path} inode {old} -> {new}")
            self._on_file(path, old, new)
            self.protected[path] = new
            done += 1
        return done

    def _check_cgroup(self):
        if not self.cgroup:
            return 0
        path, old = self.cgroup
        for _, new in changed_inodes({path: old}).items():
            if new is None:
                if path not in self._missing:
                    self._missing.add(path)
                    self._log(f"agent cgroup vanished; nothing will be tagged: {path}")
                return 0
            self._missing.discard(path)
            self._log(f"agent cgroup re-captured: {path} inode {old} -> {new}")
            self._on_cgroup(path, old, new)
            self.cgroup = (path, new)
            return 1
        return 0

    def close(self):
        if self.inotify:
            self.inotify.close()
