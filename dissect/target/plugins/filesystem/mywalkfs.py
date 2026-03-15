from __future__ import annotations

import stat
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from collections.abc import Iterator

from dissect.util.ts import from_unix

from dissect.target.exceptions import UnsupportedPluginError
from dissect.target.helpers.record import TargetRecordDescriptor
from dissect.target.plugin import Plugin, arg, export

FILE_RECORD = TargetRecordDescriptor(
    "filesystem/entry",
    [
        ("datetime", "atime"),
        ("datetime", "mtime"),
        ("datetime", "ctime"),
        ("datetime", "btime"),
        ("varint", "ino"),
        ("path", "path"),
        ("path", "link"),
        ("filesize", "size"),
        ("uint32", "mode"),
        ("uint32", "uid"),
        ("uint32", "gid"),
        ("string", "mimetype"),
        ("boolean", "is_suid"),
        ("string", "type"),
        ("string[]", "attr"),
        ("string[]", "fs_types"),
        ("string[]", "volume_identifiers"),
    ],
)


class MyWalkFsPlugin(Plugin):
    """Plugin to acquire filesystem entries."""

    def check_compatible(self) -> None:
        if not len(self.target.filesystems):
            raise UnsupportedPluginError("No filesystems to walk")

    @arg("--path", default="/", help="path on target to recursively scan")
    @export(record=FILE_RECORD)
    def my_walk_fs(self, path: str = "/") -> Iterator[FILE_RECORD]:
        """Walk a target's filesystem and return all filesystem entries."""
        fs_path = self.target.fs.path(path)
        if not fs_path.exists():
            self.target.log.error("the given path (%s) does not exist", path)
            return
        if not fs_path.is_dir():
            self.target.log.error("the given path (%s) is not a directory", path)
            return

        for entry in self.target.fs.recurse(path):
            entry_stat = entry.lstat()

            # Determine file type
            ftype = "unknown"
            link = None
            if entry.is_symlink():
                ftype = "symlink"
                link = entry.readlink()
            elif entry.is_dir(follow_symlinks=False):
                ftype = "dir"
            elif entry.is_file(follow_symlinks=False):
                ftype = "file"

            # Get attributes
            attr_list = []
            try:
                attr_list = [f"{attr.name}={attr.value.hex()}" for attr in entry.lattr()]
            except (TypeError, AttributeError, NotImplementedError):
                # Suppress lattr calls on VirtualDirectory entries, filesystems without implemented attr's
                pass
            except Exception as e:
                self.target.log.warning("Unable to expand xattr for entry %s: %s", entry.path, e)
                self.target.log.debug("", exc_info=e)

            # Get mimetype
            mimetype = None
            try:
                if entry.is_file():
                    mimetype = self.target.helpers.magic.mimetype(entry)
            except Exception as e:
                self.target.log.warning("Unable to determine mimetype for entry %s: %s", entry.path, e)
                self.target.log.debug("", exc_info=e)

            yield FILE_RECORD(
                atime=from_unix(entry_stat.st_atime),
                mtime=from_unix(entry_stat.st_mtime),
                ctime=from_unix(entry_stat.st_ctime),
                btime=from_unix(entry_stat.st_birthtime) if entry_stat.st_birthtime else None,
                ino=entry_stat.st_ino,
                path=entry.path,
                link=link,
                size=entry_stat.st_size,
                mode=entry_stat.st_mode,
                uid=entry_stat.st_uid,
                gid=entry_stat.st_gid,
                mimetype=mimetype,
                is_suid=bool(entry_stat.st_mode & stat.S_ISUID),
                type=ftype,
                attr=attr_list,
                fs_types=[fs.__type__ for fs in self.target.filesystems],
                volume_identifiers=[fs.identifier for fs in self.target.filesystems],
            )
