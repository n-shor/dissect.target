from __future__ import annotations

import stat
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from collections.abc import Iterator

    from dissect.target.filesystem import FilesystemEntry
    from dissect.target.target import Target

from dissect.util.ts import from_unix

from dissect.target.exceptions import FileNotFoundError, UnsupportedPluginError
from dissect.target.filesystem import LayerFilesystemEntry
from dissect.target.helpers.magic import magic
from dissect.target.helpers.record import TargetRecordDescriptor
from dissect.target.plugin import Plugin, arg, export

FilesystemEntryRecord = TargetRecordDescriptor(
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

    @export(record=FilesystemEntryRecord)
    @arg("--path", default="/", help="path on target to recursively scan")
    @arg("--mimetype", action="store_true", help="enable mimetype lookup of files")
    def my_walk_fs(self, path: str = "/", mimetype: bool = False) -> Iterator[FilesystemEntryRecord]:
        """Walk a target's filesystem and return all filesystem entries.
        
        Args:
            path: path to recursively walk (default: "/")
            mimetype: enable mimetype lookup of files (default: False)
            
        Yields:
            FilesystemEntryRecord for each filesystem entry.
        """
        fs_path = self.target.fs.path(path)
        if not fs_path.exists():
            self.target.log.error("the given path (%s) does not exist", path)
            return
        if not fs_path.is_dir():
            self.target.log.error("the given path (%s) is not a directory", path)
            return

        for entry in self.target.fs.recurse(path):
            try:
                yield from generate_record(self.target, entry, mimetype)
            except FileNotFoundError as e:  # noqa: PERF203
                self.target.log.warning("File not found: %s", entry)
                self.target.log.debug("", exc_info=e)
            except Exception as e:
                self.target.log.warning("Exception generating my_walk_fs record for %s: %s", entry, e)
                self.target.log.debug("", exc_info=e)
                continue


def generate_record(
    target: Target, entry: FilesystemEntry, mimetype: bool
) -> Iterator[FilesystemEntryRecord]:
    """Generate a FilesystemEntryRecord from the given FilesystemEntry.

    Args:
        target: Target instance
        entry: FilesystemEntry instance
        mimetype: whether to perform mimetype lookup

    Yields:
        FilesystemEntryRecord for the given FilesystemEntry.
    """
    entry_stat = entry.lstat()

    # Handle LayerFilesystemEntry to get all underlying filesystems
    if isinstance(entry, LayerFilesystemEntry):
        fs_types = []
        volume_identifiers = []

        for sub_entry in entry.entries:
            fs_types.append(sub_entry.fs.__type__)
            volume_identifiers.append(sub_entry.fs.identifier)
    else:
        fs_types = [entry.fs.__type__]
        volume_identifiers = [entry.fs.identifier]

    # Determine file type
    ftype = "unknown"
    if entry.is_symlink():
        ftype = "symlink"
    elif entry.is_dir(follow_symlinks=False):
        ftype = "dir"
    elif entry.is_file(follow_symlinks=False):
        ftype = "file"

    fields = {
        "atime": from_unix(entry_stat.st_atime),
        "mtime": from_unix(entry_stat.st_mtime),
        "ctime": from_unix(entry_stat.st_ctime),
        "btime": from_unix(entry_stat.st_birthtime) if entry_stat.st_birthtime else None,
        "ino": entry_stat.st_ino,
        "path": entry.path,
        "link": entry.readlink() if ftype == "symlink" else None,
        "size": entry_stat.st_size,
        "mode": entry_stat.st_mode,
        "uid": entry_stat.st_uid,
        "gid": entry_stat.st_gid,
        "type": ftype,
        "is_suid": bool(entry_stat.st_mode & stat.S_ISUID),
        "fs_types": fs_types,
        "volume_identifiers": volume_identifiers,
    }

    # Get extended attributes
    try:
        fields["attr"] = [f"{attr.name}={attr.value.hex()}" for attr in entry.lattr()]
    except (TypeError, AttributeError, NotImplementedError):
        # Suppress lattr calls on VirtualDirectory entries, filesystems without implemented attr's
        pass
    except Exception as e:
        target.log.warning("Unable to expand xattr for entry %s: %s", entry.path, e)
        target.log.debug("", exc_info=e)

    # Get mimetype if requested
    if mimetype:
        try:
            fields["mimetype"] = magic.from_entry(entry, mime=True)
        except (FileNotFoundError, IsADirectoryError):
            pass
        except Exception as e:
            target.log.warning("Unable to determine mimetype for entry %s: %s", entry.path, e)
            target.log.debug("", exc_info=e)

    yield FilesystemEntryRecord(
        **fields,
        _target=target,
    )
