from __future__ import annotations

import stat
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from collections.abc import Iterator

    from dissect.target.filesystem import FilesystemEntry
    from dissect.target.target import Target

from dissect.util.ts import from_unix

from dissect.target.exceptions import UnsupportedPluginError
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
    """Filesystem agnostic plugin to walk filesystem entries with streamlined error handling."""

    def check_compatible(self) -> None:
        if not self.target.filesystems:
            raise UnsupportedPluginError("No filesystems to walk")

    @export(record=FilesystemEntryRecord)
    @arg("--path", default="/", help="path on target to recursively walk")
    @arg("--mimetype", action="store_true", help="enable mimetype lookup of files")
    def my_walk_fs(self, path: str = "/", mimetype: bool = False) -> Iterator[FilesystemEntryRecord]:
        """Walk target filesystem and yield filesystem entry records.

        Args:
            path: Root path to walk (default "/")
            mimetype: Enable mimetype detection (default False)

        Yields:
            FilesystemEntryRecord for each entry encountered
        """
        target_path = self.target.fs.path(path)

        if not target_path.exists():
            self.target.log.error("Path does not exist: %s", path)
            return

        if not target_path.is_dir():
            self.target.log.error("Not a directory: %s", path)
            return

        for entry in self.target.fs.recurse(path):
            try:
                yield self._create_record(entry, mimetype)
            except Exception as e:
                self.target.log.warning("Error processing entry %s: %s", entry.path, e)
                self.target.log.debug("", exc_info=e)

    def _create_record(self, entry: FilesystemEntry, include_mimetype: bool) -> FilesystemEntryRecord:
        """Create a filesystem entry record from a FilesystemEntry object.

        Args:
            entry: The filesystem entry to convert
            include_mimetype: Whether to detect mimetype

        Returns:
            FilesystemEntryRecord with populated fields
        """
        entry_stat = entry.lstat()

        # Collect filesystem types and volume identifiers
        if isinstance(entry, LayerFilesystemEntry):
            fs_types = [sub.fs.__type__ for sub in entry.entries]
            volume_identifiers = [sub.fs.identifier for sub in entry.entries]
        else:
            fs_types = [entry.fs.__type__]
            volume_identifiers = [entry.fs.identifier]

        # Determine entry type
        entry_type = self._get_entry_type(entry)

        record_data = {
            "atime": from_unix(entry_stat.st_atime),
            "mtime": from_unix(entry_stat.st_mtime),
            "ctime": from_unix(entry_stat.st_ctime),
            "btime": from_unix(entry_stat.st_birthtime) if entry_stat.st_birthtime else None,
            "ino": entry_stat.st_ino,
            "path": entry.path,
            "link": entry.readlink() if entry_type == "symlink" else None,
            "size": entry_stat.st_size,
            "mode": entry_stat.st_mode,
            "uid": entry_stat.st_uid,
            "gid": entry_stat.st_gid,
            "type": entry_type,
            "is_suid": bool(entry_stat.st_mode & stat.S_ISUID),
            "fs_types": fs_types,
            "volume_identifiers": volume_identifiers,
        }

        # Extract extended attributes
        record_data["attr"] = self._extract_attributes(entry)

        # Extract mimetype if requested
        if include_mimetype:
            record_data["mimetype"] = self._extract_mimetype(entry)

        return FilesystemEntryRecord(**record_data, _target=self.target)

    @staticmethod
    def _get_entry_type(entry: FilesystemEntry) -> str:
        """Determine the type of filesystem entry (file, dir, symlink, unknown)."""
        if entry.is_symlink():
            return "symlink"
        if entry.is_dir(follow_symlinks=False):
            return "dir"
        if entry.is_file(follow_symlinks=False):
            return "file"
        return "unknown"

    def _extract_attributes(self, entry: FilesystemEntry) -> list[str] | None:
        """Extract extended attributes from entry, returning None if unavailable."""
        try:
            attrs = entry.lattr()
            return [f"{attr.name}={attr.value.hex()}" for attr in attrs]
        except (TypeError, AttributeError, NotImplementedError):
            return None
        except Exception as e:
            self.target.log.debug("Failed to extract xattr for %s: %s", entry.path, e)
            return None

    def _extract_mimetype(self, entry: FilesystemEntry) -> str | None:
        """Extract mimetype from entry, returning None if unavailable."""
        try:
            return magic.from_entry(entry, mime=True)
        except (FileNotFoundError, IsADirectoryError):
            return None
        except Exception as e:
            self.target.log.debug("Failed to determine mimetype for %s: %s", entry.path, e)
            return None
