# SPDX-License-Identifier: MIT
"""External physical disks as Root targets for a split Omarchy install.

The boot chain (stub, ESP and Boot) stays on the internal disk. An external
physical disk, USB or Thunderbolt, carries only the Linux Root partition.
This module discovers the free extents of those disks that can hold it and
binds each one to an identity digest, so a plan approved for one disk and
extent cannot execute on another. It does not change the existing
internal-disk inventory; the plan contract that carries a target is a
separate change.
"""

import hashlib
import re


DISK_IDENTIFIER = re.compile(r"^disk[0-9]+$")
PARTITION_IDENTIFIER = re.compile(r"^disk[0-9]+(?:s[0-9]+)?$")
UINT64_LIMIT = 2**64


class ExternalRootError(ValueError):
    pass


def _is_uint64(value):
    return (
        isinstance(value, int)
        and not isinstance(value, bool)
        and 0 <= value < UINT64_LIMIT
    )


def _align_down(value, alignment):
    return value // alignment * alignment


def _disk_scheme(dutil, disk):
    disk_parts = getattr(dutil, "disk_parts", None)
    if isinstance(disk_parts, dict):
        entry = disk_parts.get(disk)
        if isinstance(entry, dict):
            return entry.get("Content")
    return None


def external_disks(installer):
    """Whole external physical disks that are writable, sorted by disk number."""
    dutil = getattr(installer, "dutil", None)
    disks = getattr(dutil, "disks", None)
    if not isinstance(disks, dict):
        return []
    system = getattr(installer, "sys_disk", None)
    found = []
    for name, info in disks.items():
        if not isinstance(name, str) or not DISK_IDENTIFIER.fullmatch(name):
            continue
        if name == system or not isinstance(info, dict):
            continue
        # Only external physical whole disks that can be written. Attached
        # disk images (Virtual) and the internal system disk are never Root
        # targets, and neither is a read-only or partitioned disk.
        if info.get("Internal") is not False:
            continue
        if info.get("WholeDisk") is not True:
            continue
        if info.get("Writable") is not True:
            continue
        if info.get("VirtualOrPhysical") not in ("Physical", "Unknown"):
            continue
        found.append(name)
    found.sort(key=lambda name: int(name[len("disk"):]))
    return found


def external_target_identity_digest(disk, disk_size, parts, target):
    """Digest binding the external disk, its partitions and the chosen extent.

    Changing any existing partition on the disk, or the target extent, changes
    the digest, so a plan approved for one layout cannot run on another.
    """
    fields = ["omarchy.apple.external-root-identity", "1", disk, str(disk_size)]
    fields.extend(
        (
            target["kind"],
            target["source_identifier"],
            str(target["offset_bytes"]),
            str(target["length_bytes"]),
        )
    )
    for part in sorted(
        (part for part in parts if not part.free),
        key=lambda part: part.offset,
    ):
        fields.extend(
            (
                part.name,
                part.type or "",
                part.uuid or "",
                str(part.offset),
                str(part.size),
            )
        )
    canonical = "|".join(
        f"{len(field.encode('utf-8'))}:{field}" for field in fields
    )
    return "sha256:" + hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _validate_partition_map(disk, disk_size, parts):
    """Validate a live partition map the same way for scan and execution."""
    if not isinstance(parts, list) or not parts:
        raise ExternalRootError(f"no partition map for {disk}")
    # Free gaps are named after the preceding partition or the disk, so
    # only real partitions must have distinct names.
    seen = set()
    for part in parts:
        if (
            not isinstance(getattr(part, "name", None), str)
            or not PARTITION_IDENTIFIER.fullmatch(part.name)
            or not _is_uint64(getattr(part, "offset", None))
            or not _is_uint64(getattr(part, "size", None))
            or part.size == 0
            or part.offset + part.size > disk_size
            or not isinstance(getattr(part, "free", None), bool)
        ):
            raise ExternalRootError(f"invalid partition map for {disk}")
        if not part.free:
            if part.name in seen:
                raise ExternalRootError(f"invalid partition map for {disk}")
            seen.add(part.name)
    previous_end = 0
    for part in sorted(
        (part for part in parts if not part.free), key=lambda part: part.offset
    ):
        if part.offset < previous_end:
            raise ExternalRootError(f"invalid partition map for {disk}")
        previous_end = part.offset + part.size
    return parts


def verify_external_root_target(disk, disk_size, parts, target):
    """Re-verify a planned external Root target against the live disk.

    Called right before the extent is turned into the Root partition: the
    identity digest recorded in the plan must still match the live disk and
    its partitions, and the chosen free extent must still exist at the same
    offset with at least the planned length. Raises ExternalRootError on any
    mismatch and returns the target otherwise.
    """
    if not _is_uint64(disk_size) or disk_size == 0:
        raise ExternalRootError(f"invalid size for {disk}")
    _validate_partition_map(disk, disk_size, parts)
    if not isinstance(target, dict):
        raise ExternalRootError("invalid external root target")
    if target.get("disk_identifier") != disk:
        raise ExternalRootError("external root target names another disk")
    if target.get("kind") != "free":
        raise ExternalRootError("unsupported external root target kind")
    source = target.get("source_identifier")
    offset = target.get("offset_bytes")
    length = target.get("length_bytes")
    if not isinstance(source, str) or not PARTITION_IDENTIFIER.fullmatch(source):
        raise ExternalRootError("invalid external root target source")
    if not _is_uint64(offset) or not _is_uint64(length) or length == 0:
        raise ExternalRootError("invalid external root extent")
    if offset + length > disk_size:
        raise ExternalRootError("external root extent past the disk")
    if not any(
        part.free and part.name == source and part.offset == offset and part.size >= length
        for part in parts
    ):
        raise ExternalRootError("planned external root extent is gone")
    expected = external_target_identity_digest(
        disk,
        disk_size,
        parts,
        {
            "kind": "free",
            "source_identifier": source,
            "offset_bytes": offset,
            "length_bytes": length,
        },
    )
    if target.get("identity_digest") != expected:
        raise ExternalRootError("external root identity digest mismatch")
    return target


def collect_external_root_targets(
    installer,
    minimum_root_bytes,
    recommended_root_bytes,
    part_align,
):
    """Free extents of external disks that can carry the Root partition.

    Each returned target names its disk, the free extent (as Asahi's
    `diskutil.get_partitions` names it: the preceding partition or the disk),
    the aligned length, the root minimums and an identity digest. Existing
    partitions are never offered for replacement here.
    """
    if not _is_uint64(part_align) or part_align == 0:
        raise ExternalRootError("invalid partition alignment")
    if not _is_uint64(minimum_root_bytes) or minimum_root_bytes == 0:
        raise ExternalRootError("invalid root minimum")
    if (
        not _is_uint64(recommended_root_bytes)
        or recommended_root_bytes < minimum_root_bytes
    ):
        raise ExternalRootError("invalid root recommendation")

    dutil = getattr(installer, "dutil", None)
    targets = []
    for disk in external_disks(installer):
        disk_size = dutil.get_disk_size(disk)
        if not _is_uint64(disk_size) or disk_size == 0:
            raise ExternalRootError(f"invalid size for {disk}")
        parts = dutil.get_partitions(disk)
        _validate_partition_map(disk, disk_size, parts)
        # `DiskUtil.get_partitions` synthesizes free gaps with GPT reserves
        # (40 * 512 header, 34 * 512 backup); a non-GPT disk's gaps are not
        # trustworthy, so they are never offered (same as the Swift mirror).
        scheme = _disk_scheme(dutil, disk)
        for part in parts:
            if not part.free:
                continue
            if scheme != "GUID_partition_scheme":
                continue
            length = _align_down(part.size, part_align)
            if length < minimum_root_bytes:
                continue
            minimum = (
                recommended_root_bytes
                if length >= recommended_root_bytes
                else minimum_root_bytes
            )
            target = {
                "kind": "free",
                "source_identifier": part.name,
                "offset_bytes": part.offset,
                "length_bytes": length,
            }
            targets.append(
                {
                    "disk_identifier": disk,
                    **target,
                    "minimum_install_bytes": minimum,
                    "recommended_install_bytes": recommended_root_bytes,
                    "identity_digest": external_target_identity_digest(
                        disk, disk_size, parts, target
                    ),
                }
            )
    return targets
