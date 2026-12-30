# SPDX-License-Identifier: MIT
from pathlib import Path
import sys
from types import SimpleNamespace
import unittest

sys.path.insert(
    0,
    str(Path(__file__).resolve().parents[1] / "src"),
)

from omarchy_external import (  # noqa: E402
    ExternalRootError,
    collect_external_root_targets,
    external_disks,
    external_target_identity_digest,
    verify_external_root_target,
)

GIB = 1024**3


def part(name, offset, size, *, free=False, type="Linux Filesystem", uuid=None):
    return SimpleNamespace(
        name=name, offset=offset, size=size, free=free, type=type, uuid=uuid
    )


class FakeDutil:
    def __init__(self, disks, partitions, sizes, disk_parts=None):
        self.disks = disks
        self.partitions = partitions
        self.sizes = sizes
        self.disk_parts = disk_parts if disk_parts is not None else {
            name: {"Content": "GUID_partition_scheme"} for name in disks
        }

    def get_disk_size(self, disk):
        return self.sizes[disk]

    def get_partitions(self, disk):
        return self.partitions[disk]


class ExternalRootTests(unittest.TestCase):
    def setUp(self):
        self.disks = {
            "disk0": {"Internal": True, "WholeDisk": True, "Writable": True,
                      "VirtualOrPhysical": "Physical"},
            "disk4": {"Internal": False, "WholeDisk": True, "Writable": True,
                      "VirtualOrPhysical": "Physical", "BusProtocol": "USB"},
            "disk5": {"Internal": False, "WholeDisk": True, "Writable": True,
                      "VirtualOrPhysical": "Physical", "BusProtocol": "PCI-Express"},
            "disk6": {"Internal": False, "WholeDisk": True, "Writable": True,
                      "VirtualOrPhysical": "Virtual"},
            "disk7": {"Internal": False, "WholeDisk": True, "Writable": False,
                      "VirtualOrPhysical": "Physical"},
            "disk8": {"Internal": False, "WholeDisk": False, "Writable": True,
                      "VirtualOrPhysical": "Physical"},
        }
        self.partitions = {
            "disk4": [
                part("disk4s1", 2 * GIB, 1 * GIB, type="EFI", uuid="AAAA-1111"),
                part("disk4s1", 3 * GIB, 12 * GIB, free=True, type=None),
                part("disk4", 15 * GIB, 25 * GIB + 1234, free=True, type=None),
            ],
            "disk5": [
                part("disk5", 2 * GIB, 4 * GIB, free=True, type=None),
                part("disk5s1", 6 * GIB, 30 * GIB, type="Apple_APFS",
                     uuid="11111111-2222-3333-4444-555555555555"),
                part("disk5s1", 36 * GIB, 20 * GIB, free=True, type=None),
            ],
        }
        self.sizes = {"disk0": 512 * GIB, "disk4": 64 * GIB, "disk5": 64 * GIB}
        self.installer = SimpleNamespace(
            sys_disk="disk0",
            dutil=FakeDutil(self.disks, self.partitions, self.sizes),
        )

    def test_only_external_physical_writable_whole_disks_are_targets(self):
        self.assertEqual(external_disks(self.installer), ["disk4", "disk5"])

    def test_no_external_disk_offers_nothing(self):
        installer = SimpleNamespace(
            sys_disk="disk0",
            dutil=FakeDutil({"disk0": self.disks["disk0"]}, {}, self.sizes),
        )
        self.assertEqual(collect_external_root_targets(installer, 10 * GIB, 20 * GIB, GIB), [])

    def test_free_extents_are_aligned_filtered_and_carry_root_bounds(self):
        targets = collect_external_root_targets(
            self.installer, 10 * GIB, 20 * GIB, 1024**2
        )
        # disk5's 4 GiB gap is below the 10 GiB minimum; the 12 GiB gap fits
        # the floor only; the 25 GiB gap fits the recommendation and is
        # aligned down.
        self.assertEqual(
            [(t["disk_identifier"], t["source_identifier"]) for t in targets],
            [("disk4", "disk4s1"), ("disk4", "disk4"), ("disk5", "disk5s1")],
        )
        small, large, other = targets
        self.assertEqual(small["offset_bytes"], 3 * GIB)
        self.assertEqual(small["length_bytes"], 12 * GIB)
        self.assertEqual(small["minimum_install_bytes"], 10 * GIB)
        self.assertEqual(small["recommended_install_bytes"], 20 * GIB)
        self.assertEqual(large["offset_bytes"], 15 * GIB)
        self.assertEqual(large["length_bytes"], 25 * GIB)
        self.assertEqual(large["minimum_install_bytes"], 20 * GIB)
        self.assertEqual(large["kind"], "free")

    def test_unbounded_free_gap_below_root_floor_is_not_offered(self):
        installer = SimpleNamespace(
            sys_disk="disk0",
            dutil=FakeDutil(
                {"disk4": self.disks["disk4"]},
                {"disk4": [part("disk4", 1 * GIB, 9 * GIB + GIB - 1, free=True, type=None)]},
                {"disk4": 64 * GIB},
            ),
        )
        self.assertEqual(
            collect_external_root_targets(installer, 10 * GIB, 20 * GIB, GIB), []
        )

    def test_identity_digest_binds_disk_partitions_and_extent(self):
        (small, large, _) = collect_external_root_targets(
            self.installer, 10 * GIB, 20 * GIB, 1024**2
        )
        self.assertNotEqual(small["identity_digest"], large["identity_digest"])
        again = collect_external_root_targets(
            self.installer, 10 * GIB, 20 * GIB, 1024**2
        )
        self.assertEqual(again[0]["identity_digest"], small["identity_digest"])
        self.partitions["disk4"][0] = part(
            "disk4s1", 2 * GIB, 1 * GIB, type="EFI", uuid="BBBB-2222"
        )
        changed = collect_external_root_targets(
            self.installer, 10 * GIB, 20 * GIB, 1024**2
        )
        self.assertNotEqual(changed[0]["identity_digest"], small["identity_digest"])
        self.partitions["disk4"][0] = part(
            "disk4s1", 2 * GIB, 1 * GIB, type="EFI", uuid="AAAA-1111"
        )
        # A different disk or extent never reuses an approved digest.
        digest = external_target_identity_digest(
            "disk5", 64 * GIB, self.partitions["disk5"], small
        )
        self.assertNotEqual(digest, small["identity_digest"])

    def test_verify_external_root_target_accepts_an_unchanged_layout(self):
        targets = collect_external_root_targets(
            self.installer, 10 * GIB, 20 * GIB, 1024**2
        )
        target = targets[0]
        self.assertEqual(
            verify_external_root_target("disk4", 64 * GIB, self.partitions["disk4"], target),
            target,
        )

    def test_verify_external_root_target_fails_closed(self):
        targets = collect_external_root_targets(
            self.installer, 10 * GIB, 20 * GIB, 1024**2
        )
        target = targets[0]
        real = part("disk4s1", 2 * GIB, 1 * GIB, type="EFI", uuid="AAAA-1111")
        cases = (
            ("digest mismatch", "disk4", 64 * GIB, self.partitions["disk4"],
             dict(target, identity_digest="sha256:" + "0" * 64)),
            ("another disk", "disk5", 64 * GIB, self.partitions["disk4"],
             dict(target, disk_identifier="disk5")),
            ("unsupported kind", "disk4", 64 * GIB, self.partitions["disk4"],
             dict(target, kind="partition")),
            ("extent gone", "disk4", 64 * GIB, [real], target),
            ("extent moved", "disk4", 64 * GIB,
             [real, part("disk4s1", 4 * GIB, 12 * GIB, free=True, type=None)], target),
            ("past the disk", "disk4", 64 * GIB, self.partitions["disk4"],
             dict(target, length_bytes=64 * GIB)),
        )
        for name, disk, size, live, candidate in cases:
            with self.subTest(case=name):
                with self.assertRaises(ExternalRootError):
                    verify_external_root_target(disk, size, live, candidate)

    def test_free_gaps_are_not_offered_on_non_gpt_disks(self):
        installer = SimpleNamespace(
            sys_disk="disk0",
            dutil=FakeDutil(
                {"disk4": self.disks["disk4"]},
                {"disk4": [
                    part("disk4s1", 2 * GIB, 1 * GIB, type="EFI", uuid="AAAA-1111"),
                    part("disk4s1", 3 * GIB, 12 * GIB, free=True, type=None),
                ]},
                {"disk4": 64 * GIB},
                disk_parts={"disk4": {"Content": "FDisk_partition_scheme"}},
            ),
        )
        self.assertEqual(
            collect_external_root_targets(installer, 10 * GIB, 20 * GIB, GIB), []
        )

    def test_invalid_bounds_and_geometry_fail_closed(self):
        for minimum, recommended, align in (
            (0, 20 * GIB, GIB),
            (True, 20 * GIB, GIB),
            (20 * GIB, 10 * GIB, GIB),
            (10 * GIB, 20 * GIB, 0),
            (10 * GIB, 20 * GIB, None),
        ):
            with self.subTest(minimum=minimum, recommended=recommended, align=align):
                with self.assertRaises(ExternalRootError):
                    collect_external_root_targets(
                        self.installer, minimum, recommended, align
                    )

    def test_malformed_partition_map_fails_closed(self):
        cases = (
            [],
            [part("disk4s1", 60 * GIB, 8 * GIB)],  # past the end of the disk
            [part("disk4s1", 1 * GIB, 8 * GIB), part("disk4s1", 10 * GIB, 8 * GIB)],
            [part("disk4s1", 1 * GIB, 0, free=True, type=None)],
            [  # overlapping partitions
                part("disk4s1", 1 * GIB, 8 * GIB),
                part("disk4s2", 4 * GIB, 8 * GIB),
            ],
        )
        for parts in cases:
            with self.subTest(parts=len(parts)):
                installer = SimpleNamespace(
                    sys_disk="disk0",
                    dutil=FakeDutil(
                        {"disk4": self.disks["disk4"]},
                        {"disk4": parts},
                        {"disk4": 64 * GIB},
                    ),
                )
                with self.assertRaises(ExternalRootError):
                    collect_external_root_targets(installer, 4 * GIB, 8 * GIB, GIB)


if __name__ == "__main__":
    unittest.main()
