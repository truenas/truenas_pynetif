from __future__ import annotations

from unittest import TestCase
from unittest.mock import DEFAULT, Mock, patch

from truenas_pynetif.address.constants import BondMode
from truenas_pynetif.configure import bond
from truenas_pynetif.netlink import LinkInfo

BOND_INDEX = 9
PORTS = ("eth0", "eth1", "eth2")


class TestConfigureBond(TestCase):
    def configure(
        self, joined: list[str], members: list[str], *, mode: BondMode = BondMode.LACP, address: str | None = None
    ) -> tuple[bool, list[str]]:
        """Configure an LACP bond. Return whether it was deleted and the members that it has at the end."""
        links = {
            name: LinkInfo(
                index=index,
                flags=0,
                mtu=1500,
                operstate=0,
                perm_address=f"mac of {name}",
                master=BOND_INDEX if name in joined else None,
            )
            for index, name in enumerate(PORTS)
        }
        if address is None and joined:
            address = f"mac of {joined[0]}"
        link = LinkInfo(
            index=BOND_INDEX, flags=0, mtu=1500, operstate=0, address=address, bond_mode=mode, bond_miimon=100
        )
        ports = list(joined)
        with patch.multiple(
            bond,
            create_bond=DEFAULT,
            delete_link=DEFAULT,
            bond_add_member=DEFAULT,
            bond_rem_member=DEFAULT,
            set_bond_mode=DEFAULT,
            set_bond_miimon=DEFAULT,
            set_link_down=DEFAULT,
            set_link_mtu=DEFAULT,
            set_link_up=DEFAULT,
            get_link=Mock(return_value=link),
        ) as mocks:
            mocks["delete_link"].side_effect = lambda sock, index: ports.clear()
            mocks["bond_add_member"].side_effect = lambda sock, index, master_index: ports.append(PORTS[index])
            mocks["bond_rem_member"].side_effect = lambda sock, index: ports.remove(PORTS[index])
            bond.configure_bond(Mock(), bond.BondConfig(name="bond0", mode="LACP", members=members), links)
            return mocks["delete_link"].called, ports

    def test_new_bond_keeps_configured_order(self) -> None:
        for members in (["eth0", "eth1", "eth2"], ["eth2", "eth1", "eth0"]):
            with self.subTest(members=members):
                self.assertEqual(self.configure([], members), (False, members))

    def test_correct_bond_is_not_recreated(self) -> None:
        self.assertEqual(self.configure(["eth1", "eth0"], ["eth1", "eth0"]), (False, ["eth1", "eth0"]))

    def test_custom_mac_does_not_recreate_bond(self) -> None:
        result = self.configure(["eth1", "eth0"], ["eth1", "eth0"], address="custom mac")
        self.assertEqual(result, (False, ["eth1", "eth0"]))

    def test_wrong_first_member_recreates_bond(self) -> None:
        self.assertEqual(self.configure(["eth1", "eth0"], ["eth0", "eth1"]), (True, ["eth0", "eth1"]))

    def test_removed_first_member_recreates_bond(self) -> None:
        self.assertEqual(self.configure(["eth0", "eth1"], ["eth1"]), (True, ["eth1"]))

    def test_mode_change_keeps_members(self) -> None:
        result = self.configure(["eth0", "eth1"], ["eth0", "eth1"], mode=BondMode.BALANCE_XOR)
        self.assertEqual(result, (False, ["eth0", "eth1"]))

    def test_member_changes(self) -> None:
        self.assertEqual(self.configure(["eth0", "eth1"], ["eth0", "eth2"]), (False, ["eth0", "eth2"]))
