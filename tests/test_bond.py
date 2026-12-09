from __future__ import annotations

from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import Mock, call, patch

from truenas_pynetif.configure import bond


class TestBond(TestCase):
    def test_member_order(self) -> None:
        sock = Mock()
        links = {"eth0": SimpleNamespace(index=1), "eth1": SimpleNamespace(index=2)}
        link = SimpleNamespace(index=3, bond_mode=bond.BondMode.LACP, bond_miimon=100)
        add_member = Mock()
        with patch.multiple(
            bond,
            create_bond=Mock(),
            get_link=Mock(return_value=link),
            get_bond_members=Mock(return_value=[]),
            set_link_down=Mock(),
            set_link_up=Mock(),
            set_link_mtu=Mock(),
            bond_add_member=add_member,
        ):
            for members in (["eth0", "eth1"], ["eth1", "eth0"]):
                with self.subTest(members=members):
                    add_member.reset_mock()
                    config = bond.BondConfig(name="bond0", mode="LACP", members=members)
                    bond.configure_bond(sock, config, links)
                    expected = [call(sock, index=links[name].index, master_index=3) for name in members]
                    self.assertEqual(add_member.call_args_list, expected)
