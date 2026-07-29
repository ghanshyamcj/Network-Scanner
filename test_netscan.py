import sys
import os

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

import pytest
from netscan import parse_network, mask_to_cidr, validate_octet


def test_mask_to_cidr():
    assert mask_to_cidr('255.255.255.0') == 24
    assert mask_to_cidr('255.255.0.0') == 16
    assert mask_to_cidr('255.0.0.0') == 8
    assert mask_to_cidr('255.255.255.255') == 32


def test_validate_octet_valid():
    assert validate_octet('0') == 0
    assert validate_octet('255') == 255
    assert validate_octet('192') == 192


def test_validate_octet_invalid():
    with pytest.raises(ValueError):
        validate_octet('256')
    with pytest.raises(ValueError):
        validate_octet('999')


def test_parse_network_full_cidr():
    net = parse_network('192.168.1.0/24')
    assert str(net) == '192.168.1.0/24'


def test_parse_network_three_octets():
    net = parse_network('192.168.1')
    assert str(net) == '192.168.1.0/24'


def test_parse_network_four_octets():
    net = parse_network('192.168.1.5')
    assert str(net) == '192.168.1.0/24'


def test_parse_network_rejects_invalid_octet():
    with pytest.raises(ValueError):
        parse_network('999.1.1.1')


def test_parse_network_rejects_bad_format():
    with pytest.raises(ValueError):
        parse_network('not.an.ip')
