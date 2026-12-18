import pytest

from vulnprio.context import Inventory, load_epss, load_kev
from vulnprio.ingest import InputError


def test_inventory_resolves_ips_hostnames_and_image_tags(examples):
    inv = Inventory.from_csv(examples / "assets.csv")
    assert inv.resolve("10.0.1.10").name == "shop-web"
    assert inv.resolve("SHOP.example.in").name == "shop-web"
    assert inv.resolve("registry.example.in/payments-api:1.8.2").name == "payments-api"
    unknown = inv.resolve("10.9.9.9")
    assert not unknown.known and unknown.owner == "unassigned"


def test_inventory_rejects_bad_values_and_shared_addresses(tmp_path):
    p = tmp_path / "a.csv"
    p.write_text("asset,criticality,exposure,owner,addresses\nx,urgent,internal,o,\n")
    with pytest.raises(InputError, match="criticality"):
        Inventory.from_csv(p)
    p.write_text("asset,criticality,exposure,owner,addresses\nx,high,internal,o,10.0.0.1\n"
                 "y,low,internal,o,10.0.0.1\n")
    with pytest.raises(InputError, match="already belongs to x"):
        Inventory.from_csv(p)


def test_kev_and_epss_loaders(examples):
    kev = load_kev(examples / "kev-excerpt.json")
    assert kev["CVE-2021-44228"] is True and kev["CVE-2021-41773"] is False
    epss = load_epss(examples / "epss-demo.csv")               # skips the #model_version line
    assert epss["CVE-2021-44228"] == pytest.approx(0.97)


def test_kev_wrong_layout(tmp_path):
    p = tmp_path / "k.json"
    p.write_text('{"items": []}')
    with pytest.raises(InputError, match="vulnerabilities"):
        load_kev(p)
