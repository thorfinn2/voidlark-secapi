import pytest
from tests.conftest import open_client

from app.errors import AppError
from app.services.subnet import HostRequest, allocate_vlsm, subnet_info


@pytest.mark.asyncio
async def test_subnet_info_endpoint() -> None:
    async with open_client() as client:
        response = await client.post("/v1/subnet/info", json={"cidr": "192.168.1.10/24"})
    assert response.status_code == 200
    body = response.json()
    assert body["network"] == "192.168.1.0/24"
    assert body["broadcast"] == "192.168.1.255"
    assert body["netmask"] == "255.255.255.0"
    assert body["wildcard"] == "0.0.0.255"
    assert body["prefix_length"] == 24
    assert body["usable_hosts"] == "254"
    assert body["first_host"] == "192.168.1.1"
    assert body["last_host"] == "192.168.1.254"
    assert body["is_private"] is True
    assert body["history_id"] is None


def test_point_to_point_and_host_route() -> None:
    slash31 = subnet_info("10.0.0.0/31")
    assert slash31["usable_hosts"] == "2"
    assert slash31["first_host"] == "10.0.0.0"
    assert slash31["last_host"] == "10.0.0.1"
    slash32 = subnet_info("192.0.2.10/32")
    assert slash32["usable_hosts"] == "1"
    assert slash32["first_host"] == "192.0.2.10"


def test_vlsm_classic_allocation() -> None:
    result = allocate_vlsm(
        "192.168.0.0/24",
        [
            HostRequest("lan", 100),
            HostRequest("wifi", 50),
            HostRequest("voice", 20),
            HostRequest("link", 2),
        ],
    )
    networks = [item["network"] for item in result["allocations"]]
    assert networks == [
        "192.168.0.0/25",
        "192.168.0.128/26",
        "192.168.0.192/27",
        "192.168.0.224/30",
    ]
    assert result["allocations"][0]["usable_hosts"] == "126"
    assert result["allocations"][0]["first_host"] == "192.168.0.1"
    assert result["remaining_addresses"] == "28"
    assert result["next_available"] == "192.168.0.228"


def test_vlsm_rejects_host_bits_and_overflow() -> None:
    with pytest.raises(AppError) as host_bits:
        allocate_vlsm("192.168.0.1/24", [HostRequest("lan", 10)])
    assert host_bits.value.code == "validation_error"
    with pytest.raises(AppError) as exhausted:
        allocate_vlsm("192.168.0.0/30", [HostRequest("lan", 10)])
    assert exhausted.value.code == "vlsm_exhausted"


def test_ipv6_info() -> None:
    payload = subnet_info("2001:db8::/32")
    assert payload["version"] == 6
    assert payload["broadcast"] is None
    assert payload["is_private"] is True


@pytest.mark.asyncio
async def test_vlsm_endpoint_validation() -> None:
    async with open_client() as client:
        duplicate = await client.post(
            "/v1/subnet/vlsm",
            json={
                "network": "10.0.0.0/24",
                "requirements": [{"name": "a", "hosts": 1}, {"name": "a", "hosts": 1}],
            },
        )
        boolean = await client.post(
            "/v1/subnet/vlsm",
            json={"network": "10.0.0.0/24", "requirements": [{"name": "a", "hosts": True}]},
        )
    assert duplicate.status_code == 422
    assert duplicate.json()["error"]["code"] == "validation_error"
    assert boolean.status_code == 422
    async with open_client() as client:
        created = await client.post(
            "/v1/subnet/vlsm",
            json={
                "network": "192.168.0.0/24",
                "requirements": [
                    {"name": "lan", "hosts": 100},
                    {"name": "wifi", "hosts": 50},
                ],
            },
        )
    assert created.status_code == 200
    assert [item["network"] for item in created.json()["allocations"]] == [
        "192.168.0.0/25",
        "192.168.0.128/26",
    ]
