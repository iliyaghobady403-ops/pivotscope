import httpx
import respx

from pivotscope.models import Investigation
from pivotscope.modules import email as E
from pivotscope.modules import ip as I
from pivotscope.modules import phone as P
from pivotscope.net import Net

from .helpers import doh


def test_email_analyze():
    a = E.analyze("John.Doe+news@GMail.com")
    assert a["valid_syntax"] and a["domain"] == "gmail.com" and a["canonical"] == "johndoe@gmail.com" and a["plus_tag"] == "news"
    assert a["free_provider"] and not a["role_account"]
    assert E.analyze("admin@example.com")["role_account"]
    assert not E.analyze("bad@@x")["valid_syntax"]
    assert not E.analyze("a..b@x.com")["valid_syntax"]
    assert E.analyze("x@mailinator.com")["disposable"]


def test_gravatar_hash():
    md5, sha = E.gravatar_hashes(" MyEmailAddress@example.com ")
    assert md5 == "0bc83cb571cd1c50ba6f3e8a78ef1346"
    assert len(sha) == 64


async def test_email_run_with_gravatar(settings):
    inv = Investigation()
    _, sha = E.gravatar_hashes("a@ex.test")
    with respx.mock:
        respx.get(url__startswith=settings.doh_url).mock(side_effect=doh({("ex.test", "MX"): ["10 mx.ex.test."]}))
        respx.get(f"https://gravatar.com/{sha}.json").mock(
            return_value=httpx.Response(
                200,
                json={
                    "entry": [
                        {
                            "profileUrl": "https://gravatar.com/alice",
                            "displayName": "Alice",
                            "preferredUsername": "alice",
                            "accounts": [{"shortname": "github", "url": "https://github.com/alice"}],
                        }
                    ]
                },
            )
        )
        async with Net(settings) as net:
            r = await E.run("a@ex.test", inv, net, settings)
    assert r["deliverable_domain"] and r["gravatar"]["exists"]
    assert {"username:alice", "account:https://github.com/alice", "domain:ex.test"} <= set(inv.entities)


def test_ip_helpers():
    assert I.classify("10.0.0.1")["private"]
    assert I.classify("8.8.8.8")["global"]
    assert I.reverse_name("1.2.3.4") == "4.3.2.1.in-addr.arpa"
    r = I.parse_rdap_ip(
        {
            "name": "NET",
            "startAddress": "1.0.0.0",
            "endAddress": "1.0.0.255",
            "country": "AU",
            "cidr0_cidrs": [{"v4prefix": "1.0.0.0", "length": 24}],
            "entities": [
                {
                    "roles": ["registrant"],
                    "vcardArray": ["vcard", [["fn", {}, "text", "Org X"]]],
                    "entities": [{"roles": ["abuse"], "vcardArray": ["vcard", [["email", {}, "text", "abuse@x.test"]]]}],
                }
            ],
        }
    )
    assert r["org"] == "Org X" and r["cidr"] == ["1.0.0.0/24"] and r["abuse_contact"] == "abuse@x.test"


async def test_private_ip_no_lookups(settings):
    inv = Investigation()
    with respx.mock(assert_all_called=False) as m:
        async with Net(settings) as net:
            r = await I.run("192.168.1.10", inv, net, settings)
        assert m.calls.call_count == 0
    assert r["private"] and "rdap" not in r


async def test_ip_run_mocked(settings):
    inv = Investigation()
    with respx.mock:
        respx.get(url__startswith=settings.doh_url).mock(side_effect=doh({("8.8.8.8.in-addr.arpa", "PTR"): ["dns.google."]}))
        respx.get("https://rdap.org/ip/8.8.8.8").mock(return_value=httpx.Response(200, json={"name": "GOGL", "entities": []}))
        respx.get("https://ipwho.is/8.8.8.8").mock(
            return_value=httpx.Response(
                200,
                json={
                    "success": True,
                    "country": "United States",
                    "country_code": "US",
                    "connection": {"asn": 15169, "org": "Google LLC", "isp": "Google LLC"},
                },
            )
        )
        async with Net(settings) as net:
            r = await I.run("8.8.8.8", inv, net, settings)
    assert r["ptr"] == ["dns.google"] and r["geo"]["asn"] == 15169
    assert {"asn:as15169", "hostname:dns.google", "country:us"} <= set(inv.entities)


def test_phone_parse():
    r = P.parse("+14155552671")
    assert r["valid"] and r["region"] == "US" and r["e164"] == "+14155552671" and r["timezones"]
    ir = P.parse("09121234567", "IR")
    assert ir["valid"] and ir["type"] == "mobile" and ir["e164"] == "+989121234567"
    assert not P.parse("hello")["valid"]
