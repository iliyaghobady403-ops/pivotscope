import httpx
import respx

from pivotscope.models import Investigation
from pivotscope.modules import domain as Dm
from pivotscope.net import Net

from .helpers import doh


def test_normalize_and_validate():
    assert Dm.normalize("https://WWW.Example.com/path?q=1") == "example.com"
    assert Dm.normalize("sub.example.co.uk.") == "sub.example.co.uk"
    assert Dm.is_domain("example.com") and not Dm.is_domain("not_a_domain") and not Dm.is_domain("-bad.com")


def test_spf_grades():
    assert Dm.parse_spf([])["grade"] == "F"
    assert Dm.parse_spf(["v=spf1 include:_spf.google.com -all"])["grade"] == "A"
    soft = Dm.parse_spf(["v=spf1 mx ~all"])
    assert soft["policy"] == "softfail" and soft["grade"] == "B"
    assert Dm.parse_spf(["v=spf1 +all"])["grade"] == "F"
    many = Dm.parse_spf(["v=spf1 " + " ".join(f"include:a{i}.test" for i in range(11)) + " -all"])
    assert any("limit is 10" in i for i in many["issues"])


def test_dmarc_grades():
    assert Dm.parse_dmarc([])["grade"] == "F"
    assert Dm.parse_dmarc(["v=DMARC1; p=reject; rua=mailto:x@y.z"])["grade"] == "A"
    assert Dm.parse_dmarc(["v=DMARC1; p=reject; pct=50; rua=mailto:x@y.z"])["grade"] == "B"
    assert Dm.parse_dmarc(["v=DMARC1; p=none"])["grade"] == "D"


def test_overall_grade():
    a = Dm.parse_spf(["v=spf1 -all"])
    r = Dm.parse_dmarc(["v=DMARC1; p=reject; rua=mailto:a@b.c"])
    assert Dm.overall_grade(a, r, ["google"]) == "A"
    assert Dm.overall_grade(Dm.parse_spf([]), Dm.parse_dmarc([]), []) == "F"


def test_ct_names():
    names = ["*.example.com\nwww.example.com", "evil.com", "a.b.example.com", "x@example.com", "EXAMPLE.com"]
    assert Dm.parse_ct_names(names, "example.com", 10) == ["a.b.example.com", "example.com", "www.example.com"]


def test_rdap_and_whois_parsing():
    d = {
        "handle": "H",
        "events": [{"eventAction": "registration", "eventDate": "2000-01-01"}, {"eventAction": "expiration", "eventDate": "2030-01-01"}],
        "entities": [{"roles": ["registrar"], "vcardArray": ["vcard", [["version", {}, "text", "4.0"], ["fn", {}, "text", "Reg Inc"]]]}],
        "nameservers": [{"ldhName": "NS1.EX.TEST"}],
        "secureDNS": {"delegationSigned": True},
    }
    r = Dm.parse_rdap_domain(d)
    assert r["registrar"] == "Reg Inc" and r["created"] == "2000-01-01" and r["nameservers"] == ["ns1.ex.test"] and r["dnssec"]
    w = Dm.parse_whois_text("Registrar: Foo\nCreation Date: 2001\nName Server: NS2.EX.TEST\n")
    assert w["registrar"] == "Foo" and w["nameservers"] == ["ns2.ex.test"]


def test_fingerprint():
    hits = Dm.fingerprint({"Server": "cloudflare", "CF-RAY": "1", "set-cookie": "laravel_session=1"}, '<script src="/wp-content/x.js"></script>')
    names = {h["name"] for h in hits}
    assert {"Cloudflare", "Laravel", "WordPress"} <= names


async def test_full_domain_run_mocked(settings):
    recs = {
        ("ex.test", "A"): ["93.184.216.34"],
        ("ex.test", "MX"): ["10 mx.ex.test."],
        ("ex.test", "NS"): ["ns1.ex.test."],
        ("ex.test", "TXT"): ['"v=spf1 -all"'],
        ("_dmarc.ex.test", "TXT"): ['"v=DMARC1; p=reject; rua=mailto:d@ex.test"'],
        ("google._domainkey.ex.test", "TXT"): ['"v=DKIM1; k=rsa; p=MIIB"'],
    }
    inv = Investigation()
    with respx.mock:
        respx.get(url__startswith=settings.doh_url).mock(side_effect=doh(recs))
        respx.get("https://rdap.org/domain/ex.test").mock(return_value=httpx.Response(200, json={"events": [], "entities": [], "nameservers": []}))
        respx.get(url__startswith="https://crt.sh/").mock(
            return_value=httpx.Response(200, json=[{"name_value": "www.ex.test\napi.ex.test", "common_name": "ex.test"}])
        )
        respx.get("https://ex.test/").mock(
            return_value=httpx.Response(200, text="<title>Hi</title>", headers={"Server": "nginx", "Strict-Transport-Security": "max-age=1"})
        )
        async with Net(settings) as net:
            res = await Dm.run("ex.test", inv, net, settings)
    assert res["email_security"]["grade"] == "A"
    assert res["email_security"]["dkim_selectors"] == ["google"]
    assert res["certificate_transparency"]["subdomains"] == ["api.ex.test", "ex.test", "www.ex.test"]
    assert res["http"]["title"] == "Hi" and any(t["name"] == "nginx" for t in res["http"]["tech"])
    assert {"ip:93.184.216.34", "mailserver:mx.ex.test", "subdomain:api.ex.test", "technology:nginx"} <= set(inv.entities)
