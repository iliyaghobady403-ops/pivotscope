import httpx
import respx

from pivotscope.models import Investigation
from pivotscope.modules import domain as Dm
from pivotscope.modules import sources as S
from pivotscope.modules.emailformat import candidates, classify, infer_format
from pivotscope.net import Net

from .helpers import doh

D = "ex.test"


def test_hackertarget_parse_and_error():
    f = S.parse_hackertarget("www.ex.test,1.2.3.4\napi.ex.test,5.6.7.8\nevil.com,9.9.9.9", D)
    assert f.subdomains == {"www.ex.test", "api.ex.test"} and f.resolved["api.ex.test"] == {"5.6.7.8"}
    try:
        S.parse_hackertarget("error check your search parameter", D)
        raise AssertionError("should raise")
    except ConnectionError:
        pass


def test_otx_and_urlscan_parse():
    p = S.parse_otx_passive({"passive_dns": [{"hostname": "a.ex.test", "address": "1.1.1.1"}, {"hostname": "x.other.com", "address": "2.2.2.2"}]}, D)
    assert p.subdomains == {"a.ex.test"}
    u = S.parse_otx_urls({"url_list": [{"url": "https://b.ex.test/login"}]}, D)
    assert u.subdomains == {"b.ex.test"} and u.urls == {"https://b.ex.test/login"}
    s = S.parse_urlscan({"results": [{"page": {"domain": "c.ex.test", "url": "https://c.ex.test/", "ip": "3.3.3.3"}}, {"page": {"domain": "zzz.com"}}]}, D)
    assert s.subdomains == {"c.ex.test"} and s.resolved == {"c.ex.test": {"3.3.3.3"}}


def test_url_lines_json_and_text():
    f = S.parse_url_lines('{"url": "https://d.ex.test/a"}\nhttps://e.ex.test/b?mail=sales%40ex.test\nnoise', D)
    assert f.subdomains == {"d.ex.test", "e.ex.test"} and "sales@ex.test" in f.emails


def test_html_scrapers_and_keyserver():
    assert S.parse_rapiddns("<td>one.ex.test</td><td>x.other.com</td>", D).subdomains == {"one.ex.test"}
    assert S.parse_certdetails('<a href="https://two.ex.test/">two</a> *.three.ex.test', D).subdomains == {"two.ex.test", "three.ex.test"}
    k = S.parse_keyserver("info:1:1\nuid:Jane Doe <jane.doe@ex.test>:1600000000::\nuid:Bob <bob@gmail.com>:1::", D)
    assert k.emails == {"jane.doe@ex.test"} and k.other_emails == {"bob@gmail.com"}


def test_extract_emails_deobfuscates_and_skips_junk():
    mine, other = S.extract_emails("write to sales [at] ex.test or Jane.Doe@EX.test; logo@2x.png; me@gmail.com; a@sub.ex.test", D)
    assert mine == {"sales@ex.test", "jane.doe@ex.test", "a@sub.ex.test"} and other == {"me@gmail.com"}


def test_page_parse_robots_and_sitemap():
    f = S.parse_page(f"https://{D}/robots.txt", "Sitemap: https://blog.ex.test/sitemap.xml\nDisallow: /admin", D)
    assert "https://ex.test/admin" in f.urls and "blog.ex.test" in f.subdomains
    g = S.parse_page(f"https://{D}/sitemap.xml", "<loc>https://shop.ex.test/p1</loc>", D)
    assert g.subdomains == {"shop.ex.test"}


def test_dns_and_whois_emails():
    f = S.dns_emails({"SOA": ["ns1.ex.test. hostmaster.ex.test. 1 2 3 4 5"]}, ["v=DMARC1; p=none; rua=mailto:dmarc@ex.test,mailto:r@vendor.io"], D)
    assert f.emails == {"hostmaster@ex.test", "dmarc@ex.test"} and f.other_emails == {"r@vendor.io"}
    w = S.whois_emails({"emails": ["Owner@ex.test", "abuse@registrar.com", "pro@gmail.com"]}, D)
    assert w.emails == {"owner@ex.test"} and w.other_emails == {"pro@gmail.com"}


def test_rdap_contacts():
    r = Dm.parse_rdap_domain({"entities": [{"roles": ["registrant"], "vcardArray": ["vcard", [["fn", {}, "text", "Jane Doe"], ["email", {}, "text", "Jane@EX.test"]]]}]})
    assert r["emails"] == ["jane@ex.test"] and r["registrant"] == "Jane Doe"


def test_email_format_inference():
    assert classify("jane.doe") == "first.last" and classify("j.doe") == "f.last" and classify("info") is None
    fmt = infer_format(["jane.doe@ex.test", "bob.ray@ex.test", "info@ex.test", "al.k@ex.test"])
    assert fmt["pattern"] == "first.last" and fmt["samples"] == 3 and fmt["confidence"] == 0.67
    assert infer_format(["info@x.y"])["pattern"] is None
    assert candidates("Jane Q. Doe", D, "first.last") == ["jane.doe@ex.test"]
    assert "jdoe@ex.test" in candidates("Jane Doe", D)


def test_api_keys_file_and_env(tmp_path, monkeypatch, settings):
    f = tmp_path / "keys.toml"
    f.write_text('[keys]\nshodan = "AAA"\nunknown = "x"\nhunter = ""\n')
    settings.api_keys_file = str(f)
    monkeypatch.setenv("PIVOTSCOPE_KEY_VIRUSTOTAL", "VT")
    assert S.load_api_keys(settings) == {"shodan": "AAA", "virustotal": "VT"}


async def test_run_sources_status_timeout_and_dedupe(settings):
    settings.source_timeout = 0.3
    with respx.mock:
        respx.get(url__startswith="https://crt.sh/").mock(return_value=httpx.Response(200, json=[{"name_value": "a.ex.test\n*.b.ex.test", "common_name": "ex.test"}]))
        respx.get(url__startswith="https://api.hackertarget.com/").mock(return_value=httpx.Response(200, text="a.ex.test,1.1.1.1\nc.ex.test,2.2.2.2"))
        respx.get(url__startswith="https://api.certspotter.com/").mock(return_value=httpx.Response(404, text="nope"))

        async def slow(request):
            import asyncio

            await asyncio.sleep(2)
            return httpx.Response(200, json={})

        respx.get(url__startswith="https://urlscan.io/").mock(side_effect=slow)
        async with Net(settings) as net:
            rep = await S.run_sources(D, net, settings, only=["crt.sh", "hackertarget", "certspotter", "urlscan.io", "anubisdb"], keys={})
    st = rep.status
    assert st["crt.sh"]["ok"] and st["hackertarget"]["ok"]
    assert not st["certspotter"]["ok"] and "404" in st["certspotter"]["error"]
    assert not st["urlscan.io"]["ok"] and "timeout" in st["urlscan.io"]["error"]
    assert not st["anubisdb"]["ok"]
    m = rep.merged()
    assert set(m["subdomains"]) == {"a.ex.test", "b.ex.test", "c.ex.test", "ex.test"}
    assert m["subdomains"]["a.ex.test"] == ["crt.sh", "hackertarget"] and m["resolved"]["c.ex.test"] == ["2.2.2.2"]


async def test_domain_run_uses_many_sources_and_pivots_emails(settings):
    recs = {(D, "A"): ["1.2.3.4"], (D, "SOA"): ["ns1.ex.test. hostmaster.ex.test. 1 2 3 4 5"], ("_dmarc.ex.test", "TXT"): ['"v=DMARC1; p=none; rua=mailto:dmarc@ex.test"']}
    inv = Investigation()
    with respx.mock:
        respx.get(url__startswith=settings.doh_url).mock(side_effect=doh(recs))
        respx.get(f"https://rdap.org/domain/{D}").mock(
            return_value=httpx.Response(
                200, json={"entities": [{"roles": ["registrant"], "vcardArray": ["vcard", [["fn", {}, "text", "Jane Doe"], ["email", {}, "text", "jane.doe@ex.test"]]]}]}
            )
        )
        respx.get(url__startswith="https://crt.sh/").mock(return_value=httpx.Response(200, json=[{"name_value": "www.ex.test", "common_name": "ex.test"}]))
        respx.get(url__startswith="https://api.hackertarget.com/").mock(return_value=httpx.Response(200, text="vpn.ex.test,1.1.1.1"))
        respx.get(url__startswith="https://keyserver.ubuntu.com/").mock(return_value=httpx.Response(200, text="uid:Bob Ray <bob.ray@ex.test>:1::"))
        respx.get(f"https://{D}/contact").mock(return_value=httpx.Response(200, text='<a href="mailto:sales@ex.test">mail</a> https://shop.ex.test/'))
        respx.get(f"https://{D}/").mock(return_value=httpx.Response(200, text="<title>Hi</title>"))
        async with Net(settings) as net:
            res = await Dm.run(D, inv, net, settings)
    d = res["discovery"]
    assert {"vpn.ex.test", "www.ex.test", "shop.ex.test"} <= set(d["subdomain_sources"])
    assert {"jane.doe@ex.test", "bob.ray@ex.test", "sales@ex.test", "hostmaster@ex.test", "dmarc@ex.test"} <= set(d["emails"])
    assert d["email_format"]["pattern"] == "first.last"
    assert "jane.doe@ex.test" in d["candidate_emails"]
    ok = [n for n, s in d["sources"].items() if s["ok"]]
    assert {"crt.sh", "hackertarget", "pgp-keyserver", "site-pages"} <= set(ok) and len(d["sources"]) == 14
    assert "email:sales@ex.test" in inv.entities and "subdomain:vpn.ex.test" in inv.entities
