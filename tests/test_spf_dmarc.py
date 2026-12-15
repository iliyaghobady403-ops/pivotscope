import respx

from pivotscope.modules import spf as S
from pivotscope.net import Net

from .helpers import doh


async def run_spf(settings, recs, domain="ex.test"):
    with respx.mock:
        respx.get(url__startswith=settings.doh_url).mock(side_effect=doh(recs))
        async with Net(settings) as net:
            return await S.evaluate_spf(domain, net)


async def test_nested_includes_count_toward_limit(settings):
    recs = {(d, "TXT"): [f'"v=spf1 include:i{n}.test -all"'] for n, d in enumerate(["ex.test", "i0.test", "i1.test", "i2.test", "i3.test", "i4.test"])}
    for n in range(6):
        recs[(f"i{n}.test", "TXT")] = ['"v=spf1 include:i' + str(n + 1) + '.test -all"'] if n < 5 else ['"v=spf1 ' + " ".join(f"a:h{k}.test" for k in range(6)) + ' -all"']
        for k in range(6):
            recs[(f"h{k}.test", "A")] = ["1.2.3.4"]
    r = await run_spf(settings, recs)
    assert r["lookups"] == 12 and r["grade"] == "F" and any("limit is 10" in i for i in r["issues"])


async def test_simple_spf_ok_and_void(settings):
    r = await run_spf(settings, {("ex.test", "TXT"): ['"v=spf1 mx -all"'], ("ex.test", "MX"): ["10 mx.ex.test."]})
    assert r["grade"] == "A" and r["lookups"] == 1 and r["void_lookups"] == 0
    v = await run_spf(settings, {("ex.test", "TXT"): ['"v=spf1 include:gone.test a:none1.test a:none2.test -all"']})
    assert v["void_lookups"] == 3 and any("void lookups" in i for i in v["issues"])


async def test_loop_and_multiple_records(settings):
    r = await run_spf(settings, {("ex.test", "TXT"): ['"v=spf1 include:b.test -all"'], ("b.test", "TXT"): ['"v=spf1 include:ex.test -all"']})
    assert any("loop" in i for i in r["issues"])
    m = await run_spf(settings, {("ex.test", "TXT"): ['"v=spf1 -all"', '"v=spf1 +all"']})
    assert any("Multiple SPF" in i for i in m["issues"])
    plus = await run_spf(settings, {("ex.test", "TXT"): ['"v=spf1 +all"']})
    assert plus["grade"] == "F"


def test_dmarc_checks():
    d = S.check_dmarc("ex.test", ["v=DMARC1; p=reject; pct=50; rua=mailto:r@reports.other.org"])
    assert d["grade"] == "B" and d["external_report_destinations"] == ["reports.other.org"] and any("pct=50" in i for i in d["issues"])
    none = S.check_dmarc("ex.test", ["v=DMARC1; p=none; sp=none"])
    assert none["grade"] == "D"
    sub = S.check_dmarc("a.ex.test", [], ["v=DMARC1; p=reject; sp=none"])
    assert sub["inherited_from_org_domain"] and sub["policy"] == "none"
    multi = S.check_dmarc("ex.test", ["v=DMARC1; p=reject", "v=DMARC1; p=none"])
    assert multi["grade"] == "D"
    ok = S.check_dmarc("ex.test", ["v=DMARC1; p=reject; rua=mailto:dmarc@ex.test; adkim=s"])
    assert ok["grade"] == "A" and ok["adkim"] == "s" and not ok["external_report_destinations"]
