import httpx
import respx

from pivotscope.correlate import avatar_hashes, correlate, norm_name
from pivotscope.models import Investigation
from pivotscope.net import Net


def build():
    inv = Investigation()
    u = inv.add_entity("username", "janedoe")
    a = inv.add_entity("account", "https://github.com/janedoe", site="GitHub", confidence="high", display_name="Jane Doe - GitHub", avatar_sha256="abc", links=["https://gitlab.com/janedoe"], emails=[])
    b = inv.add_entity("account", "https://gitlab.com/janedoe", site="GitLab", confidence="medium", display_name="Jane Doe | GitLab", avatar_sha256="abc", links=["https://github.com/janedoe"])
    c = inv.add_entity("account", "https://x.test/janedoe", site="X", confidence="low", display_name="Someone Else", links=["https://janedoe.dev"])
    d = inv.add_entity("account", "https://y.test/janedoe", site="Y", display_name="Other Person", links=["https://janedoe.dev/"])
    for acc in (a, b, c, d):
        inv.link(u, acc, "has account on x")
    return inv, a, b, c, d


def test_correlation_evidence_and_scores():
    inv, a, b, c, d = build()
    s = correlate(inv)
    corr = {(e.source, e.target): e for e in inv.edges if e.relation == "correlated"}
    ab = corr[tuple(sorted((a, b)))]
    assert "profiles link to each other" in ab.evidence and any("same avatar" in x for x in ab.evidence) and any("display name" in x for x in ab.evidence)
    assert ab.score > 0.95
    cd = corr[tuple(sorted((c, d)))]
    assert cd.evidence == ["both profiles link to janedoe.dev"] and cd.score == 0.55
    handle = next(e for e in inv.edges if e.target == c and e.relation.startswith("has account"))
    assert handle.score == 0.35 and "low" in handle.evidence[0]
    assert s["correlated_pairs"] == 2


def test_norm_name():
    assert norm_name("Jane Doe - GitHub") == "jane doe" and norm_name("janedoe") == ""


async def test_avatar_hash_from_raw_bytes(settings):
    inv = Investigation()
    a = inv.add_entity("account", "https://a.test/u", avatar="https://img.test/1.png")
    b = inv.add_entity("account", "https://b.test/u", avatar="https://img.test/2.png")
    png = b"\x89PNG" + bytes(range(256)) * 2
    with respx.mock:
        respx.get(url__startswith="https://img.test/").mock(return_value=httpx.Response(200, content=png, headers={"content-type": "image/png"}))
        async with Net(settings) as net:
            await avatar_hashes(inv, net)
    assert inv.entities[a].data["avatar_sha256"] == inv.entities[b].data["avatar_sha256"]
