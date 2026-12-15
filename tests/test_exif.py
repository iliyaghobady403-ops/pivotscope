from PIL import Image

from pivotscope.models import Investigation
from pivotscope.modules import exif as X


def make_gps_jpeg(path):
    img = Image.new("RGB", (32, 24), "teal")
    ex = Image.Exif()
    ex[0x010F] = "TestCam"  # Make
    ex[0x0110] = "Model 9"  # Model
    ex[0x0131] = "Editor 1.0"  # Software
    gps = {1: "N", 2: (35.0, 41.0, 22.2), 3: "E", 4: (51.0, 23.0, 21.0)}
    ex[0x8825] = gps
    img.save(path, exif=ex)


async def test_exif_gps(tmp_path):
    p = tmp_path / "geo.jpg"
    make_gps_jpeg(p)
    inv = Investigation()
    r = await X.run(str(p), inv, None, None)
    assert r["camera"] == "TestCam Model 9" and r["software"] == "Editor 1.0"
    assert abs(r["gps"]["lat"] - 35.68950) < 1e-3 and abs(r["gps"]["lon"] - 51.38917) < 1e-3
    assert any(f.severity == "high" for f in inv.findings)
    assert any(e.type == "location" for e in inv.entities.values())


async def test_exif_none(tmp_path):
    p = tmp_path / "clean.png"
    Image.new("RGB", (4, 4)).save(p)
    inv = Investigation()
    r = await X.run(str(p), inv, None, None)
    assert r["gps"] == {} and "No EXIF" in inv.findings[0].title


def test_exif_rejects_non_images(tmp_path):
    import pytest

    bad = tmp_path / "fake.jpg"
    bad.write_bytes(b"<html>not an image</html>")
    with pytest.raises(ValueError, match="not a supported image"):
        X.extract(bad)
    with pytest.raises(ValueError, match="not a file"):
        X.extract(tmp_path)
    big = tmp_path / "big.jpg"
    with open(big, "wb") as fh:
        fh.write(b"\xff\xd8\xff")
        fh.truncate(X.MAX_IMAGE_BYTES + 1)
    with pytest.raises(ValueError, match="too large"):
        X.extract(big)
