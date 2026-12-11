"""What the page states and how it behaves. Static checks always run; the browser checks need Playwright."""
import pathlib, re, pytest
ROOT = pathlib.Path(__file__).resolve().parent.parent
SITE = ROOT / "site"
HTML, JS = (SITE / "index.html").read_text(), (SITE / "app.js").read_text()

def test_no_double_txt_in_served_evidence():
    from segmatrix.site_data import served
    assert served("probe.txt") == "probe.txt" and served("x.log") == "x.log.txt" and served("a.json") == "a.json"
    assert not [p for p in SITE.rglob("*.txt.txt")]

def test_reproduction_follows_the_readme_order():
    m = re.search(r'<pre class="cmds">(make setup.*?)</pre>', JS, re.S)
    assert m, "make setup missing from the page"
    page = re.findall(r"make ([a-z-]+)", m.group(1))
    readme = re.findall(r"^make ([a-z-]+)", (ROOT / "README.md").read_text(), re.M)
    assert page == readme

def test_wording_fixed_on_the_page():
    assert "Eight TCP trials in a local lab. One forbidden connection was observed, fixed, and retested." in HTML
    assert "nothing tells a filter from a host that is down" not in HTML
    assert "they are not in the EC2 export" not in HTML and "branch interfaces" in HTML
    assert "a timeout remains inconclusive unless independent evidence corroborates the filtering" in HTML
    assert "pentest-standard.readthedocs.io" in HTML
    assert "trials run" in JS and "temporary purposes" in JS
    assert "observer" not in (SITE / "data.js").read_text()

def _page(width):
    pw = pytest.importorskip("playwright.sync_api")
    p = pw.sync_playwright().start()
    b = p.chromium.launch()
    pg = b.new_page(viewport={"width": width, "height": 900})
    errors = []
    pg.on("pageerror", lambda e: errors.append(str(e)))
    pg.goto((SITE / "index.html").as_uri())
    return p, b, pg, errors

def test_titles_do_not_stutter_and_report_follows_the_tab():
    p, b, pg, errors = _page(1440)
    try:
        pg.click('[data-cell="APP>DAT:db"]')
        assert pg.inner_text(".slip__title") == "Application to db, tcp/5432"
        pg.click('[data-cell="APP>DAT:cache"]')
        assert "cache cache" not in pg.inner_text(".slip__title")
        pg.click('[data-cell="APP>DAT:admin"]')
        assert pg.inner_text(".slip__title") == "Application to db admin, tcp/22"
        assert "T-02" in pg.inner_text(".rp-ref") and "Policy violation" in pg.inner_text("#report-page")
        pg.click('button[data-trial="T-07"]')
        rep = pg.inner_text("#report-page")
        assert "entry for trial T-07" in pg.inner_text(".rp-ref")
        assert "Conforms to policy" in rep and "This trial is the retest" in rep
        assert errors == []
    finally:
        b.close(); p.stop()

def test_phone_shows_the_selected_location_before_the_legend():
    p, b, pg, errors = _page(390)
    try:
        slip = pg.locator("#slip").bounding_box()["y"]
        key = pg.locator(".key").bounding_box()["y"]
        assert slip < key
    finally:
        b.close(); p.stop()
