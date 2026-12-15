import requests

from tools import update_whitelist as uw


def write(path, domains):
    path.write_text("".join(d + "\n" for d in domains), encoding="utf-8")


def test_merge_replaces_when_every_source_succeeded():
    existing = {f"site{i}.gov.sg" for i in range(10)}
    scraped = existing - {"site0.gov.sg"} | {"new.gov.sg"}
    merged, replaced = uw.merge_whitelist(existing, scraped, scrape_failed=False)
    assert replaced
    assert merged == scraped


def test_merge_keeps_existing_when_a_source_failed():
    existing = {f"site{i}.gov.sg" for i in range(10)}
    scraped = {"site1.gov.sg", "new.gov.sg"}
    merged, replaced = uw.merge_whitelist(existing, scraped, scrape_failed=True)
    assert not replaced
    assert merged == existing | {"new.gov.sg"}


def test_merge_keeps_existing_when_result_shrinks_sharply_without_errors():
    existing = {f"site{i}.gov.sg" for i in range(100)}
    scraped = {f"site{i}.gov.sg" for i in range(10)}
    merged, replaced = uw.merge_whitelist(existing, scraped, scrape_failed=False)
    assert not replaced
    assert merged == existing


def test_merge_keeps_existing_when_nothing_scraped():
    existing = {"a.gov.sg", "b.gov.sg"}
    merged, replaced = uw.merge_whitelist(existing, set(), scrape_failed=False)
    assert not replaced
    assert merged == existing


def test_update_whitelist_does_not_shrink_on_partial_failure(tmp_path, monkeypatch):
    path = tmp_path / "whitelist.txt"
    old = [f"agency{i}.gov.sg" for i in range(50)]
    write(path, old)

    def sgdi(failures):
        failures.append("https://www.sgdi.gov.sg/ministries/x")
        return ["agency1.gov.sg", "fresh.gov.sg"]

    monkeypatch.setattr(uw, "update_whitelist_from_sgdi", sgdi)
    monkeypatch.setattr(uw, "update_whitelist_from_gov_trusted", lambda failures: [])
    monkeypatch.setattr(uw, "update_whitelist_from_mas", lambda failures: ["dbs.com"])

    uw.update_whitelist(path=str(path))

    saved = set(path.read_text(encoding="utf-8").split())
    assert set(old) <= saved
    assert "fresh.gov.sg" in saved
    assert "google.com" in saved  # hardcoded brands are always kept
    assert not (tmp_path / "whitelist.txt.tmp").exists()


def test_update_whitelist_replaces_on_clean_scrape(tmp_path, monkeypatch):
    path = tmp_path / "whitelist.txt"
    write(path, [f"agency{i}.gov.sg" for i in range(10)] + ["retired.gov.sg"])
    fresh = [f"agency{i}.gov.sg" for i in range(10)]

    monkeypatch.setattr(uw, "update_whitelist_from_sgdi", lambda failures: fresh)
    monkeypatch.setattr(uw, "update_whitelist_from_gov_trusted", lambda failures: ["gov.sg"])
    monkeypatch.setattr(uw, "update_whitelist_from_mas", lambda failures: ["dbs.com"])

    uw.update_whitelist(path=str(path))

    saved = set(path.read_text(encoding="utf-8").split())
    assert "retired.gov.sg" not in saved
    assert set(fresh) <= saved


def test_get_page_domains_reports_failed_fetch(monkeypatch):
    def boom(*args, **kwargs):
        raise requests.exceptions.ConnectionError("down")

    monkeypatch.setattr(uw.requests, "get", boom)
    failures = []
    assert uw.get_page_domains("https://example.gov.sg/page", failures) == set()
    assert failures == ["https://example.gov.sg/page"]


def test_sgdi_counts_empty_index_as_failure(monkeypatch):
    class Resp:
        text = "<html><body>maintenance</body></html>"

        def raise_for_status(self):
            pass

    monkeypatch.setattr(uw.requests, "get", lambda *a, **k: Resp())
    failures = []
    assert uw.update_whitelist_from_sgdi(failures) == []
    assert len(failures) == 3
