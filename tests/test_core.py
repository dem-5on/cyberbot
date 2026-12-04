from config import utcnow
from db.repo import Repo
from pipeline.cluster import find_match, title_similarity
from pipeline.extract import extract_cves, normalize_url
from pipeline.rank import score_cluster
from sources.vendors import detect_severity, vendor_items
from bot.handlers import parse_schedule
from sources.base import FeedItem


def make_repo(tmp_path):
    repo = Repo(tmp_path / "test.db")
    repo.init()
    return repo


def test_normalize_url_and_cves():
    assert normalize_url("https://www.Example.com/a/?utm_source=x&b=2&a=1#frag") == "https://example.com/a?a=1&b=2"
    assert normalize_url("ftp://example.com/a") is None
    assert normalize_url("https://example.com:bad/a") is None
    assert extract_cves("CVE-2026-1234 and cve-2024-0001 and nope") == [
        "CVE-2024-0001",
        "CVE-2026-1234",
    ]


def test_schedule_parser():
    assert parse_schedule(["07:00,", "18:00"]) == ["07:00", "18:00"]
    assert parse_schedule(["7:05"]) == ["07:05"]
    assert parse_schedule(["24:00"]) is None
    assert parse_schedule([]) is None


def test_cve_clustering(tmp_path):
    repo = make_repo(tmp_path)
    cid = repo.create_cluster("Fortinet FortiOS auth bypass", ["CVE-2026-1234"])
    repo.insert_article("bleepingcomputer", "https://a.example/1", "Fortinet FortiOS auth bypass", "", utcnow().isoformat(), cid)
    match = find_match(repo, "Fortinet FortiOS authentication bypass exploited", ["CVE-2026-1234"], {})
    assert match["cluster_id"] == cid
    assert match["reason"] == "cve"


def test_title_clustering_and_negative(tmp_path):
    repo = make_repo(tmp_path)
    cid = repo.create_cluster("Fortinet FortiOS auth bypass exploited in the wild", [])
    repo.insert_article(
        "bleepingcomputer",
        "https://a.example/2",
        "Fortinet FortiOS auth bypass exploited in the wild",
        "",
        utcnow().isoformat(),
        cid,
    )
    variant = "Fortinet FortiOS authentication bypass exploited in attacks"
    assert title_similarity(variant, "Fortinet FortiOS auth bypass exploited in the wild") >= 0.72
    match = find_match(repo, variant, [], {"title_similarity": 0.72})
    assert match["cluster_id"] == cid
    negative = find_match(repo, "Adobe patches critical ColdFusion flaw", [], {"title_similarity": 0.72})
    assert negative["cluster_id"] is None


def test_source_success_clears_errors(tmp_path):
    repo = make_repo(tmp_path)
    repo.record_source_error("x", "boom")
    assert repo.source_errors()[0]["error_count"] == 1
    repo.save_source_state("x", error_count=0, last_error=None)
    assert repo.source_errors() == []
    assert repo.get_source_state("x")["error_count"] == 0


def test_sent_cluster_still_matches_in_mute(tmp_path):
    repo = make_repo(tmp_path)
    title = "Fortinet FortiOS auth bypass exploited in the wild"
    cid = repo.create_cluster(title, [])
    repo.insert_article("bleepingcomputer", "https://a.example/3", title, "", utcnow().isoformat(), cid)
    repo.mark_cluster_sent(cid)
    match = find_match(repo, title, [], {"title_similarity": 0.72})
    assert match["cluster_id"] == cid


def test_baseline_url_is_seen(tmp_path):
    repo = make_repo(tmp_path)
    repo.insert_articles_bulk([("x", "https://example.com/a", "Title", "Desc", None, None)])
    assert repo.article_exists("https://example.com/a")


def test_vendor_severity_filter():
    assert detect_severity("CVSSv3 Score: 9.8") == "critical"
    assert detect_severity("CVE-x (Severity: HIGH)") == "high"
    assert detect_severity("Security Impact Rating (SIR) of High") == "high"
    assert detect_severity("Security Impact Rating: High. Mentions a critical vulnerability.") == "high"
    assert detect_severity("Severity: Moderate") == "medium"
    assert detect_severity("Security Impact Rating: Informational") == "info"
    item = FeedItem("vendor:x", "https://x", "Critical flaw", "CVSS 9.1")
    kept = vendor_items("vendor:x", "X", [item], "high")
    assert len(kept) == 1 and kept[0].source == "vendor:x"
    low = FeedItem("vendor:x", "https://y", "Moderate flaw", "Severity: Moderate")
    assert vendor_items("vendor:x", "X", [low], "high") == []
    assert vendor_items("vendor:x", "X", [low], "all")[0].extra["vendor_severity"] == "medium"


def test_rank_prefers_kev():
    articles = [{"title": "A", "description": "B"}]
    low = {"headline": "A", "severity": "low", "source_count": 1}
    kev = {"headline": "A", "severity": "high", "source_count": 1, "is_kev": 1}
    assert score_cluster(kev, articles, []) > score_cluster(low, articles, [])
