"""Marketing Terms and Privacy pages. No network."""

from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
EMAIL = "richardcaseyhpc@protonmail.com"


def _page(name: str) -> str:
    return (ROOT / "site" / name).read_text()


def test_terms_and_privacy_name_the_contact_email() -> None:
    for name in ("terms/index.html", "privacy/index.html"):
        page = _page(name)
        assert f'href="mailto:{EMAIL}"' in page
        assert EMAIL in page
        assert "Stripe test mode" in page
        assert "in the AWS account you connect" in page
        assert 'href="/privacy"' in page
        assert 'href="/terms"' in page
        assert 'class="site-footer"' in page
        assert 'href="/styles.css"' in page


def test_home_footer_links_to_terms_and_privacy() -> None:
    footer = _page("index.html").split('<footer class="site-footer">', 1)[1]
    assert 'href="/privacy"' in footer
    assert 'href="/terms"' in footer
