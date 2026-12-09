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
        if name == "privacy/index.html":
            assert "Your email address." in page
        assert "in the AWS account you connect" in page
        assert 'href="/privacy"' in page
        assert 'href="/terms"' in page
        assert 'class="site-footer"' in page
        assert 'href="/styles.css"' in page


def test_home_footer_links_to_terms_and_privacy() -> None:
    footer = _page("index.html").split('<footer class="site-footer">', 1)[1]
    assert 'href="/privacy"' in footer
    assert 'href="/terms"' in footer
    assert 'href="/faq"' in footer


QUESTIONS = (
    "What does CloudEase do?",
    "How do I deploy a site?",
    "Does it support HTTPS?",
    "Is there a firewall / WAF?",
    "How do updates and redeploys work?",
    "Can I remove a site completely?",
    "Do you show cost estimates?",
    "How does the dashboard work?",
    "How do I connect my AWS account?",
    "Can I use a custom domain?",
    "Does it work with single-page apps?",
    "Is there a bot or API?",
    "Why would I use CloudEase instead of the AWS console?",
    "Who is this for?",
    "Do I need to be an AWS expert?",
    "Where do my files and resources live?",
    "Who do I pay, and how much does it cost?",
    "What happens if I stop using CloudEase?",
)


def test_faq_page_lists_the_customer_questions() -> None:
    page = _page("faq/index.html")
    assert 'href="/faq" aria-current="page"' in page
    for question in QUESTIONS:
        assert f"<dt>{question}</dt>" in page
    header = page.split("<nav>", 1)[1].split("</nav>", 1)[0]
    footer = page.split('<footer class="site-footer">', 1)[1]
    assert 'href="/faq"' in header
    assert 'href="/faq"' in footer
    home = _page("index.html")
    home_nav = home.split("<nav>", 1)[1].split("</nav>", 1)[0]
    assert 'href="/faq"' in home_nav
    assert "https://cloudease.us/faq" in (ROOT / "site" / "sitemap.xml").read_text()
