"""Marketing Terms and Privacy pages. No network."""

from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
EMAIL = "cloudease@protonmail.com"


def _page(name: str) -> str:
    return (ROOT / "site" / name).read_text()


def test_terms_and_privacy_name_the_contact_email() -> None:
    for name in ("terms/index.html", "privacy/index.html"):
        page = _page(name)
        assert f'href="mailto:{EMAIL}"' in page
        assert EMAIL in page
        assert "Stripe test mode" not in page
        assert "not a live charge yet" not in page
        if name == "privacy/index.html":
            assert "Your email address." in page
        assert "in the AWS account you connect" in page
        assert 'href="/privacy/"' in page
        assert 'href="/terms/"' in page
        assert 'class="site-footer"' in page
        assert 'href="/styles.css"' in page


def test_home_footer_links_to_terms_and_privacy() -> None:
    footer = _page("index.html").split('<footer class="site-footer">', 1)[1]
    assert 'href="/privacy/"' in footer
    assert 'href="/terms/"' in footer
    assert 'href="/faq/"' in footer


def test_footers_name_the_operator() -> None:
    for name in PAGES:
        footer = _page(name).split('<footer class="site-footer">', 1)[1]
        assert "richard casey" not in footer.lower()
        assert f'href="mailto:{EMAIL}"' in footer
        assert EMAIL in footer


def test_pages_do_not_name_a_person() -> None:
    pages = list((ROOT / "site").rglob("*.html"))
    assert pages
    for path in pages:
        assert "richard casey" not in path.read_text().lower()


QUESTIONS = (
    "What does CloudEase do?",
    "How do I deploy a site?",
    "What are the deploy limits?",
    "Does it support HTTPS?",
    "Is there a firewall / WAF?",
    "How do updates and redeploys work?",
    "Can I remove a site completely?",
    "Do you show cost estimates?",
    "How does the dashboard work?",
    "How do I connect my AWS account?",
    "Can I use a custom domain?",
    "Does it work with single-page apps?",
    "How does CloudEase compare to Cloudflare?",
    "Does CloudEase host the site or does it stay in my AWS account?",
    "How does CloudEase's CDN and WAF compare to Cloudflare's?",
    "Can I use a custom domain with CloudEase?",
    "Why would I use CloudEase instead of the AWS console?",
    "Who is this for?",
    "Do I need to be an AWS expert?",
    "Where do my files and resources live?",
    "Who do I pay, and how much does it cost?",
    "What happens if I stop using CloudEase?",
)


def test_faq_page_lists_the_customer_questions() -> None:
    page = _page("faq/index.html")
    assert 'href="/faq/" aria-current="page"' in page
    for question in QUESTIONS:
        assert f"<dt>{question}</dt>" in page
    header = page.split("<nav>", 1)[1].split("</nav>", 1)[0]
    footer = page.split('<footer class="site-footer">', 1)[1]
    assert 'href="/faq/"' in header
    assert 'href="/faq/"' in footer
    home = _page("index.html")
    home_nav = home.split("<nav>", 1)[1].split("</nav>", 1)[0]
    assert 'href="/faq/"' in home_nav
    assert "https://cloudease.us/faq/" in (ROOT / "site" / "sitemap.xml").read_text()
    assert "Is there a bot or API?" not in page
    assert "The Git repository must be public." in page
    assert (
        "CloudEase does not run a build step, so the files must already be the finished site."
        in page
    )
    assert "The site must be 20 MB or smaller." in page
    assert "Basic firewall (WAF)" in page
    services = page.split("<h2>Services</h2>", 1)[1].split("<h2>", 1)[0]
    assert "<dt>How does CloudEase compare to Cloudflare?</dt>" in services
    answer = services.split('id="cloudflare">', 1)[1].split("</dd>", 1)[0]
    assert (
        "CloudEase deploys a static site into your AWS account. "
        "Cloudflare Pages hosts a static site on Cloudflare."
    ) in answer
    assert "<table>" in answer
    for heading in (
        "CloudEase today",
        "Closest Cloudflare product",
        "Note",
    ):
        assert f'<th scope="col">{heading}</th>' in answer
    rows = (
        "Static site hosting",
        "CDN / global delivery",
        "HTTPS / TLS",
        "Basic WAF / protection",
        "Custom domain",
        "Cache invalidation / redeploy",
        "One-click / simple deploy",
    )
    previous = -1
    for name in rows:
        marker = f'<th scope="row">{name}</th>'
        found = answer.index(marker)
        assert found > previous
        row = answer[found:].split("</tr>", 1)[0]
        cells = row.split("<td>")[1:]
        assert len(cells) == 3
        assert all(cell.split("</td>", 1)[0].strip() for cell in cells)
        previous = found
    hosted = services.split(
        "<dt>Does CloudEase host the site or does it stay in my AWS account?</dt>",
        1,
    )[1].split("</dd>", 1)[0]
    assert "private S3 bucket" in hosted
    assert "CloudFront distribution" in hosted
    assert "only orchestrates" in hosted
    cdn = services.split(
        "<dt>How does CloudEase's CDN and WAF compare to Cloudflare's?</dt>",
        1,
    )[1].split("</dd>", 1)[0]
    assert "Amazon CloudFront" in cdn
    assert "AWS WAFv2" in cdn
    assert "its own CDN and WAF" in cdn
    domain = services.split(
        "<dt>Can I use a custom domain with CloudEase?</dt>",
        1,
    )[1].split("</dd>", 1)[0]
    assert "ACM certificate" in domain
    assert "alternate domain name" in domain
    assert "You manage DNS" in domain
    assert "It stays off until you do." in page
    assert "$6.62" in page
    assert "$0.02" in page


PAGES = (
    "index.html",
    "pricing/index.html",
    "faq/index.html",
    "contacts/index.html",
    "privacy/index.html",
    "terms/index.html",
    "404.html",
)


def test_pages_share_the_preview_image() -> None:
    png = (ROOT / "site" / "og.png").read_bytes()
    assert png.startswith(b"\x89PNG\r\n\x1a\n")
    assert int.from_bytes(png[16:20], "big") == 1200
    assert int.from_bytes(png[20:24], "big") == 630
    for name in PAGES:
        page = _page(name)
        assert 'property="og:image" content="https://cloudease.us/og.png"' in page
        assert 'property="og:image:width" content="1200"' in page
        assert 'property="og:image:height" content="630"' in page
        assert 'name="twitter:card" content="summary_large_image"' in page
        assert 'name="twitter:image" content="https://cloudease.us/og.png"' in page


def test_marketing_pages_describe_live_billing() -> None:
    for name in (
        "pricing/index.html",
        "faq/index.html",
        "terms/index.html",
        "privacy/index.html",
    ):
        page = _page(name)
        assert "Stripe test mode" not in page
        assert "not a live charge yet" not in page
        assert "$7" in page
        assert "Stripe" in page
        assert "AWS" in page


def test_public_urls_match_the_live_page() -> None:
    expected = {
        "index.html": "https://cloudease.us/",
        "pricing/index.html": "https://cloudease.us/pricing/",
        "faq/index.html": "https://cloudease.us/faq/",
        "contacts/index.html": "https://cloudease.us/contacts/",
        "privacy/index.html": "https://cloudease.us/privacy/",
        "terms/index.html": "https://cloudease.us/terms/",
        "404.html": "https://cloudease.us/404",
    }
    sitemap = (ROOT / "site" / "sitemap.xml").read_text()
    for name, url in expected.items():
        page = _page(name)
        assert f'<link rel="canonical" href="{url}">' in page
        assert f'<meta property="og:url" content="{url}">' in page
        if name == "404.html":
            assert '<meta name="robots" content="noindex">' in page
            assert "<loc>https://cloudease.us/404</loc>" not in sitemap
        else:
            assert f"<loc>{url}</loc>" in sitemap
    card = _page("pricing/index.html").split("<h2>Paid</h2>", 1)[1]
    card = card.split("</section>", 1)[0]
    assert '<p class="price">$7<span class="muted">/month</span></p>' in card
    assert "$7/month" not in card
    assert (
        "Renews monthly until you cancel. Cancel anytime from your dashboard." in card
    )
    for name in ("terms/index.html", "privacy/index.html", "contacts/index.html"):
        assert "Email Address Obfuscation" in _page(name)


def test_pricing_lists_features_once() -> None:
    page = _page("pricing/index.html")
    assert page.count("<h2>Everything included</h2>") == 1
    assert page.count("No card needed for the trial.") == 1
    assert page.count("One-click redeploy.") == 1
    assert page.count("An optional basic WAF (Web Application Firewall).") == 1


def test_home_states_the_trust_lines() -> None:
    page = _page("index.html")
    main = page.split("<main>", 1)[1].split("</main>", 1)[0]
    assert "<h1>Deploy your static site in one click.</h1>" in main
    assert ">Dashboard</a>" not in page
    lead = main.split('<p class="lead">', 1)[1].split("</p>", 1)[0]
    assert lead.startswith(
        "CloudEase deploys your static site into your own AWS "
        "(Amazon Web Services) account."
    )
    assert "The files go in a private S3 bucket." in lead
    assert "Visitors use an HTTPS CloudFront address." in lead
    callout = main.split('id="own-account">', 1)[1].split("</p>", 1)[0]
    assert (
        "CloudEase creates the bucket, the CloudFront address, and the "
        "related resources in the AWS account you connect."
    ) == callout
    price = main.split('id="home-price">', 1)[1].split("</p>", 1)[0]
    assert price == (
        "7-day free trial, no card needed. Then $7 a month. "
        "AWS bills your account separately."
    )
    assert (
        '<a class="button" '
        'href="https://cloudease-control-plane.cloudease.workers.dev/register">'
        "Start free trial</a>"
    ) in main
    assert 'href="/pricing/">See pricing</a>' in main
    steps = main.split('<ol class="steps">', 1)[1].split("</ol>", 1)[0]
    connect = steps.index("Connect AWS.")
    upload = steps.index("Upload a folder, a .zip, or a public Git URL.")
    live = steps.index("You get a live HTTPS address.")
    assert connect < upload < live
    assert "We never see your AWS keys." in main
    assert 'href="/faq/"' in main


def test_legal_pages_state_renewal_retention_and_rights() -> None:
    renewal = "Renews monthly until you cancel. Cancel anytime from your dashboard."
    pricing = _page("pricing/index.html")
    faq = _page("faq/index.html")
    terms = _page("terms/index.html")
    privacy = _page("privacy/index.html")
    assert renewal in pricing
    assert (
        "Start with a 7-day trial, no card needed. After that, CloudEase is "
        "$7 a month through Stripe and renews monthly until you cancel."
    ) in pricing
    assert pricing.index(">Subscribe</a>") < pricing.index(renewal)
    assert "Sales tax may be added where required." not in pricing
    assert "does not refund the current period" in pricing
    assert "AWS keeps billing you" in pricing
    assert "Sales tax may be added where required." not in faq
    assert "Sales tax may be added where required." not in terms
    assert "Sales tax may be added where required." not in privacy
    assert "renews each month until you cancel" in faq
    assert "does not refund the current period" in faq
    assert "AWS keeps billing you" in faq
    assert "Effective 10 December 2026." in terms
    assert "Effective 10 December 2026." in privacy
    assert "<h2>Renewal and cancellation</h2>" in terms
    assert "<h2>Auto-renewal</h2>" not in terms
    assert "<h2>Cancellation and refunds</h2>" not in terms
    assert "does not refund the current period" in terms
    assert "If you were charged in error, contact us and we will review it." in terms
    assert (
        "If a change materially affects paid subscriptions, we will email "
        "account holders before it takes effect."
    ) in terms
    assert "You can still deploy for 7 days." in terms
    assert "<h2>Copyright notices</h2>" in terms
    assert f'href="mailto:{EMAIL}"' in terms
    assert "<h2>Changes to these terms</h2>" in terms
    assert "Stripe processes the subscription payment." in privacy
    assert "Proton Mail receives contact form and support messages." in privacy
    assert "Cloudflare Turnstile" in privacy
    assert "may set its own cookie" in privacy
    assert "Cloudflare hosts this website" in privacy
    assert "contact@cloudease.us" in privacy
    assert "Amazon S3 stores a backup" in privacy
    assert "Delete account removes them immediately." in privacy
    assert "30 days after it is deleted" not in privacy
    assert "Type delete to confirm." in privacy
    assert "Type delete to confirm." in terms
    assert "There is no delete button" not in privacy
    assert "There is no delete button" not in terms
    assert (
        "Old versions of the control-plane backup are removed after 30 days." in privacy
    )
    assert "The current backup is kept." in privacy
    assert "logs for 90 days" in privacy
    assert "session cookie named cloudease" in privacy
    assert "cloudease_nav" in privacy
    assert "not intended for anyone under 13" in privacy
    assert "California or Colorado" in privacy
    assert "does not sell personal information" in privacy


def test_contact_page_mentions_the_wait() -> None:
    page = _page("contacts/index.html")
    assert "Please wait a few minutes before sending another." in page
    assert f'href="mailto:{EMAIL}"' in page
    assert f"or email {EMAIL}." in page


def test_shown_pages_use_the_support_address() -> None:
    old = "richardcaseyhpc@protonmail.com"
    pages = list((ROOT / "site").rglob("*.html"))
    assert pages
    for path in pages:
        text = path.read_text()
        assert old not in text
        if 'class="site-footer"' in text:
            assert f'href="mailto:{EMAIL}"' in text
