from mailchecker.domains import is_valid, normalize, org_domain, parse_list, prepare


def test_normalize():
    assert normalize(" HTTPS://Example.COM/path ") == "example.com"
    assert normalize("user@Example.com") == "example.com"
    assert normalize("example.com.") == "example.com"
    assert normalize("bücher.de") == "xn--bcher-kva.de"


def test_validity():
    assert is_valid("example.com")
    assert not is_valid("example")
    assert not is_valid("-bad-.com")
    assert not is_valid("1.2.3.4")


def test_parse_list_header_comments_and_columns():
    text = "Domain Name,Owner\nexample.com,a\n# comment\nexample.org,b\n\n"
    assert parse_list(text) == ["example.com", "example.org"]
    assert parse_list("a.com\nb.com") == ["a.com", "b.com"]


def test_prepare_dedupes_and_rejects():
    good, bad = prepare(["a.com,b.com", "A.COM", "not_a_domain"])
    assert good == ["a.com", "b.com"]
    assert bad == ["not_a_domain"]


def test_org_domain_uses_public_suffix_list():
    assert org_domain("mail.example.co.uk") == "example.co.uk"
    assert org_domain("a.b.example.com") == "example.com"
