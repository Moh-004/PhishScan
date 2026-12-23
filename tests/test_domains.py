from phishscan.domains import is_punycode, registered_domain, same_registered_domain


def test_registered_domain_strips_subdomains():
    assert registered_domain("mail.google.com") == "google.com"
    assert registered_domain("a.b.c.example.com") == "example.com"


def test_registered_domain_handles_multi_label_suffix():
    assert registered_domain("mail.bbc.co.uk") == "bbc.co.uk"
    assert registered_domain("shop.company.com.au") == "company.com.au"


def test_registered_domain_is_case_insensitive():
    assert registered_domain("Mail.GOOGLE.com") == "google.com"


def test_same_registered_domain():
    assert same_registered_domain("mail.paypal.com", "paypal.com")
    assert not same_registered_domain("paypal.com", "paypa1-secure.com")
    assert not same_registered_domain("", "paypal.com")


def test_punycode_detection():
    assert is_punycode("xn--pypal-4ve.com")
    assert not is_punycode("paypal.com")
