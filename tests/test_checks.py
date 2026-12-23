from phishscan.model import Attachment, Email, Link, Severity


def findings_from(check, email):
    return list(check(email))


def codes(check, email):
    return {f.check for f in check(email)}


# ---------- authentication ----------

def test_dmarc_fail_is_high():
    from phishscan.checks import check_authentication

    e = Email(auth_results="mx; spf=pass; dkim=pass; dmarc=fail header.from=x.com")
    found = findings_from(check_authentication, e)
    assert any(f.check == "dmarc_fail" and f.severity is Severity.HIGH for f in found)


def test_missing_auth_header_flagged():
    from phishscan.checks import check_authentication

    assert codes(check_authentication, Email(auth_results="")) == {"auth_missing"}


def test_all_pass_yields_nothing():
    from phishscan.checks import check_authentication

    e = Email(auth_results="mx; spf=pass; dkim=pass; dmarc=pass")
    assert findings_from(check_authentication, e) == []


# ---------- sender identity ----------

def test_reply_to_mismatch():
    from phishscan.checks import check_reply_to

    e = Email(from_addr="svc@bank.com", reply_to="thief@mail.ru")
    assert "reply_to_mismatch" in codes(check_reply_to, e)


def test_reply_to_same_domain_ok():
    from phishscan.checks import check_reply_to

    e = Email(from_addr="svc@bank.com", reply_to="support@mail.bank.com")
    assert findings_from(check_reply_to, e) == []


def test_display_name_spoof():
    from phishscan.checks import check_display_name_spoof

    e = Email(from_addr="x@phish.test", from_name="Support <help@paypal.com>")
    found = findings_from(check_display_name_spoof, e)
    assert found and found[0].severity is Severity.HIGH


def test_punycode_sender():
    from phishscan.checks import check_from_punycode

    assert "from_punycode" in codes(check_from_punycode, Email(from_addr="a@xn--pypal-4ve.com"))


# ---------- links ----------

def test_link_ip_and_mismatch():
    from phishscan.checks import check_links

    e = Email(links=[Link(url="http://1.2.3.4/login", host="1.2.3.4", text="www.paypal.com")])
    found = codes(check_links, e)
    assert "link_ip" in found
    assert "link_text_mismatch" in found


def test_link_shortener():
    from phishscan.checks import check_links

    e = Email(links=[Link(url="https://bit.ly/abc", host="bit.ly")])
    assert "link_shortener" in codes(check_links, e)


def test_matching_link_text_is_clean():
    from phishscan.checks import check_links

    e = Email(links=[Link(url="https://www.paypal.com/x", host="www.paypal.com", text="paypal.com")])
    assert findings_from(check_links, e) == []


# ---------- attachments ----------

def test_executable_and_double_extension():
    from phishscan.checks import check_attachments

    e = Email(attachments=[Attachment("invoice.pdf.exe", "application/octet-stream", 10, "ab" * 32)])
    found = codes(check_attachments, e)
    assert "attach_executable" in found
    assert "attach_double_ext" in found


def test_macro_document():
    from phishscan.checks import check_attachments

    e = Email(attachments=[Attachment("form.docm", "application/x", 10, "cd" * 32)])
    assert "attach_macro" in codes(check_attachments, e)


def test_plain_pdf_is_clean():
    from phishscan.checks import check_attachments

    e = Email(attachments=[Attachment("report.pdf", "application/pdf", 10, "ef" * 32)])
    assert findings_from(check_attachments, e) == []


# ---------- urgency ----------

def test_urgency_needs_two_phrases():
    from phishscan.checks import check_urgency

    one = Email(subject="please verify your account")
    two = Email(subject="verify your account", text_body="act now, your account is suspended")
    assert findings_from(check_urgency, one) == []
    assert "urgency_language" in codes(check_urgency, two)
