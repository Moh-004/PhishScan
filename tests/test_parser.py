import email.message

from phishscan.parser import parse_bytes

RAW = (
    b"From: \"Bob\" <bob@example.com>\r\n"
    b"Reply-To: other@elsewhere.test\r\n"
    b"To: me@example.org\r\n"
    b"Subject: Hello\r\n"
    b"Content-Type: text/plain\r\n\r\n"
    b"Visit https://good.example/path and http://1.2.3.4/x\r\n"
)


def test_parses_headers():
    e = parse_bytes(RAW)
    assert e.from_addr == "bob@example.com"
    assert e.from_name == "Bob"
    assert e.reply_to == "other@elsewhere.test"
    assert e.subject == "Hello"
    assert e.from_domain == "example.com"
    assert e.reply_to_domain == "elsewhere.test"


def test_extracts_text_urls():
    e = parse_bytes(RAW)
    hosts = {link.host for link in e.links}
    assert hosts == {"good.example", "1.2.3.4"}


def test_extracts_html_link_text_and_href():
    msg = email.message.EmailMessage()
    msg["From"] = "a@b.com"
    msg["Subject"] = "x"
    msg.set_content("text")
    msg.add_alternative('<a href="http://evil.test/login">www.bank.com</a>', subtype="html")
    e = parse_bytes(msg.as_bytes())
    link = next(link for link in e.links if link.host == "evil.test")
    assert link.text == "www.bank.com"


def test_hashes_attachments():
    msg = email.message.EmailMessage()
    msg["From"] = "a@b.com"
    msg["Subject"] = "x"
    msg.set_content("body")
    msg.add_attachment(b"hello", maintype="application", subtype="octet-stream", filename="a.bin")
    e = parse_bytes(msg.as_bytes())
    assert len(e.attachments) == 1
    att = e.attachments[0]
    assert att.filename == "a.bin"
    assert att.size == 5
    # sha256("hello")
    assert att.sha256 == "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"


def test_userinfo_is_stripped_from_host():
    msg = email.message.EmailMessage()
    msg["From"] = "a@b.com"
    msg["Subject"] = "x"
    msg.set_content("http://user@real-evil.test/path")
    e = parse_bytes(msg.as_bytes())
    assert e.links[0].host == "real-evil.test"
