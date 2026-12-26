# frozen_string_literal: true

require "helper"

class CheckTest < Minitest::Test
  include Helper

  def test_a_good_zone_has_no_mistakes
    %w[good.zone cpanel.zone].each { |name| assert_empty ZoneFileCheck.check(zone_file(name)) }
  end

  def test_each_mistake_of_a_bad_zone_on_its_line
    text = zone_file("mistakes.zone")
    expected = text.each_line.with_index(1).flat_map do |line, number|
      line[/; expect: ([a-z, -]+)$/, 1].to_s.split(", ").map { |code| [number, code] }
    end
    assert_equal 23, expected.length
    found = ZoneFileCheck.check(text).map { |finding| [finding.line, finding.code] }
    assert_equal expected, found
  end

  def test_the_missing_dot
    assert_mistake "@ MX 10 mail.example.com", 1, "missing-dot", "“mail.example.com” as mail.example.com.example.com. End it with a dot: “mail.example.com.”"
    assert_mistake "www CNAME Example.com", 1, "missing-dot", "example.com.example.com"
    assert_mistake "www.example.com A 192.0.2.1\n A 192.0.2.2", 1, "missing-dot", "www.example.com.example.com"
    assert_mistake "$ORIGIN shop.example.com.\nwww CNAME www.example.com", 2, "missing-dot", "www.example.com.shop.example.com"
    assert_clean "www CNAME myexample.com\nexample.com.au CNAME example.net."
    assert_clean "@ A 192.0.2.1\nwww CNAME @", head: ""
    assert_mistake "www CNAME example.com", 1, "missing-dot", "example.com.example.com", head: "", origin: "example.com"
  end

  def test_names_that_are_not_ascii
    assert_mistake "www CNAME موقع.مصر.", 1, "not-ascii", "Write “xn--4gbrim.xn--wgbh1c.” instead"
    assert_mistake "متجر A 192.0.2.1", 1, "not-ascii", "xn--pgbep1f"
    assert_mistake "#{"م" * 63} A 192.0.2.1", 1, "not-ascii", "too long"
  end

  def test_cname
    assert_mistake "www CNAME example.net.\nwww TXT x\nwww A 192.0.2.1", 1, "cname-not-alone", "www.example.com has a CNAME and also TXT, A."
    assert_mistake "www CNAME example.net.\nwww CNAME example.org.", 2, "cname-not-alone", "on line 6 already"
    assert_mistake "@ CNAME example.net.", 1, "cname-not-alone", "zone's own name"
    assert_mistake "www CNAME example.net.\nwww A 192.0.2.1", 1, "cname-not-alone", "www has a CNAME", head: ""
    assert_clean "www CNAME example.net.\nwww RRSIG CNAME 13 3 60 20270101000000 20261201000000 1 example.com. AAAA"
  end

  def test_mx
    assert_mistake "@ MX 10 192.0.2.1", 1, "points-to-address", "Give 192.0.2.1 a name with an A record"
    assert_mistake "@ MX 10 2001:db8::1", 1, "points-to-address", "AAAA record"
    assert_mistake "www CNAME 192.0.2.1", 1, "points-to-address", "Use an A record for 192.0.2.1."
    assert_mistake "@ MX mail.example.net.", 1, "mx-incomplete", "a number and a name"
    assert_mistake "@ MX 10", 1, "mx-incomplete", "a number and a name"
    assert_mistake "@ MX 10 mail\nmail CNAME host.example.net.", 1, "mx-to-cname", "Write “host.example.net.” here, or give mail.example.com its own A record."
    assert_mistake "@ MX 10 mail\nmail CNAME host", 1, "mx-to-cname", "Write “host” here, or give mail its own", head: ""
    assert_clean "@ MX 0 ."
  end

  def test_duplicates
    assert_mistake "www A 192.0.2.1\nWWW 3600 IN A 192.0.2.1", 2, "duplicate", "on line 6 already"
    assert_mistake "@ MX 10 mail\n@ MX 10 mail.example.com.", 2, "duplicate", "The same MX record"
    assert_mistake %(@ TXT "v=spf1 -all"\n@ TXT "v=spf1 -all"), 2, "duplicate", "The same TXT record"
    assert_clean "www TXT a\nwww TXT A\nwww A 192.0.2.1\nwww A 192.0.2.2"
    soa = "example.com. 60 SOA ns1.example.net. admin.example.com. 1 2 3 4 5\n"
    assert_clean "#{soa}example.com. 60 NS ns1.example.net.\n#{soa}", head: ""
  end

  def test_text
    assert_mistake "_dmarc TXT v=DMARC1; p=none", 1, "txt-unquoted", "DNS holds only “v=DMARC1”"
    assert_mistake "@ TXT v=spf1 mx -all", 1, "txt-unquoted", "joined without spaces"
    assert_mistake %(@ TXT "#{"x" * 256}"), 1, "txt-too-long", "this one has 256"
    assert_mistake %(@ TXT (\n"#{"x" * 255}"\n"#{"م" * 128}" )), 3, "txt-too-long", "this one has 256"
    assert_clean %(@ TXT "#{"\\217" * 255}")
    assert_clean "@ TXT google-site-verification=abc ; from the console"
  end
end
