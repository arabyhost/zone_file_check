# frozen_string_literal: true

require "helper"

class MailTest < Minitest::Test
  include Helper

  def includes(numbers) = numbers.map { |number| "include:s#{number}.example.net" }.join(" ")

  def test_one_spf_record_for_a_name
    assert_mistake %(@ TXT "v=spf1 mx -all"\n@ TXT "V=SPF1 a -all"), 2, "two-spf", "example.com has an SPF record on line 6 already"
    assert_clean %(@ TXT "v=spf1 mx -all"\nnews TXT "v=spf1 a -all"\n@ TXT "v=spf10")
  end

  def test_spf_lookups
    assert_clean %(@ TXT "v=spf1 #{includes(1..5)} " "#{includes(6..10)} -all")
    assert_mistake %(@ TXT "v=spf1 mx #{includes(1..5)} " "#{includes(6..10)} -all"), 1, "spf-lookups", "at least 11"
    assert_mistake %(@ TXT "v=spf1 a:x.example.net/24 ?mx//64 ptr exists:%{i}.example.net " "#{includes(1..7)} -all"), 1, "spf-lookups", "at least 11"
    assert_clean %(@ TXT "v=spf1 ip4:192.0.2.0/24 ip6:2001:db8::/32 all.example #{includes(1..7)} -all")
  end

  def test_spf_lookups_inside_the_zone
    lines = %(@ TXT "v=spf1 a mx exists:x.example.net include:_spf.example.com. include:o.example.net -all"\n_spf TXT "v=spf1 #{includes(1..6)} ~all")
    assert_mistake lines, 1, "spf-lookups", "at least 11"
    assert_mistake lines.sub("include:_spf", "redirect=_spf").sub(" -all", ""), 1, "spf-lookups", "at least 11"
  end

  def test_spf_that_goes_in_a_circle
    assert_clean %(@ TXT "v=spf1 include:example.com -all")
    assert_clean %(a TXT "v=spf1 include:b.example.com -all"\nb TXT "v=spf1 include:a.example.com -all")
    wide = (1..20).map { |n| %(s#{n} TXT "v=spf1 #{"include:s#{n + 1}.example.com " * 9}-all") }.join("\n")
    assert_equal 100, check(wide).first.message[/\d+/].to_i
  end

  def test_what_spf_does_not_read
    assert_clean %(@ TXT "v=spf1 #{includes(1..6)} -all " "#{includes(7..12)}")
    assert_clean %(@ TXT "v=spf1 #{includes(1..5)} " "#{includes(6..10)} -all redirect=x.example.net")
  end

  def test_dmarc_in_its_place
    assert_mistake %(@ TXT "v=DMARC1; p=none"), 1, "dmarc-place", "at _dmarc.example.com, not at example.com."
    assert_mistake %(dmarc TXT "v=DMARC1; p=none"), 1, "dmarc-place", "at _dmarc.example.com, not at dmarc.example.com."
    assert_mistake %(@ TXT "v=DMARC1; p=none"), 1, "dmarc-place", "at _dmarc, not at @.", head: ""
    assert_clean %(example.org._report._dmarc TXT "v=DMARC1;"\n* TXT "v=DMARC1; p=reject")
  end

  def test_one_dmarc_record
    assert_mistake %(_dmarc TXT "v=DMARC1; p=none"\n_dmarc TXT "v=DMARC1; p=reject"), 2, "two-dmarc", "has a DMARC record on line 6 already"
  end

  def test_dmarc_as_it_should_be
    assert_clean %(_dmarc TXT "v=DMARC1; p=reject; sp=none; np=Reject; adkim=s; fo=1:d:s; t=y; rua=mailto:a@example.com!10m,mailto:b@example.net;")
    assert_clean %(_dmarc TXT "V = DMARC1;p=none")
  end

  def test_dmarc_mistakes
    {
      "v=dmarc1; p=none" => "in exactly these letters",
      "p=none; v=DMARC1" => "Begin it with v=DMARC1",
      "v=DMARC1; p=block" => "“p=block” is not a policy",
      "v=DMARC1; p=none; P=reject" => "“p” is there twice",
      "v=DMARC1; p=none; sp none" => "“sp none” has no value",
      "v=DMARC1; sp=none" => "The policy is missing",
      "v=DMARC1; p=none; rua=mailto:a@example.com, b@example.com" => "Write rua=mailto:b@example.com.",
      "v=DMARC1; p=none; ruf=" => "Write ruf=mailto:"
    }.each { |text, words| assert_mistake %(_dmarc TXT "#{text}"), 1, "dmarc-syntax", words }
  end
end
