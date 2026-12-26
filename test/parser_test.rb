# frozen_string_literal: true

require "helper"

class ParserTest < Minitest::Test
  include Helper

  def parse(text, **options) = ZoneFileCheck.parse(text, **options)

  def test_a_whole_zone
    zone = parse(zone_file("good.zone"))
    assert_empty zone.findings
    assert_equal "example.com", zone.origin
    assert_equal 19, zone.records.length
    assert_equal ["example.com"] * 8, zone.records.first(8).map(&:name)
    soa = zone.records.first
    assert_equal ["SOA", 3600, 4], [soa.type, soa.ttl, soa.line]
    assert_equal %w[ns1.example.net. hostmaster.example.com. 2026122301 4h 1h 2w 1h], soa.data
    assert_equal ["; serial", 5], [soa.comment, soa.values[2].line]
  end

  def test_names_and_targets
    records = parse(zone_file("good.zone")).records
    assert_equal %w[mail.example.com mail.example.net], records.select { |r| r.type == "MX" }.map(&:target)
    assert_equal "example.com", records.find { |r| r.name == "www.example.com" }.target
    assert_equal "sip.example.net", records.find { |r| r.type == "SRV" }.target
    assert_nil records.find { |r| r.type == "A" }.target
    assert(records.any? { |r| r.name == "*.shop.example.com" })
  end

  def test_texts
    note = parse(zone_file("good.zone")).records.find { |r| r.name == "note.example.com" }
    assert_equal 'a semicolon ; inside a textand a "second" piece', note.text
    assert_equal "A.B", parse('a. TXT "\065\.B"').records.first.text
    assert_equal "مصر", parse('a. TXT "\217\133\216\181\216\177"').records.first.text
  end

  def test_lifetimes_and_classes_in_any_order
    text = "$TTL 1h30m\na. A 192.0.2.1\nb. 2D IN A 192.0.2.1\nc. IN 60 A 192.0.2.1\nd. in a 192.0.2.1\n"
    assert_equal [5400, 172_800, 60, 5400], parse(text).records.map(&:ttl)
    assert_equal [nil, 60, 60], parse("a. A 192.0.2.1\nb. 60 A 192.0.2.1\nc. A 192.0.2.1").records.map(&:ttl)
  end

  def test_an_owner_left_out_belongs_to_the_name_above
    text = "$ORIGIN example.com.\nwww A 192.0.2.1\n$ORIGIN shop.example.com.\n  TXT x\n@ TXT y\n"
    assert_equal %w[www.example.com www.example.com shop.example.com], parse(text).records.map(&:name)
  end

  def test_origins
    assert_equal "example.com", parse("example.com. 60 IN SOA a. b. 1 2 3 4 5\n").origin
    assert_equal %w[example.com www.example.com], parse("@ A 192.0.2.1\nwww A 192.0.2.1", origin: "Example.com.").records.map(&:name)
    assert_equal %w[@ www.@], parse("@ A 192.0.2.1\nwww A 192.0.2.1").records.map(&:name)
    assert_equal "b.a.example", parse("$ORIGIN a.example.\n$ORIGIN b\n@ A 192.0.2.1").records.first.name
  end

  def test_windows_line_ends_a_byte_order_mark_and_binary_text
    text = "\uFEFF#{Helper::HEAD}mail IN A 192.0.2.1\n@ IN TXT \"v=spf1 -all\"\n".gsub("\n", "\r\n")
    assert_empty ZoneFileCheck.check(text)
    assert_equal "v=spf1 -all", parse(text).records.last.text
    assert_empty ZoneFileCheck.check(text.b)
    assert_empty ZoneFileCheck.check("a. TXT \"\xFF\"")
  end

  def test_what_cannot_be_read
    assert_mistake "www A 192.0.2.1 )", 1, "syntax", "closes nothing"
    assert_mistake "www TXT (\n \"one\"", 1, "syntax", "never closed"
    assert_mistake %(www TXT "one\nmail A 192.0.2.1), 1, "syntax", "closing quotation mark"
    assert_mistake "www IN ADRESS 192.0.2.1", 1, "syntax", "“ADRESS” is not a record type."
    assert_mistake " www IN A 192.0.2.1", 1, "syntax", "remove it if this is a name"
    assert_mistake "www IN", 1, "syntax", "type is missing"
    assert_mistake "www IN A", 1, "syntax", "Nothing follows"
    assert_mistake "  A 192.0.2.1", 1, "syntax", "there is none", head: ""
    assert_mistake "$ORGIN example.com.", 1, "syntax", "$ORGIN"
    assert_mistake "$TTL soon", 1, "syntax", "$TTL"
    assert_mistake "$ORIGIN", 1, "syntax", "$ORIGIN"
    assert_clean "www IN TYPE65280 \\# 4 0A000001\n$INCLUDE other.zone\n$GENERATE 1-5 host$ A 192.0.2.$"
  end

  ODD = %(\n\\ "\\\n( ) ;\n$ORIGIN\n@\n@ TXT ""\n@ CAA 0\n@ SRV\n@ SOA\n_dmarc TXT ";;=;"\n_dmarc TXT "="\n.. A .\n@ MX 1 ..\n@ MX .\n@ IN SPF\n)

  def test_no_cut_makes_it_fall
    text = zone_file("good.zone") + ODD
    (0...text.length).step(3) do |place|
      ZoneFileCheck.check(text[0, place])
      ZoneFileCheck.check(text[place..])
    end
  end
end
