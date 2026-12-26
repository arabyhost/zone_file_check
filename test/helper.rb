# frozen_string_literal: true

require "minitest/autorun"
require "zone_file_check"

module Helper
  HEAD = <<~ZONE
    $ORIGIN example.com.
    $TTL 3600
    @ IN SOA ns1.example.net. admin.example.com. 1 7200 3600 1209600 3600
    @ IN NS ns1.example.net.
    @ IN NS ns2.example.net.
  ZONE

  def zone_file(name) = File.read(File.join(__dir__, "zones", name), encoding: "UTF-8")

  # Checks the lines in an otherwise good zone. Line 1 is the first of these.
  def check(lines, head: HEAD, **options)
    ZoneFileCheck.check("#{head}#{lines}\n", **options).map { |finding| finding.with(line: finding.line - head.lines.length) }
  end

  def assert_clean(lines, **options) = assert_empty(check(lines, **options))

  # Expects exactly one mistake, with these words in its sentence.
  def assert_mistake(lines, line, code, words, **options)
    found = check(lines, **options)
    assert_equal [[line, code]], found.map { |finding| [finding.line, finding.code] }, found.join("\n")
    assert_includes found.first.message, words
  end
end
