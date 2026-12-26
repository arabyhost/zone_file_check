# frozen_string_literal: true

require_relative "zone_file_check/version"
require_relative "zone_file_check/punycode"
require_relative "zone_file_check/zone"
require_relative "zone_file_check/parser"
require_relative "zone_file_check/spf"
require_relative "zone_file_check/dmarc"
require_relative "zone_file_check/checker"

# Reads a DNS zone file (RFC 1035, section 5) and says what is wrong with it.
#
# Nothing here asks the network: everything is found in the text alone.
#
# @example The mistakes of a file
#   ZoneFileCheck.check(File.read("example.com.zone")).each { |finding| puts finding }
# @example The records of a file
#   ZoneFileCheck.parse(text).records.select { |r| r.type == "MX" }.map(&:target)
module ZoneFileCheck
  # Finds the mistakes that break sites and mail.
  #
  # @param text [String] the zone file
  # @param origin [String, nil] the zone's name, for a file that says it neither with
  #   +$ORIGIN+ nor with an SOA record of a full name
  # @return [Array<Finding>] in the order of the lines, empty when nothing is wrong
  def self.check(text, origin: nil) = Checker.new(parse(text, origin: origin)).findings

  # Reads the records without checking them.
  #
  # @param text [String] the zone file
  # @param origin [String, nil] see {.check}
  # @return [Zone] the records, and in {Zone#findings} what could not be read
  def self.parse(text, origin: nil) = Parser.new(text, origin).zone

  # Turns an Arabic or other international name into the form that DNS holds.
  # The name is normalised (NFKC) and written in small letters first. Whether a
  # registry accepts the name is not checked.
  #
  # @example
  #   ZoneFileCheck.to_ascii("موقع.مصر") # => "xn--4gbrim.xn--wgbh1c"
  # @param name [String]
  # @return [String]
  # @raise [ArgumentError] when a part of the name is longer than 63 characters
  def self.to_ascii(name)
    name.unicode_normalize(:nfkc).downcase.split(".", -1).map do |label|
      label = "xn--#{Punycode.encode(label)}" unless label.ascii_only?
      raise ArgumentError, "longer than 63 characters: #{label}" if label.length > 63

      label
    end.join(".")
  end

  # Turns the +xn--+ parts of a name back into letters.
  #
  # @example
  #   ZoneFileCheck.to_unicode("xn--4gbrim.xn--wgbh1c") # => "موقع.مصر"
  # @param name [String]
  # @return [String]
  # @raise [ArgumentError] when a part begins with +xn--+ and is not Punycode
  def self.to_unicode(name)
    name.split(".", -1).map { |label| label.match?(/\Axn--/i) ? Punycode.decode(label[4..]) : label }.join(".")
  end
end
