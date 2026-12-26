# frozen_string_literal: true

module ZoneFileCheck
  # Where the data of a record holds names.
  NAMES = {
    "CNAME" => [0], "DNAME" => [0], "ALIAS" => [0], "ANAME" => [0], "NS" => [0], "PTR" => [0],
    "MX" => [1], "SRV" => [3], "SOA" => [0, 1]
  }.freeze
  private_constant :NAMES

  # One mistake.
  #
  # @!attribute [r] line
  #   @return [Integer] the line in the file, counted from 1
  # @!attribute [r] code
  #   @return [String] a short code such as +missing-dot+, see the README for all of them
  # @!attribute [r] message
  #   @return [String] what is wrong and what to change
  Finding = Data.define(:line, :code, :message) do
    # @return [String] +line 7: missing-dot: ...+
    def to_s = "line #{line}: #{code}: #{message}"
  end

  # One value as it stands in the file.
  #
  # @!attribute [r] text
  #   @return [String] without the quotation marks around it
  # @!attribute [r] line
  #   @return [Integer]
  # @!attribute [r] quoted
  #   @return [Boolean]
  Value = Data.define(:text, :line, :quoted) do
    # @return [String] the bytes that DNS holds: +\.+ is a dot and +\065+ an A
    def bytes = text.b.gsub(/\\(\d{3}|.)/mn) { $1.length == 3 ? ($1.to_i & 255).chr : $1 }

    # @return [String] the same as text
    def plain = bytes.force_encoding(Encoding::UTF_8).scrub
  end

  # One record.
  #
  # @!attribute [r] name
  #   @return [String] the full name in small letters, without the dot at the end
  # @!attribute [r] type
  #   @return [String] such as +MX+
  # @!attribute [r] ttl
  #   @return [Integer, nil] in seconds; nil when the file does not say it
  # @!attribute [r] line
  #   @return [Integer] where the record begins
  # @!attribute [r] values
  #   @return [Array<Value>] what follows the type
  # @!attribute [r] owner
  #   @return [Value] the name as it stands in the file, which can be on a line above
  # @!attribute [r] origin
  #   @return [String] what the names in the data belong to
  # @!attribute [r] owner_origin
  #   @return [String] what the owner belongs to; +$ORIGIN+ can come between the two
  # @!attribute [r] comment
  #   @return [String, nil] the first comment inside or after the record
  Record = Data.define(:name, :type, :ttl, :line, :values, :owner, :origin, :owner_origin, :comment) do
    # @return [Array<String>] the values as they stand in the file, without quotation marks
    def data = values.map(&:text)

    # @return [String] the text of a TXT record as DNS joins it
    def text = values.map(&:plain).join

    # @return [String, nil] the full name that a CNAME, MX, NS, SRV, PTR or SOA record points to
    def target
      value = values[NAMES.dig(type, 0) || values.length]
      value && ZoneFileCheck.absolute(value.text, origin)
    end
  end

  # What was read from a file.
  #
  # @!attribute [r] origin
  #   @return [String] the zone's name, or +@+ when neither the file nor the caller says it
  # @!attribute [r] records
  #   @return [Array<Record>]
  # @!attribute [r] findings
  #   @return [Array<Finding>] the places that could not be read, all with the code +syntax+
  Zone = Data.define(:origin, :records, :findings)

  # A name as DNS reads it, in small letters and without the dot at the end.
  # @api private
  def self.absolute(name, origin)
    return origin if name == "@"
    return name.delete_suffix(".").downcase if name.end_with?(".") && !name.end_with?("\\.")

    (origin.empty? ? name : "#{name}.#{origin}").downcase
  end
end
