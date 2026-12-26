# frozen_string_literal: true

module ZoneFileCheck
  # DMARC records (RFC 9989).
  # @api private
  module Dmarc
    POLICIES = %w[none quarantine reject].freeze

    module_function

    def record?(text) = text.match?(/\A\s*v\s*=\s*dmarc1\b/i)

    # What is wrong with the text of a DMARC record.
    # @return [Array<String>]
    def faults(text)
      tags = text.split(";").map(&:strip).reject(&:empty?).map { |tag| tag.split("=", 2).map(&:strip) }
      names = tags.map { |name, _| name.downcase }
      unless names.first == "v" && tags.first.last == "DMARC1"
        return ["Receivers ignore this record. Begin it with v=DMARC1, in exactly these letters."]
      end

      found = tags.filter_map { |name, value| fault(name, value) }
      found += names.tally.select { |_, count| count > 1 }.keys.map { |name| "“#{name}” is there twice. Keep one." }
      found << "The policy is missing. Add p=none, p=quarantine or p=reject after v=DMARC1." unless names.include?("p")
      found
    end

    def fault(name, value)
      return "“#{name}” has no value. Write it as tag=value, with a semicolon before and after." if value.nil?

      case name.downcase
      when "p", "sp", "np"
        "“#{name}=#{value}” is not a policy. Write none, quarantine or reject." unless POLICIES.include?(value.downcase)
      when "rua", "ruf"
        bare = value.split(",").map(&:strip).find { |address| !address.match?(/\A[a-z][a-z0-9+.\-]*:/i) }
        "Reports go to an address with mailto: in front. Write #{name}=mailto:#{bare || "dmarc@example.com"}." if bare || value.empty?
      end
    end
  end
  private_constant :Dmarc
end
