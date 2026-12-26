# frozen_string_literal: true

require "strscan"

module ZoneFileCheck
  # Turns the text of a zone file into records.
  # @api private
  class Parser
    # Stands for the zone's name when the text does not say it.
    UNKNOWN = "@"
    CLASSES = %w[IN CH HS CS].freeze
    TYPES = %w[
      A A6 AAAA AFSDB ALIAS AMTRELAY ANAME APL ATMA AVC CAA CDNSKEY CDS CERT CNAME CSYNC DHCID DLV DNAME
      DNSKEY DOA DS DSYNC EID EUI48 EUI64 GPOS HINFO HIP HTTPS IPSECKEY ISDN KEY KX L32 L64 LOC LP MB MG
      MINFO MR MX NAPTR NID NS NSAP NSEC NSEC3 NSEC3PARAM OPENPGPKEY PTR PX RESINFO RKEY RP RRSIG RT SIG
      SMIMEA SOA SPF SRV SSHFP SVCB TA TKEY TLSA TSIG TXT URI WALLET WKS X25 ZONEMD
    ].freeze
    TTL = /\A(?:\d+|(?:\d+[smhdw])+)\z/i
    UNITS = { "s" => 1, "m" => 60, "h" => 3600, "d" => 86_400, "w" => 604_800 }.freeze

    def initialize(text, origin)
      text = text.dup.force_encoding(Encoding::UTF_8) if text.encoding == Encoding::BINARY
      @text = text.encode(Encoding::UTF_8, invalid: :replace, undef: :replace).scrub.delete_prefix("\uFEFF")
      origin = origin.to_s.downcase.delete_prefix(".").delete_suffix(".")
      @origin = @zone = origin.empty? ? UNKNOWN : origin
      @records = []
      @findings = []
      @ttl = @last_ttl = @owner = @owner_origin = nil
    end

    def zone
      each_entry do |tokens, at_edge, comment|
        first = tokens.first
        if at_edge && !first.quoted && first.text.start_with?("$")
          instruction(first, tokens[1])
        else
          record(tokens, at_edge, comment)
        end
      end
      Zone.new(origin: @zone, records: @records, findings: @findings)
    end

    private

    def syntax(line, message) = @findings << Finding.new(line: line, code: "syntax", message: message)

    def seconds(text)
      return text.to_i if text.match?(/\A\d+\z/)

      text.downcase.scan(/(\d+)([smhdw])/).sum { |number, unit| number.to_i * UNITS[unit] }
    end

    # Yields the tokens of each entry, whether the first stands at the edge of its line, and the comment.
    def each_entry
      scanner = StringScanner.new(@text)
      tokens = []
      comment = opened = nil
      at_edge = true
      line = 1
      depth = 0
      until scanner.eos?
        line_begins = scanner.beginning_of_line?
        if scanner.skip(/\n/)
          line += 1
          next if depth.positive?

          yield tokens, at_edge, comment if tokens.any?
          tokens = []
          comment = nil
        elsif scanner.skip(/[ \t\r\f\v]+/)
          next
        elsif (found = scanner.scan(/;[^\n]*/))
          comment ||= found.chomp("\r") if tokens.any?
        elsif scanner.skip(/\(/)
          opened = line if depth.zero?
          depth += 1
        elsif scanner.skip(/\)/)
          depth.zero? ? syntax(line, "This bracket closes nothing. Remove it.") : depth -= 1
        else
          at_edge = line_begins if tokens.empty?
          tokens << token(scanner, line)
        end
      end
      syntax(opened, "This bracket is never closed, so the rest of the file is read as one record. Close it with “)”.") if depth.positive?
      yield tokens, at_edge, comment if tokens.any?
    end

    def token(scanner, line)
      return Value.new(text: scanner.scan(/(?:\\[^\n]|[^ \t\r\n;()"])+/), line: line, quoted: false) unless scanner.skip(/"/)

      text = scanner.scan(/(?:\\[^\n]|[^"\n])*/)
      syntax(line, "The closing quotation mark is missing. Add it.") unless scanner.skip(/"/)
      Value.new(text: text.chomp("\r"), line: line, quoted: true)
    end

    def instruction(first, value)
      case first.text.upcase
      when "$ORIGIN"
        return syntax(first.line, "The name after $ORIGIN is missing.") unless value

        @origin = ZoneFileCheck.absolute(value.text, @origin)
        @zone = @origin if @zone == UNKNOWN
      when "$TTL"
        return syntax(first.line, "Write a time after $TTL, such as 3600 or 1h.") unless value&.text&.match?(TTL)

        @ttl = seconds(value.text)
      when "$INCLUDE", "$GENERATE"
        nil # allowed, but what they bring in is not in this text
      else
        syntax(first.line, "“#{first.text}” is not an instruction. There are $ORIGIN, $TTL, $INCLUDE and $GENERATE.")
      end
    end

    def record(tokens, at_edge, comment)
      rest = tokens
      if at_edge
        @owner, *rest = tokens
        @owner_origin = @origin
      elsif @owner.nil?
        return syntax(tokens.first.line, "The line begins with a space, so it belongs to the name above it, and there is none.")
      end
      type, ttl, values = head(rest, tokens.last, at_edge)
      return unless type

      name_the_zone if type == "SOA"
      @last_ttl = ttl || @ttl || @last_ttl
      return syntax(tokens.first.line, "Nothing follows the record type #{type}.") if values.empty?

      @records << Record.new(
        name: ZoneFileCheck.absolute(@owner.text, @owner_origin), type: type, ttl: @last_ttl, line: tokens.first.line,
        values: values, owner: @owner, origin: @origin, owner_origin: @owner_origin, comment: comment
      )
    end

    # The type, the lifetime and the values. TTL and class can come in either order.
    def head(tokens, last, at_edge)
      ttl = nil
      tokens.each_with_index do |token, index|
        word = token.text.upcase
        return [word, ttl, tokens.drop(index + 1)] if TYPES.include?(word) || word.match?(/\ATYPE\d+\z/)

        if ttl.nil? && token.text.match?(TTL)
          ttl = seconds(token.text)
        elsif !CLASSES.include?(word)
          hint = " The line begins with a space: remove it if this is a name." if index.zero? && !at_edge
          syntax(token.line, "“#{token.text}” is not a record type.#{hint}")
          return nil
        end
      end
      syntax(last.line, "The record type is missing.")
      nil
    end

    # A transfer from dig has no $ORIGIN: there the SOA record names the zone.
    def name_the_zone
      return unless @origin == UNKNOWN && @owner.text.end_with?(".")

      @origin = @zone = @owner_origin = ZoneFileCheck.absolute(@owner.text, "")
    end
  end
  private_constant :Parser
end
