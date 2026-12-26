# frozen_string_literal: true

module ZoneFileCheck
  # Looks for the mistakes in the records of a zone.
  # @api private
  class Checker
    # DNSSEC records may stand beside a CNAME (RFC 4034).
    BESIDE_CNAME = %w[CNAME RRSIG NSEC NSEC3 KEY SIG].freeze
    TXT_LIMIT = 255
    # A semicolon that was meant as text: “; p=none”.
    CUT = /\A;\s*[\w\-]+\s*=/
    IPV4 = /\A\d{1,3}(?:\.\d{1,3}){3}\.?\z/
    IPV6 = /\A[0-9a-f:.]*:[0-9a-f:.]*\z/i

    def initialize(zone)
      @zone = zone
      @by_name = zone.records.group_by(&:name)
      @found = zone.findings.dup
    end

    def findings
      @zone.records.each do |record|
        names(record)
        mx(record) if record.type == "MX"
      end
      @by_name.each { |name, records| cname(name, records) }
      texts = @zone.records.select { |record| record.type == "TXT" && whole?(record) }
      spf(texts.select { |record| Spf.record?(record.text) })
      dmarc(texts)
      duplicates
      @found.uniq.sort_by { |finding| [finding.line, finding.code, finding.message] }
    end

    private

    def add(line, code, message) = @found << Finding.new(line: line, code: code, message: message)

    # A name for a message: without the “@” that stands for a zone whose name nobody said.
    def shown(name) = name.delete_suffix(".@")

    # A name as it can be written into the file.
    def written(name) = name.end_with?("@") ? shown(name) : "#{name}."

    def names(record)
      name(record.owner, record.owner_origin)
      NAMES.fetch(record.type, []).each do |place|
        value = record.values[place] or next
        next name(value, record.origin) unless (type = address(value.text))

        advice = record.type.end_with?("NAME") ? "Use an #{type} record for #{value.text}." : "Give #{value.text} a name with an #{type} record, and write that name here."
        add(value.line, "points-to-address", "#{record.type} points to a name, not to an address. #{advice}")
      end
    end

    # The type of record that holds this address, or nil when it is none.
    def address(text)
      return "A" if text.match?(IPV4)

      "AAAA" if text.match?(IPV6)
    end

    def name(value, origin)
      text = value.text
      return not_ascii(value) unless text.ascii_only?
      return if text == Parser::UNKNOWN || text.end_with?(".")
      return if [origin, @zone.origin].none? { |zone| ".#{text.downcase}".end_with?(".#{zone}") }

      add(value.line, "missing-dot", "DNS reads “#{text}” as #{ZoneFileCheck.absolute(text, origin)}. End it with a dot: “#{text}.”")
    end

    def not_ascii(value)
      add(value.line, "not-ascii", "DNS holds ASCII only. Write “#{ZoneFileCheck.to_ascii(value.text)}” instead of “#{value.text}”.")
    rescue ArgumentError
      add(value.line, "not-ascii", "DNS holds ASCII only, and “#{value.text}” is too long for its xn-- form. Choose a shorter name.")
    end

    def mx(record)
      priority, server = record.data
      if server.nil? || !priority.match?(/\A\d+\z/)
        return add(record.line, "mx-incomplete", "An MX record needs a number and a name, like “10 mail.example.com.”")
      end

      cname = @by_name.fetch(record.target, []).find { |other| other.type == "CNAME" } or return
      add(record.line, "mx-to-cname", "#{shown(record.target)} is a CNAME, and an MX record must not point to one. Write “#{written(cname.target)}” here, or give #{shown(record.target)} its own A record.")
    end

    def cname(name, records)
      first, *more = records.select { |record| record.type == "CNAME" }
      return unless first

      more.reject { |record| record.target == first.target }.each do |record|
        add(record.line, "cname-not-alone", "#{shown(name)} has a CNAME on line #{first.line} already, and only one is allowed. Remove one of them.")
      end
      others = records.map(&:type).uniq - BESIDE_CNAME
      if others.include?("SOA")
        add(first.line, "cname-not-alone", "#{shown(name)} is the zone's own name, which has SOA and NS records and cannot have a CNAME. Use A and AAAA records, or the ALIAS type if your provider has it.")
      elsif others.any?
        add(first.line, "cname-not-alone", "#{shown(name)} has a CNAME and also #{others.join(", ")}. A CNAME stands alone: keep it or the others.")
      end
    end

    # Reports a TXT record that DNS will not hold as it was meant. True when there is nothing to report.
    def whole?(record)
      loose = record.values.any? { |value| !value.quoted }
      if loose && record.comment&.match?(CUT)
        add(record.line, "txt-unquoted", "The semicolon starts a comment, so DNS holds only “#{record.data.join(" ")}”. Put the whole text in quotation marks.")
        return false
      elsif loose && record.values.length > 1
        add(record.line, "txt-unquoted", "Without quotation marks the words are joined without spaces. Put the whole text in quotation marks.")
        return false
      end
      long = record.values.select { |value| value.bytes.bytesize > TXT_LIMIT }
      long.each do |value|
        add(value.line, "txt-too-long", "One quoted string holds #{TXT_LIMIT} bytes, and this one has #{value.bytes.bytesize}. Split it into several, each in its own quotation marks.")
      end
      long.empty?
    end

    def spf(records)
      only_one(records, "two-spf", "an SPF", "Merge them into one.")
      texts = records.to_h { |record| [record.name, record.text] }
      records.each do |record|
        count = Spf.lookups(record.text, texts, [record.name])
        next if count <= Spf::MOST_LOOKUPS

        add(record.line, "spf-lookups", "This SPF record needs at least #{count} DNS lookups, and receivers reject it after #{Spf::MOST_LOOKUPS}. Remove an include, or write the addresses behind it.")
      end
    end

    def dmarc(texts)
      here, elsewhere = texts.partition { |record| record.name.start_with?("_dmarc.") }
      only_one(here.select { |record| Dmarc.record?(record.text) }, "two-dmarc", "a DMARC", "Remove one of them.")
      here.each do |record|
        Dmarc.faults(record.text).each { |message| add(record.line, "dmarc-syntax", message) }
      end
      elsewhere.each do |record|
        # “example.net._report._dmarc” allows reports about example.net, and a wildcard answers for _dmarc too.
        next if !Dmarc.record?(record.text) || record.name.include?("._report._dmarc.") || record.name.start_with?("*.")

        place = shown("_dmarc.#{record.name.delete_prefix("dmarc.")}")
        add(record.line, "dmarc-place", "Receivers look for DMARC at #{place}, not at #{shown(record.name)}. Move the record there.")
      end
    end

    def only_one(records, code, kind, advice)
      records.group_by(&:name).each do |name, same|
        first, *more = same.uniq(&:text)
        more.each do |record|
          add(record.line, code, "#{shown(name)} has #{kind} record on line #{first.line} already, and receivers use neither when there are two. #{advice}")
        end
      end
    end

    def duplicates
      seen = {}
      @zone.records.each do |record|
        next if record.type == "SOA" # a zone transfer begins and ends with it

        key = [record.name, record.type, content(record)]
        next seen[key] = record.line unless seen.key?(key)

        add(record.line, "duplicate", "The same #{record.type} record is on line #{seen[key]} already. Remove one of them.")
      end
    end

    # The data in a form that is equal when the records are.
    def content(record)
      return record.values.map(&:bytes) if record.type == "TXT"

      record.values.each_with_index.map do |value, place|
        NAMES.fetch(record.type, []).include?(place) ? ZoneFileCheck.absolute(value.text, record.origin) : value.text.downcase
      end
    end
  end
  private_constant :Checker
end
