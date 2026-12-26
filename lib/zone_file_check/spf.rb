# frozen_string_literal: true

module ZoneFileCheck
  # SPF records (RFC 7208), as far as the zone alone can tell.
  # @api private
  module Spf
    MOST_LOOKUPS = 10
    # Enough to say how bad it is, and an end for a zone made to run in circles.
    STOP_COUNTING = 100
    ASKS = %r{\A(?:[+\-~?]?(?:include:(.*)|exists:.*|(?:a|mx|ptr)(?:[:/].*)?)|redirect=(.*))\z}

    module_function

    def record?(text) = text.match?(/\Av=spf1( |\z)/i)

    # How many DNS questions a record asks at least. An include that is in the same zone is
    # followed, any other counts as one.
    #
    # @param text [String] the record
    # @param texts [Hash{String => String}] the SPF records of the zone by name
    # @param seen [Array<String>] the names on the way here, so that a circle ends
    def lookups(text, texts, seen, total = 0)
      asking(text).each do |target|
        return total if total >= STOP_COUNTING

        total += 1
        total = lookups(texts[target], texts, seen + [target], total) if texts.key?(target) && !seen.include?(target)
      end
      total
    end

    # For each term that asks DNS the name that it includes, or nil. Nothing after “all” is
    # read, and “redirect” counts only where there is no “all”.
    def asking(text)
      terms = text.downcase.split.drop(1)
      all = terms.index { |term| term.match?(/\A[+\-~?]?all\z/) }
      terms = terms.first(all).grep_v(/\Aredirect=/) if all
      terms.filter_map { |term| ASKS.match(term) }.map { |found| (found[1] || found[2])&.delete_suffix(".") }
    end
  end
  private_constant :Spf
end
