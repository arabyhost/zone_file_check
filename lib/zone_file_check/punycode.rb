# frozen_string_literal: true

module ZoneFileCheck
  # Punycode (RFC 3492) for one label, without the +xn--+ in front.
  # @api private
  module Punycode
    DIGITS = [*"a".."z", *"0".."9"].freeze
    BASE = 36
    TMIN = 1
    TMAX = 26

    module_function

    def encode(label)
      points = label.codepoints
      out = points.select { |point| point < 128 }.pack("U*")
      done = basic = out.length
      out << "-" if basic.positive?
      n = 128
      delta = 0
      bias = 72
      while done < points.length
        following = points.select { |point| point >= n }.min
        delta += (following - n) * (done + 1)
        n = following
        points.each do |point|
          delta += 1 if point < n
          next unless point == n

          out << digits(delta, bias)
          bias = adapt(delta, done + 1, done == basic)
          delta = 0
          done += 1
        end
        delta += 1
        n += 1
      end
      out
    end

    def decode(text)
      raise ArgumentError, "not Punycode: #{text}" unless text.match?(/\A[a-z0-9-]*[a-z0-9]\z/i)

      basic, dash, rest = text.rpartition("-")
      out = basic.codepoints
      values = (dash.empty? ? text : rest).downcase.chars.map { |char| DIGITS.index(char) }
      n = 128
      place = 0
      bias = 72
      until values.empty?
        before = place
        weight = 1
        (1..).each do |step|
          value = values.shift or raise ArgumentError, "not Punycode: #{text}"
          place += value * weight
          limit = threshold(step, bias)
          break if value < limit

          weight *= BASE - limit
        end
        bias = adapt(place - before, out.length + 1, before.zero?)
        n += place / (out.length + 1)
        place %= out.length + 1
        raise ArgumentError, "not Punycode: #{text}" if n > 0x10FFFF || n.between?(0xD800, 0xDFFF)

        out.insert(place, n)
        place += 1
      end
      out.pack("U*")
    end

    def digits(delta, bias)
      out = +""
      (1..).each do |step|
        limit = threshold(step, bias)
        return out << DIGITS[delta] if delta < limit

        delta, digit = (delta - limit).divmod(BASE - limit)
        out << DIGITS[limit + digit]
      end
    end

    def threshold(step, bias) = (BASE * step - bias).clamp(TMIN, TMAX)

    def adapt(delta, length, first)
      delta /= first ? 700 : 2
      delta += delta / length
      step = 0
      while delta > (BASE - TMIN) * TMAX / 2
        delta /= BASE - TMIN
        step += BASE
      end
      step + (BASE - TMIN + 1) * delta / (delta + 38)
    end
  end
  private_constant :Punycode
end
