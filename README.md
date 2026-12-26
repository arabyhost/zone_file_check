# zone_file_check

Reads a DNS zone file and says what is wrong with it: the line, a short code, and a sentence that
says what to change. Plain Ruby without dependencies, and it asks no server, not even DNS.

The gems `dns-zone`, `dns-zonefile` and `zonefile` read and write zone files. This one only reads
them, and looks for the mistakes that break sites and mail.

## Install

In the Gemfile:

```ruby
gem "zone_file_check", github: "arabyhost/zone_file_check", tag: "v1.0.0"
```

It needs Ruby 3.2 or newer.

## On the command line

Take this `example.zone`:

```
$ORIGIN example.com.
$TTL 1h

@       IN  SOA   ns1.example.net. hostmaster.example.com. 42 2h 1h 2w 1h
        IN  NS    ns1.example.net.
        IN  NS    ns2.example.net.

@       IN  A     203.0.113.10
@       IN  MX    10 mail.example.com
@       IN  TXT   "v=spf1 mx include:_spf.example.net ~all"
@       IN  TXT   "v=spf1 include:newsletter.example.org ~all"
_dmarc  IN  TXT   v=DMARC1; p=quarantine

mail    IN  A     203.0.113.11
www     IN  CNAME shops.example.net.
www     IN  A     203.0.113.10
```

```
$ zone_file_check example.zone
example.zone:9: missing-dot: DNS reads “mail.example.com” as mail.example.com.example.com. End it with a dot: “mail.example.com.”
example.zone:11: two-spf: example.com has an SPF record on line 10 already, and receivers use neither when there are two. Merge them into one.
example.zone:12: txt-unquoted: The semicolon starts a comment, so DNS holds only “v=DMARC1”. Put the whole text in quotation marks.
example.zone:15: cname-not-alone: www.example.com has a CNAME and also A. A CNAME stands alone: keep it or the others.
```

It leaves with 0 when all is well, with 1 when there is a mistake and with 2 when a file cannot be
read, so it can stand in front of a deployment. A dash reads from standard input:
`dig @ns1.example.net example.com AXFR | zone_file_check -`

## In Ruby

```ruby
require "zone_file_check"

text = File.read("example.zone")

ZoneFileCheck.check(text).each do |finding|
  puts "#{finding.line} #{finding.code}"
end
# 9 missing-dot
# 11 two-spf
# 12 txt-unquoted
# 15 cname-not-alone

mx = ZoneFileCheck.parse(text).records.find { |record| record.type == "MX" }
mx.name   # => "example.com"
mx.ttl    # => 3600
mx.data   # => ["10", "mail.example.com"]
mx.target # => "mail.example.com.example.com"

ZoneFileCheck.to_ascii("موقع.مصر")                  # => "xn--4gbrim.xn--wgbh1c"
ZoneFileCheck.to_unicode("xn--4gbrim.xn--wgbh1c")   # => "موقع.مصر"
```

When a file says the zone's name nowhere, give it: `ZoneFileCheck.check(text, origin: "example.com")`.

## What it finds

| Code | The mistake |
|---|---|
| `syntax` | an open bracket or quotation mark, a type or instruction that does not exist, a value that is missing |
| `missing-dot` | a name that ends in the zone's name without a dot, so DNS adds the zone once more |
| `not-ascii` | an Arabic or other international name, with the `xn--` form to write instead |
| `cname-not-alone` | a CNAME beside other records, a second CNAME, or one on the zone's own name |
| `points-to-address` | an MX, CNAME, NS or SRV record with an address where a name belongs |
| `mx-incomplete` | an MX record without its number or its name |
| `mx-to-cname` | an MX record that points to a CNAME |
| `txt-unquoted` | a semicolon or spaces in a text without quotation marks |
| `txt-too-long` | one quoted string over 255 bytes |
| `two-spf` | two SPF records for one name |
| `spf-lookups` | SPF that needs more than 10 DNS lookups |
| `dmarc-place` | a DMARC record that is not at `_dmarc` |
| `dmarc-syntax` | a DMARC record that receivers ignore or read differently |
| `two-dmarc` | two DMARC records for one name |
| `duplicate` | the same record twice |

It reads `$ORIGIN`, `$TTL`, names that are left out, brackets over several lines, comments, escapes
and times such as `1h30m`. `$INCLUDE` and `$GENERATE` are passed over: what they bring in is not in the text.

The lookups of an SPF record are counted from the zone itself. An `include` of a name in the same zone
is followed, and one of another domain counts as one, because only the live DNS knows what is behind it.

To check a zone without Ruby, paste it into the
[zone file checker](https://arabyhost.com/en/tools/zone-file-checker/) in the browser, which also reads DKIM keys.

## Tests

`bundle install && bundle exec rake test`. They run on Ruby 3.2, 3.4 and 4.0. A wrong alarm is a bug:
please open an issue with the line that caused it.

Made by [ArabyHost](https://arabyhost.com/en/), a web host in Cairo. The code was written with the help
of Claude, an AI model, and is tested as described above. MIT licence.
