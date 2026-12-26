# frozen_string_literal: true

require_relative "lib/zone_file_check/version"

Gem::Specification.new do |spec|
  spec.name = "zone_file_check"
  spec.version = ZoneFileCheck::VERSION
  spec.authors = ["ArabyHost"]
  spec.email = ["support@arabyhost.com"]
  spec.summary = "Reads a DNS zone file and says what is wrong with it."
  spec.description = "Parses the zone files of BIND and other name servers (RFC 1035) and finds the mistakes that " \
                     "break sites and mail: a missing dot at the end of a name, a CNAME beside other records, an MX " \
                     "that points to a CNAME or an address, two SPF records, more than ten SPF lookups, a DMARC " \
                     "record in the wrong place. No dependencies, no network."
  spec.homepage = "https://arabyhost.com/en/tools/zone-file-checker/"
  spec.license = "MIT"
  spec.required_ruby_version = ">= 3.2"
  spec.metadata = {
    "source_code_uri" => "https://github.com/arabyhost/zone_file_check",
    "changelog_uri" => "https://github.com/arabyhost/zone_file_check/blob/main/CHANGELOG.md",
    "bug_tracker_uri" => "https://github.com/arabyhost/zone_file_check/issues",
    "documentation_uri" => "https://www.rubydoc.info/github/arabyhost/zone_file_check",
    "rubygems_mfa_required" => "true"
  }
  spec.files = Dir["lib/**/*.rb", "exe/*", "README.md", "CHANGELOG.md", "LICENSE", ".yardopts"]
  spec.bindir = "exe"
  spec.executables = ["zone_file_check"]
end
