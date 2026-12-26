# frozen_string_literal: true

require "helper"
require "open3"
require "rbconfig"

class CommandTest < Minitest::Test
  ROOT = File.dirname(__dir__)

  def run_command(*arguments, input: "")
    Open3.capture3(RbConfig.ruby, "-I#{ROOT}/lib", "#{ROOT}/exe/zone_file_check", *arguments, stdin_data: input)
  end

  def test_a_good_file
    out, _, status = run_command("#{ROOT}/test/zones/good.zone")
    assert_equal ["", 0], [out, status.exitstatus]
  end

  def test_mistakes
    out, _, status = run_command("--origin", "example.com", "-", input: "@ A 192.0.2.1\nwww CNAME example.com\n")
    assert_equal 1, status.exitstatus
    assert_match(/\A-:2: missing-dot: DNS reads .+\n\z/, out)
  end

  def test_no_file
    _, errors, status = run_command("#{ROOT}/no-such-file")
    assert_equal 2, status.exitstatus
    assert_includes errors, "No such file"
    assert_equal 2, run_command.last.exitstatus
    assert_equal 2, run_command("--no-such-option").last.exitstatus
  end
end
