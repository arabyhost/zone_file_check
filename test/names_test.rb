# frozen_string_literal: true

require "helper"

class NamesTest < Minitest::Test
  PAIRS = {
    "موقع.مصر" => "xn--4gbrim.xn--wgbh1c",
    "السعودية" => "xn--mgberp4a5d4ar",
    "امارات" => "xn--mgbaam7a8h",
    "المغرب" => "xn--mgbc0a9azcg",
    "bücher.example" => "xn--bcher-kva.example",
    "例え.テスト" => "xn--r8jz45g.xn--zckzah",
    "пример.испытание" => "xn--e1afmkfd.xn--80akhbyknj4f",
    "παράδειγμα.δοκιμή" => "xn--hxajbheg2az3al.xn--jxalpdlp",
    "उदाहरण.परीक्षा" => "xn--p1b6ci4b4b3a.xn--11b5bs3a9aj6g",
    "☃.example." => "xn--n3h.example.",
    "www.example.com" => "www.example.com"
  }.freeze

  # Samples of RFC 3492, section 7.1.
  SAMPLES = {
    "ليهمابتكلموشعربي؟" => "xn--egbpdaj6bu4bxfgehfvwxn",
    "他们为什么不说中文" => "xn--ihqwcrb4cv8a8dqg056pqjye",
    "למההםפשוטלאמדבריםעברית" => "xn--4dbcagdahymbxekheh6e0a7fei0b",
    "почемужеонинеговорятпорусски" => "xn--b1abfaaepdrnnbgefbadotcwatmq2g4l"
  }.freeze

  def test_there_and_back
    PAIRS.merge(SAMPLES).each do |letters, ascii|
      assert_equal ascii, ZoneFileCheck.to_ascii(letters)
      assert_equal letters, ZoneFileCheck.to_unicode(ascii)
    end
  end

  def test_letters_are_made_small_and_put_together
    assert_equal "xn--bcher-kva", ZoneFileCheck.to_ascii("BU\u0308CHER")
    # An alef and a madda on their own become one letter
    assert_equal ZoneFileCheck.to_ascii("\u0622"), ZoneFileCheck.to_ascii("\u0627\u0653")
    assert_equal "bücher", ZoneFileCheck.to_unicode("XN--Bcher-KVA").downcase
  end

  def test_what_has_no_other_form
    assert_raises(ArgumentError) { ZoneFileCheck.to_ascii("م" * 63) }
    ["xn--", "xn--a-", "xn--ü", "xn--99999999"].each do |name|
      assert_raises(ArgumentError, name) { ZoneFileCheck.to_unicode(name) }
    end
  end
end
