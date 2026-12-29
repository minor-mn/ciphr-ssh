require "./spec_helper"
require "json"
require "../src/ciphr-ssh/ssh3/v0_1_7"

private alias V = Ciphr::SSH::SSH3::V0_1_7

private NOW      = Time.utc(2026, 12, 30, 12, 0, 0)
private EXPORTER = Bytes.new(32) { |i| i.to_u8 }

private def headers(side : V::Side, value : String) : HTTP::Headers
  HTTP::Headers{side.header => value}
end

private def claims(**changes) : String
  fields = JSON.parse(V.claims("alice", EXPORTER, NOW)).as_h
  changes.each do |name, value|
    value.nil? ? fields.delete(name.to_s) : (fields[name.to_s] = JSON::Any.new(value))
  end
  fields.to_json
end

describe Ciphr::SSH::SSH3::V0_1_7 do
  describe ".add_version" do
    it "writes the user agent of a client" do
      headers = HTTP::Headers.new
      V.add_version(headers, V::Side::Client, "ciphr-sshc", "0.1.3")
      headers["user-agent"].should eq("SSH 3.0 ciphr-sshc 0.1.3 experimental_spec_version=alpha-00")
    end

    it "writes the server header in lower case" do
      headers = HTTP::Headers.new
      V.add_version(headers, V::Side::Server, "ciphr-sshd", "0.1.5")
      names = [] of String
      headers.each { |name, _| names << name }
      names.should eq(["server"])
    end

    it "rejects what the other side could not read" do
      headers = HTTP::Headers.new
      expect_raises(ArgumentError) { V.add_version(headers, V::Side::Client, "ciphr sshc", "0.1.3") }
      expect_raises(ArgumentError) { V.add_version(headers, V::Side::Client, "ciphr-sshc", "0.1") }
      expect_raises(ArgumentError) { V.add_version(headers, V::Side::Client, "ciphr-sshc", "0.1.3-rc1") }
    end
  end

  describe ".read_version" do
    it "reads what .add_version has written" do
      headers = HTTP::Headers.new
      V.add_version(headers, V::Side::Client, "ciphr-sshc", "0.1.3")
      V.read_version(headers, V::Side::Client).should eq(V::Version.new("ciphr-sshc", "0.1.3"))
      V.read_version(headers, V::Side::Server).supported?.should be_false
    end

    it "reads the version of ssh3 0.1.7" do
      value = "SSH 3.0 francoismichel/ssh3 0.1.7 experimental_spec_version=alpha-00"
      V.read_version(headers(V::Side::Server, value), V::Side::Server).should eq(V::Version.new("francoismichel/ssh3", "0.1.7"))
    end

    it "tells which server goes on after the end of the input" do
      headers = HTTP::Headers.new
      V.add_version(headers, V::Side::Server, V::HALF_CLOSE_SERVER, "0.1.5")
      V.read_version(headers, V::Side::Server).half_close?.should be_true
      V::Version.new("francoismichel/ssh3", "0.1.7").half_close?.should be_false
    end

    it "reads the specification from the protocol version" do
      V.read_version(headers(V::Side::Client, "SSH 3.0_alpha-00 other 1.2.3"), V::Side::Client).supported?.should be_true
    end

    it "prefers the field to the protocol version" do
      value = "SSH 3.0_alpha-00 other 1.2.3 experimental_spec_version=alpha-01"
      V.read_version(headers(V::Side::Client, value), V::Side::Client).supported?.should be_false
    end

    it "refuses other versions" do
      [
        "",
        "curl/8.0",
        "NOTSSH 3.0 other 1.2.3 experimental_spec_version=alpha-00",
        "SSH 3.0 other 1.2.3",
        "SSH 3.1 other 1.2.3 experimental_spec_version=alpha-00",
        "SSH 2.0 other 1.2.3 experimental_spec_version=alpha-00",
        "SSH 3.0 other 1.2 experimental_spec_version=alpha-00",
        "SSH 3.0 other 1.2.3 experimental_spec_version=alpha-01",
        "SSH 3.0_a_b other 1.2.3 experimental_spec_version=alpha-00",
      ].each do |value|
        V.read_version(headers(V::Side::Client, value), V::Side::Client).supported?.should be_false
      end
    end
  end

  describe ".claims" do
    it "has the claims of ssh3 0.1.7" do
      JSON.parse(V.claims("alice", EXPORTER, NOW)).should eq(JSON.parse(%({
        "iss": "alice", "sub": "ssh3", "aud": "unused", "client_id": "ssh3-alice",
        "iat": #{NOW.to_unix}, "exp": #{NOW.to_unix + 10},
        "jti": "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="
      })))
    end
  end

  describe ".claims_valid?" do
    it "accepts its own claims until they expire" do
      token = V.claims("alice", EXPORTER, NOW)
      V.claims_valid?(token, "alice", EXPORTER, NOW).should be_true
      V.claims_valid?(token, "alice", EXPORTER, NOW + 10.seconds).should be_true
      V.claims_valid?(token, "alice", EXPORTER, NOW + 11.seconds).should be_false
      V.claims_valid?(token, "alice", EXPORTER, NOW - 1.second).should be_false
    end

    it "refuses a user without a name, whatever the claims are" do
      V.claims_valid?(V.claims("", EXPORTER, NOW), "", EXPORTER, NOW).should be_false
      V.claims_valid?(claims(iss: nil, client_id: "ssh3-"), "", EXPORTER, NOW).should be_false
    end

    it "refuses an exporter of another size, whatever the claims are" do
      expect_raises(ArgumentError, "32 bytes") { V.claims("alice", Bytes.empty, NOW) }
      expect_raises(ArgumentError, "32 bytes") { V.claims("alice", Bytes.new(31), NOW) }
      V.claims_valid?(claims(jti: nil), "alice", Bytes.empty, NOW).should be_false
      V.claims_valid?(claims(jti: ""), "alice", Bytes.empty, NOW).should be_false
      V.claims_valid?(claims(jti: Base64.strict_encode(Bytes.new(33))), "alice", Bytes.new(33), NOW).should be_false
    end

    it "refuses another user or connection" do
      token = V.claims("alice", EXPORTER, NOW)
      V.claims_valid?(token, "bob", EXPORTER, NOW).should be_false
      V.claims_valid?(token, "alice", Bytes.new(32), NOW).should be_false
    end

    it "accepts numbers with fractions and a list of audiences" do
      V.claims_valid?(claims(exp: NOW.to_unix + 0.5, aud: [JSON::Any.new("unused")]), "alice", EXPORTER, NOW).should be_true
    end

    it "accepts claims without the time of issue" do
      V.claims_valid?(claims(iat: nil), "alice", EXPORTER, NOW).should be_true
    end

    it "takes the last of claims with the same name and ignores others" do
      token = claims.rchop("}") + %(,"nested":{"exp":[1,{"a":null}]},"aud":["x","unused"],"extra":true})
      V.claims_valid?(token, "alice", EXPORTER, NOW).should be_true
      V.claims_valid?(claims.rchop("}") + %(,"iss":"bob"}), "alice", EXPORTER, NOW).should be_false
      V.claims_valid?(%({"iss":"bob",) + claims.lchop("{"), "alice", EXPORTER, NOW).should be_true
    end

    it "refuses anything after the claims" do
      V.claims_valid?(claims + "{}", "alice", EXPORTER, NOW).should be_false
      V.claims_valid?(claims + " x", "alice", EXPORTER, NOW).should be_false
      V.claims_valid?(claims + " \n", "alice", EXPORTER, NOW).should be_true
    end

    it "refuses missing or other claims" do
      [
        claims(exp: nil), claims(jti: nil), claims(aud: nil), claims(iss: nil), claims(sub: nil), claims(client_id: nil),
        claims(exp: "soon"), claims(iat: "now"), claims(jti: 1_i64), claims(aud: "other"),
        claims(sub: "ssh3-alice"), claims(client_id: "alice"), claims(iss: "ssh3-alice"),
        claims(aud: [JSON::Any.new("other"), JSON::Any.new(1_i64)]), claims(exp: true), claims(iat: [JSON::Any.new(1_i64)]),
        claims(iss: 1_i64), claims(jti: [JSON::Any.new("x")]),
        claims.sub(/"exp":\d+/, %("exp":1e400)), claims.sub(/"exp":\d+/, %("exp":"#{NOW.to_unix + 5}")),
        "[]", "{", "",
      ].each do |token|
        V.claims_valid?(token, "alice", EXPORTER, NOW).should be_false
      end
    end
  end

  describe ".write_channel_header" do
    it "writes the header of ssh3 0.1.7" do
      io = IO::Memory.new
      V.write_channel_header(io, V::ChannelHeader.new(0_u64, "session"))
      # 30000 takes four bytes.
      io.to_slice.should eq("c0000000af3627e6".hexbytes + Bytes[0, 7] + "session".to_slice + "80007530".hexbytes)
    end

    it "refuses numbers above 62 bits" do
      expect_raises(ArgumentError) { V.write_channel_header(IO::Memory.new, V::ChannelHeader.new(1_u64 << 62, "session")) }
    end
  end

  describe ".read_channel_header" do
    it "reads what .write_channel_header has written and no more" do
      [
        V::ChannelHeader.new(0_u64, "session"),
        V::ChannelHeader.new(63_u64, "direct-tcp", 64_u64),
        V::ChannelHeader.new(16_384_u64, "x", (1_u64 << 62) - 1),
      ].each do |header|
        io = IO::Memory.new
        V.write_channel_header(io, header)
        io.write_byte(94_u8)
        io.rewind
        V.read_channel_header(io).should eq(header)
        io.read_byte.should eq(94_u8)
      end
    end

    it "reads integers that are longer than needed" do
      io = IO::Memory.new("c0000000af3627e6".hexbytes + Bytes[0x40, 4, 1, 'x'.ord.to_u8, 0x80, 0, 0, 9])
      V.read_channel_header(io).should eq(V::ChannelHeader.new(4_u64, "x", 9_u64))
    end

    it "refuses another kind of stream" do
      expect_raises(Ciphr::SSH::ProtocolError, "not the stream") { V.read_channel_header(IO::Memory.new(Bytes[0, 0, 0])) }
    end

    it "refuses a header that ends early" do
      io = IO::Memory.new
      V.write_channel_header(io, V::ChannelHeader.new(0_u64, "session"))
      bytes = io.to_slice
      bytes.size.times do |size|
        expect_raises(Ciphr::SSH::ProtocolError, "ended") { V.read_channel_header(IO::Memory.new(bytes[0, size])) }
      end
    end

    it "refuses a long or invalid channel type" do
      start = "c0000000af3627e6".hexbytes + Bytes[0]
      expect_raises(Ciphr::SSH::ProtocolError, "too long") { V.read_channel_header(IO::Memory.new(start + Bytes[0x40, 65])) }
      expect_raises(Ciphr::SSH::ProtocolError, "invalid") { V.read_channel_header(IO::Memory.new(start + Bytes[1, 0xff, 0])) }
    end
  end

  describe ".write_message" do
    it "writes the messages of ssh3 0.1.7" do
      {
        V::Confirmation.new                                            => "405b80007530",
        V::Failure.new(2_u64, "no", "en")                              => "405c02026e6f02656e",
        V::Data.new("hi".to_slice)                                     => "405e026869",
        V::Data.new("hi".to_slice, V::STDERR)                          => "405f01026869",
        V::Request.new(V::Shell.new, want_reply: true)                 => "4062057368656c6c01",
        V::Request.new(V::Exec.new("ls"), true)                        => "40620465786563" + "01" + "026c73",
        V::Request.new(V::Subsystem.new("sftp"))                       => "40620973756273797374656d" + "00" + "0473667470",
        V::Request.new(V::ExitStatus.new(3_u64))                       => "40620b657869742d737461747573" + "00" + "03",
        V::Request.new(V::Signal.new("TERM"))                          => "4062067369676e616c" + "00" + "045445524d",
        V::Request.new(V::WindowChange.new(80, 24, 0, 0))              => "40620d77696e646f772d6368616e6765" + "00" + "40501800" + "00",
        V::Request.new(V::Pty.new("vt", 80, 24, 1, 2, Bytes[0]), true) => "4062077074792d726571" + "01" + "027674" + "405018" + "0102" + "0100",
        V::Request.new(V::ExitSignal.new("KILL", true, "x"))           => "40620b657869742d7369676e616c" + "00" + "044b494c4c" + "01" + "0178" + "00",
      }.each do |message, bytes|
        io = IO::Memory.new
        V.write_message(io, message)
        io.to_slice.hexstring.should eq(bytes)
      end
    end
  end

  describe ".read_message" do
    it "reads what .write_message has written, one after another" do
      messages = [
        V::Confirmation.new(1_u64),
        V::Failure.new(2_u64, "no"),
        V::Data.new(Bytes.new(300, 7_u8)),
        V::Data.new(Bytes.empty, V::STDERR),
        V::Request.new(V::Pty.new("xterm", 80, 24, 640, 480, Bytes[1, 0, 0, 0, 3, 0]), true),
        V::Request.new(V::Shell.new, true),
        V::Request.new(V::Exec.new("cat"), true),
        V::Request.new(V::Subsystem.new("sftp")),
        V::Request.new(V::WindowChange.new(100, 30, 0, 0)),
        V::Request.new(V::Signal.new("INT")),
        V::Request.new(V::ExitStatus.new(255_u64)),
        V::Request.new(V::ExitSignal.new("SEGV", false, "crashed", "en")),
      ] of V::Message
      io = IO::Memory.new
      messages.each { |message| V.write_message(io, message) }
      io.rewind
      messages.each { |message| V.read_message(io).should eq(message) }
      V.read_message(io).should eq(V::EndOfStream.new)
      V.read_message(io).should eq(V::EndOfStream.new)
    end

    it "takes any other byte than 0 for true" do
      message = V.read_message(IO::Memory.new("4062057368656c6c02".hexbytes))
      message.should eq(V::Request.new(V::Shell.new, true))
    end

    it "refuses the messages that 0.1.7 does not have" do
      [93, 96, 97, 99, 100, 90, 0].each do |type|
        expect_raises(Ciphr::SSH::ProtocolError, "unknown message #{type}") do
          V.read_message(IO::Memory.new(Bytes[0x40, type]))
        end
      end
    end

    it "refuses the requests that 0.1.7 does not have" do
      expect_raises(Ciphr::SSH::ProtocolError, %(unknown request "env")) do
        V.read_message(IO::Memory.new("4062".hexbytes + Bytes[3] + "env".to_slice + Bytes[0]))
      end
    end

    it "refuses a message that ends early" do
      io = IO::Memory.new
      V.write_message(io, V::Request.new(V::ExitSignal.new("KILL", true, "x", "en")))
      bytes = io.to_slice
      (1...bytes.size).each do |size|
        expect_raises(Ciphr::SSH::ProtocolError, "ended") { V.read_message(IO::Memory.new(bytes[0, size])) }
      end
    end

    it "refuses strings above the limit before it reads them" do
      io = IO::Memory.new
      V.write_message(io, V::Data.new(Bytes.new(11)))
      io.rewind
      expect_raises(Ciphr::SSH::ProtocolError, "11 bytes") { V.read_message(io, 10_u64) }
      io.rewind
      V.read_message(io, 11_u64).should eq(V::Data.new(Bytes.new(11)))
      # A size that could never be allocated
      expect_raises(Ciphr::SSH::ProtocolError) { V.read_message(IO::Memory.new("405e".hexbytes + Bytes.new(8, 0xff_u8))) }
    end

    it "refuses huge strings whatever the limit is" do
      io = IO::Memory.new("405e".hexbytes + Bytes[0xc0, 0, 0, 0, 0x80, 0, 0, 0])
      expect_raises(Ciphr::SSH::ProtocolError, "2147483648 bytes") { V.read_message(io, UInt64::MAX) }
    end

    it "refuses text that is not UTF-8, but takes any data" do
      expect_raises(Ciphr::SSH::ProtocolError, "not UTF-8") do
        V.read_message(IO::Memory.new("40620465786563".hexbytes + Bytes[0, 2, 0xff, 0xfe]))
      end
      V.read_message(IO::Memory.new("405e".hexbytes + Bytes[2, 0xff, 0xfe])).should eq(V::Data.new(Bytes[0xff, 0xfe]))
    end
  end
end
