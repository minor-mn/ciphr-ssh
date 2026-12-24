require "spec"
require "../src/ciphr-ssh"

private alias SSH = Ciphr::SSH

describe Ciphr::SSH::Writer do
  it "encodes what the reader decodes" do
    message = SSH::Writer.build(7_u8) do |w|
      w.bool(true)
      w.uint32(1)
      w.uint64(2)
      w.string("text")
      w.names(["a", "b"])
    end
    reader = SSH::Reader.new(message)
    {reader.byte, reader.bool, reader.uint32, reader.uint64}.should eq({7, true, 1, 2})
    {reader.text, reader.names}.should eq({"text", ["a", "b"]})
    expect_raises(SSH::ProtocolError) { reader.byte }
  end

  # The first three are from RFC 4251, section 5.
  {
    ""                 => "00000000",
    "09a378f9b2e332a7" => "0000000809a378f9b2e332a7",
    "80"               => "000000020080",
    "000001"           => "0000000101",
  }.each do |value, encoded|
    it "encodes the integer #{value.inspect}" do
      SSH::Writer.build(&.mpint(value.hexbytes)).hexstring.should eq encoded
    end
  end
end

describe Ciphr::SSH::KeyExchange do
  SSH::KeyExchange::NAMES.each do |name|
    it "agrees on a secret with #{name}" do
      client = SSH::KeyExchange::Initiator.new(name)
      server_public, secret = SSH::KeyExchange.respond(name, client.public_value)
      client.finish(server_public).should eq secret
    end

    it "rejects invalid public values with #{name}" do
      client = SSH::KeyExchange::Initiator.new(name)
      {0, 32, 1120, 1216}.each do |size|
        expect_raises(SSH::ProtocolError) { SSH::KeyExchange.respond(name, Bytes.new(size)) }
        expect_raises(SSH::ProtocolError) { client.finish(Bytes.new(size)) }
      end
    end
  end
end

describe Ciphr::SSH::PacketCipher do
  SSH::PacketCipher::NAMES.each do |name|
    it "encrypts and authenticates with #{name}" do
      create = -> { SSH::PacketCipher.create(name) { |_, size| Bytes.new(size, &.to_u8) } }
      packet = Bytes.new(36, 1_u8)
      IO::ByteFormat::BigEndian.encode(32_u32, packet)
      encrypted = create.call.encrypt(3_u32, packet.dup)
      encrypted.size.should eq packet.size + SSH::PacketCipher::TAG_SIZE

      create.call.decrypt_length(3_u32, encrypted[0, 4].dup).should eq 32
      create.call.decrypt(3_u32, encrypted[0, 36].dup, encrypted[36, 16]).should eq packet[4..]

      damaged = encrypted[0, 36].dup
      damaged[20] ^= 1
      expect_raises(Ciphr::AuthenticationError) { create.call.decrypt(3_u32, damaged, encrypted[36, 16]) }
    end
  end
end
