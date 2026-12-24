require "./spec_helper"

private LINE = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAINdamAGCsQq31Uv+08lkBzoO4XLz2qYjJa8CGmj3B1Ea"

describe Ciphr::SSH::PublicKey do
  it "parses lines and writes them" do
    key = Ciphr::SSH::PublicKey.parse("#{LINE} me@host\n")
    key.type.should eq "ssh-ed25519"
    key.to_s.should eq LINE
    key.should eq Ciphr::SSH::PublicKey.parse(LINE)

    key = Ciphr::SSH::HostKey.generate.public_key
    key.type.should eq "ecdsa-sha2-nistp256"
    Ciphr::SSH::PublicKey.parse(key.to_s).should eq key
  end

  it "has the fingerprint of ssh-keygen" do
    key = Ciphr::SSH::PublicKey.parse(File.read("#{__DIR__}/fixtures/plain.pub"))
    key.fingerprint.should eq "SHA256:Isfr88WMQU5vokiKmpS8Wb4IHbu5nr5ZdWOa1njSN3w"
  end

  it "rejects malformed keys" do
    ecdsa = Ciphr::SSH::HostKey.generate.public_key
    trailing = Base64.strict_encode(ecdsa.blob + Bytes[0])
    {
      "", "ssh-ed25519", "ssh-ed25519 !", "ssh-rsa #{LINE.split[1]}", LINE[0..-9],
      "no-pty #{LINE}", "# #{LINE}", "ssh-ed25519 #{ecdsa.to_s.split[1]}", "ecdsa-sha2-nistp256 #{trailing}",
    }.each do |line|
      expect_raises(Ciphr::SSH::InvalidKey) { Ciphr::SSH::PublicKey.parse(line) }
    end
  end

  it "verifies signatures" do
    message = "message".to_slice
    {Ciphr::SSH::HostKey.generate, Ciphr::SSH::UserKey.generate}.each do |key|
      20.times do # The size of ECDSA signatures varies.
        signature = key.sign(message)
        key.public_key.verify(message, signature).should be_true
        key.public_key.verify("other".to_slice, signature).should be_false
        key.public_key.verify(message, signature[0..-2]).should be_false
      end
      key.public_key.verify(message, Bytes.empty).should be_false
      Ciphr::SSH::UserKey.generate.public_key.verify(message, key.sign(message)).should be_false
    end
  end
end

describe Ciphr::SSH::HostKey do
  it "loads the bytes of a key and hides them from inspect" do
    key = Ciphr::SSH::HostKey.generate
    Ciphr::SSH::HostKey.new(key.to_slice).public_key.should eq key.public_key
    key.inspect.should eq "#<Ciphr::SSH::HostKey #{key.public_key.fingerprint}>"
    {Bytes.new(32), Bytes.new(31, 1_u8)}.each do |bytes|
      expect_raises(Ciphr::SSH::InvalidKey) { Ciphr::SSH::HostKey.new(bytes) }
    end
  end
end
