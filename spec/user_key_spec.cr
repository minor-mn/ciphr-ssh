require "./spec_helper"

private def fixture(name : String) : String
  "#{__DIR__}/fixtures/#{name}"
end

private def public_key(name : String) : Ciphr::SSH::PublicKey
  Ciphr::SSH::PublicKey.parse(File.read(fixture("#{name}.pub")))
end

# The keys in `fixtures` were made with ssh-keygen, only for these specs.
describe Ciphr::SSH::UserKey do
  it "loads a key" do
    key = Ciphr::SSH::UserKey.load(fixture("plain")) { fail "no passphrase needed" }
    key.public_key.should eq public_key("plain")
  end

  it "loads a key with a passphrase" do
    key = Ciphr::SSH::UserKey.load(fixture("encrypted"), "pass phrase")
    key.public_key.should eq public_key("encrypted")
    Ciphr::SSH::UserKey.load(fixture("encrypted")) { "pass phrase" }.public_key.should eq public_key("encrypted")
  end

  it "asks for the passphrase only when the key is needed" do
    asked = 0
    key = Ciphr::SSH::UserKey.load_locked(fixture("encrypted")) { asked += 1; "pass phrase" }
    key.public_key.should eq public_key("encrypted")
    {key.locked?, asked}.should eq({true, 0})
    2.times { key.public_key.verify("a".to_slice, key.sign("a".to_slice)).should be_true }
    {key.locked?, asked}.should eq({false, 1})

    key = Ciphr::SSH::UserKey.load_locked(fixture("encrypted")) { "x" }
    expect_raises(Ciphr::SSH::InvalidKey, "wrong passphrase") { key.sign(Bytes.empty) }
    key.locked?.should be_true
    Ciphr::SSH::UserKey.load_locked(fixture("plain")) { fail "no passphrase needed" }.locked?.should be_false
  end

  it "rejects a missing or wrong passphrase" do
    expect_raises(Ciphr::SSH::InvalidKey, "has a passphrase") { Ciphr::SSH::UserKey.load(fixture("encrypted")) }
    expect_raises(Ciphr::SSH::InvalidKey, "wrong passphrase") { Ciphr::SSH::UserKey.load(fixture("encrypted"), "x") }
  end

  it "rejects other files" do
    expect_raises(Ciphr::SSH::InvalidKey, "ecdsa") { Ciphr::SSH::UserKey.load(fixture("ecdsa")) }
    expect_raises(Ciphr::SSH::InvalidKey) { Ciphr::SSH::UserKey.load(fixture("plain.pub")) }
    expect_raises(File::NotFoundError) { Ciphr::SSH::UserKey.load(fixture("missing")) }
    lines = File.read_lines(fixture("plain"))
    expect_raises(Ciphr::SSH::InvalidKey) { Ciphr::SSH::UserKey.parse((lines[0..1] + lines[-1..]).join('\n')) { "" } }
  end
end

describe Ciphr::SSH::AES256CTR do
  it "matches NIST SP 800-38A, F.5.5" do
    key = "603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4".hexbytes
    counter = "f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff".hexbytes
    data = "6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51".hexbytes
    Ciphr::SSH::AES256CTR.crypt(key, counter, data).hexstring.should eq(
      "601ec313775789a5b7a7f504bbf3d228f443e3ca4d62b59aca84e990cacaf5c5")
  end
end
