require "./spec_helper"

private def ecdsa_key : Ciphr::SSH::PublicKey
  Ciphr::SSH::HostKey.generate.public_key
end

private def ed25519_key : Ciphr::SSH::PublicKey
  Ciphr::SSH::UserKey.generate.public_key
end

private def with_file(content : String, &)
  path = File.tempname("known_hosts")
  File.write(path, content)
  yield Ciphr::SSH::KnownHosts.new(path), path
ensure
  File.delete?(path) if path
end

describe Ciphr::SSH::KnownHosts do
  it "adds and finds keys" do
    directory = File.tempname
    path = File.join(directory, "known_hosts")
    known_hosts = Ciphr::SSH::KnownHosts.new(path)
    key = ecdsa_key
    known_hosts.check("host", 22, key).unknown?.should be_true
    known_hosts.add("Host", 22, key)
    known_hosts.add("host", 2222, key)
    File.read(path).should eq "host #{key}\n[host]:2222 #{key}\n"
    known_hosts.check("host", 22, key).known?.should be_true
    known_hosts.check("HOST", 2222, key).known?.should be_true
    known_hosts.check("host", 2223, key).unknown?.should be_true
    known_hosts.check("host", 22, ecdsa_key).changed?.should be_true
  ensure
    File.delete?(path) if path
    Dir.delete?(directory) if directory
  end

  it "keeps lines without a line break at the end" do
    with_file("# comment") do |known_hosts, path|
      key = ecdsa_key
      known_hosts.add("host", 22, key)
      File.read(path).should eq "# comment\nhost #{key}\n"
    end
  end

  it "matches patterns, lists and markers" do
    key, revoked = ecdsa_key, ecdsa_key
    with_file("a,*.example.com,!bad.example.com,10.0.0.? #{key} comment\n@revoked * #{revoked}\n@cert-authority * #{key}\n\nx y\n") do |known_hosts, _|
      {"a", "www.example.com", "10.0.0.1"}.each { |host| known_hosts.check(host, 22, key).known?.should be_true }
      {"b", "bad.example.com", "wwwxexample.com", "10.0.0.11"}.each { |host| known_hosts.check(host, 22, key).unknown?.should be_true }
      known_hosts.check("a", 22, revoked).revoked?.should be_true
    end
  end

  it "matches hashed names" do
    key = ecdsa_key
    # Made with ssh-keygen -H for the name [example.com]:2222
    with_file("|1|8U8oppLHuTKAefL1BtfFjLJn1nQ=|yqjbJICpEAi3IlQ++QOyNG2RsHU= #{key}\n") do |known_hosts, _|
      known_hosts.check("example.com", 2222, key).known?.should be_true
      known_hosts.check("example.com", 22, key).unknown?.should be_true
    end
  end

  it "prefers the types of known keys" do
    ecdsa, ed25519 = ecdsa_key, ed25519_key
    with_file("a #{ecdsa}\nb #{ed25519}\nc ssh-rsa AAAA\n") do |known_hosts, _|
      known_hosts.types("a", 22).should eq ["ecdsa-sha2-nistp256", "ssh-ed25519"]
      {"b", "c", "d"}.each { |host| known_hosts.types(host, 22).should eq ["ssh-ed25519", "ecdsa-sha2-nistp256"] }
      # The server does not have the known key any more.
      known_hosts.check("a", 22, ed25519).changed?.should be_true
      known_hosts.check("c", 22, ed25519).unknown?.should be_true
    end
  end
end
