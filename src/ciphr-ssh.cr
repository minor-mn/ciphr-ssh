require "./ciphr-ssh/data_channel"
require "./ciphr-ssh/host_key"
require "./ciphr-ssh/known_hosts"
require "./ciphr-ssh/transport"
require "./ciphr-ssh/user_key"

# The parts of the SSH protocol that servers and clients have in common.
module Ciphr::SSH
  # Read from shard.yml at compile time.
  VERSION = {{ read_file("#{__DIR__}/../shard.yml").lines.find(&.starts_with?("version:")).split(":")[1].strip }}
end
