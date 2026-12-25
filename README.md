# ciphr-ssh

The parts of the SSH protocol that servers and clients have in common, in pure Crystal
and built on [ciphr](https://github.com/minor-mn/ciphr). To write a server, use
[ciphr-sshd](https://github.com/minor-mn/ciphr-sshd), and for a client,
[ciphr-sshc](https://github.com/minor-mn/ciphr-sshc).

## Keys

```crystal
require "ciphr-ssh"

# A line of authorized_keys or the content of id_ed25519.pub
key = Ciphr::SSH::PublicKey.parse("ssh-ed25519 AAAA... me@example")
key.type        # => "ssh-ed25519", or "ecdsa-sha2-nistp256"
key.fingerprint # => "SHA256:..."

# The key of a user, from a file in the format of OpenSSH
key = Ciphr::SSH::UserKey.load("id_ed25519", "passphrase") # raises Ciphr::SSH::InvalidKey
key.public_key

# Asks for the passphrase when it first signs, not for the public key
key = Ciphr::SSH::UserKey.load_locked("id_ed25519") { gets.to_s }

# The key of a server, stored as 32 bytes
key = Ciphr::SSH::HostKey.generate
key = Ciphr::SSH::HostKey.new(key.to_slice)

# The keys of known servers, by default in ~/.ssh/known_hosts
known_hosts = Ciphr::SSH::KnownHosts.new
known_hosts.check("example.com", 22, key.public_key) # => Known, Unknown, Changed or Revoked
known_hosts.add("example.com", 22, key.public_key)
```

## Protocol

| | |
|---|---|
| `Ciphr::SSH::Transport` | Encrypted packets and key exchanges, the base class of both sides |
| `Ciphr::SSH::DataChannel` | A channel as an `IO` with flow control, the base class of sessions |
| `Ciphr::SSH::KeyExchange` | `mlkem768x25519-sha256` (post-quantum) and `curve25519-sha256` |
| `Ciphr::SSH::PacketCipher` | `chacha20-poly1305@openssh.com` and `aes256-gcm@openssh.com` |
| `Ciphr::SSH::Reader`, `Writer` | The data types of messages |

## Development

```sh
crystal spec
```
