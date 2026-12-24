# ciphr-ssh

The parts of the SSH protocol that servers and clients have in common, in pure Crystal
and built on [ciphr](https://github.com/minor-mn/ciphr). To write a server, use
[ciphr-sshd](https://github.com/minor-mn/ciphr-sshd), and for a client,
[ciphr-sshc](https://github.com/minor-mn/ciphr-sshc).

| | |
|---|---|
| `Ciphr::SSH::Transport` | Encrypted packets and key exchanges, the base class of both sides |
| `Ciphr::SSH::DataChannel` | A channel as an `IO` with flow control, the base class of sessions |
| `Ciphr::SSH::KeyExchange` | `mlkem768x25519-sha256` (post-quantum) and `curve25519-sha256` |
| `Ciphr::SSH::PacketCipher` | `chacha20-poly1305@openssh.com` and `aes256-gcm@openssh.com` |
| `Ciphr::SSH::UserKey` | The format of `ssh-ed25519` keys and signatures |
| `Ciphr::SSH::Reader`, `Writer` | The data types of messages |

## Development

```sh
crystal spec
```
