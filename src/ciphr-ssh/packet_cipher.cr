require "ciphr/aes256_gcm"
require "ciphr/openssh_chacha20_poly1305"
require "./error"

module Ciphr::SSH
  # Encrypts or decrypts packets in one direction. The length field of a packet
  # is authenticated, but not part of the padded size.
  #
  # :nodoc:
  abstract class PacketCipher
    TAG_SIZE = 16

    # In order of preference. ChaCha20 always runs in constant time and needs no
    # special instructions.
    NAMES = {ChaCha20Poly1305Cipher::NAME, AES256GCMCipher::NAME}.select do |name|
      name != AES256GCMCipher::NAME || AES256GCM.supported?
    end

    # Yields the letters and sizes of the key and the nonce to a block that
    # derives them.
    def self.create(name : String, & : Symbol, Int32 -> Bytes) : PacketCipher
      case name
      when AES256GCMCipher::NAME
        AES256GCMCipher.new(yield(:key, AES256GCM::KEY_SIZE), yield(:nonce, AES256GCM::NONCE_SIZE))
      when ChaCha20Poly1305Cipher::NAME
        ChaCha20Poly1305Cipher.new(yield(:key, OpenSSHChaCha20Poly1305::KEY_SIZE))
      else
        raise ArgumentError.new("unknown cipher #{name}")
      end
    end

    # The packet size without the length field is a multiple of it.
    abstract def block_size : Int32

    # Returns the encrypted *packet*, which starts with its length, and the tag.
    abstract def encrypt(sequence : UInt32, packet : Bytes) : Bytes

    # Decrypts the length field, which is not authenticated yet.
    abstract def decrypt_length(sequence : UInt32, length : Bytes) : UInt32

    # Decrypts what follows the length field of *packet*.
    abstract def decrypt(sequence : UInt32, packet : Bytes, tag : Bytes) : Bytes
  end

  # `aes256-gcm@openssh.com`: AES-256-GCM as in RFC 5647, with the packet length
  # as associated data.
  #
  # :nodoc:
  class AES256GCMCipher < PacketCipher
    NAME = "aes256-gcm@openssh.com"

    @nonce : Bytes

    def initialize(key : Bytes, nonce : Bytes)
      @box = AES256GCM.new(key)
      @nonce = nonce.dup
    end

    def block_size : Int32
      16
    end

    def encrypt(sequence : UInt32, packet : Bytes) : Bytes
      ciphertext, tag = @box.encrypt(@nonce, packet + 4, packet[0, 4])
      advance
      result = Bytes.new(packet.size + TAG_SIZE)
      packet[0, 4].copy_to(result)
      ciphertext.copy_to(result + 4)
      tag.copy_to(result + packet.size)
      result
    end

    def decrypt_length(sequence : UInt32, length : Bytes) : UInt32
      IO::ByteFormat::BigEndian.decode(UInt32, length)
    end

    def decrypt(sequence : UInt32, packet : Bytes, tag : Bytes) : Bytes
      plaintext = @box.decrypt(@nonce, packet + 4, tag, packet[0, 4])
      advance
      plaintext
    end

    # The last 8 bytes of the nonce count the packets.
    private def advance : Nil
      counter = @nonce[4, 8]
      value = IO::ByteFormat::BigEndian.decode(UInt64, counter)
      IO::ByteFormat::BigEndian.encode(value &+ 1, counter)
    end
  end

  # `chacha20-poly1305@openssh.com`
  #
  # :nodoc:
  class ChaCha20Poly1305Cipher < PacketCipher
    NAME = "chacha20-poly1305@openssh.com"

    def initialize(key : Bytes)
      @box = OpenSSHChaCha20Poly1305.new(key)
    end

    def block_size : Int32
      8
    end

    def encrypt(sequence : UInt32, packet : Bytes) : Bytes
      @box.encrypt(sequence, packet)
    end

    def decrypt_length(sequence : UInt32, length : Bytes) : UInt32
      @box.decrypt_length(sequence, length)
    end

    def decrypt(sequence : UInt32, packet : Bytes, tag : Bytes) : Bytes
      @box.decrypt(sequence, packet, tag)
    end
  end
end
