require "base64"
require "ciphr/digest/sha256"
require "ciphr/ed25519/public_key"
require "ciphr/p256/public_key"
require "./error"
require "./wire"

module Ciphr::SSH
  # The public key of a user or a server: `ssh-ed25519` (RFC 8709) or
  # `ecdsa-sha2-nistp256` (RFC 5656).
  #
  # ```
  # key = Ciphr::SSH::PublicKey.parse("ssh-ed25519 AAAA... me@example")
  # key.type        # => "ssh-ed25519"
  # key.fingerprint # => "SHA256:..."
  # ```
  class PublicKey
    ED25519 = "ssh-ed25519"
    ECDSA   = "ecdsa-sha2-nistp256"

    # The supported types, in order of preference.
    TYPES = [ED25519, ECDSA]

    getter type : String

    # The encoded key, which files contain in Base64.
    getter blob : Bytes

    @key : Ed25519::PublicKey | P256::PublicKey

    # Parses a line of `id_ed25519.pub`, or of `authorized_keys` without options:
    # the type, the Base64 and optionally a comment.
    #
    # Raises `InvalidKey`.
    def self.parse(line : String) : PublicKey
      fields = line.split(limit: 3)
      raise InvalidKey.new("malformed public key") if fields.size < 2
      raise InvalidKey.new("unsupported type of key: #{fields[0]}") unless fields[0].in?(TYPES)
      key = new(Base64.decode(fields[1]))
      raise InvalidKey.new("the key is not of the type #{fields[0]}") unless key.type == fields[0]
      key
    rescue ex : Base64::Error
      raise InvalidKey.new("malformed public key: #{ex.message}")
    end

    # Decodes a *blob*. Raises `InvalidKey`.
    def initialize(blob : Bytes)
      @blob = blob.dup
      @type, @key = PublicKey.decode(@blob)
    end

    protected def self.decode(blob : Bytes) : {String, Ed25519::PublicKey | P256::PublicKey}
      reader = Reader.new(blob)
      type = reader.text
      key = case type
            when ED25519
              Ed25519::PublicKey.new(reader.string)
            when ECDSA
              curve, point = reader.text, reader.string
              # Only uncompressed points
              raise InvalidKey.new("malformed public key") unless curve == "nistp256" && point.size == 65 && point[0] == 4
              P256::PublicKey.new(point[1, 32], point[33, 32])
            else
              raise InvalidKey.new("unsupported type of key: #{type}")
            end
      # Keys are compared by their blobs, so there must be only one for a key.
      raise InvalidKey.new("malformed public key") unless reader.empty?
      {type, key}
    rescue ex : ProtocolError | Ed25519::InvalidPublicKey | P256::InvalidPublicKey
      raise InvalidKey.new("malformed public key: #{ex.message}")
    end

    # Returns the fingerprint as `ssh` shows it: `SHA256:...`.
    def fingerprint : String
      "SHA256:" + Base64.strict_encode(Digest::SHA256.digest(@blob)).rstrip('=')
    end

    # Writes the type and the Base64, as in files.
    def to_s(io : IO) : Nil
      io << @type << ' ' << Base64.strict_encode(@blob)
    end

    # Verifies an encoded *signature* of *message*, see `UserKey#sign`.
    def verify(message : Bytes, signature : Bytes) : Bool
      reader = Reader.new(signature)
      return false unless reader.text == @type
      value = reader.string

      case key = @key
      in Ed25519::PublicKey
        key.verify(message, value)
      in P256::PublicKey
        numbers = Reader.new(value)
        r, s = integer(numbers.string), integer(numbers.string)
        return false unless r && s
        key.verify(message, r + s)
      end
    rescue ProtocolError
      false
    end

    def_equals_and_hash @blob

    # Decodes a non-negative *mpint* of at most 256 bits.
    private def integer(bytes : Bytes) : Bytes?
      bytes += 1 if bytes.size == 33 && bytes[0] == 0
      return if bytes.size > 32
      result = Bytes.new(32)
      bytes.copy_to(result + (32 - bytes.size))
      result
    end
  end
end
