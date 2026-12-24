require "ciphr/p256/private_key"
require "./public_key"

module Ciphr::SSH
  # The private key that a server identifies itself with, of the type
  # `ecdsa-sha2-nistp256`.
  #
  # ```
  # key = Ciphr::SSH::HostKey.generate
  # key = Ciphr::SSH::HostKey.new(key.to_slice)
  # ```
  class HostKey
    getter public_key : PublicKey

    # Creates a random key.
    def self.generate : HostKey
      new(P256::PrivateKey.generate.to_slice)
    end

    # Loads a key from the 32 bytes of `#to_slice`. Raises `InvalidKey`.
    def initialize(bytes : Bytes)
      @key = HostKey.load(bytes)
      public_key = @key.public_key
      @public_key = PublicKey.new(Writer.build do |w|
        w.string(PublicKey::ECDSA)
        w.string("nistp256")
        w.uint32(65)
        w.byte(4_u8) # uncompressed point
        w.bytes(public_key.x)
        w.bytes(public_key.y)
      end)
    end

    protected def self.load(bytes : Bytes) : P256::PrivateKey
      P256::PrivateKey.new(bytes)
    rescue ex : P256::InvalidPrivateKey
      raise InvalidKey.new(ex.message)
    end

    # Returns the encoded signature of *message*, see `PublicKey#verify`.
    def sign(message : Bytes) : Bytes
      signature = @key.sign(message)
      Writer.build do |w|
        w.string(PublicKey::ECDSA)
        w.string(Writer.build do |inner|
          inner.mpint(signature[0, 32])
          inner.mpint(signature[32, 32])
        end)
      end
    end

    # Returns the 32 secret bytes of the key.
    def to_slice : Bytes
      @key.to_slice
    end

    # Hides the key.
    def inspect(io : IO) : Nil
      io << "#<" << self.class << ' ' << @public_key.fingerprint << '>'
    end

    # :ditto:
    def to_s(io : IO) : Nil
      inspect(io)
    end
  end
end
