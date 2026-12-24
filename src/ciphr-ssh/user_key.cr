require "ciphr/ed25519/public_key"
require "./wire"

module Ciphr::SSH
  # User keys and their signatures in the formats of RFC 8709.
  #
  # :nodoc:
  module UserKey
    TYPE = "ssh-ed25519"

    # Raises `ProtocolError` or `Ed25519::InvalidPublicKey` if invalid.
    def self.decode(blob : Bytes) : Ed25519::PublicKey
      reader = Reader.new(blob)
      raise ProtocolError.new("unexpected key type") unless reader.text == TYPE
      Ed25519::PublicKey.new(reader.string)
    end

    def self.verify(key : Ed25519::PublicKey, message : Bytes, signature : Bytes) : Bool
      reader = Reader.new(signature)
      reader.text == TYPE && key.verify(message, reader.string)
    end
  end
end
