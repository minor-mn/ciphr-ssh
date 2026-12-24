require "ciphr/digest/sha256"
require "ciphr/mlkem768/private_key"
require "ciphr/mlkem768/public_key"
require "ciphr/x25519/private_key"
require "./wire"

module Ciphr::SSH
  # The key exchange methods. All of them use SHA-256, and the messages of
  # RFC 5656, section 4.
  #
  # :nodoc:
  module KeyExchange
    HYBRID     = "mlkem768x25519-sha256"
    CURVE25519 = {"curve25519-sha256", "curve25519-sha256@libssh.org"}

    # In order of preference.
    NAMES = [HYBRID, *CURVE25519]

    # Returns the public value to send to the client, and the shared secret as
    # it is encoded in the exchange hash.
    def self.respond(name : String, client_public : Bytes) : {Bytes, Bytes}
      case name
      when HYBRID           then hybrid(client_public)
      when .in?(CURVE25519) then curve25519(client_public)
      else                       raise ArgumentError.new("unknown key exchange method #{name}")
      end
    rescue ex : X25519::InvalidPublicKey | MLKEM768::InvalidPublicKey
      raise ProtocolError.new(ex.message, ProtocolError::KEY_EXCHANGE_FAILED)
    end

    # The key of a client for one exchange.
    class Initiator
      # The public value to send to the server.
      getter public_value : Bytes

      @post_quantum_key : MLKEM768::PrivateKey?

      def initialize(name : String)
        @key = X25519::PrivateKey.generate
        @public_value = @key.public_key
        if name == HYBRID
          @post_quantum_key = key = MLKEM768::PrivateKey.generate
          @public_value = key.public_key.to_slice + @public_value
        end
      end

      # Returns the shared secret like `KeyExchange.respond`.
      def finish(server_public : Bytes) : Bytes
        unless post_quantum_key = @post_quantum_key
          secret = @key.shared_secret(server_public)
          return Writer.build(&.mpint(secret))
        end

        # X25519 checks the size of the rest.
        split = MLKEM768::CIPHERTEXT_SIZE
        raise ProtocolError.new("invalid public value", ProtocolError::KEY_EXCHANGE_FAILED) if server_public.size < split
        post_quantum_secret = post_quantum_key.decapsulate(server_public[0, split])
        Writer.build(&.string(KeyExchange.combine(post_quantum_secret, @key.shared_secret(server_public + split))))
      rescue ex : X25519::InvalidPublicKey
        raise ProtocolError.new(ex.message, ProtocolError::KEY_EXCHANGE_FAILED)
      end
    end

    # RFC 8731
    private def self.curve25519(client_public)
      key = X25519::PrivateKey.generate
      secret = key.shared_secret(client_public)
      {key.public_key, Writer.build(&.mpint(secret))}
    end

    # draft-ietf-sshm-mlkem-hybrid-kex: ML-KEM-768 and X25519, secure as long as
    # one of them is.
    private def self.hybrid(client_public)
      # X25519 checks the size of the rest.
      split = Math.min(MLKEM768::PUBLIC_KEY_SIZE, client_public.size)
      ciphertext, post_quantum_secret = MLKEM768::PublicKey.new(client_public[0, split]).encapsulate
      key = X25519::PrivateKey.generate
      classical_secret = key.shared_secret(client_public + split)

      {ciphertext + key.public_key, Writer.build(&.string(combine(post_quantum_secret, classical_secret)))}
    end

    protected def self.combine(post_quantum_secret : Bytes, classical_secret : Bytes) : Bytes
      Digest::SHA256.new.update(post_quantum_secret).update(classical_secret).final
    end
  end
end
