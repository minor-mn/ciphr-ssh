require "base64"
require "ciphr/ed25519/private_key"
require "./aes256_ctr"
require "./bcrypt_pbkdf"
require "./public_key"

module Ciphr::SSH
  # The private key that a user logs in with, of the type `ssh-ed25519`.
  #
  # ```
  # key = Ciphr::SSH::UserKey.load("id_ed25519")
  # key.public_key.to_s # => "ssh-ed25519 AAAA..."
  # ```
  class UserKey
    private HEADER = "-----BEGIN OPENSSH PRIVATE KEY-----"
    private FOOTER = "-----END OPENSSH PRIVATE KEY-----"
    private MAGIC  = "openssh-key-v1\0"

    # A file with more would take minutes. The default is 24.
    private MAX_ROUNDS = 10_000

    getter public_key : PublicKey

    # Creates a random key.
    def self.generate : UserKey
      new(Ed25519::PrivateKey.generate.to_slice)
    end

    # Loads a key from a file in the format of OpenSSH, like `~/.ssh/id_ed25519`.
    #
    # The block is called for the passphrase, only if the key has one.
    #
    # Raises `InvalidKey`, also for a wrong passphrase, or `File::Error`.
    def self.load(path : String | Path, & : -> String) : UserKey
      parse(File.read(path)) { yield }
    end

    # :ditto:
    def self.load(path : String | Path, passphrase : String? = nil) : UserKey
      load(path) { passphrase || raise InvalidKey.new("the key has a passphrase") }
    end

    # Like `.load`, with the *content* of the file.
    def self.parse(content : String, & : -> String) : UserKey
      content = content.strip
      unless content.starts_with?(HEADER) && content.ends_with?(FOOTER)
        raise InvalidKey.new("not a private key in the format of OpenSSH")
      end

      reader = Reader.new(Base64.decode(content[HEADER.size...-FOOTER.size].gsub(/\s/, "")))
      raise InvalidKey.new("unknown format") unless reader.bytes(MAGIC.bytesize) == MAGIC.to_slice
      cipher = reader.text
      derivation = reader.text
      options = Reader.new(reader.string)
      raise InvalidKey.new("more than one key") unless reader.uint32 == 1
      type = Reader.new(reader.string).text
      raise InvalidKey.new("not an ssh-ed25519 key, but #{type}") unless type == PublicKey::ED25519
      data = reader.string

      case {cipher, derivation}
      when {"none", "none"}
        decode(data) || raise InvalidKey.new("malformed private key")
      when {"aes256-ctr", "bcrypt"}
        salt, rounds = options.string, options.uint32
        raise InvalidKey.new("too many rounds") unless 1 <= rounds <= MAX_ROUNDS
        secret = BcryptPBKDF.derive(yield, salt, rounds, 48)
        decode(AES256CTR.crypt(secret[0, 32], secret[32, 16], data)) || raise InvalidKey.new("wrong passphrase")
      else
        raise InvalidKey.new("unsupported encryption #{cipher}")
      end
    rescue ex : Base64::Error | ProtocolError
      raise InvalidKey.new("malformed private key: #{ex.message}")
    end

    # Returns `nil` if the data was not decrypted correctly.
    private def self.decode(data : Bytes) : UserKey?
      reader = Reader.new(data)
      return unless reader.uint32 == reader.uint32
      return unless reader.text == PublicKey::ED25519
      public_key, secret = reader.string, reader.string
      return unless secret.size == 64
      key = Ed25519::PrivateKey.new(secret[0, 32])
      new(secret[0, 32]) if key.public_key.to_slice == public_key
    end

    # Loads a key from the 32 bytes of `#to_slice`. Raises `InvalidKey`.
    def initialize(bytes : Bytes)
      raise InvalidKey.new("private key must be 32 bytes") unless bytes.size == Ed25519::PrivateKey::KEY_SIZE
      @key = Ed25519::PrivateKey.new(bytes)
      public_key = @key.public_key.to_slice
      @public_key = PublicKey.new(Writer.build do |w|
        w.string(PublicKey::ED25519)
        w.string(public_key)
      end)
    end

    # Returns the encoded signature of *message*, see `PublicKey#verify`.
    def sign(message : Bytes) : Bytes
      signature = @key.sign(message)
      Writer.build do |w|
        w.string(PublicKey::ED25519)
        w.string(signature)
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
