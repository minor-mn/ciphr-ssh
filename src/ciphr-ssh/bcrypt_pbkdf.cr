require "ciphr/digest/sha512"
require "crypto/bcrypt"

module Ciphr::SSH
  # The key derivation of OpenSSH for private keys with a passphrase: PBKDF2
  # with a variant of bcrypt, whose output is spread over the key.
  #
  # :nodoc:
  module BcryptPBKDF
    BLOCK_SIZE = 32

    def self.derive(password : String, salt : Bytes, rounds : Int, size : Int32) : Bytes
      key = Bytes.new(size)
      hashed_password = Digest::SHA512.digest(password)
      blocks = (size + BLOCK_SIZE - 1) // BLOCK_SIZE

      blocks.times do |index|
        number = Bytes.new(4)
        IO::ByteFormat::BigEndian.encode((index + 1).to_u32, number)
        hash = hash(hashed_password, Digest::SHA512.new.update(salt).update(number).final)
        sum = hash.dup
        (rounds - 1).times do
          hash = hash(hashed_password, Digest::SHA512.digest(hash))
          BLOCK_SIZE.times { |i| sum[i] ^= hash[i] }
        end

        BLOCK_SIZE.times do |i|
          position = i * blocks + index
          key[position] = sum[i] if position < size
        end
      end
      key
    end

    private def self.hash(password : Bytes, salt : Bytes) : Bytes
      blowfish = Blowfish.new
      blowfish.expand_key(password, salt)
      64.times do
        blowfish.expand_key(salt)
        blowfish.expand_key(password)
      end

      text = "OxychromaticBlowfishSwatDynamite".to_slice
      result = Bytes.new(BLOCK_SIZE)
      0.step(to: BLOCK_SIZE - 1, by: 8) do |i|
        left = IO::ByteFormat::BigEndian.decode(UInt32, text[i, 4])
        right = IO::ByteFormat::BigEndian.decode(UInt32, text[i + 4, 4])
        64.times { left, right = blowfish.encrypt_pair(left, right) }
        IO::ByteFormat::LittleEndian.encode(left, result[i, 4])
        IO::ByteFormat::LittleEndian.encode(right, result[i + 4, 4])
      end
      result
    end

    private class Blowfish < Crypto::Blowfish
      # The key schedule of bcrypt, which mixes the salt in.
      def expand_key(key : Bytes, salt : Bytes) : Nil
        18.times { |i| @p.to_unsafe[i] ^= word(key, i) }

        left = right = 0_u32
        index = 0
        { {@p.to_unsafe, 18}, {@s.to_unsafe, 1024} }.each do |words, size|
          0.step(to: size - 1, by: 2) do |i|
            left ^= word(salt, index)
            right ^= word(salt, index + 1)
            index += 2
            left, right = encrypt_pair(left, right)
            words[i] = left
            words[i + 1] = right
          end
        end
      end

      # Both are 64 bytes.
      private def word(bytes : Bytes, index : Int32) : UInt32
        IO::ByteFormat::BigEndian.decode(UInt32, bytes[4 * (index % 16), 4])
      end
    end
  end
end
