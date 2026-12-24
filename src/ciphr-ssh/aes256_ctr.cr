module Ciphr::SSH
  # AES-256 in counter mode, for private key files only: it is slow, and the
  # time depends on the key, which nobody can measure here.
  #
  # :nodoc:
  module AES256CTR
    ROUNDS = 14

    private SBOX = begin
      sbox = Bytes.new(256)
      p = q = 1_u8
      loop do
        # p runs through all values (times 3), and q through their inverses.
        p = p ^ double(p)
        q ^= q << 1
        q ^= q << 2
        q ^= q << 4
        q ^= 0x09 if q >= 0x80
        sbox[p] = q ^ q.rotate_left(1) ^ q.rotate_left(2) ^ q.rotate_left(3) ^ q.rotate_left(4) ^ 0x63
        break if p == 1
      end
      sbox[0] = 0x63
      sbox
    end

    # Encrypts or decrypts *data* with a 32-byte key and a 16-byte counter.
    def self.crypt(key : Bytes, counter : Bytes, data : Bytes) : Bytes
      raise ArgumentError.new("wrong size of key or counter") unless key.size == 32 && counter.size == 16
      keys = expand(key)
      counter = counter.dup
      result = data.dup
      0.step(to: data.size - 1, by: 16) do |start|
        stream = encrypt(keys, counter)
        Math.min(16, data.size - start).times { |i| result[start + i] ^= stream[i] }
        15.downto(0) do |i|
          counter[i] &+= 1
          break unless counter[i] == 0
        end
      end
      result
    end

    private def self.double(value : UInt8) : UInt8
      (value << 1) ^ (value >= 0x80 ? 0x1b_u8 : 0_u8)
    end

    private def self.expand(key : Bytes) : Bytes
      keys = Bytes.new(16 * (ROUNDS + 1))
      key.copy_to(keys)
      constant = 1_u8
      32.step(to: keys.size - 1, by: 4) do |i|
        word = StaticArray(UInt8, 4).new { |j| keys[i - 4 + j] }
        if i % 32 == 0
          word = StaticArray[SBOX[word[1]] ^ constant, SBOX[word[2]], SBOX[word[3]], SBOX[word[0]]]
          constant = double(constant)
        elsif i % 32 == 16
          word = word.map { |byte| SBOX[byte] }
        end
        4.times { |j| keys[i + j] = keys[i - 32 + j] ^ word[j] }
      end
      keys
    end

    private def self.encrypt(keys : Bytes, block : Bytes) : Bytes
      state = Bytes.new(16) { |i| block[i] ^ keys[i] }
      1.upto(ROUNDS) do |round|
        # SubBytes and ShiftRows
        state = Bytes.new(16) { |i| SBOX[state[(i + 4 * (i % 4)) % 16]] }
        unless round == ROUNDS
          4.times do |j|
            column = state[4 * j, 4]
            a = StaticArray(UInt8, 4).new { |i| column[i] }
            sum = a[0] ^ a[1] ^ a[2] ^ a[3]
            4.times { |i| column[i] = a[i] ^ sum ^ double(a[i] ^ a[(i + 1) % 4]) }
          end
        end
        16.times { |i| state[i] ^= keys[16 * round + i] }
      end
      state
    end
  end
end
