require "./error"

module Ciphr::SSH
  # Message numbers (RFC 4250, section 4.1).
  #
  # :nodoc:
  module Message
    DISCONNECT                =   1_u8
    IGNORE                    =   2_u8
    UNIMPLEMENTED             =   3_u8
    DEBUG                     =   4_u8
    SERVICE_REQUEST           =   5_u8
    SERVICE_ACCEPT            =   6_u8
    KEXINIT                   =  20_u8
    NEWKEYS                   =  21_u8
    KEX_ECDH_INIT             =  30_u8
    KEX_ECDH_REPLY            =  31_u8
    USERAUTH_REQUEST          =  50_u8
    USERAUTH_FAILURE          =  51_u8
    USERAUTH_SUCCESS          =  52_u8
    USERAUTH_BANNER           =  53_u8
    USERAUTH_PK_OK            =  60_u8
    GLOBAL_REQUEST            =  80_u8
    REQUEST_FAILURE           =  82_u8
    CHANNEL_OPEN              =  90_u8
    CHANNEL_OPEN_CONFIRMATION =  91_u8
    CHANNEL_OPEN_FAILURE      =  92_u8
    CHANNEL_WINDOW_ADJUST     =  93_u8
    CHANNEL_DATA              =  94_u8
    CHANNEL_EXTENDED_DATA     =  95_u8
    CHANNEL_EOF               =  96_u8
    CHANNEL_CLOSE             =  97_u8
    CHANNEL_REQUEST           =  98_u8
    CHANNEL_SUCCESS           =  99_u8
    CHANNEL_FAILURE           = 100_u8
  end

  # Decodes the data types of RFC 4251, section 5. Raises `ProtocolError` at the
  # end of the data.
  #
  # :nodoc:
  class Reader
    def initialize(@bytes : Bytes)
    end

    # Whether all data has been read.
    def empty? : Bool
      @bytes.empty?
    end

    def bytes(size : Int) : Bytes
      raise ProtocolError.new("message too short") if size > @bytes.size
      result = @bytes[0, size]
      @bytes += size
      result
    end

    def byte : UInt8
      bytes(1)[0]
    end

    def bool : Bool
      byte != 0
    end

    def uint32 : UInt32
      IO::ByteFormat::BigEndian.decode(UInt32, bytes(4))
    end

    def uint64 : UInt64
      IO::ByteFormat::BigEndian.decode(UInt64, bytes(8))
    end

    # The *string* type, which holds arbitrary bytes.
    def string : Bytes
      bytes(uint32)
    end

    def text : String
      String.new(string)
    end

    def names : Array(String)
      text.split(',', remove_empty: true)
    end
  end

  # Encodes the data types of RFC 4251, section 5.
  #
  # :nodoc:
  struct Writer
    def self.build(message : UInt8? = nil, &) : Bytes
      writer = new
      writer.byte(message) if message
      yield writer
      writer.to_slice
    end

    def initialize
      @io = IO::Memory.new
    end

    def bytes(value : Bytes) : Nil
      @io.write(value)
    end

    def byte(value : UInt8) : Nil
      @io.write_byte(value)
    end

    def bool(value : Bool) : Nil
      byte(value ? 1_u8 : 0_u8)
    end

    def uint32(value : Int) : Nil
      @io.write_bytes(value.to_u32, IO::ByteFormat::BigEndian)
    end

    def uint64(value : Int) : Nil
      @io.write_bytes(value.to_u64, IO::ByteFormat::BigEndian)
    end

    def string(value : Bytes) : Nil
      uint32(value.size)
      bytes(value)
    end

    def string(value : String) : Nil
      string(value.to_slice)
    end

    def names(value : Enumerable(String)) : Nil
      string(value.join(','))
    end

    # A non-negative *mpint* from a big-endian integer.
    def mpint(value : Bytes) : Nil
      while value[0]? == 0
        value += 1
      end
      if !value.empty? && value[0] >= 0x80
        uint32(value.size + 1)
        byte(0_u8)
        bytes(value)
      else
        string(value)
      end
    end

    def to_slice : Bytes
      @io.to_slice
    end
  end
end
