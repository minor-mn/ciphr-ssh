module Ciphr::SSH
  # Raised when the other side violates the protocol. Ends the connection.
  #
  # :nodoc:
  class ProtocolError < Exception
    # The reason code of the disconnect message (RFC 4253, section 11.1).
    getter reason : UInt32

    PROTOCOL_ERROR      =  2_u32
    KEY_EXCHANGE_FAILED =  3_u32
    MAC_ERROR           =  5_u32
    NO_MORE_AUTH        = 14_u32

    def initialize(message, @reason = PROTOCOL_ERROR)
      super(message)
    end
  end

  # Raised when a key is malformed or not supported.
  class InvalidKey < Exception
  end

  # Raised when the other side ends the connection.
  #
  # :nodoc:
  class Disconnected < Exception
  end
end
