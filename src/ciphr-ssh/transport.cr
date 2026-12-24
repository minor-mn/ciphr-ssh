require "random/secure"
require "ciphr/digest/sha256"
require "./key_exchange"
require "./monitor"
require "./packet_cipher"
require "./wire"

module Ciphr::SSH
  # The transport layer (RFC 4253): encrypted packets and key exchanges.
  #
  # The subclasses are the two sides of a connection.
  #
  # One fiber calls `#handshake` and then `#read` in a loop, which also runs the
  # key exchanges. Any fiber may call `#send`.
  #
  # :nodoc:
  abstract class Transport
    # Both sides must accept packets of 35000 bytes.
    MAX_PACKET_SIZE = 64 * 1024

    # Keys are replaced after this many bytes in one direction.
    REKEY_AFTER = 1_i64 << 30

    # Replies that may wait for the end of a key exchange.
    MAX_QUEUE_SIZE = 1024

    # The countermeasure to prefix truncation (Terrapin) of OpenSSH.
    STRICT_CLIENT = "kex-strict-c-v00@openssh.com"
    STRICT_SERVER = "kex-strict-s-v00@openssh.com"

    # Never used, because the ciphers authenticate by themselves, but some
    # clients require a common MAC.
    MAC = "hmac-sha2-256"

    # The exchange hash of the first key exchange.
    getter session_id = Bytes.empty

    @peer_identification = ""
    @strict = false
    @received = 0_i64
    @receive_sequence = 0_u32
    @receive_cipher : PacketCipher?

    # The negotiated ciphers, to receive and to send.
    @cipher_names = {"", ""}

    # The fields below are protected by the monitor.
    @monitor = Monitor.new
    @closed = false
    @sent = 0_i64
    @send_sequence = 0_u32
    @send_cipher : PacketCipher?
    @queue = [] of Bytes
    @own_init = Bytes.empty

    # From sending KEXINIT to receiving NEWKEYS.
    @exchanging = false

    # From sending KEXINIT to sending NEWKEYS, when only messages of the key
    # exchange may be sent.
    @blocked = false

    def initialize(@io : IO, @rekey_after : Int64 = REKEY_AFTER)
    end

    private abstract def client? : Bool

    # The first line of this side, without the line break.
    private abstract def identification : String

    # The supported types of host keys, in order of preference.
    private abstract def host_key_types : Enumerable(String)

    # Runs a key exchange after the KEXINIT messages. Returns the shared secret,
    # as it is encoded in the exchange hash, and the hash.
    private abstract def agree(name : String, host_key_type : String, peer_init : Bytes) : {Bytes, Bytes}

    # Exchanges the identification strings and the first keys.
    def handshake : Nil
      @io.write("#{identification}\r\n".to_slice)
      @io.flush
      @peer_identification = read_identification
      start_key_exchange
      exchange_keys(read_key_exchange_message(Message::KEXINIT))
    end

    # Returns the next message for the upper layers.
    def read : Bytes
      loop do
        start_key_exchange if @received >= @rekey_after
        message = read_packet
        case message[0]
        when Message::DISCONNECT
          disconnected(message)
        when Message::IGNORE, Message::DEBUG, Message::UNIMPLEMENTED
          # Nothing to do
        when Message::KEXINIT
          exchange_keys(message)
        when 20..49
          raise ProtocolError.new("unexpected key exchange message #{message[0]}")
        else
          return message
        end
      end
    end

    # Sends a message, after waiting for the end of a running key exchange.
    #
    # Raises `IO::Error` if the connection is closed.
    def send(message : Bytes) : Nil
      rekey = @monitor.synchronize do
        while @blocked && !@closed
          @monitor.wait
        end
        write_packet(message)
        @sent >= @rekey_after
      end
      start_key_exchange if rekey
    end

    # Like `#send`, for the fiber that calls `#read`: it must not wait for a key
    # exchange that it runs itself, so the message is sent later.
    def reply(message : Bytes) : Nil
      @monitor.synchronize do
        if @blocked
          raise ProtocolError.new("too many requests") if @queue.size >= MAX_QUEUE_SIZE
          @queue << message
        else
          write_packet(message)
        end
      end
    end

    # Rejects the message that was just read.
    def unimplemented : Nil
      reply(Writer.build(Message::UNIMPLEMENTED, &.uint32(@receive_sequence &- 1)))
    end

    # Tells the other side why the connection ends.
    def disconnect(reason : UInt32, description : String) : Nil
      message = Writer.build(Message::DISCONNECT) do |w|
        w.uint32(reason)
        w.string(description)
        w.string("")
      end
      @monitor.synchronize { write_packet(message) }
    end

    def close : Nil
      # First, to interrupt a fiber that writes with the monitor locked
      @io.close
    rescue IO::Error
    ensure
      @monitor.synchronize do
        @closed = true
        @monitor.broadcast
      end
    end

    private def disconnected(message : Bytes) : NoReturn
      reader = Reader.new(message[1..])
      reader.uint32
      raise Disconnected.new(reader.text)
    end

    private def read_identification : String
      line = @io.gets('\n', limit: 255, chomp: false)
      raise Disconnected.new unless line
      unless line.ends_with?('\n') && line.starts_with?("SSH-2.0-")
        raise ProtocolError.new("invalid identification string")
      end
      line.chomp
    end

    private def start_key_exchange : Nil
      @monitor.synchronize do
        return if @exchanging
        @exchanging = @blocked = true

        key_exchanges = KeyExchange::NAMES
        key_exchanges += [client? ? STRICT_CLIENT : STRICT_SERVER] if @session_id.empty?
        @own_init = Writer.build(Message::KEXINIT) do |w|
          w.bytes(Random::Secure.random_bytes(16))
          w.names(key_exchanges)
          w.names(host_key_types)
          2.times { w.names(PacketCipher::NAMES) }
          2.times { w.string(MAC) }
          2.times { w.string("none") } # compression
          2.times { w.string("") }     # languages
          w.bool(false)
          w.uint32(0)
        end
        write_packet(@own_init)
      end
    end

    private def exchange_keys(peer_init : Bytes) : Nil
      start_key_exchange

      name, host_key_type = negotiate(peer_init)
      secret, hash = agree(name, host_key_type, peer_init)
      @session_id = hash if @session_id.empty?
      from_client = {'C', 'A'}
      from_server = {'D', 'B'}

      @monitor.synchronize do
        write_packet(Bytes[Message::NEWKEYS])
        @send_cipher = cipher(@cipher_names[1], secret, hash, *(client? ? from_client : from_server))
        @send_sequence = 0_u32 if @strict
        @sent = 0

        @blocked = false
        @queue.each { |message| write_packet(message) }
        @queue.clear
        @monitor.broadcast
      end

      read_key_exchange_message(Message::NEWKEYS)
      @receive_cipher = cipher(@cipher_names[0], secret, hash, *(client? ? from_server : from_client))
      @received = 0
      @receive_sequence = 0_u32 if @strict
      @monitor.synchronize { @exchanging = false }
    end

    # Returns the hash that identifies a key exchange (RFC 5656, section 4).
    private def exchange_hash(peer_init : Bytes, host_key : Bytes, client_public : Bytes, server_public : Bytes, secret : Bytes) : Bytes
      own = {identification, @own_init}
      peer = {@peer_identification, peer_init}
      client, server = client? ? {own, peer} : {peer, own}
      Digest::SHA256.digest(Writer.build do |w|
        w.string(client[0])
        w.string(server[0])
        w.string(client[1])
        w.string(server[1])
        w.string(host_key)
        w.string(client_public)
        w.string(server_public)
        w.bytes(secret)
      end)
    end

    # Checks the algorithms of the other side. Returns the key exchange method
    # and the type of the host key.
    private def negotiate(peer_init : Bytes) : {String, String}
      reader = Reader.new(peer_init)
      reader.bytes(17) # message number and cookie
      key_exchanges = reader.names
      host_keys = reader.names
      from_client = reader.names
      from_server = reader.names
      6.times { reader.names } # MACs, compression, languages
      guessed = reader.bool

      if @session_id.empty? && key_exchanges.includes?(client? ? STRICT_SERVER : STRICT_CLIENT)
        @strict = true
        raise ProtocolError.new("KEXINIT was not the first message") unless @receive_sequence == 1
      end

      # ChaCha20-Poly1305 is only safe from prefix truncation with the strict key
      # exchange.
      ciphers = PacketCipher::NAMES
      ciphers -= [ChaCha20Poly1305Cipher::NAME] unless @strict
      name = choose(KeyExchange::NAMES, key_exchanges)
      host_key_type = choose(host_key_types, host_keys)
      received = choose(ciphers, client? ? from_server : from_client)
      sent = choose(ciphers, client? ? from_client : from_server)
      unless name && host_key_type && received && sent
        raise ProtocolError.new("no common algorithms", ProtocolError::KEY_EXCHANGE_FAILED)
      end
      @cipher_names = {received, sent}

      # The other side may have sent the next message for a guessed method.
      if guessed && !(key_exchanges.first == KeyExchange::NAMES.first && host_keys.first == host_key_types.first)
        read_packet
      end
      {name, host_key_type}
    end

    # Returns the first algorithm of the client that the server knows.
    private def choose(own : Enumerable(String), peer : Array(String)) : String?
      client? ? own.find(&.in?(peer)) : peer.find(&.in?(own))
    end

    # Derives the keys of one direction (RFC 4253, section 7.2).
    private def cipher(name : String, secret : Bytes, hash : Bytes, key_letter : Char, nonce_letter : Char) : PacketCipher
      PacketCipher.create(name) do |purpose, size|
        letter = purpose == :key ? key_letter : nonce_letter
        derived = Digest::SHA256.new.update(secret).update(hash).update(letter.to_s).update(@session_id).final
        while derived.size < size
          derived += Digest::SHA256.new.update(secret).update(hash).update(derived).final
        end
        derived[0, size]
      end
    end

    private def read_key_exchange_message(expected : UInt8) : Bytes
      loop do
        message = read_packet
        case message[0]
        when expected
          return message
        when Message::DISCONNECT
          disconnected(message)
        when Message::IGNORE, Message::DEBUG, Message::UNIMPLEMENTED
          next unless @strict && @receive_cipher.nil?
        end
        raise ProtocolError.new("unexpected message #{message[0]} during key exchange")
      end
    end

    # Returns the payload of the next packet, which is not empty.
    private def read_packet : Bytes
      length_bytes = Bytes.new(4)
      @io.read_fully(length_bytes)

      if cipher = @receive_cipher
        length = cipher.decrypt_length(@receive_sequence, length_bytes)
        check_length(length, length % cipher.block_size)
        packet = Bytes.new(4 + length)
        length_bytes.copy_to(packet)
        @io.read_fully(packet + 4)
        tag = Bytes.new(PacketCipher::TAG_SIZE)
        @io.read_fully(tag)
        begin
          packet = cipher.decrypt(@receive_sequence, packet, tag)
        rescue AuthenticationError
          raise ProtocolError.new("corrupted packet", ProtocolError::MAC_ERROR)
        end
      else
        length = IO::ByteFormat::BigEndian.decode(UInt32, length_bytes)
        check_length(length, (length &+ 4) % 8)
        packet = Bytes.new(length)
        @io.read_fully(packet)
      end
      @received += length
      @receive_sequence &+= 1

      padding = packet[0].to_i
      raise ProtocolError.new("invalid padding") unless padding >= 4 && padding + 1 < length
      packet[1, length - 1 - padding]
    rescue ex : IO::EOFError
      raise Disconnected.new
    end

    private def check_length(length : UInt32, remainder : UInt32) : Nil
      unless remainder == 0 && 8 <= length <= MAX_PACKET_SIZE
        raise ProtocolError.new("invalid packet length")
      end
    end

    # Call it with the monitor locked.
    private def write_packet(payload : Bytes) : Nil
      raise IO::Error.new("connection closed") if @closed

      cipher = @send_cipher
      # The length field is only part of the padded size without a cipher.
      size, block_size = cipher ? {1 + payload.size, cipher.block_size} : {5 + payload.size, 8}
      padding = block_size - size % block_size
      padding += block_size if padding < 4

      length = 1 + payload.size + padding
      packet = Bytes.new(4 + length)
      IO::ByteFormat::BigEndian.encode(length.to_u32, packet)
      packet[4] = padding.to_u8
      payload.copy_to(packet + 5)
      Random::Secure.random_bytes(packet[5 + payload.size, padding])

      packet = cipher.encrypt(@send_sequence, packet) if cipher
      @io.write(packet)
      @io.flush
      @sent += length
      @send_sequence &+= 1
    end
  end
end
