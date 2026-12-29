require "base64"
require "crypto/subtle"
require "http/headers"
require "json"
require "../error"

# What SSH over HTTP/3 looks like on the wire, as francoismichel/ssh3 0.1.7
# speaks it. That differs from the drafts (draft-michel-ssh3-00 and
# draft-michel-remote-terminal-http3-00), so all of it is here, to be replaced as
# a whole.
#
# Only converts between headers, bytes and records: it knows no sockets, keys or
# logins.
#
# :nodoc:
module Ciphr::SSH::SSH3::V0_1_7
  extend self

  # The `:protocol` of the extended CONNECT request.
  PROTOCOL = "ssh3"

  # The path of the request, unless the server is configured otherwise.
  DEFAULT_PATH = "/ssh3-term"

  # The query parameter with the name of the user.
  USER_PARAMETER = "user"

  # The TLS exporter (RFC 8446, section 7.5) that binds a login to its
  # connection, without a context.
  EXPORTER_LABEL = "EXPORTER-SSH3"
  EXPORTER_SIZE  = 32

  # The signatures that a JWT may have.
  JWT_ALGORITHMS = {"EdDSA", "RS256", "ES256"}

  # How long a JWT is valid.
  TOKEN_LIFETIME = 10.seconds

  # Starts each stream of a channel, where HTTP/3 has the type of a frame.
  SIGNAL = 0xaf3627e6_u64

  # What the client of 0.1.7 offers when it opens a channel.
  MAX_PACKET_SIZE = 30_000_u64

  # The types of channels are short names like `"session"`.
  MAX_CHANNEL_TYPE_SIZE = 64

  private PROTOCOL_NAME  = "SSH"
  private PROTOCOL_MAJOR = 3
  private PROTOCOL_MINOR = 0
  private SPEC_VERSION   = "alpha-00"
  private SPEC_FIELD     = "experimental_spec_version"

  private MAX_VARINT = (1_u64 << 62) - 1

  # Which side has sent a header.
  enum Side
    Client
    Server

    # There is no header of its own: the version is that of the software.
    def header : String
      client? ? "user-agent" : "server"
    end
  end

  # The name of the server that takes the end of a stream for the end of the
  # input, and goes on with the output.
  HALF_CLOSE_SERVER = "ciphr-sshd"

  # The software of the other side.
  record Version, software : String, release : String do
    # Without a name, there is no version that this module can talk to.
    def supported? : Bool
      !software.empty?
    end

    # Whether a client may end its side of the stream of a channel before the
    # exit status. The server of 0.1.7 would end the session without one.
    def half_close? : Bool
      software == HALF_CLOSE_SERVER
    end
  end

  # --- 1. Version negotiation ---

  # Adds the version to the *headers* that *from* sends. *software* is a name
  # without spaces and *release* is like `"0.1.3"`.
  def add_version(headers : HTTP::Headers, from : Side, software : String, release : String) : Nil
    raise ArgumentError.new("invalid name of the software: #{software.inspect}") if software.empty? || software.each_char.any?(&.whitespace?)
    raise ArgumentError.new("invalid version of the software: #{release.inspect}") unless release?(release)
    headers[from.header] = "#{PROTOCOL_NAME} #{PROTOCOL_MAJOR}.#{PROTOCOL_MINOR} #{software} #{release} #{SPEC_FIELD}=#{SPEC_VERSION}"
  end

  # Returns the version in the *headers* that *from* has sent. If there is none
  # that this module can talk to, it is not `Version#supported?`.
  def read_version(headers : HTTP::Headers, from : Side) : Version
    unsupported = Version.new("", "")
    fields = headers.fetch(from.header, "").split
    return unsupported if fields.size < 4
    return unsupported unless fields[0] == PROTOCOL_NAME

    protocol = fields[1].split('_')
    return unsupported if protocol.size > 2
    return unsupported unless protocol[0] == "#{PROTOCOL_MAJOR}.#{PROTOCOL_MINOR}"
    return unsupported unless release?(fields[3])

    spec = protocol.size == 2 ? protocol[1] : ""
    fields.each(within: 4..) do |field|
      pair = field.split('=')
      spec = pair[1] if pair.size == 2 && pair[0] == SPEC_FIELD
    end
    spec == SPEC_VERSION ? Version.new(fields[2], fields[3]) : unsupported
  end

  private def release?(release : String) : Bool
    parts = release.split('.')
    parts.size == 3 && parts.all? { |part| !part.empty? && part.each_char.all?(&.ascii_number?) }
  end

  # --- 2. JWT claims ---

  # Returns the claims of the JWT that logs *user* in, as JSON. *exporter* is
  # the value of the TLS exporter of the connection, see `EXPORTER_LABEL`.
  #
  # Raises `ArgumentError` if *exporter* is not of `EXPORTER_SIZE`.
  def claims(user : String, exporter : Bytes, now : Time = Time.utc) : String
    raise ArgumentError.new("the exporter must be #{EXPORTER_SIZE} bytes") unless exporter.size == EXPORTER_SIZE
    JSON.build do |json|
      json.object do
        json.field "iss", user
        json.field "sub", PROTOCOL
        json.field "aud", "unused"
        json.field "iat", now.to_unix
        json.field "exp", (now + TOKEN_LIFETIME).to_unix
        json.field "client_id", client_id(user)
        json.field "jti", Base64.strict_encode(exporter)
      end
    end
  end

  # Whether *claims* are those of `#claims` for *user* on the connection with
  # *exporter*, at the time *now*. Does not know about the signature.
  def claims_valid?(claims : String, user : String, exporter : Bytes, now : Time = Time.utc) : Bool
    return false if user.empty? || exporter.size != EXPORTER_SIZE

    # A claim that is missing or of another type reads as an empty text. The
    # expiry is then no number, which compares as false with any time.
    issuer = subject = client = token = ""
    audience = false
    expiry = Float64::NAN
    issued = -Float64::INFINITY

    parser = JSON::PullParser.new(claims)
    parser.read_object do |name|
      case name
      when "iss"       then issuer = read_text(parser)
      when "sub"       then subject = read_text(parser)
      when "client_id" then client = read_text(parser)
      when "jti"       then token = read_text(parser)
      when "aud"       then audience = read_audience(parser)
      when "exp"       then expiry = read_number(parser)
      when "iat"       then issued = read_number(parser)
      else                  parser.skip
      end
    end
    return false unless parser.kind.eof?

    return false unless issuer == user && subject == PROTOCOL && client == client_id(user) && audience
    seconds = now.to_unix_f
    return false unless seconds <= expiry && seconds >= issued
    Crypto::Subtle.constant_time_compare(token, Base64.strict_encode(exporter))
  rescue JSON::ParseException
    false
  end

  private def client_id(user : String) : String
    "#{PROTOCOL}-#{user}"
  end

  private def read_text(parser : JSON::PullParser) : String
    return parser.read_string if parser.kind.string?
    parser.skip
    ""
  end

  private def read_number(parser : JSON::PullParser) : Float64
    return parser.read_float if parser.kind.int? || parser.kind.float?
    parser.skip
    Float64::NAN
  end

  # One text or a list of them.
  private def read_audience(parser : JSON::PullParser) : Bool
    return read_text(parser) == "unused" unless parser.kind.begin_array?
    found = false
    parser.read_array { found = true if read_text(parser) == "unused" }
    found
  end

  # --- 3. Channel header ---

  # What a stream of a channel starts with. *conversation* is the ID of the
  # stream of the CONNECT request.
  record ChannelHeader, conversation : UInt64, type : String, max_packet_size : UInt64 = MAX_PACKET_SIZE

  # Writes the start of the stream of a channel, with the `SIGNAL`.
  #
  # Forwarding channels have an address after it, which is not written here.
  def write_channel_header(io : IO, header : ChannelHeader) : Nil
    raise ArgumentError.new("channel type too long") if header.type.bytesize > MAX_CHANNEL_TYPE_SIZE
    write_varint(io, SIGNAL)
    write_varint(io, header.conversation)
    write_string(io, header.type)
    write_varint(io, header.max_packet_size)
  end

  # Reads what `#write_channel_header` has written, from the start of the
  # stream. Raises `ProtocolError` if that is something else.
  def read_channel_header(io : IO) : ChannelHeader
    raise ProtocolError.new("not the stream of a channel") unless read_varint(io) == SIGNAL
    conversation = read_varint(io)
    size = read_varint(io)
    raise ProtocolError.new("channel type too long") if size > MAX_CHANNEL_TYPE_SIZE
    type = Bytes.new(size)
    fill(io, type)
    name = String.new(type)
    raise ProtocolError.new("invalid channel type") unless name.valid_encoding?
    ChannelHeader.new(conversation, name, read_varint(io))
  end

  # --- 4. Channel messages ---

  # Accepts the channel. The first message from the side that has not opened it.
  record Confirmation, max_packet_size : UInt64 = MAX_PACKET_SIZE

  # Refuses the channel, instead of a `Confirmation`.
  record Failure, reason : UInt64, message : String, language : String = ""

  # Input or output of the program. *type* is `STDERR` or 0 for the rest.
  record Data, bytes : Bytes, type : UInt64 = 0_u64

  STDERR = 1_u64

  # A request about the channel. Nobody answers it, even with *want_reply*: the
  # answers are among the messages that 0.1.7 can not read.
  record Request, body : RequestBody, want_reply : Bool = false

  # *modes* are encoded as in RFC 4254, section 8.
  record Pty, term : String, columns : UInt64, rows : UInt64, width : UInt64, height : UInt64, modes : Bytes
  record Shell
  record Exec, command : String
  record Subsystem, name : String
  record WindowChange, columns : UInt64, rows : UInt64, width : UInt64, height : UInt64

  # *name* is without "SIG", like `"TERM"`.
  record Signal, name : String
  record ExitStatus, status : UInt64
  record ExitSignal, name : String, core_dumped : Bool, message : String, language : String = ""

  alias RequestBody = Pty | Shell | Exec | Subsystem | WindowChange | Signal | ExitStatus | ExitSignal
  alias Message = Confirmation | Failure | Data | Request

  # What `#read_message` returns when the other side has ended its side of the
  # stream.
  record EndOfStream

  # The numbers are those of RFC 4254. The others do not exist here: a stream
  # has its own flow control and end.
  private OPEN_CONFIRMATION = 91_u64
  private OPEN_FAILURE      = 92_u64
  private DATA              = 94_u64
  private EXTENDED_DATA     = 95_u64
  private REQUEST           = 98_u64

  # Writes a message after the header of the channel.
  def write_message(io : IO, message : Message) : Nil
    case message
    in Confirmation
      write_varint(io, OPEN_CONFIRMATION)
      write_varint(io, message.max_packet_size)
    in Failure
      write_varint(io, OPEN_FAILURE)
      write_varint(io, message.reason)
      write_string(io, message.message)
      write_string(io, message.language)
    in Data
      if message.type == 0
        write_varint(io, DATA)
      else
        write_varint(io, EXTENDED_DATA)
        write_varint(io, message.type)
      end
      write_string(io, message.bytes)
    in Request
      write_varint(io, REQUEST)
      write_request(io, message.body, message.want_reply)
    end
  end

  # Reads what `#write_message` has written, or returns an `EndOfStream` at the
  # end of the stream.
  #
  # Raises `ProtocolError` for anything else, or if a string in it is longer
  # than *max_size*. Then the stream is of no more use: a message does not say
  # where it ends.
  def read_message(io : IO, max_size : UInt64 = MAX_PACKET_SIZE) : Message | EndOfStream
    first = uninitialized UInt8[1]
    return EndOfStream.new if io.read(first.to_slice) == 0

    case type = read_varint(io, first[0])
    when OPEN_CONFIRMATION
      Confirmation.new(read_varint(io))
    when OPEN_FAILURE
      Failure.new(read_varint(io), read_text(io, max_size), read_text(io, max_size))
    when DATA
      Data.new(read_string(io, max_size))
    when EXTENDED_DATA
      data_type = read_varint(io)
      Data.new(read_string(io, max_size), data_type)
    when REQUEST
      name = read_text(io, max_size)
      want_reply = read_bool(io)
      Request.new(read_request(io, name, max_size), want_reply)
    else
      raise ProtocolError.new("unknown message #{type}")
    end
  end

  private def write_request(io : IO, body : RequestBody, want_reply : Bool) : Nil
    case body
    in Pty
      start_request(io, "pty-req", want_reply)
      write_string(io, body.term)
      {body.columns, body.rows, body.width, body.height}.each { |value| write_varint(io, value) }
      write_string(io, body.modes)
    in Shell
      start_request(io, "shell", want_reply)
    in Exec
      start_request(io, "exec", want_reply)
      write_string(io, body.command)
    in Subsystem
      start_request(io, "subsystem", want_reply)
      write_string(io, body.name)
    in WindowChange
      start_request(io, "window-change", want_reply)
      {body.columns, body.rows, body.width, body.height}.each { |value| write_varint(io, value) }
    in Signal
      start_request(io, "signal", want_reply)
      write_string(io, body.name)
    in ExitStatus
      start_request(io, "exit-status", want_reply)
      write_varint(io, body.status)
    in ExitSignal
      start_request(io, "exit-signal", want_reply)
      write_string(io, body.name)
      io.write_byte(body.core_dumped ? 1_u8 : 0_u8)
      write_string(io, body.message)
      write_string(io, body.language)
    end
  end

  private def start_request(io : IO, name : String, want_reply : Bool) : Nil
    write_string(io, name)
    io.write_byte(want_reply ? 1_u8 : 0_u8)
  end

  private def read_request(io : IO, name : String, max_size : UInt64) : RequestBody
    case name
    when "pty-req"
      Pty.new(read_text(io, max_size), read_varint(io), read_varint(io), read_varint(io), read_varint(io), read_string(io, max_size))
    when "shell"
      Shell.new
    when "exec"
      Exec.new(read_text(io, max_size))
    when "subsystem"
      Subsystem.new(read_text(io, max_size))
    when "window-change"
      WindowChange.new(read_varint(io), read_varint(io), read_varint(io), read_varint(io))
    when "signal"
      Signal.new(read_text(io, max_size))
    when "exit-status"
      ExitStatus.new(read_varint(io))
    when "exit-signal"
      ExitSignal.new(read_text(io, max_size), read_bool(io), read_text(io, max_size), read_text(io, max_size))
    else
      raise ProtocolError.new("unknown request #{name.inspect}")
    end
  end

  # The *string* of 0.1.7, which has a variable-length integer as its size.
  private def write_string(io : IO, value : Bytes) : Nil
    write_varint(io, value.size.to_u64)
    io.write(value)
  end

  private def write_string(io : IO, value : String) : Nil
    write_string(io, value.to_slice)
  end

  private def read_string(io : IO, max_size : UInt64) : Bytes
    size = read_varint(io)
    # Whatever the limit of the caller is, a string is no larger than this.
    raise ProtocolError.new("string of #{size} bytes in a message") if size > max_size || size > Int32::MAX
    bytes = Bytes.new(size)
    fill(io, bytes)
    bytes
  end

  private def read_text(io : IO, max_size : UInt64) : String
    text = String.new(read_string(io, max_size))
    raise ProtocolError.new("text that is not UTF-8 in a message") unless text.valid_encoding?
    text
  end

  private def read_bool(io : IO) : Bool
    read_byte(io) != 0
  end

  # The variable-length integers of QUIC (RFC 9000, section 16), which also
  # give the size of a string here.
  private def write_varint(io : IO, value : UInt64) : Nil
    raise ArgumentError.new("#{value} is too large") if value > MAX_VARINT
    # The first two bits say how many bytes there are: 1, 2, 4 or 8.
    log = value < 0x40 ? 0 : value < 0x4000 ? 1 : value < 0x4000_0000 ? 2 : 3
    size = 1 << log
    size.times do |i|
      byte = (value >> (8 * (size - 1 - i))).to_u8!
      io.write_byte(i == 0 ? byte | (log << 6).to_u8 : byte)
    end
  end

  private def read_varint(io : IO) : UInt64
    read_varint(io, read_byte(io))
  end

  # The integer that starts with the byte *first*.
  private def read_varint(io : IO, first : UInt8) : UInt64
    value = (first & 0x3f).to_u64
    ((1 << (first >> 6)) - 1).times do
      value = (value << 8) | read_byte(io)
    end
    value
  end

  private def read_byte(io : IO) : UInt8
    byte = uninitialized UInt8[1]
    fill(io, byte.to_slice)
    byte[0]
  end

  # Reads all of *bytes*. Raises `ProtocolError` if the stream ends before.
  private def fill(io : IO, bytes : Bytes) : Nil
    io.read_fully(bytes)
  rescue IO::EOFError
    raise ProtocolError.new("the stream ended in a message")
  end
end
