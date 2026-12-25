require "./monitor"
require "./transport"

module Ciphr::SSH
  # The terminal of a client.
  record Terminal, type : String, columns : UInt32, rows : UInt32

  # One side of a channel (RFC 4254, section 5): a stream of data in each
  # direction, with flow control.
  #
  # The methods named `receive` and `discard` are called by the fiber that reads
  # the connection.
  #
  # :nodoc:
  abstract class DataChannel < IO
    include IO::Buffered

    # Unread data that the other side may send. This limits the speed over long
    # distances.
    #
    # :nodoc:
    WINDOW_SIZE = 4 * 1024 * 1024

    # :nodoc:
    MAX_DATA_SIZE = 32 * 1024

    @monitor = Monitor.new
    @peer_id = 0_u32
    @incoming = Deque(Bytes).new
    @receive_window : Int64 = WINDOW_SIZE.to_i64
    @consumed = 0
    @send_window = 0_i64
    @max_data_size = 0
    @writers = 0
    @end_of_input = false
    @finished = false
    @close_received = false
    @close_sent = false

    def initialize(@transport : Transport)
      # Like sockets, so that prompts appear without a flush
      self.sync = true
    end

    # Sets what the other side has told about itself.
    private def open(@peer_id : UInt32, window : UInt32, max_packet_size : UInt32) : Nil
      raise ProtocolError.new("invalid maximum packet size") if max_packet_size == 0
      @send_window = window.to_i64
      @max_data_size = Math.min(max_packet_size, MAX_DATA_SIZE.to_u32).to_i
    end

    private def unbuffered_read(slice : Bytes) : Int32
      take(@incoming, slice)
    end

    private def unbuffered_write(slice : Bytes) : Nil
      send_data(slice)
    end

    private def unbuffered_flush : Nil
    end

    private def unbuffered_rewind : Nil
      raise IO::Error.new("can't rewind")
    end

    # Waits for data in *queue* and moves it to *slice*. Returns the size, 0 at
    # the end.
    protected def take(queue : Deque(Bytes), slice : Bytes) : Int32
      return 0 if slice.empty?

      count = adjustment = 0
      @monitor.synchronize do
        while queue.empty?
          return 0 if @end_of_input
          @monitor.wait
        end

        data = queue.shift
        count = Math.min(data.size, slice.size)
        data[0, count].copy_to(slice)
        queue.unshift(data + count) if count < data.size

        @consumed += count
        if @consumed >= WINDOW_SIZE // 2 && !@end_of_input
          adjustment = @consumed
          @receive_window += adjustment
          @consumed = 0
        end
      end
      @transport.send(window_adjust(adjustment)) if adjustment > 0
      count
    end

    # Raises `IO::Error` if the channel is closed.
    protected def send_data(data : Bytes, error : Bool = false) : Nil
      until data.empty?
        size = 0
        @monitor.synchronize do
          while @send_window == 0 && !@close_received && !@finished
            @monitor.wait
          end
          raise IO::Error.new("session closed") if @close_received || @finished
          size = Math.min(Math.min(@send_window, @max_data_size), data.size).to_i
          @send_window -= size
          @writers += 1
        end

        begin
          @transport.send(data_message(data[0, size], error))
        ensure
          @monitor.synchronize do
            @writers -= 1
            @monitor.broadcast
          end
        end
        data += size
      end
    end

    # Waits for running writes and prevents others, because no data may follow
    # an EOF or close message. Returns whether the other side closed the channel.
    private def stop_writing : Bool
      @monitor.synchronize do
        @finished = true
        @monitor.broadcast
        while @writers > 0
          @monitor.wait
        end
        @close_received
      end
    end

    private def send_close : Nil
      @transport.send(message(Message::CHANNEL_CLOSE))
      @monitor.synchronize { @close_sent = true }
    end

    # Whether both sides have closed the channel.
    def closed_by_both? : Bool
      @monitor.synchronize { @close_sent && @close_received }
    end

    def receive(data : Bytes) : Nil
      receive(data, @incoming)
    end

    private def receive(data : Bytes, queue : Deque(Bytes)) : Nil
      @monitor.synchronize do
        use_window(data.size)
        next if @end_of_input || data.empty?
        queue << data
        @monitor.broadcast
      end
    end

    # Ignores data of an unknown type.
    def discard(data : Bytes) : Nil
      @monitor.synchronize do
        use_window(data.size)
        @receive_window += data.size
      end
      @transport.reply(window_adjust(data.size))
    end

    def receive_window_adjust(size : UInt32) : Nil
      @monitor.synchronize do
        @send_window += size
        raise ProtocolError.new("window too large") if @send_window > UInt32::MAX
        @monitor.broadcast
      end
    end

    def receive_eof : Nil
      @monitor.synchronize do
        @end_of_input = true
        @monitor.broadcast
      end
    end

    # Called when the other side closes the channel or the connection ends.
    def receive_close : Nil
      @monitor.synchronize { mark_closed }
    end

    # Call it with the monitor locked.
    private def mark_closed : Nil
      @end_of_input = @close_received = true
      @monitor.broadcast
    end

    # Answers a request.
    def reply(success : Bool) : Nil
      @transport.reply(message(success ? Message::CHANNEL_SUCCESS : Message::CHANNEL_FAILURE))
    end

    private def use_window(size : Int32) : Nil
      raise ProtocolError.new("window exceeded") if size > @receive_window
      @receive_window -= size
    end

    private def message(number : UInt8) : Bytes
      Writer.build(number, &.uint32(@peer_id))
    end

    private def window_adjust(size : Int32) : Bytes
      Writer.build(Message::CHANNEL_WINDOW_ADJUST) do |w|
        w.uint32(@peer_id)
        w.uint32(size)
      end
    end

    private def data_message(data : Bytes, error : Bool) : Bytes
      Writer.build(error ? Message::CHANNEL_EXTENDED_DATA : Message::CHANNEL_DATA) do |w|
        w.uint32(@peer_id)
        w.uint32(1) if error # SSH_EXTENDED_DATA_STDERR
        w.string(data)
      end
    end
  end
end
