module Ciphr::SSH
  # A mutex with a condition to wait for.
  #
  # :nodoc:
  class Monitor
    @mutex = Mutex.new
    @waiting = [] of ::Channel(Nil)

    def synchronize(&)
      @mutex.synchronize { yield }
    end

    # Unlocks the mutex until the next `#broadcast`. Call it with the mutex
    # locked, and check the condition again afterwards.
    def wait : Nil
      channel = ::Channel(Nil).new
      @waiting << channel
      @mutex.unlock
      begin
        channel.receive?
      ensure
        @mutex.lock
      end
    end

    # Wakes all waiting fibers. Call it with the mutex locked.
    def broadcast : Nil
      @waiting.each(&.close)
      @waiting.clear
    end
  end
end
