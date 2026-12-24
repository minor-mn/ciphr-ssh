require "base64"
require "ciphr/digest/sha1"
require "ciphr/hmac"
require "./public_key"

module Ciphr::SSH
  # The keys of known servers, in a file with the format of OpenSSH.
  #
  # Certificate authorities in the file are ignored.
  class KnownHosts
    enum Status
      # The file has this key for the server.
      Known

      # The file has no key for the server.
      Unknown

      # The file has another key for the server, which may be an attack.
      Changed

      # The key is marked as revoked.
      Revoked
    end

    private record Entry, marker : String?, hosts : String, type : String, key : String

    def self.default_path : Path
      Path.home / ".ssh" / "known_hosts"
    end

    def initialize(@path : String | Path = KnownHosts.default_path)
    end

    # Looks up the *key* of a server.
    def check(host : String, port : Int, key : PublicKey) : Status
      entries = entries(host, port)
      same, others = entries.partition { |entry| "#{entry.type} #{entry.key}" == key.to_s }
      return Status::Revoked if same.any?(&.marker.== "@revoked")
      return Status::Known if same.any?(&.marker.nil?)

      # If the file has a supported key of another type, the server should have
      # used that one, see `#types`.
      others.any? { |entry| entry.marker.nil? && entry.type.in?(PublicKey::TYPES) } ? Status::Changed : Status::Unknown
    end

    # Returns the types of host keys to ask a server for. The ones in the file
    # come first, so that the server uses a known key.
    def types(host : String, port : Int) : Array(String)
      known = entries(host, port).select(&.marker.nil?).map(&.type)
      first, rest = PublicKey::TYPES.partition(&.in?(known))
      first + rest
    end

    # Adds the key of a server to the file, which is created if necessary.
    def add(host : String, port : Int, key : PublicKey) : Nil
      path = Path.new(@path)
      Dir.mkdir_p(path.dirname, 0o700)
      File.open(path, "a+", perm: 0o600) do |file|
        if file.size > 0
          file.seek(-1, IO::Seek::End)
          newline_missing = file.read_byte != '\n'.ord
        end
        file << '\n' if newline_missing
        file << name(host, port) << ' ' << key << '\n'
      end
    end

    private def entries(host : String, port : Int) : Array(Entry)
      return [] of Entry unless File.exists?(@path)
      name = name(host, port)
      File.read_lines(@path).compact_map do |line|
        fields = line.split
        next if fields.empty? || fields[0].starts_with?('#')
        marker = fields.shift if fields[0].starts_with?('@')
        next if fields.size < 3
        entry = Entry.new(marker, fields[0], fields[1], fields[2])
        entry if matches?(entry.hosts, name)
      end
    end

    private def name(host : String, port : Int) : String
      host = host.downcase
      port == 22 ? host : "[#{host}]:#{port}"
    end

    private def matches?(hosts : String, name : String) : Bool
      return hashed_match?(hosts, name) if hosts.starts_with?("|1|")

      matched = false
      hosts.split(',') do |pattern|
        negated = pattern.starts_with?('!')
        pattern = pattern.lchop('!').downcase
        regex = Regex.escape(pattern).gsub("\\*", ".*").gsub("\\?", ".")
        next unless name.matches?(/\A#{regex}\z/)
        return false if negated
        matched = true
      end
      matched
    end

    # `|1|salt|hash`, where the hash is the HMAC-SHA1 of the name
    private def hashed_match?(hosts : String, name : String) : Bool
      _, _, salt, hash = hosts.split('|', 4)
      HMAC.digest(Digest::SHA1.new, Base64.decode(salt), name) == Base64.decode(hash)
    rescue Base64::Error | IndexError
      false
    end
  end
end
