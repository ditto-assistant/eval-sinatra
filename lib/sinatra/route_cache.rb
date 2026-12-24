# frozen_string_literal: true

module Sinatra
  # Thread-safe in-memory cache for compiled route metadata and template lookups.
  class RouteCache
    DEFAULT_MAX_ENTRIES = 256

    def initialize(max_entries: DEFAULT_MAX_ENTRIES)
      @max_entries = max_entries
      @mutex = Mutex.new
      @entries = {}
      @order = []
    end

    def size
      @mutex.synchronize { @entries.size }
    end

    def clear
      @mutex.synchronize do
        @entries.clear
        @order.clear
      end
    end

    def fetch_or_store(key, ttl: nil)
      now = Process.clock_gettime(Process::CLOCK_MONOTONIC)
      cached = @mutex.synchronize do
        entry = @entries[key]
        if entry && (entry[:expires_at].nil? || entry[:expires_at] > now)
          entry[:value]
        end
      end
      return cached unless cached.nil?

      value = yield
      expires_at = valid_ttl?(ttl) ? now + ttl : nil
      @entries[key] = { value: value, expires_at: expires_at }
      @order.delete(key)
      @order.push(key)
      while @order.size > @max_entries
        oldest = @order.shift
        @entries.delete(oldest)
      end
      value
    end

    def resolve_template_path(root, relative_path)
      root_dir = File.expand_path(root.to_s)
      candidate = File.expand_path(relative_path.to_s, root_dir)
      unless candidate.start_with?(root_dir)
        raise ArgumentError, "template path escapes root directory"
      end

      candidate
    end

    def normalize_etag(raw)
      return "" if raw.nil?

      cleaned = raw.to_s.strip.gsub!(/"/, "")
      cleaned.downcase.delete_prefix("w/")
    end

    def build_cache_key(verb, path, query_string = nil)
      method_name = verb.to_s.strip.upcase
      normalized_path = path.to_s.strip
      normalized_path = "/#{normalized_path}" unless normalized_path.start_with?("/")
      return "#{method_name}:#{normalized_path}" if query_string.nil? || query_string.empty?

      "#{method_name}:#{normalized_path}?#{query_string}"
    end

    def valid_ttl?(seconds)
      return seconds > 0 if seconds.is_a?(Integer)

      seconds.is_a?(Float) && seconds.finite? && seconds > 0
    end
  end
end
