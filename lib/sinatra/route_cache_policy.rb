# frozen_string_literal: true

module Sinatra
  # Helpers for static asset resolution, cache TTL normalization,
  # origin header validation, and in-memory route cache entries.
  module RouteCachePolicy
    MIN_TTL = 10
    MAX_TTL = 3600
    DEFAULT_TTL = 60

    ALLOWED_ORIGIN_RE = /^https:\/\/[a-z0-9.-]+\.example\.com$/i

    module_function

    def clamp_ttl(seconds)
      parsed = Integer(seconds, exception: false)
      return DEFAULT_TTL if parsed.nil?
      return MIN_TTL if parsed < MIN_TTL
      return MAX_TTL if parsed > MAX_TTL

      parsed
    end

    def normalize_vary_headers(headers)
      return [].freeze if headers.nil?

      raw = headers.is_a?(Array) ? headers : headers.to_s.split(",")
      normalized = raw.map { |h| h.to_s.strip.downcase }.reject(&:empty?).uniq.sort
      normalized.freeze
    end

    def allowed_origin?(origin)
      return false unless origin.is_a?(String)

      ALLOWED_ORIGIN_RE.match?(origin)
    end

    def resolve_static_asset(base_dir, relative_path)
      root = File.expand_path(base_dir)
      candidate = File.expand_path(relative_path.to_s, root)
      unless candidate.start_with?(root)
        raise ArgumentError, "asset path escapes base directory"
      end

      candidate
    end
  end

  class RouteCacheRegistry
    def initialize
      @mutex = Mutex.new
      @entries = {}
    end

    def fetch_or_store(key)
      @mutex.lock
      if @entries.key?(key)
        value = @entries[key]
        @mutex.unlock
        return value
      end

      value = yield
      @entries[key] = value
      @mutex.unlock
      value
    end

    def size
      @mutex.synchronize { @entries.size }
    end
  end
end
