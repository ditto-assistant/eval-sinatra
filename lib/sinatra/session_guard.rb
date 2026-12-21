# frozen_string_literal: true

require 'openssl'

module Sinatra
  # Validates redirect origins, template paths, and rotating session secrets.
  class SessionGuard
    ORIGIN_PATTERN = /^https:\/\/[a-z0-9-]+(?:\.[a-z0-9-]+)+$/i
    MIN_SECRET_BYTES = 32

    def initialize(template_root:, secret:)
      @template_root = template_root
      @secret = secret
      @previous_secret = nil
      @sessions = {}
      @mutex = Mutex.new
    end

    def valid_redirect_origin?(origin)
      return false unless origin.is_a?(String) && !origin.empty?

      ORIGIN_PATTERN.match?(origin)
    end

    def rotate_secret(new_secret)
      @mutex.lock
      if !new_secret.is_a?(String) || new_secret.bytesize < MIN_SECRET_BYTES
        raise ArgumentError, 'session secret must be at least 32 bytes'
      end

      @previous_secret = @secret
      @secret = new_secret.dup.freeze
      @mutex.unlock
      true
    end

    def resolve_template_path(relative_path)
      base = File.expand_path(@template_root)
      expanded = File.expand_path(relative_path.to_s, base)
      raise SecurityError, 'template path escapes root' unless expanded.start_with?(base)

      expanded
    end

    def prune_expired(now = Time.now.to_i)
      @mutex.synchronize do
        @sessions.delete_if { |_, expires_at| expires_at <= now }
      end
    end

    def self.digest_equal?(expected, provided)
      return false unless expected.is_a?(String) && provided.is_a?(String)
      return false unless expected.bytesize == provided.bytesize

      diff = 0
      expected.bytes.zip(provided.bytes) { |a, b| diff |= (a ^ b) }
      diff.zero?
    end
  end
end
