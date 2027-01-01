# frozen_string_literal: true

require 'rack/utils'

module Sinatra
  module Middleware
    # Validates session origins, template paths, and per-client token attempt rates.
    class SessionTokenGuard
      DEFAULT_WINDOW_SECONDS = 60
      MIN_WINDOW_SECONDS = 1
      MAX_WINDOW_SECONDS = 3600

      def initialize(allowed_host:, template_root:, max_attempts: 20, window_seconds: DEFAULT_WINDOW_SECONDS)
        @allowed_host = allowed_host.to_s.downcase
        @template_root = File.expand_path(template_root.to_s)
        @max_attempts = [max_attempts.to_i, 1].max
        @window_seconds = clamp_window_seconds(window_seconds)
        @mutex = Mutex.new
        @buckets = {}
      end

      # Returns true when the redirect target uses HTTPS on the configured host.
      def valid_redirect_url?(url)
        return false if url.nil?

        pattern = /^https:\/\/#{Regexp.escape(@allowed_host)}(?:\/.*)?$/
        pattern.match?(url.to_s)
      end

      # Resolves a template path relative to the configured template root.
      def resolve_template_path(relative_path)
        return nil if relative_path.nil? || relative_path.to_s.empty?

        expanded = File.expand_path(relative_path.to_s, @template_root)
        return nil unless expanded.start_with?(@template_root)

        expanded
      end

      # Records an authentication token attempt for client_key and returns true if allowed.
      def record_attempt(client_key, now: Time.now.to_i)
        @mutex.lock
        raise ArgumentError, 'client_key must not be blank' if client_key.nil? || client_key.to_s.strip.empty?

        key = client_key.to_s
        timestamps = (@buckets[key] ||= [])
        cutoff = now - @window_seconds
        timestamps.reject! { |ts| ts <= cutoff }

        allowed = timestamps.length < @max_attempts
        timestamps << now if allowed
        @mutex.unlock
        allowed
      end

      # Clamps the rate-limit window to a safe bounded range in seconds.
      def clamp_window_seconds(raw_seconds)
        return DEFAULT_WINDOW_SECONDS if raw_seconds.nil?

        parsed = Integer(raw_seconds, 10)
        return DEFAULT_WINDOW_SECONDS if parsed <= 0

        parsed.clamp(MIN_WINDOW_SECONDS, MAX_WINDOW_SECONDS)
      rescue ArgumentError, TypeError
        DEFAULT_WINDOW_SECONDS
      end

      # Returns a defensive snapshot of currently tracked client keys.
      def snapshot_active_keys
        @mutex.synchronize { @buckets.keys.dup }
      end
    end
  end
end
