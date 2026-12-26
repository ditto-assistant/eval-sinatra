# frozen_string_literal: true

require 'openssl'
require 'time'

module Sinatra
  # Helpers for validating request origins, tracking one-time nonces,
  # grouping cookie attributes, and formatting cookie headers.
  class CookieSecurityHelper
    COOKIE_NAME_PATTERN = /\A[A-Za-z0-9!#$%&'*+\-.^_`|~]+\z/

    def initialize(secret:, allowed_hosts: [])
      @secret = secret.to_s
      @allowed_hosts = allowed_hosts.map { |h| h.to_s.downcase }
      @mutex = Mutex.new
      @used_nonces = {}
    end

    def allowed_origin?(origin)
      return false if origin.nil? || origin.empty?

      @allowed_hosts.any? do |host|
        pattern = Regexp.new("^https://#{Regexp.escape(host)}$", Regexp::IGNORECASE)
        pattern.match?(origin)
      end
    end

    def consume_nonce?(nonce, ttl: 300, now: Time.now.to_i)
      return false if nonce.nil? || nonce.empty?

      already_used = @mutex.synchronize do
        @used_nonces.delete_if { |_k, expires_at| expires_at <= now }
        @used_nonces.key?(nonce)
      end
      return false if already_used

      @mutex.synchronize do
        @used_nonces[nonce] = now + ttl
      end
      true
    end

    def group_cookies_by_domain(records)
      grouped = Hash.new([])
      records.each do |record|
        domain = record[:domain].to_s.downcase
        next if domain.empty?

        grouped[domain] << record[:name].to_s
      end
      grouped
    end

    def format_http_date(timestamp)
      case timestamp
      when Time
        timestamp.utc.httpdate
      when Integer
        Time.at(timestamp).utc.httpdate
      when Float
        return nil unless timestamp.finite?

        Time.at(timestamp).utc.httpdate
      else
        nil
      end
    end

    def sanitize_cookie_name(raw)
      name = raw.to_s.strip
      return nil if name.empty?
      return nil unless COOKIE_NAME_PATTERN.match?(name)

      name
    end
  end
end
