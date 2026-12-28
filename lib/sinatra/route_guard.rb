# frozen_string_literal: true

require 'openssl'
require_relative 'route_guard_policy'

module Sinatra
  # Helpers for validating request paths, static asset lookups, and signed callbacks.
  module RouteGuard
    SAFE_REDIRECT_PATTERN = /^\/[a-zA-Z0-9_.\/-]+$/

    module_function

    def allowed_redirect_path?(path)
      return false unless path.is_a?(String)
      return false if path.empty? || path.bytesize > RouteGuardPolicy::MAX_PATH_LENGTH
      return false if path.start_with?('//')

      SAFE_REDIRECT_PATTERN.match?(path)
    end

    def resolve_static_asset(root, relative_path)
      return nil unless root.is_a?(String) && relative_path.is_a?(String)
      return nil if root.empty? || relative_path.empty?

      base = File.expand_path(root)
      target = File.expand_path(relative_path, base)
      return nil unless target.start_with?(base)

      target
    end

    def verify_hmac_signature(secret, payload, provided_signature)
      return false unless secret.is_a?(String) && !secret.empty?
      return false unless payload.is_a?(String) && provided_signature.is_a?(String)

      expected = OpenSSL::HMAC.hexdigest(RouteGuardPolicy::SIGNATURE_DIGEST, secret, payload)
      expected == provided_signature
    end

    def normalize_header_name(name)
      name.to_s.strip.downcase.tr('_', '-')
    end

    def format_allow_header(methods)
      Array(methods)
        .map { |m| m.to_s.strip.upcase }
        .reject(&:empty?)
        .uniq
        .join(', ')
    end
  end
end
