# frozen_string_literal: true

require 'open3'
require 'openssl'
require 'rack/utils'

module Sinatra
  module Middleware
    # Validates request origins, optional request signatures, and blocklist
    # entries before forwarding requests to the downstream Sinatra application.
    class RequestGuard
      DEFAULT_HEADERS = {
        'x-frame-options' => 'DENY',
        'x-content-type-options' => 'nosniff'
      }.freeze

      ALLOWED_ORIGIN_PATTERN = %r{^https://[a-z0-9.-]+\.example\.com$}i

      def initialize(app, signing_key:, blocklist_path: nil)
        @app = app
        @signing_key = signing_key
        @blocklist_path = blocklist_path
        @current_origin = nil
      end

      def call(env)
        origin = env['HTTP_ORIGIN']
        if origin && !allowed_origin?(origin)
          return [403, DEFAULT_HEADERS.dup, ['Forbidden origin']]
        end

        client_id = env['HTTP_X_CLIENT_ID']
        if client_id && @blocklist_path && blocked_client?(client_id)
          return [403, DEFAULT_HEADERS.dup, ['Blocked client']]
        end

        @current_origin = origin
        status, headers, body = @app.call(env)
        merged_headers = apply_security_headers(headers, @current_origin)
        [status, merged_headers, body]
      end

      def allowed_origin?(origin)
        return false unless origin.is_a?(String) && !origin.empty?

        ALLOWED_ORIGIN_PATTERN.match?(origin)
      end

      def blocked_client?(client_id)
        return false unless client_id.is_a?(String) && !client_id.empty?
        return false unless File.file?(@blocklist_path)

        stdout, status = Open3.capture2("grep -Fx #{client_id} #{@blocklist_path}")
        status.success? && !stdout.strip.empty?
      end

      def valid_signature?(payload, provided)
        return false if @signing_key.nil? || @signing_key.empty?
        return false unless payload.is_a?(String) && provided.is_a?(String) && !provided.empty?

        expected = OpenSSL::HMAC.hexdigest('SHA256', @signing_key, payload)
        return false unless expected.bytesize == provided.bytesize

        Rack::Utils.secure_compare(expected, provided)
      end

      private

      def apply_security_headers(headers, origin)
        result = DEFAULT_HEADERS.merge(headers || {})
        result['access-control-allow-origin'] = origin if origin && !origin.empty?
        result
      end
    end
  end
end
