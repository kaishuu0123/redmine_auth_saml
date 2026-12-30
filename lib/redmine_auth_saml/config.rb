# frozen_string_literal: true

module RedmineAuthSaml
  # Read access to the plugin settings and the derived ruby-saml settings.
  class Config
    MAX_CLOCK_DRIFT = 300

    def self.current
      new(Setting.plugin_redmine_auth_saml || {})
    end

    def initialize(values)
      defaults = Redmine::Plugin.find(:redmine_auth_saml).settings[:default]
      @values = defaults.merge(values.to_h.stringify_keys)
    end

    def [](key)
      @values[key.to_s].to_s.strip
    end

    def flag?(key)
      self[key] == '1'
    end

    def enabled?
      flag?(:enabled) && configured?
    end

    def configured?
      self[:idp_entity_id].present? && valid_sso_url? && certificates.present?
    end

    def valid_sso_url?
      http_url?(self[:idp_sso_url])
    end

    def idp_logout?
      flag?(:idp_logout) && http_url?(self[:idp_slo_url])
    end

    # One or more PEM certificates (several are accepted for key rollover).
    # A bare base64 body, as found in IdP metadata XML, is accepted too.
    def certificates
      @certificates ||= begin
        text = self[:idp_certificate]
        blocks = text.scan(/-----BEGIN CERTIFICATE-----.+?-----END CERTIFICATE-----/m)
        blocks = [OneLogin::RubySaml::Utils.format_cert(text)] if blocks.empty? && text.present?
        blocks.map {|pem| OpenSSL::X509::Certificate.new(pem)}
      rescue OpenSSL::X509::CertificateError
        []
      end
    end

    # Certificate and private key used to sign AuthnRequests, or nil when
    # signing is not (correctly) configured.
    def signing_key_pair
      cert = OpenSSL::X509::Certificate.new(self[:sp_certificate])
      # An empty passphrase keeps OpenSSL from prompting for one
      key = OpenSSL::PKey::RSA.new(self[:sp_private_key], '')
      [cert, key] if cert.check_private_key(key)
    rescue OpenSSL::OpenSSLError
      nil
    end

    def invalid_signing_key_pair?
      (self[:sp_certificate].present? || self[:sp_private_key].present?) && signing_key_pair.nil?
    end

    # Built from the administrator's host name setting, never from the request
    # Host header.
    def base_url
      "#{Setting.protocol}://#{Setting.host_name.to_s.chomp('/')}"
    end

    def acs_url
      "#{base_url}/saml/acs"
    end

    def metadata_url
      "#{base_url}/saml/metadata"
    end

    def sp_entity_id
      self[:sp_entity_id].presence || metadata_url
    end

    def slo_url
      "#{base_url}/saml/slo"
    end

    def clock_drift
      self[:clock_drift].to_i.clamp(0, MAX_CLOCK_DRIFT)
    end

    def saml_settings(force_authn: false)
      settings = OneLogin::RubySaml::Settings.new
      settings.force_authn = true if force_authn
      settings.sp_entity_id = sp_entity_id
      settings.assertion_consumer_service_url = acs_url
      settings.idp_entity_id = self[:idp_entity_id]
      settings.idp_sso_service_url = self[:idp_sso_url]
      settings.idp_cert_multi = {:signing => certificates.map(&:to_pem), :encryption => []}
      settings.name_identifier_format = self[:name_id_format].presence
      settings.security[:want_assertions_signed] = true
      settings.security[:strict_audience_validation] = true
      if idp_logout?
        settings.idp_slo_service_url = self[:idp_slo_url]
        settings.single_logout_service_url = slo_url
      end
      if (pair = signing_key_pair)
        settings.certificate, settings.private_key = pair.map(&:to_pem)
        settings.security[:authn_requests_signed] = true
        settings.security[:logout_requests_signed] = true
        settings.security[:signature_method] = XMLSecurity::Document::RSA_SHA256
        settings.security[:digest_method] = XMLSecurity::Document::SHA256
      end
      settings
    end

    private

    def http_url?(value)
      uri = URI.parse(value)
      uri.is_a?(URI::HTTP) && uri.host.present?
    rescue URI::InvalidURIError
      false
    end
  end
end
