# frozen_string_literal: true

module RedmineAuthSaml
  # Validates a SAML Response received at the ACS. Only SP-initiated responses
  # that answer a pending, unused AuthnRequest are accepted.
  class ResponseValidator
    class Invalid < StandardError; end

    Result = Struct.new(:request, :name_id, :name_id_format, :attributes, :authn_instant,
                        :session_index)

    SIGNED_CONFIRMATION = '/a:Subject/a:SubjectConfirmation'
    BEARER = 'urn:oasis:names:tc:SAML:2.0:cm:bearer'

    def initialize(config)
      @config = config
    end

    def validate(raw_response)
      raise Invalid, 'empty response' if raw_response.blank?

      settings = @config.saml_settings
      # InResponseTo is read before validation only to find the pending request.
      request_id = OneLogin::RubySaml::Response.new(raw_response, :settings => settings).in_response_to
      request = RedmineAuthSamlRequest.pending.find_by(:request_id => request_id.to_s) if request_id.present?
      raise Invalid, 'no pending request matches InResponseTo' unless request

      response = OneLogin::RubySaml::Response.new(
        raw_response,
        :settings => settings,
        :matches_request_id => request.request_id,
        :allowed_clock_drift => @config.clock_drift
      )
      raise Invalid, response.errors.join(', ') unless response.is_valid?
      raise Invalid, 'missing Destination' if response.destination.blank?
      raise Invalid, 'SHA-1 signature or digest is not allowed' if !@config.flag?(:allow_sha1) && sha1?(response)
      raise Invalid, 'no signed bearer confirmation for this request' unless confirmed?(response, request)
      raise Invalid, 'missing NameID' if response.name_id.blank?

      attributes = response.attributes.attributes.to_h do |name, values|
        [name.to_s, Array(values).first.to_s]
      end
      Result.new(request, response.name_id, response.name_id_format.to_s, attributes,
                 authn_instant(response), response.sessionindex.to_s)
    rescue Invalid
      raise
    rescue StandardError => e
      raise Invalid, "#{e.class}: #{e.message}"
    end

    private

    # When the user authenticated at the IdP, from the signed assertion
    def authn_instant(response)
      statement = response.send(:xpath_first_from_signed_assertion, '/a:AuthnStatement')
      value = statement && statement.attributes['AuthnInstant']
      Time.iso8601(value) if value.present?
    end

    # ruby-saml only checks InResponseTo, Recipient and NotOnOrAfter of the
    # SubjectConfirmationData when they are present. The Response element may
    # be unsigned, so require all three inside the signed assertion: this is
    # what binds the assertion to our request and prevents its reuse.
    def confirmed?(response, request)
      confirmations = response.send(:xpath_from_signed_assertion, SIGNED_CONFIRMATION)
      confirmations.any? do |confirmation|
        next false unless confirmation.attributes['Method'] == BEARER

        data = REXML::XPath.first(confirmation, 'a:SubjectConfirmationData',
                                  {'a' => OneLogin::RubySaml::Response::ASSERTION})
        next false unless data

        expires = data.attributes['NotOnOrAfter']
        data.attributes['InResponseTo'] == request.request_id &&
          data.attributes['Recipient'] == @config.acs_url &&
          expires.present? &&
          Time.iso8601(expires) + @config.clock_drift > Time.now.utc
      end
    end

    def sha1?(response)
      document = response.decrypted_document || response.document
      nodes = REXML::XPath.match(document, '//ds:SignatureMethod | //ds:DigestMethod',
                                 {'ds' => XMLSecurity::BaseDocument::DSIG})
      nodes.any? {|node| node.attributes['Algorithm'].to_s.end_with?('sha1')}
    end
  end
end
