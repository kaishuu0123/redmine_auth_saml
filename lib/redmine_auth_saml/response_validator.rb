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

      xml = decode(raw_response)
      settings = validation_settings
      # InResponseTo is read before validation only to find the pending request.
      request_id = OneLogin::RubySaml::Response.new(xml, :settings => settings).in_response_to
      request = RedmineAuthSamlRequest.pending.find_by(:request_id => request_id.to_s) if request_id.present?
      raise Invalid, 'no pending request matches InResponseTo' unless request

      response = OneLogin::RubySaml::Response.new(
        xml,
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

    # The POST binding is base64 and never deflated, but ruby-saml inflates what
    # it is given before looking at its size. Decode here and hand it XML, which
    # it takes as is.
    def decode(raw_response)
      limit = OneLogin::RubySaml::Settings.new.message_max_bytesize
      raise Invalid, 'response is too large' if raw_response.bytesize > limit * 2

      xml = Base64.decode64(raw_response).delete_prefix("\xEF\xBB\xBF".b).lstrip
      raise Invalid, 'response is not XML' unless xml.start_with?('<') && !xml.include?("\0")
      raise Invalid, 'response is too large' if xml.bytesize > limit

      xml
    end

    # Encrypted assertions are not supported. Without the private key, which is
    # only for signing requests, ruby-saml rejects them without decrypting.
    def validation_settings
      settings = @config.saml_settings
      settings.certificate = settings.private_key = nil
      settings
    end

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
