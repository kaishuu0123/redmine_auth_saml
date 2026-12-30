# frozen_string_literal: true

# A throwaway IdP that issues signed SAML responses for the tests.
class SamlTestIdp
  ENTITY_ID = 'https://idp.example.test/metadata'
  SSO_URL = 'https://idp.example.test/sso'

  attr_reader :key, :certificate

  def self.default
    @default ||= new
  end

  def initialize
    @key = OpenSSL::PKey::RSA.new(2048)
    @certificate = OpenSSL::X509::Certificate.new
    @certificate.version = 2
    @certificate.serial = 1
    @certificate.subject = @certificate.issuer = OpenSSL::X509::Name.parse('/CN=test-idp')
    @certificate.public_key = @key.public_key
    @certificate.not_before = Time.now - 3600
    @certificate.not_after = Time.now + 86_400
    @certificate.sign(@key, OpenSSL::Digest.new('SHA256'))
  end

  # Returns a base64 encoded Response. Options override single values so that
  # negative cases can be built.
  def response(request_id:, config: RedmineAuthSaml::Config.current, **options)
    o = {
      :sign => :assertion, :name_id => 'idp-user-1',
      :name_id_format => 'urn:oasis:names:tc:SAML:2.0:nameid-format:persistent',
      :attributes => {}, :issuer => ENTITY_ID, :audience => config.sp_entity_id,
      :destination => config.acs_url, :recipient => config.acs_url,
      :in_response_to => request_id, :confirmation_in_response_to => request_id,
      :not_before => Time.now - 60, :not_on_or_after => Time.now + 300,
      :signature_method => XMLSecurity::Document::RSA_SHA256,
      :digest_method => XMLSecurity::Document::SHA256, :authn_instant => Time.now
    }.merge(options)

    assertion = assertion_xml(o)
    assertion = assertion.sub('</saml:Assertion>') {o[:extra_statements]} if o[:extra_statements]
    assertion = sign(assertion, o) if o[:sign] == :assertion
    xml = response_xml(assertion, o)
    xml = sign(xml, o) if o[:sign] == :response
    xml = o[:tamper].call(xml) if o[:tamper]
    Base64.strict_encode64(xml)
  end

  private

  def sign(xml, o)
    document = XMLSecurity::Document.new(xml)
    document.sign_document(key, certificate, o[:signature_method], o[:digest_method])
    document.to_s
  end

  def time(value)
    value.utc.strftime('%Y-%m-%dT%H:%M:%SZ')
  end

  def x(value)
    value.to_s.encode(:xml => :text).gsub('"', '&quot;')
  end

  def assertion_xml(o)
    attributes = o[:attributes].map do |name, value|
      %(<saml:Attribute Name="#{x name}"><saml:AttributeValue>#{x value}</saml:AttributeValue></saml:Attribute>)
    end.join
    attributes = "<saml:AttributeStatement>#{attributes}</saml:AttributeStatement>" if attributes.present?
    confirmation_irt = %( InResponseTo="#{x o[:confirmation_in_response_to]}") if o[:confirmation_in_response_to]

    # xmlns:samlp is declared here too: it is in the signer's inclusive
    # namespace list, so the digest must not change once inside the Response.
    %(<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" ) +
      %(ID="_a#{SecureRandom.hex(16)}" Version="2.0" IssueInstant="#{time Time.now}">) +
      %(<saml:Issuer>#{x o[:issuer]}</saml:Issuer>) +
      %(<saml:Subject><saml:NameID Format="#{x o[:name_id_format]}">#{x o[:name_id]}</saml:NameID>) +
      %(<saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer">) +
      %(<saml:SubjectConfirmationData#{confirmation_irt} NotOnOrAfter="#{time o[:not_on_or_after]}" Recipient="#{x o[:recipient]}"/>) +
      %(</saml:SubjectConfirmation></saml:Subject>) +
      %(<saml:Conditions NotBefore="#{time o[:not_before]}" NotOnOrAfter="#{time o[:not_on_or_after]}">) +
      %(<saml:AudienceRestriction><saml:Audience>#{x o[:audience]}</saml:Audience></saml:AudienceRestriction></saml:Conditions>) +
      %(<saml:AuthnStatement AuthnInstant="#{time o[:authn_instant]}" SessionIndex="_s1"><saml:AuthnContext>) +
      %(<saml:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:Password</saml:AuthnContextClassRef>) +
      %(</saml:AuthnContext></saml:AuthnStatement>#{attributes}</saml:Assertion>)
  end

  def response_xml(assertion, o)
    %(<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ) +
      %(ID="_r#{SecureRandom.hex(16)}" Version="2.0" IssueInstant="#{time Time.now}" ) +
      %(Destination="#{x o[:destination]}" InResponseTo="#{x o[:in_response_to]}">) +
      %(<saml:Issuer>#{x o[:issuer]}</saml:Issuer>) +
      %(<samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status>) +
      %(#{assertion.sub(/\A<\?xml[^>]*\?>\s*/, '')}</samlp:Response>)
  end
end
