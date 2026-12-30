# frozen_string_literal: true

require_relative '../test_helper'

class SamlLogoutTest < Redmine::IntegrationTest
  SLO_URL = 'https://idp.example.test/slo'

  def setup
    @idp = SamlTestIdp.default
    configure('idp_logout' => '1', 'idp_slo_url' => SLO_URL)
    RedmineAuthSamlIdentity.link!(User.find_by_login('jsmith'), SamlTestIdp::ENTITY_ID, 'idp-user-1')
  end

  def teardown
    Setting.where(:name => 'plugin_redmine_auth_saml').delete_all
    Setting.clear_cache
  end

  def test_logout_sends_a_logout_request
    saml_login
    post '/logout'
    assert_response :redirect
    assert response.location.start_with?("#{SLO_URL}?"), response.location
    query = Rack::Utils.parse_query(URI.parse(response.location).query)
    xml = Zlib::Inflate.new(-Zlib::MAX_WBITS).inflate(Base64.decode64(query['SAMLRequest']))
    assert_include 'LogoutRequest', xml
    assert_include '>idp-user-1<', xml
    assert_nil session[:user_id]
  end

  def test_off_by_default
    configure('idp_slo_url' => SLO_URL)
    saml_login
    post '/logout'
    assert_redirected_to 'http://www.example.com/'
  end

  def test_without_logout_url
    configure('idp_logout' => '1')
    saml_login
    post '/logout'
    assert_redirected_to 'http://www.example.com/'
  end

  def test_password_login_logs_out_of_redmine_only
    log_user('jsmith', 'jsmith')
    post '/logout'
    assert_redirected_to 'http://www.example.com/'
  end

  def test_return_from_the_idp_goes_home
    get '/saml/slo', :params => {:SAMLResponse => 'anything'}
    assert_redirected_to 'http://www.example.com/'
    post '/saml/slo', :params => {:SAMLResponse => 'anything'}
    assert_redirected_to 'http://www.example.com/'
  end

  private

  def configure(overrides)
    Setting.plugin_redmine_auth_saml = {
      'enabled' => '1',
      'idp_entity_id' => SamlTestIdp::ENTITY_ID,
      'idp_sso_url' => SamlTestIdp::SSO_URL,
      'idp_certificate' => @idp.certificate.to_pem,
      'auto_create' => '0'
    }.merge(overrides)
  end

  def saml_login
    get '/saml/login'
    query = Rack::Utils.parse_query(URI.parse(response.location).query)
    xml = Zlib::Inflate.new(-Zlib::MAX_WBITS).inflate(Base64.decode64(query['SAMLRequest']))
    post '/saml/acs', :params => {:SAMLResponse => @idp.response(request_id: xml[/\bID=['"]([^'"]+)['"]/, 1])}
    follow_redirect!
    assert_equal User.find_by_login('jsmith').id, session[:user_id]
  end
end
