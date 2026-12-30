# frozen_string_literal: true

require_relative '../test_helper'

class SamlSudoTest < Redmine::IntegrationTest
  def setup
    # Redmine's test helper turns sudo mode off
    Redmine::SudoMode.stubs(:enabled?).returns(true)
    @idp = SamlTestIdp.default
    configure
    @user = User.find_by_login('jsmith')
    link_identity(@user)
  end

  def teardown
    Setting.where(:name => 'plugin_redmine_auth_saml').delete_all
    Setting.clear_cache
  end

  def test_login_at_the_idp_does_not_turn_sudo_mode_on
    saml_login
    assert_nil session[:sudo_timestamp]
    get '/my/api_key'
    assert_select '#redmine-auth-saml-sudo'
  end

  def test_password_login_turns_sudo_mode_on
    log_user('jsmith', 'jsmith')
    get '/my/api_key'
    assert_select '#sudo-form', 0
  end

  def test_deflated_responses_are_not_accepted
    get '/saml/login'
    xml = Base64.decode64(@idp.response(request_id: authn_request.first))
    deflated = Zlib::Deflate.new(nil, -Zlib::MAX_WBITS).deflate(xml, Zlib::FINISH)
    post '/saml/acs', :params => {:SAMLResponse => Base64.strict_encode64(deflated)}
    follow_redirect!
    assert_nil session[:user_id]
  end

  def test_responses_are_validated_without_the_private_key
    key = OpenSSL::PKey::RSA.new(2048)
    certificate = OpenSSL::X509::Certificate.new
    certificate.public_key = key.public_key
    certificate.not_before = 1.day.ago
    certificate.not_after = 1.day.from_now
    certificate.sign(key, OpenSSL::Digest.new('SHA256'))
    configure('sp_certificate' => certificate.to_pem, 'sp_private_key' => key.to_pem)
    config = RedmineAuthSaml::Config.current
    assert config.saml_settings.private_key
    assert_nil RedmineAuthSaml::ResponseValidator.new(config).send(:validation_settings).private_key
  end

  def test_sudo_form_offers_the_idp_and_keeps_the_password
    saml_login
    expire_sudo_mode!
    get '/my/api_key'
    assert_select '#redmine-auth-saml-sudo form[action=?][method=post]', '/saml/sudo' do
      assert_select 'input[name=back_url][value=?]', '/my/api_key'
    end
    assert_select '#sudo-form input[name=sudo_password]'
  end

  def test_password_session_gets_the_form_of_redmine
    log_user('jsmith', 'jsmith')
    expire_sudo_mode!
    get '/my/api_key'
    assert_select '#sudo-form'
    assert_select '#redmine-auth-saml-sudo', 0
  end

  def test_reauthentication_activates_sudo_mode
    saml_login
    expire_sudo_mode!
    id, xml = start_sudo
    assert_match(/ForceAuthn=['"]true['"]/, xml)

    answer(id)
    assert_redirected_to '/my/api_key'
    get '/my/api_key'
    assert_select '#sudo-form', 0
  end

  def test_login_does_not_force_authentication
    get '/saml/login'
    assert_no_match(/ForceAuthn/, authn_request.last)
  end

  def test_reauthentication_without_a_new_login_is_refused
    saml_login
    expire_sudo_mode!
    id, = start_sudo
    answer(id, :authn_instant => 1.hour.ago)
    assert flash[:error].present?
    get '/my/api_key'
    assert_select '#sudo-form'
  end

  def test_reauthentication_as_someone_else_is_refused
    link_identity(User.find_by_login('dlopper'), 'idp-user-2')
    saml_login
    expire_sudo_mode!
    id, = start_sudo
    answer(id, :name_id => 'idp-user-2')
    assert_equal 'The re-authentication failed.', flash[:error]
    assert_equal @user.id, session[:user_id]
    get '/my/api_key'
    assert_select '#sudo-form'
  end

  def test_two_factor_login_still_counts_as_a_login_at_the_idp
    @user.update!(:twofa_scheme => 'totp', :twofa_totp_key => 'x' * 32)
    Redmine::Twofa::Totp.any_instance.stubs(:verify!).returns(true)
    saml_login
    post '/account/twofa', :params => {:twofa_code => '123456'}
    assert_equal @user.id, session[:user_id]
    get '/my/api_key'
    assert_select '#redmine-auth-saml-sudo'
  end

  def test_skip_option_only_affects_sessions_of_the_idp
    configure('sudo_skip' => '1')
    saml_login
    expire_sudo_mode!
    get '/my/api_key'
    assert_response :success
    assert_select '#sudo-form', 0

    post '/logout'
    log_user('jsmith', 'jsmith')
    expire_sudo_mode!
    get '/my/api_key'
    assert_select '#sudo-form'
  end

  def test_sudo_requires_a_session_of_the_idp
    log_user('jsmith', 'jsmith')
    post '/saml/sudo'
    assert_redirected_to '/login'
  end

  private

  def test_authn_requests_are_signed_when_a_key_pair_is_configured
    configure(:sp_certificate => @idp.certificate.to_pem, :sp_private_key => @idp.key.to_pem)
    url = OneLogin::RubySaml::Authrequest.new.create(RedmineAuthSaml::Config.current.saml_settings(:force_authn => true))
    query = URI.parse(url).query
    signature = Base64.decode64(CGI.parse(query)['Signature'].first)
    assert @idp.certificate.public_key.verify('SHA256', signature, query.split('&Signature=').first)
  end

  def test_a_mismatched_key_pair_does_not_sign
    configure(:sp_certificate => @idp.certificate.to_pem,
              :sp_private_key => OpenSSL::PKey::RSA.new(2048).to_pem)
    config = RedmineAuthSaml::Config.current
    assert config.invalid_signing_key_pair?
    assert_not config.saml_settings.security[:authn_requests_signed]
  end

  def configure(overrides={})
    Setting.plugin_redmine_auth_saml = {
      'enabled' => '1',
      'idp_entity_id' => SamlTestIdp::ENTITY_ID,
      'idp_sso_url' => SamlTestIdp::SSO_URL,
      'idp_certificate' => @idp.certificate.to_pem,
      'attr_mail' => 'email'
    }.merge(overrides.stringify_keys)
  end

  def link_identity(user, identifier='idp-user-1')
    RedmineAuthSamlIdentity.link!(user, SamlTestIdp::ENTITY_ID, identifier)
  end

  # Id and XML of the AuthnRequest in the redirect to the IdP
  def authn_request
    assert_response :redirect
    query = Rack::Utils.parse_query(URI.parse(response.location).query)
    xml = Zlib::Inflate.new(-Zlib::MAX_WBITS).inflate(Base64.decode64(query['SAMLRequest']))
    [xml[/\bID=['"]([^'"]+)['"]/, 1], xml]
  end

  def answer(request_id, options={})
    post '/saml/acs', :params => {:SAMLResponse => @idp.response(:request_id => request_id, **options)}
    follow_redirect!
  end

  def saml_login
    get '/saml/login'
    answer(authn_request.first)
  end

  def start_sudo
    post '/saml/sudo', :params => {:back_url => '/my/api_key'}
    authn_request
  end

  def expire_sudo_mode!
    travel_to 20.minutes.from_now
  end
end
