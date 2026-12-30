# frozen_string_literal: true

require_relative '../test_helper'

class SamlLoginTest < Redmine::IntegrationTest
  def setup
    @idp = SamlTestIdp.default
    configure
    ActionMailer::Base.deliveries.clear
  end

  def teardown
    Setting.where(:name => 'plugin_redmine_auth_saml').delete_all
    Setting.clear_cache
  end

  def configure(overrides={})
    Setting.plugin_redmine_auth_saml = {
      'enabled' => '1',
      'idp_entity_id' => SamlTestIdp::ENTITY_ID,
      'idp_sso_url' => SamlTestIdp::SSO_URL,
      'idp_certificate' => @idp.certificate.to_pem,
      'allow_self_link' => '1',
      'auto_create' => '0',
      'attr_mail' => 'email', 'attr_firstname' => 'firstName', 'attr_lastname' => 'lastName'
    }.merge(overrides.stringify_keys)
  end

  # Starts login in the current browser session and returns the request id.
  def start_login(params={})
    get '/saml/login', :params => params
    assert_response :redirect
    assert response.location.start_with?(SamlTestIdp::SSO_URL), response.location
    query = Rack::Utils.parse_query(URI.parse(response.location).query)
    xml = Zlib::Inflate.new(-Zlib::MAX_WBITS).inflate(Base64.decode64(query['SAMLRequest']))
    xml[/\bID=['"]([^'"]+)['"]/, 1]
  end

  def post_acs(saml_response)
    post '/saml/acs', :params => {:SAMLResponse => saml_response}
    assert_response :see_other
  end

  def saml_login(response_options={}, login_params={})
    request_id = start_login(login_params)
    post_acs(@idp.response(request_id: request_id, **response_options))
    follow_redirect!
  end

  def link_identity(login, identifier='idp-user-1')
    RedmineAuthSamlIdentity.link!(User.find_by_login(login), SamlTestIdp::ENTITY_ID, identifier)
  end

  def assert_logged_in_as(login)
    assert_equal User.find_by_login(login).id, session[:user_id]
    assert session[:tk].present?
  end

  def assert_rejected
    assert_nil session[:user_id]
    assert_redirected_to '/login'
    assert flash[:error].present?
  end

  def assert_response_rejected(options)
    link_identity('jsmith') unless RedmineAuthSamlIdentity.exists?
    assert_no_difference 'User.count' do
      saml_login(options)
    end
    assert_rejected
  end

  # -- successful logins

  def test_users_cannot_link_their_account_when_it_is_not_allowed
    configure('allow_self_link' => '0')
    log_user('jsmith', 'jsmith')
    get '/saml/account'
    assert_response :success
    assert_select 'form[action=?]', '/saml/link', 0

    assert_no_difference 'RedmineAuthSamlRequest.count' do
      post '/saml/link'
    end
    assert_response :not_found
  end

  def test_linking_is_off_by_default
    assert_equal '0', Redmine::Plugin.find(:redmine_auth_saml).settings[:default]['allow_self_link']
  end

  def test_a_second_identity_of_the_same_idp_is_refused_and_the_owner_is_notified
    log_user('jsmith', 'jsmith')
    link = lambda do |identifier|
      post '/saml/link'
      post_acs(@idp.response(:request_id => RedmineAuthSamlRequest.last.request_id, :name_id => identifier))
      follow_redirect!
    end
    Mailer.expects(:deliver_security_notification).once
    link.call('idp-user-1')
    link.call('idp-user-2')
    assert_equal ['idp-user-1'], User.find_by_login('jsmith').redmine_auth_saml_identities.pluck(:identifier)
    assert_equal I18n.t(:error_saml_already_linked), flash[:error]
  end

  def test_login_with_linked_identity
    link_identity('jsmith')
    saml_login
    assert_redirected_to '/my/page'
    assert_logged_in_as 'jsmith'
    assert_not_nil User.find_by_login('jsmith').last_login_on
    assert_equal 0, RedmineAuthSamlRequest.count
  end

  def test_login_with_signed_response_and_signed_assertion
    link_identity('jsmith')
    request_id = start_login
    signed_assertion = Base64.decode64(@idp.response(request_id: request_id))
    document = XMLSecurity::Document.new(signed_assertion)
    document.sign_document(@idp.key, @idp.certificate,
                           XMLSecurity::Document::RSA_SHA256, XMLSecurity::Document::SHA256)
    post_acs(Base64.strict_encode64(document.to_s))
    follow_redirect!
    assert_logged_in_as 'jsmith'
  end

  def test_session_is_reset_on_login
    link_identity('jsmith')
    request_id = start_login
    before = session.id.to_s
    post_acs(@idp.response(request_id: request_id))
    follow_redirect!
    assert_not_equal before, session.id.to_s
    assert_nil session[:redmine_auth_saml_nonce]
  end

  def test_back_url_is_honoured
    link_identity('jsmith')
    saml_login({}, {:back_url => 'http://www.example.com/issues'})
    assert_redirected_to '/issues'
  end

  def test_external_back_url_is_ignored
    link_identity('jsmith')
    saml_login({}, {:back_url => 'http://evil.example.net/'})
    assert_redirected_to '/my/page'
  end

  def test_acs_does_not_touch_the_session_with_forgery_protection
    link_identity('jsmith')
    ActionController::Base.allow_forgery_protection = true
    request_id = start_login
    post_acs(@idp.response(request_id: request_id))
    assert_not_includes Array(response.headers['Set-Cookie']).join, '_redmine_session'
    follow_redirect!
    assert_logged_in_as 'jsmith'
  ensure
    ActionController::Base.allow_forgery_protection = false
  end

  def test_saml_response_is_filtered_from_logs
    link_identity('jsmith')
    post_acs(@idp.response(request_id: start_login))
    assert_equal '[FILTERED]', request.filtered_parameters['SAMLResponse']
  end

  def test_login_works_when_authentication_is_required
    link_identity('jsmith')
    with_settings :login_required => '1' do
      saml_login
      assert_logged_in_as 'jsmith'
    end
  end

  def test_login_with_identifier_attribute
    configure(:attr_identifier => 'uid')
    link_identity('jsmith', 'emp-42')
    saml_login({:name_id => 'whatever', :attributes => {'uid' => 'emp-42'}})
    assert_logged_in_as 'jsmith'
  end

  def test_identifier_is_case_sensitive
    link_identity('jsmith', 'IDP-USER-1')
    saml_login
    assert_rejected
  end

  def test_certificate_rollover
    link_identity('jsmith')
    configure(:idp_certificate => SamlTestIdp.new.certificate.to_pem + @idp.certificate.to_pem)
    saml_login
    assert_logged_in_as 'jsmith'
  end

  # -- negative responses

  def test_unsigned_response_is_rejected
    assert_response_rejected(:sign => nil)
  end

  def test_signed_response_with_unsigned_assertion_is_rejected
    assert_response_rejected(:sign => :response)
  end

  def test_signature_by_another_key_is_rejected
    other = SamlTestIdp.new
    link_identity('jsmith')
    post_acs(other.response(request_id: start_login))
    follow_redirect!
    assert_rejected
  end

  def test_tampered_assertion_is_rejected
    assert_response_rejected(:tamper => ->(xml) {xml.sub('idp-user-1', 'idp-user-2')})
  end

  def test_sha1_signature_is_rejected_unless_allowed
    options = {:signature_method => XMLSecurity::Document::RSA_SHA1, :digest_method => XMLSecurity::Document::SHA1}
    assert_response_rejected(options)

    configure(:allow_sha1 => '1')
    saml_login(options)
    assert_logged_in_as 'jsmith'
  end

  def test_expired_assertion_is_rejected
    assert_response_rejected(:not_before => Time.now - 3600, :not_on_or_after => Time.now - 600)
  end

  def test_not_yet_valid_assertion_is_rejected
    assert_response_rejected(:not_before => Time.now + 600, :not_on_or_after => Time.now + 900)
  end

  def test_wrong_audience_is_rejected
    assert_response_rejected(:audience => 'https://other.example.test/metadata')
  end

  def test_wrong_issuer_is_rejected
    assert_response_rejected(:issuer => 'https://other-idp.example.test/')
  end

  def test_wrong_destination_is_rejected
    assert_response_rejected(:destination => 'https://other.example.test/saml/acs')
  end

  def test_wrong_recipient_is_rejected
    assert_response_rejected(:recipient => 'https://other.example.test/saml/acs')
  end

  def test_unknown_in_response_to_is_rejected
    assert_response_rejected(:in_response_to => '_unknown', :confirmation_in_response_to => '_unknown')
  end

  def test_assertion_for_another_request_is_rejected
    assert_response_rejected(:confirmation_in_response_to => '_other')
  end

  def test_assertion_without_in_response_to_is_rejected
    assert_response_rejected(:confirmation_in_response_to => nil)
  end

  def test_additional_forged_assertion_is_rejected
    forged = lambda do |xml|
      assertion = xml[%r{<saml:Assertion.*</saml:Assertion>}m]
      evil = assertion.sub(%r{<ds:Signature.*</ds:Signature>}m, '')
                      .sub(/ID="[^"]+"/, 'ID="_evil"')
                      .sub('idp-user-1', 'idp-admin')
      xml.sub('<saml:Assertion') {"#{evil}<saml:Assertion"}
    end
    assert_response_rejected(:tamper => forged)
  end

  # Keycloak's default role list sends the same attribute name several times.
  def test_repeated_attribute_names_are_accepted
    link_identity('jsmith')
    repeated = %(<saml:AttributeStatement>#{'<saml:Attribute Name="Role"><saml:AttributeValue>a</saml:AttributeValue></saml:Attribute>' * 2}</saml:AttributeStatement></saml:Assertion>)
    request_id = start_login
    post_acs(@idp.response(request_id: request_id, extra_statements: repeated))
    follow_redirect!
    assert_logged_in_as 'jsmith'
  end

  def test_garbage_is_rejected
    start_login
    ['', 'not base64 !!', Base64.strict_encode64('<foo/>')].each do |value|
      post_acs(value)
      follow_redirect!
      assert_rejected
    end
  end

  def test_replayed_response_is_rejected
    link_identity('jsmith')
    saml_response = @idp.response(request_id: start_login)
    post_acs(saml_response)
    ticket_url = response.location
    post_acs(saml_response)
    assert_not_includes response.location, 'ticket='

    get ticket_url
    assert_logged_in_as 'jsmith'

    reset!
    post_acs(saml_response)
    follow_redirect!
    assert_rejected
  end

  def test_completion_ticket_is_single_use
    link_identity('jsmith')
    post_acs(@idp.response(request_id: start_login))
    ticket_url = response.location
    get ticket_url
    assert_logged_in_as 'jsmith'
    reset!
    get ticket_url
    assert_rejected
  end

  def test_response_cannot_be_completed_by_another_browser
    link_identity('jsmith')
    post_acs(@idp.response(request_id: start_login))
    ticket_url = response.location
    reset!
    start_login
    get ticket_url
    assert_rejected
  end

  def test_expired_request_is_rejected
    link_identity('jsmith')
    saml_response = @idp.response(request_id: start_login)
    RedmineAuthSamlRequest.update_all(:expires_at => 1.minute.ago)
    post_acs(saml_response)
    follow_redirect!
    assert_rejected
  end

  # -- account resolution

  def jsmith_attributes
    {:attributes => {'email' => 'JSmith@somenet.foo', 'firstName' => 'John', 'lastName' => 'Smith'}}
  end

  def test_no_email_linking_by_default
    assert_no_difference ['User.count', 'RedmineAuthSamlIdentity.count'] do
      saml_login(jsmith_attributes)
    end
    assert_rejected
  end

  def test_auto_creation_tells_that_the_account_exists
    configure(:auto_create => '1')
    assert_no_difference ['User.count', 'RedmineAuthSamlIdentity.count'] do
      saml_login(jsmith_attributes)
    end
    assert_redirected_to '/login'
    assert flash[:error].start_with?(I18n.t(:error_saml_account_exists)), flash[:error]
  end

  def test_email_linking_when_enabled
    configure(:link_by_email => '1')
    assert_difference 'RedmineAuthSamlIdentity.count', 1 do
      saml_login(jsmith_attributes)
    end
    assert_logged_in_as 'jsmith'
  end

  def test_email_linking_never_links_administrators
    configure(:link_by_email => '1', :auto_create => '1')
    assert_no_difference ['User.count', 'RedmineAuthSamlIdentity.count'] do
      saml_login({:attributes => {'email' => User.find(1).mail, 'firstName' => 'A', 'lastName' => 'B'}})
    end
    assert_rejected
  end

  def test_email_linking_ignores_additional_addresses
    configure(:link_by_email => '1')
    EmailAddress.create!(:user_id => 2, :address => 'extra@somenet.foo', :is_default => false)
    saml_login({:attributes => {'email' => 'extra@somenet.foo'}})
    assert_rejected
  end

  def test_email_linking_does_not_take_over_a_linked_account
    configure(:link_by_email => '1')
    link_identity('jsmith', 'someone-else')
    saml_login(jsmith_attributes)
    assert_rejected
  end

  def test_locked_user_is_refused
    link_identity('jsmith')
    User.find_by_login('jsmith').lock!
    saml_login
    assert_rejected
  end

  def test_registered_user_is_refused
    link_identity('jsmith')
    User.find_by_login('jsmith').update_column(:status, User::STATUS_REGISTERED)
    saml_login
    assert_rejected
  end

  def test_locked_user_is_not_linked_by_email
    configure(:link_by_email => '1')
    User.find_by_login('jsmith').lock!
    assert_no_difference 'RedmineAuthSamlIdentity.count' do
      saml_login(jsmith_attributes)
    end
    assert_rejected
  end

  def test_transient_name_id_is_rejected
    saml_login({:name_id_format => 'urn:oasis:names:tc:SAML:2.0:nameid-format:transient'})
    assert_rejected
  end

  def test_two_factor_authentication_is_required
    link_identity('jsmith')
    User.find_by_login('jsmith').update!(:twofa_scheme => 'totp', :twofa_totp_key => 'JBSWY3DPEHPK3PXP')
    with_settings :twofa => '1' do
      saml_login({}, {:back_url => 'http://www.example.com/issues'})
      assert_redirected_to '/account/twofa/confirm'
      assert_nil session[:user_id]
      assert session[:twofa_session_token].present?
      assert_equal '/issues', session[:twofa_back_url]
    end
  end

  def new_user_attributes
    {:name_id => 'new-1', :attributes => {'email' => 'new@example.net', 'firstName' => 'New', 'lastName' => 'User'}}
  end

  def test_users_are_created_by_default
    assert_equal '1', Redmine::Plugin.find(:redmine_auth_saml).settings[:default]['auto_create']
  end

  def test_users_are_not_created_when_creation_is_off
    assert_no_difference 'User.count' do
      saml_login(new_user_attributes)
    end
    assert_rejected
  end

  def test_just_in_time_creation
    configure(:auto_create => '1')
    with_settings :self_registration => '0' do
      assert_difference ['User.count', 'RedmineAuthSamlIdentity.count'], 1 do
        saml_login(new_user_attributes)
      end
    end
    user = User.find_by_login('new@example.net')
    assert_logged_in_as user.login
    assert user.active?
    assert_not user.admin?
  end

  def test_just_in_time_creation_with_manual_activation
    configure(:auto_create => '1')
    with_settings :self_registration => '2' do
      assert_difference ['User.count', 'RedmineAuthSamlIdentity.count'], 1 do
        saml_login(new_user_attributes)
      end
    end
    assert_nil session[:user_id]
    assert User.find_by_login('new@example.net').registered?
    assert ActionMailer::Base.deliveries.any?
  end

  def test_just_in_time_creation_with_email_activation
    configure(:auto_create => '1')
    with_settings :self_registration => '1' do
      assert_difference ['User.count', 'RedmineAuthSamlIdentity.count'], 1 do
        saml_login(new_user_attributes)
      end
    end
    assert_nil session[:user_id]
    assert User.find_by_login('new@example.net').registered?
  end

  def test_just_in_time_creation_failure
    configure(:auto_create => '1')
    ['0', '1', '2'].each do |mode|
      with_settings :self_registration => mode do
        assert_no_difference ['User.count', 'RedmineAuthSamlIdentity.count'] do
          saml_login({:name_id => 'new-2', :attributes => {'email' => 'x@example.net'}})
        end
        assert_nil session[:user_id]
        assert flash[:error].present?
      end
    end
  end

  # -- explicit linking and unlinking

  def test_logged_in_user_links_own_account_even_as_administrator
    log_user('admin', 'admin')
    post '/saml/link'
    assert_response :redirect
    request_id = RedmineAuthSamlRequest.last.request_id
    post_acs(@idp.response(request_id: request_id))
    assert_difference 'RedmineAuthSamlIdentity.count', 1 do
      follow_redirect!
    end
    assert_redirected_to '/saml/account'
    assert_equal 1, RedmineAuthSamlIdentity.last.user_id

    get '/saml/account'
    assert_select 'table.list td', :text => 'idp-user-1'
    delete "/saml/account/identities/#{RedmineAuthSamlIdentity.last.id}"
    assert_equal 0, RedmineAuthSamlIdentity.count
  end

  def test_linking_an_identity_of_another_user_is_refused
    link_identity('jsmith')
    log_user('dlopper', 'foo')
    post '/saml/link'
    post_acs(@idp.response(request_id: RedmineAuthSamlRequest.last.request_id))
    follow_redirect!
    assert flash[:error].present?
    assert_equal [User.find_by_login('jsmith').id], RedmineAuthSamlIdentity.pluck(:user_id)
  end

  def test_link_requires_login
    post '/saml/link'
    assert_response :redirect
    assert_match %r{/login}, response.location
    assert_equal 0, RedmineAuthSamlRequest.count
  end

  def test_users_cannot_delete_identities_of_others
    identity = link_identity('jsmith')
    log_user('dlopper', 'foo')
    delete "/saml/account/identities/#{identity.id}"
    assert_response :not_found
    get '/saml/identities'
    assert_response :forbidden
  end

  def test_admin_can_list_and_delete_identities
    identity = link_identity('jsmith')
    log_user('admin', 'admin')
    get '/saml/identities'
    assert_select '#admin-menu a.redmine-auth-saml-identities.selected'
    assert_select "tr#redmine-auth-saml-identity-#{identity.id}"
    delete "/saml/identities/#{identity.id}"
    assert_equal 0, RedmineAuthSamlIdentity.count
  end

  def test_destroying_a_user_removes_identities
    link_identity('jsmith')
    User.find_by_login('jsmith').destroy
    assert_equal 0, RedmineAuthSamlIdentity.count
  end

  # -- pages

  def test_login_page_shows_button_and_password_form
    configure(:button_label => 'Company SSO')
    get '/login'
    assert_select '#redmine-auth-saml-login a', :text => 'Company SSO'
    assert_select '#login-form input#password'
  end

  def test_password_login_still_works
    log_user('jsmith', 'jsmith')
  end

  def test_disabled
    configure(:enabled => '0')
    get '/login'
    assert_select '#redmine-auth-saml-login', 0
    get '/saml/login'
    assert_response :not_found
    post '/saml/acs', :params => {:SAMLResponse => 'x'}
    assert_response :not_found
  end

  def test_metadata
    with_settings :login_required => '1', :host_name => 'redmine.example.test/rm', :protocol => 'https' do
      get '/saml/metadata'
      assert_response :success
      assert_equal 'application/samlmetadata+xml', response.media_type
      assert_includes response.body, 'https://redmine.example.test/rm/saml/acs'
      assert_match(/WantAssertionsSigned=['"]true/, response.body)
    end
  end

  def test_settings_page
    log_user('admin', 'admin')
    get '/settings/plugin/redmine_auth_saml'
    assert_response :success
    assert_select 'textarea[name=?]', 'settings[idp_certificate]'
    configure(:idp_certificate => 'broken')
    get '/settings/plugin/redmine_auth_saml'
    assert_select 'p.flash.error'
  end
end
