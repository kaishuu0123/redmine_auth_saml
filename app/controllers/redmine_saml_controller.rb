# frozen_string_literal: true

# SAML SP endpoints. Inherits from AccountController so that the login goes
# through Redmine's own code for sessions, 2FA, locked / pending accounts and
# registration.
class RedmineSamlController < AccountController
  NONCE_KEY = :redmine_saml_nonce

  # The ACS is called cross-site by the IdP: it authenticates the request with
  # the signed assertion, and must not read or write the session.
  skip_before_action :verify_authenticity_token, :session_expiration, :user_setup,
                     :set_localization, :check_twofa_activation, :only => :acs

  before_action :require_saml_enabled, :except => :metadata

  def login
    return redirect_back_or_default(home_url) if User.current.logged?

    start_saml_request
  end

  # Links the account of the logged in user to an identity of the IdP.
  def link
    return require_login unless User.current.logged?

    start_saml_request(:link_user => User.current)
  end
  require_sudo_mode :link

  def metadata
    xml = OneLogin::RubySaml::Metadata.new.generate(saml_config.saml_settings, false)
    render :body => xml, :content_type => 'application/samlmetadata+xml'
  end

  def acs
    request.session_options[:skip] = true
    Setting.check_cache
    User.current = User.anonymous
    return render_404 unless saml_config.enabled?

    result = RedmineSaml::ResponseValidator.new(saml_config).validate(params[:SAMLResponse].to_s)
    token = result.request.consume!(
      'name_id' => result.name_id,
      'name_id_format' => result.name_id_format,
      'attributes' => result.attributes
    )
    raise RedmineSaml::ResponseValidator::Invalid, 'request was already answered' unless token

    redirect_to saml_complete_path(:ticket => token), :status => :see_other
  rescue RedmineSaml::ResponseValidator::Invalid => e
    logger.warn "SAML response rejected from #{request.remote_ip}: #{e.message.truncate(500)}"
    redirect_to saml_complete_path, :status => :see_other
  end

  def complete
    record = RedmineSamlRequest.claim(params[:ticket].to_s, session[NONCE_KEY])
    return saml_failure unless record

    data = record.assertion_data
    resolver = RedmineSaml::AccountResolver.new(
      saml_config,
      :name_id => data['name_id'],
      :name_id_format => data['name_id_format'],
      :attributes => data['attributes']
    )
    # Used by successful_authentication and the 2FA step.
    params[:back_url] = record.back_url
    params.delete(:autologin)

    record.link_user_id ? complete_link(record, resolver) : complete_login(resolver)
  rescue RedmineSaml::AccountResolver::Rejected,
         ActiveRecord::RecordNotUnique, ActiveRecord::RecordInvalid => e
    saml_failure(e.message)
  end

  private

  def saml_config
    @saml_config ||= RedmineSaml::Config.current
  end

  def require_saml_enabled
    return true if action_name == 'acs' # checked after Setting.check_cache

    render_404 unless saml_config.enabled?
  end

  def start_saml_request(link_user: nil)
    session[NONCE_KEY] ||= SecureRandom.hex(32)
    authn_request = OneLogin::RubySaml::Authrequest.new
    url = authn_request.create(saml_config.saml_settings)
    RedmineSamlRequest.start!(
      :request_id => authn_request.request_id,
      :nonce => session[NONCE_KEY],
      :back_url => validate_back_url(params[:back_url].to_s) || nil,
      :link_user => link_user
    )
    no_store
    redirect_to url, :allow_other_host => true
  end

  def complete_link(record, resolver)
    unless User.current.logged? && User.current.id == record.link_user_id
      return saml_failure('link was started by another user')
    end

    linked = resolver.linked_user
    if linked && linked != User.current
      return saml_failure("identity is already linked to user ##{linked.id}")
    end

    resolver.link!(User.current) unless linked
    flash[:notice] = l(:notice_saml_linked)
    redirect_to saml_account_path
  end

  def complete_login(resolver)
    user = resolver.linked_user
    unless user
      if (user = resolver.user_by_mail)
        resolver.link!(user)
        logger.info "SAML identity linked by email to '#{user.login}'"
      elsif saml_config.flag?(:auto_create)
        return create_saml_user(resolver)
      else
        return saml_failure('no account is linked to this identity', :error_saml_no_account)
      end
    end
    sign_in(user)
  end

  def sign_in(user)
    return handle_inactive_user(user) unless user.active?

    reset_session
    user.remote_ip = request.remote_ip
    user.update_last_login_on!
    if user.twofa_active?
      setup_twofa_session user
      twofa = Redmine::Twofa.for_user(user)
      if twofa.send_code(controller: 'account', action: 'twofa')
        flash[:notice] = l('twofa_code_sent')
      end
      redirect_to account_twofa_confirm_path
    else
      handle_active_user(user)
    end
  end

  # Just-in-time account creation, following the self-registration mode: by
  # email activation (1) and manual activation (2) are applied, otherwise the
  # account is active at once.
  def create_saml_user(resolver)
    resolver.identifier # fail before creating anything
    user = resolver.build_user
    user.register
    reset_session
    failed = proc {return saml_failure(user.errors.full_messages.join(', '), :error_saml_creation_failed)}

    case Setting.self_registration
    when '1'
      register_by_email_activation(user, &failed)
      resolver.link!(user) if user.persisted?
    when '2'
      register_manually_by_administrator(user, &failed)
      resolver.link!(user) if user.persisted?
    else
      user.activate
      saved = User.transaction do
        user.save && resolver.link!(user)
      end
      return failed.call unless saved

      sign_in(user)
    end
  rescue ActiveRecord::RecordInvalid => e
    saml_failure(e.record.errors.full_messages.join(', '), :error_saml_creation_failed)
  end

  def saml_failure(reason=nil, message=:error_saml_failed)
    logger.warn "SAML login failed from #{request.remote_ip}: #{reason}" if reason
    flash[:error] = l(message)
    redirect_to User.current.logged? ? home_path : signin_path
  end
end
