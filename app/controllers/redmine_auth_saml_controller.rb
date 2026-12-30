# frozen_string_literal: true

# SAML SP endpoints. Inherits from AccountController so that the login goes
# through Redmine's own code for sessions, 2FA, locked / pending accounts and
# registration.
class RedmineAuthSamlController < AccountController
  NONCE_KEY = :redmine_auth_saml_nonce

  # The ACS is called cross-site by the IdP: it authenticates the request with
  # the signed assertion, and must not read or write the session.
  skip_before_action :verify_authenticity_token, :session_expiration, :user_setup,
                     :set_localization, :check_twofa_activation, :only => [:acs, :slo]

  before_action :require_saml_enabled, :except => :metadata

  def login
    return redirect_back_or_default(home_url) if User.current.logged?

    start_saml_request
  end

  # Links the account of the logged in user to an identity of the IdP.
  def link
    return require_login unless User.current.logged?
    return render_404 unless saml_config.flag?(:allow_self_link)

    start_saml_request(:link_user => User.current)
  end
  require_sudo_mode :link

  # Authenticates again at the IdP, instead of the password of sudo mode
  def sudo
    return redirect_to(signin_path) unless RedmineAuthSaml::Sudo.session?(session)

    start_saml_request(:sudo_user => User.current)
  end

  # The IdP sends the browser back here after a logout. Redmine's session is
  # already over, so the message itself is of no consequence and is not read.
  def slo
    request.session_options[:skip] = true
    redirect_to home_url, :status => :see_other
  end

  def metadata
    xml = OneLogin::RubySaml::Metadata.new.generate(saml_config.saml_settings, false)
    render :body => xml, :content_type => 'application/samlmetadata+xml'
  end

  def acs
    request.session_options[:skip] = true
    Setting.check_cache
    User.current = User.anonymous
    return render_404 unless saml_config.enabled?

    result = RedmineAuthSaml::ResponseValidator.new(saml_config).validate(params[:SAMLResponse].to_s)
    check_reauthentication(result) if result.request.sudo_user_id
    token = result.request.consume!(
      'name_id' => result.name_id,
      'name_id_format' => result.name_id_format,
      'attributes' => result.attributes,
      'session_index' => result.session_index
    )
    raise RedmineAuthSaml::ResponseValidator::Invalid, 'request was already answered' unless token

    redirect_to saml_complete_path(:ticket => token), :status => :see_other
  rescue RedmineAuthSaml::ResponseValidator::Invalid => e
    logger.warn "SAML response rejected from #{request.remote_ip}: #{e.message.truncate(500).inspect}"
    redirect_to saml_complete_path, :status => :see_other
  end

  def complete
    record = RedmineAuthSamlRequest.claim(params[:ticket].to_s, session[NONCE_KEY])
    return saml_failure unless record

    data = record.assertion_data
    resolver = RedmineAuthSaml::AccountResolver.new(
      saml_config,
      :name_id => data['name_id'],
      :name_id_format => data['name_id_format'],
      :attributes => data['attributes']
    )
    # Used by successful_authentication and the 2FA step.
    params[:back_url] = record.back_url
    params.delete(:autologin)

    if record.sudo_user_id
      complete_sudo(record, resolver)
    elsif record.link_user_id
      complete_link(record, resolver)
    else
      if saml_config.idp_logout?
        @logout_data = data.slice('name_id', 'name_id_format', 'session_index')
      end
      complete_login(resolver)
    end
  rescue RedmineAuthSaml::AccountResolver::Rejected,
         ActiveRecord::RecordNotUnique, ActiveRecord::RecordInvalid => e
    saml_failure(e.message)
  end

  private

  def saml_config
    @saml_config ||= RedmineAuthSaml::Config.current
  end

  def require_saml_enabled
    return true if action_name == 'acs' # checked after Setting.check_cache

    render_404 unless saml_config.enabled?
  end

  # ForceAuthn is only a request, and some IdPs ignore it. Only the time of
  # authentication in the signed assertion proves a new login.
  def check_reauthentication(result)
    earliest = result.request.started_at - saml_config.clock_drift
    return if result.authn_instant && result.authn_instant >= earliest

    raise RedmineAuthSaml::ResponseValidator::Invalid,
          "no new authentication (AuthnInstant #{result.authn_instant.inspect})"
  end

  def complete_sudo(record, resolver)
    unless RedmineAuthSaml::Sudo.session?(session) && User.current.id == record.sudo_user_id
      return saml_failure('re-authentication was started by another user')
    end
    unless resolver.linked_user == User.current
      return saml_failure('another identity authenticated', :error_saml_reauth)
    end

    update_sudo_timestamp!
    flash[:notice] = l(:notice_saml_sudo)
    redirect_to(record.back_url.presence || home_path)
  end

  def start_saml_request(link_user: nil, sudo_user: nil)
    session[NONCE_KEY] ||= SecureRandom.hex(32)
    authn_request = OneLogin::RubySaml::Authrequest.new
    url = authn_request.create(saml_config.saml_settings(:force_authn => sudo_user.present?))
    RedmineAuthSamlRequest.start!(
      :request_id => authn_request.request_id,
      :nonce => session[NONCE_KEY],
      :back_url => validate_back_url(params[:back_url].to_s) || nil,
      :link_user => link_user,
      :sudo_user => sudo_user
    )
    no_store
    redirect_to url, :allow_other_host => true
  end

  def complete_link(record, resolver)
    # The setting may have been turned off while the user was at the IdP
    return saml_failure('linking by users is disabled') unless saml_config.flag?(:allow_self_link)

    unless User.current.logged? && User.current.id == record.link_user_id
      return saml_failure('link was started by another user')
    end

    linked = resolver.linked_user
    if linked && linked != User.current
      return saml_failure("identity is already linked to user ##{linked.id}")
    end

    unless linked
      if User.current.redmine_auth_saml_identities.exists?(:idp_entity_id => saml_config[:idp_entity_id])
        return saml_failure('account already linked to another identity of this IdP', :error_saml_already_linked)
      end

      resolver.link!(User.current).notify_owner(:mail_body_saml_linked)
    end
    flash[:notice] = l(:notice_saml_linked)
    redirect_to saml_account_path
  end

  def complete_login(resolver)
    user = resolver.linked_user
    unless user
      if (user = resolver.user_by_mail)
        resolver.link!(user).notify_owner(:mail_body_saml_linked)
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
    session[RedmineAuthSaml::Sudo::PENDING] = user.id
    session[RedmineAuthSaml::Logout::PENDING] = @logout_data if @logout_data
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
    # Said explicitly: validation messages are only logged
    if resolver.account_exists?(user)
      return saml_failure('email address or login already in use', :error_saml_account_exists)
    end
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
    logger.warn "SAML login failed from #{request.remote_ip}: #{reason.to_s.truncate(500).inspect}" if reason
    flash[:error] = l(message)
    if [:error_saml_no_account, :error_saml_account_exists].include?(message) && saml_config.flag?(:allow_self_link)
      flash[:error] = "#{flash[:error]} #{l(:text_saml_link_hint)}"
    end
    redirect_to User.current.logged? ? home_path : signin_path
  end
end
