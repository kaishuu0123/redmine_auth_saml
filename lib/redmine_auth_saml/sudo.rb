# frozen_string_literal: true

module RedmineAuthSaml
  # Redmine's sudo mode asks for the password before sensitive actions, which
  # users of this plugin may not have. Sessions started through the IdP can
  # authenticate there again (ForceAuthn) instead.
  module Sudo
    # Set while a login through the IdP is not finished (two-factor code)
    PENDING = :redmine_auth_saml_pending
    # The user who logged in through the IdP in this session
    LOGIN = :redmine_auth_saml_login

    def self.session?(session)
      User.current.logged? && session[LOGIN] == User.current.id && Config.current.enabled?
    end

    module AccountPatch
      private

      def password_authentication
        session.delete(PENDING)
        super
      end

      # Redmine turns sudo mode on at login, as the password was just entered.
      # The IdP may let a user in without asking anything, so do not.
      def handle_active_user(user)
        # Read before super, which resets the session
        by_idp = session[PENDING] == user.id
        super
        session.delete(:sudo_timestamp) if by_idp
      end

      def successful_authentication(user)
        # Read before super, which resets the session
        by_idp = session[PENDING] == user.id
        logout_data = session[Logout::PENDING]
        super
        return unless by_idp

        session[LOGIN] = user.id
        session[Logout::SESSION] = logout_data if logout_data
      end
    end

    module ApplicationPatch
      def require_sudo_mode(*param_names)
        return true if Sudo.session?(session) && Config.current.flag?(:sudo_skip)

        super
      end

      # Offers the IdP above Redmine's password form
      def render_sudo_form(param_names)
        return super unless Sudo.session?(session)

        @sudo_form ||= Redmine::SudoMode::Form.new
        @sudo_form.original_fields = params.slice(*param_names)
        # The request cannot be replayed after the round trip, so go back to
        # the page it was sent from
        @redmine_auth_saml_back_url = request.get? && !request.xhr? ? request.fullpath : request.referer
        no_store
        respond_to do |format|
          format.html {render 'redmine_auth_saml/sudo'}
          format.js   {render 'redmine_auth_saml/sudo'}
        end
      end
    end
  end
end
