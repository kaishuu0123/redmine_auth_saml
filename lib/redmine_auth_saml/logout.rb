# frozen_string_literal: true

module RedmineAuthSaml
  # Single logout started by Redmine: logging out also sends a LogoutRequest to
  # the IdP. Logout requests started by the IdP are not handled.
  module Logout
    # What identifies the IdP session, while a login is not finished
    PENDING = :redmine_auth_saml_pending_logout
    # The same once the user is logged in
    SESSION = :redmine_auth_saml_logout

    # Where to send the browser after logging out, or nil
    def self.url(session)
      config = Config.current
      return unless config.idp_logout? && Sudo.session?(session)

      data = session[SESSION].to_h.stringify_keys
      return if data['name_id'].blank?

      settings = config.saml_settings
      settings.name_identifier_value = data['name_id']
      settings.name_identifier_format = data['name_id_format'].presence
      settings.sessionindex = data['session_index'].presence
      OneLogin::RubySaml::Logoutrequest.new.create(settings)
    rescue StandardError => e
      # Logging out of Redmine must not depend on the IdP
      Rails.logger.warn("redmine_auth_saml: cannot log out at the IdP: #{e.class}: #{e.message}")
      nil
    end

    module AccountPatch
      def logout
        url = RedmineAuthSaml::Logout.url(session) if request.post? && User.current.logged?
        return super unless url

        logout_user
        redirect_to url, :allow_other_host => true
      end
    end
  end
end
