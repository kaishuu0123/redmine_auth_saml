# frozen_string_literal: true

module RedmineAuthSaml
  class Hooks < Redmine::Hook::ViewListener
    render_on :view_account_login_bottom, partial: 'redmine_auth_saml/login_button'
    render_on :view_my_account_contextual, partial: 'redmine_auth_saml/my_account_link'
  end
end
