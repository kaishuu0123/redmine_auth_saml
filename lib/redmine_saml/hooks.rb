# frozen_string_literal: true

module RedmineSaml
  class Hooks < Redmine::Hook::ViewListener
    render_on :view_account_login_bottom, partial: 'redmine_saml/login_button'
    render_on :view_my_account_contextual, partial: 'redmine_saml/my_account_link'
  end
end
