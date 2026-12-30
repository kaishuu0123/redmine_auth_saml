# frozen_string_literal: true

require 'onelogin/ruby-saml'

module RedmineAuthSaml
  def self.apply_patches
    AccountController.prepend(Sudo::AccountPatch) unless AccountController < Sudo::AccountPatch
    ApplicationController.prepend(Sudo::ApplicationPatch) unless ApplicationController < Sudo::ApplicationPatch
    AccountController.prepend(Logout::AccountPatch) unless AccountController < Logout::AccountPatch
    return if User.reflect_on_association(:redmine_auth_saml_identities)

    User.has_many :redmine_auth_saml_identities, dependent: :delete_all
  end
end
