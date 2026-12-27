# frozen_string_literal: true

require 'onelogin/ruby-saml'

module RedmineSaml
  def self.apply_patches
    return if User.reflect_on_association(:redmine_saml_identities)

    User.has_many :redmine_saml_identities, dependent: :delete_all
  end
end
