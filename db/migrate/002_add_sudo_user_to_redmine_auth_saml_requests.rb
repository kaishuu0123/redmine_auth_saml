# frozen_string_literal: true

class AddSudoUserToRedmineAuthSamlRequests < ActiveRecord::Migration[7.2]
  def change
    add_column :redmine_auth_saml_requests, :sudo_user_id, :integer
  end
end
