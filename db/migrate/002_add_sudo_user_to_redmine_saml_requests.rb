# frozen_string_literal: true

class AddSudoUserToRedmineSamlRequests < ActiveRecord::Migration[7.2]
  def change
    add_column :redmine_saml_requests, :sudo_user_id, :integer
  end
end
