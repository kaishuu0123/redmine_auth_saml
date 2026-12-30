# frozen_string_literal: true

class CreateRedmineAuthSamlTables < ActiveRecord::Migration[7.2]
  def change
    create_table :redmine_auth_saml_identities do |t|
      t.integer :user_id, null: false
      t.string :idp_entity_id, null: false
      t.text :identifier, null: false
      t.string :identifier_digest, limit: 64, null: false
      t.timestamps null: false
    end
    add_index :redmine_auth_saml_identities, [:idp_entity_id, :identifier_digest],
              unique: true, name: 'index_redmine_auth_saml_identities_on_identifier'
    add_index :redmine_auth_saml_identities, [:user_id, :idp_entity_id],
              unique: true, name: 'index_redmine_auth_saml_identities_on_user'

    create_table :redmine_auth_saml_requests do |t|
      t.string :request_id, null: false
      t.string :nonce_digest, limit: 64, null: false
      t.string :token_digest, limit: 64
      t.text :back_url
      t.integer :link_user_id
      # mediumtext on MySQL: many attributes can exceed the 64KB of text.
      t.text :assertion_data, limit: 16.megabytes - 1
      t.datetime :consumed_at
      t.datetime :expires_at, null: false
    end
    add_index :redmine_auth_saml_requests, :request_id, unique: true
    add_index :redmine_auth_saml_requests, :token_digest
    add_index :redmine_auth_saml_requests, :expires_at
  end
end
