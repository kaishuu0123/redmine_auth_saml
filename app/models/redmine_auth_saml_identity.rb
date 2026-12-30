# frozen_string_literal: true

# Link between a Redmine account and an identity of a SAML IdP.
class RedmineAuthSamlIdentity < ApplicationRecord
  belongs_to :user

  validates :idp_entity_id, :identifier, :identifier_digest, presence: true

  # Lookups use a digest so that matching stays case sensitive whatever the
  # database collation is.
  def self.digest(identifier)
    Digest::SHA256.hexdigest(identifier.to_s)
  end

  def self.find_by_identifier(idp_entity_id, identifier)
    find_by(:idp_entity_id => idp_entity_id, :identifier_digest => digest(identifier))
  end

  def self.link!(user, idp_entity_id, identifier)
    create!(:user => user, :idp_entity_id => idp_entity_id,
            :identifier => identifier, :identifier_digest => digest(identifier))
  end
end
