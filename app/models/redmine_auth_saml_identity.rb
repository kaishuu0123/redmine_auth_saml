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

  # Warns the owner of the account by email that a way to log in changed
  def notify_owner(message)
    return unless user&.active?

    sender = User.current.logged? ? User.current : user
    Mailer.deliver_security_notification(
      user, sender,
      :message => message, :value => idp_entity_id,
      :title => :label_my_account,
      :url => {:controller => 'my', :action => 'account'}
    )
  end
end
