# frozen_string_literal: true

# A single-use AuthnRequest. It is created when login starts, consumed by the
# ACS when a valid response arrives, and destroyed when the same browser
# completes the login.
#
# The IdP posts to the ACS cross-site, where the SameSite=Lax session cookie is
# not sent. The browser binding is therefore checked in a second step, on a
# same-site GET, using a nonce kept in the session.
class RedmineAuthSamlRequest < ApplicationRecord
  LIFETIME = 10.minutes
  COMPLETION_LIFETIME = 2.minutes

  serialize :assertion_data, coder: JSON

  scope :pending, -> {where(:consumed_at => nil).where('expires_at > ?', Time.now.utc)}

  def self.digest(value)
    Digest::SHA256.hexdigest(value.to_s)
  end

  def self.purge_expired
    where(:expires_at => ..Time.now.utc).delete_all
  end

  def self.start!(request_id:, nonce:, back_url: nil, link_user: nil, sudo_user: nil)
    purge_expired
    create!(:request_id => request_id, :nonce_digest => digest(nonce), :back_url => back_url,
            :link_user_id => link_user&.id, :sudo_user_id => sudo_user&.id,
            :expires_at => LIFETIME.from_now)
  end

  # Only meaningful before the request is consumed, which moves expires_at
  def started_at
    expires_at - LIFETIME
  end

  # Atomically marks the request as answered. Returns the one-time completion
  # token, or nil if another response got there first (replay).
  def consume!(assertion_data)
    token = SecureRandom.urlsafe_base64(32)
    count = self.class.pending.where(:id => id).update_all(
      :consumed_at => Time.now.utc,
      :token_digest => self.class.digest(token),
      :assertion_data => assertion_data,
      :expires_at => COMPLETION_LIFETIME.from_now
    )
    token if count == 1
  end

  # Returns the consumed request for this token and browser, and destroys it.
  def self.claim(token, nonce)
    return if token.blank? || nonce.blank?

    record = where('expires_at > ?', Time.now.utc).find_by(:token_digest => digest(token))
    return unless record && ActiveSupport::SecurityUtils.secure_compare(record.nonce_digest, digest(nonce))

    record if where(:id => record.id).delete_all == 1
  end
end
