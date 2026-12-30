# frozen_string_literal: true

module RedmineAuthSaml
  # Maps a validated SAML identity to a Redmine account.
  class AccountResolver
    class Rejected < StandardError; end

    MAX_IDENTIFIER_LENGTH = 1024

    def initialize(config, name_id:, name_id_format:, attributes:)
      @config = config
      @name_id = name_id
      @name_id_format = name_id_format
      @attributes = attributes
    end

    def identifier
      if @config[:attr_identifier].present?
        value = attribute(:attr_identifier)
        raise Rejected, 'identifier attribute is missing' if value.blank?
      else
        raise Rejected, 'transient NameID cannot identify an account' if @name_id_format.end_with?(':transient')

        value = @name_id
      end
      raise Rejected, 'identifier is too long' if value.length > MAX_IDENTIFIER_LENGTH

      value
    end

    def mail
      attribute(:attr_mail).presence ||
        (@name_id if @name_id_format.end_with?(':emailAddress'))
    end

    def linked_user
      identity = RedmineAuthSamlIdentity.find_by_identifier(@config[:idp_entity_id], identifier)
      identity&.user
    end

    # Existing account to be linked by email address, only when the
    # administrator enabled it. Only the primary address counts (additional
    # addresses are added by users themselves), and administrators, inactive
    # accounts and accounts already linked to this IdP are never linked.
    def user_by_mail
      return unless @config.flag?(:link_by_email) && mail.present?

      addresses = EmailAddress.where(:is_default => true).where('LOWER(address) = ?', mail.downcase).to_a
      # Some collations ignore accents, so compare again
      addresses.select! {|a| a.address.downcase == mail.downcase}
      return unless addresses.size == 1

      user = User.find_by_id(addresses.first.user_id)
      return unless user&.active? && !user.admin?
      return if RedmineAuthSamlIdentity.exists?(:user_id => user.id, :idp_entity_id => @config[:idp_entity_id])

      user
    end

    # Whether the email address or the login of a new user is already taken
    def account_exists?(user)
      (user.mail.present? && User.having_mail(user.mail).exists?) ||
        (user.login.present? && User.find_by_login(user.login).present?)
    end

    def link!(user)
      RedmineAuthSamlIdentity.link!(user, @config[:idp_entity_id], identifier)
    end

    # Unsaved user built from the attributes; never an administrator.
    def build_user
      user = User.new(:language => Setting.default_language)
      user.login = attribute(:attr_login).presence || mail.to_s
      user.firstname = attribute(:attr_firstname).to_s.first(30)
      user.lastname = attribute(:attr_lastname).to_s.first(255)
      user.mail = mail
      user.admin = false
      user.random_password
      user
    end

    private

    def attribute(key)
      name = @config[key]
      @attributes[name].to_s.strip if name.present?
    end
  end
end
