# frozen_string_literal: true

Redmine::Plugin.register :redmine_saml do
  name 'Redmine SAML plugin'
  author 'redmine_saml contributors'
  description 'SAML 2.0 Service Provider login for Redmine / RedMica'
  version '0.1.0'
  requires_redmine version_or_higher: '6.1'

  settings default: {
    'enabled' => '0',
    'idp_entity_id' => '',
    'idp_sso_url' => '',
    'idp_certificate' => '',
    'sp_entity_id' => '',
    'sp_certificate' => '',
    'sp_private_key' => '',
    'name_id_format' => '',
    'attr_identifier' => '',
    'attr_login' => '',
    'attr_mail' => 'email',
    'attr_firstname' => 'firstName',
    'attr_lastname' => 'lastName',
    'button_label' => '',
    'link_by_email' => '0',
    'auto_create' => '0',
    'sudo_skip' => '0',
    'allow_sha1' => '0',
    'clock_drift' => '60'
  }, partial: 'settings/redmine_saml'
end

# Keep assertions, one-time tokens and the signing key out of the logs.
Rails.application.config.filter_parameters |= [:SAMLResponse, :sp_private_key]

RedmineSaml::Hooks.name # loads the class, which registers the view hooks
RedmineSaml.apply_patches
