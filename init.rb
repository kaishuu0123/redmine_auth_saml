# frozen_string_literal: true

Redmine::Plugin.register :redmine_auth_saml do
  name 'Redmine Auth SAML'
  author 'kaishuu0123'
  url 'https://github.com/kaishuu0123/redmine_auth_saml'
  description 'Log in to Redmine / RedMica with an external identity provider (SAML 2.0)'
  version '0.1.1'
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
    'allow_self_link' => '0',
    'link_by_email' => '0',
    'auto_create' => '1',
    'sudo_skip' => '0',
    'idp_logout' => '0',
    'idp_slo_url' => '',
    'allow_sha1' => '0',
    'clock_drift' => '60'
  }, partial: 'settings/redmine_auth_saml'

  menu :admin_menu, :redmine_auth_saml_identities,
       {:controller => 'redmine_auth_saml_identities', :action => 'index'},
       :caption => :label_saml_identities,
       :icon => 'key',
       :html => {:class => 'icon icon-key redmine-auth-saml-identities'}
end

# Keep assertions, one-time tokens and the signing key out of the logs.
Rails.application.config.filter_parameters |= [:SAMLResponse, :SAMLRequest, :sp_private_key]

RedmineAuthSaml::Hooks.name # loads the class, which registers the view hooks
RedmineAuthSaml.apply_patches
