# frozen_string_literal: true

get 'saml/login', :to => 'redmine_saml#login', :as => 'saml_login'
get 'saml/metadata', :to => 'redmine_saml#metadata', :as => 'saml_metadata'
post 'saml/acs', :to => 'redmine_saml#acs', :as => 'saml_acs'
get 'saml/complete', :to => 'redmine_saml#complete', :as => 'saml_complete'
post 'saml/sudo', :to => 'redmine_saml#sudo', :as => 'saml_sudo'
post 'saml/link', :to => 'redmine_saml#link', :as => 'saml_link'

get 'saml/account', :to => 'redmine_saml_accounts#show', :as => 'saml_account'
delete 'saml/account/identities/:id', :to => 'redmine_saml_accounts#destroy', :as => 'saml_account_identity'

get 'saml/identities', :to => 'redmine_saml_identities#index', :as => 'saml_identities'
delete 'saml/identities/:id', :to => 'redmine_saml_identities#destroy', :as => 'saml_identity'
