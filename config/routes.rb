# frozen_string_literal: true

get 'saml/login', :to => 'redmine_auth_saml#login', :as => 'saml_login'
match 'saml/slo', :to => 'redmine_auth_saml#slo', :via => [:get, :post], :as => 'saml_slo'
get 'saml/metadata', :to => 'redmine_auth_saml#metadata', :as => 'saml_metadata'
post 'saml/acs', :to => 'redmine_auth_saml#acs', :as => 'saml_acs'
get 'saml/complete', :to => 'redmine_auth_saml#complete', :as => 'saml_complete'
post 'saml/sudo', :to => 'redmine_auth_saml#sudo', :as => 'saml_sudo'
post 'saml/link', :to => 'redmine_auth_saml#link', :as => 'saml_link'

get 'saml/account', :to => 'redmine_auth_saml_accounts#show', :as => 'saml_account'
delete 'saml/account/identities/:id', :to => 'redmine_auth_saml_accounts#destroy', :as => 'saml_account_identity'

get 'saml/identities', :to => 'redmine_auth_saml_identities#index', :as => 'saml_identities'
delete 'saml/identities/:id', :to => 'redmine_auth_saml_identities#destroy', :as => 'saml_identity'
