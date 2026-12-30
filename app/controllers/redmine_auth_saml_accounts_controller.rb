# frozen_string_literal: true

# Lets users see, add and remove the SAML identities of their own account.
class RedmineAuthSamlAccountsController < ApplicationController
  self.main_menu = false

  before_action :require_login
  before_action :find_identity, :only => :destroy
  require_sudo_mode :destroy

  def show
    @config = RedmineAuthSaml::Config.current
    @identities = User.current.redmine_auth_saml_identities.order(:id).to_a
  end

  def destroy
    @identity.destroy
    @identity.notify_owner(:mail_body_saml_unlinked)
    flash[:notice] = l(:notice_successful_delete)
    redirect_to saml_account_path
  end

  private

  def find_identity
    @identity = User.current.redmine_auth_saml_identities.find_by_id(params[:id])
    render_404 unless @identity
  end
end
