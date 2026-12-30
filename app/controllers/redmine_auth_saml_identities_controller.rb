# frozen_string_literal: true

# Administration of all SAML account links.
class RedmineAuthSamlIdentitiesController < ApplicationController
  layout 'admin'
  self.main_menu = false

  before_action :require_admin
  before_action :find_identity, :only => :destroy
  require_sudo_mode :destroy

  def index
    scope = RedmineAuthSamlIdentity.preload(:user).order(:id)
    @identity_count = scope.count
    @identity_pages = Redmine::Pagination::Paginator.new @identity_count, per_page_option, params['page']
    @identities = scope.limit(@identity_pages.per_page).offset(@identity_pages.offset).to_a
  end

  def destroy
    @identity.destroy
    @identity.notify_owner(:mail_body_saml_unlinked)
    flash[:notice] = l(:notice_successful_delete)
    redirect_to saml_identities_path
  end

  private

  def find_identity
    @identity = RedmineAuthSamlIdentity.find_by_id(params[:id])
    render_404 unless @identity
  end
end
