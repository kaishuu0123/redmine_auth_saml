# frozen_string_literal: true

# The working directory is the fallback for a symlinked plugin, where __dir__
# is not inside the Redmine tree.
redmine_root = [File.expand_path('../../..', __dir__), Dir.pwd].find do |dir|
  File.exist?(File.join(dir, 'test/test_helper.rb'))
end
require File.join(redmine_root, 'test/test_helper')
require File.expand_path('saml_test_idp', __dir__)
