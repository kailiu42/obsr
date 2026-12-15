# A GET of the Rails configuration cannot tell us whether the source server
# has seen the change. Finish the write before returning from PUT. Keep
# bootstrap asynchronous: it runs before the backend exists.
# SQL binds include cleartext operation tokens, even on unsuccessful requests.
Rails.logger.level = Logger::UNKNOWN
if defined?(Rails::Server)
  # Background jobs can repopulate shared project visibility caches before
  # a new access flag commits. Read live state on every HTTP request,
  # including worker registration during startup.
  Rails.cache = ActiveSupport::Cache::NullStore.new
  Rails.application.config.to_prepare do
    ConfigurationWriteToBackendJob.queue_adapter = :inline
    # A delayed insert between project_log_entries cleanup and project
    # deletion violates the foreign key during scenario teardown.
    CreateProjectLogEntryJob.queue_adapter = :inline
  end
end
