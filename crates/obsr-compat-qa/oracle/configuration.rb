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
    # Inline only in the web process. The clock and delayed workers can
    # still write logs, so lock the project before any destroy callback
    # cleans up its associations.
    CreateProjectLogEntryJob.queue_adapter = :inline
    Project.before_destroy(prepend: true) { reload(lock: true) }
  end
end
