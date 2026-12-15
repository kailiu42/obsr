SET LOCAL lock_timeout = '5s';

-- Reuse a preinstalled extension. Its GIN operator class must be on search_path.
CREATE EXTENSION IF NOT EXISTS pg_trgm;
