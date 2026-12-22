SET LOCAL lock_timeout = '2s';

CREATE INDEX package_resource_profiles_model_idx
    ON package_resource_profiles (model_version, repository_id, arch, package_name);
