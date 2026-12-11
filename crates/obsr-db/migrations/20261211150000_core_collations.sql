SET LOCAL lock_timeout = '5s';

CREATE COLLATION obsr_ci (provider = icu, locale = 'und-u-ks-level2', deterministic = false);
