SET LOCAL lock_timeout = '5s';

CREATE TABLE architectures (
    name text COLLATE "C" NOT NULL,
    available boolean NOT NULL DEFAULT false,
    CONSTRAINT architectures_pkey PRIMARY KEY (name)
);

-- Upstream src/api/db/seeds.rb at d0db5019b2 keeps legacy architectures for compatibility.
INSERT INTO architectures (name) VALUES
    ('aarch64'), ('aarch64_ilp32'), ('armv4l'), ('armv5l'), ('armv6l'), ('armv7l'),
    ('armv5el'), ('armv6el'), ('armv7el'), ('armv7hl'), ('armv8el'), ('hppa'),
    ('i586'), ('i686'), ('ia64'), ('k1om'), ('local'), ('loongarch64'), ('m68k'), ('mips'),
    ('mips32'), ('mips64'), ('ppc'), ('ppc64'), ('ppc64p7'), ('ppc64le'), ('riscv64'),
    ('s390'), ('s390x'), ('sparc'), ('sparc64'), ('sparc64v'), ('sparcv8'),
    ('sparcv9'), ('sparcv9v'), ('x86_64');

UPDATE architectures SET available = true WHERE name IN ('armv7l', 'i586', 'x86_64');

CREATE TABLE configuration (
    singleton boolean NOT NULL DEFAULT true,
    admin_email text DEFAULT 'unconfigured@openbuildservice.org',
    allow_user_to_create_home_project boolean NOT NULL DEFAULT true,
    anonymous boolean NOT NULL DEFAULT true,
    api_url text,
    bugzilla_url text,
    cleanup_after_days integer,
    cleanup_empty_projects boolean NOT NULL DEFAULT true,
    code_of_conduct text,
    contact_name text,
    contact_url text,
    created_at timestamptz NOT NULL DEFAULT now(),
    default_access_disabled boolean NOT NULL DEFAULT false,
    default_tracker text DEFAULT 'bnc',
    description text NOT NULL,
    disable_publish_for_branches boolean NOT NULL DEFAULT true,
    disallow_group_creation boolean NOT NULL DEFAULT false,
    download_on_demand boolean NOT NULL DEFAULT true,
    download_url text,
    enforce_project_keys boolean NOT NULL DEFAULT false,
    gravatar boolean NOT NULL DEFAULT true,
    hide_private_options boolean NOT NULL DEFAULT false,
    http_proxy text,
    name text NOT NULL DEFAULT '',
    no_proxy text,
    obs_url text DEFAULT 'https://unconfigured.openbuildservice.org',
    theme text,
    title text NOT NULL DEFAULT '',
    tos_url text,
    unlisted_projects_filter text DEFAULT '^home:.+',
    unlisted_projects_filter_description text DEFAULT 'home projects',
    updated_at timestamptz NOT NULL DEFAULT now(),
    ymp_url text,
    CONSTRAINT configuration_pkey PRIMARY KEY (singleton),
    CONSTRAINT configuration_singleton_check CHECK (singleton)
);

INSERT INTO configuration (name, title, description)
VALUES ('private', 'Open Build Service', $description$  <p class="description">
    The <a href="http://openbuildservice.org">Open Build Service (OBS)</a>
    is an open and complete distribution development platform that provides a transparent
    infrastructure for development of Linux distributions, used by openSUSE, MeeGo and other distributions.
    Supporting also Fedora, Debian, Ubuntu, RedHat and other Linux distributions.
  </p>
  <p class="description">
    The OBS is developed under the umbrella of the <a href="http://www.opensuse.org">openSUSE project</a>.
    Please find further informations on the
    <a href="http://wiki.opensuse.org/openSUSE:Build_Service">openSUSE Project wiki pages</a>.
  </p>

  <p class="description">
    The Open Build Service developer team is greeting you. In case you use your OBS productive in your facility,
    please do us a favor and add yourself at
    <a href="http://wiki.opensuse.org/openSUSE:Build_Service_installations">this wiki page</a>.
    Have fun and fast build times!
  </p>
$description$);
