#ifndef OBSR_SOLV_NATIVE_H
#define OBSR_SOLV_NATIVE_H

#include <stdint.h>

#include "evr.h"
#include "pool.h"
#include "poolarch.h"
#include "repo.h"
#include "repo_solv.h"
#include "repo_write.h"
#include "repo_rpmdb.h"
#include "repo_deb.h"
#include "repo_arch.h"
#include "repo_apk.h"
#include "solv_xfopen.h"
#include "util.h"
#include "testcase.h"
#include "pool_parserpmrichdep.h"
#include "chksum.h"

enum obsr_considered_mode {
  OBSR_ORDERED,
  OBSR_UNORDERED,
  OBSR_UNFILTERED,
};

typedef struct obsr_keys {
  Id build_id, cookie, external, dod_url, direct_deps_end;
  Id dod_cookie, dod_resources, annotation, modules, obs_producer;
} obsr_keys;

typedef struct obsr_ids {
  const Id *data;
  int count;
} obsr_ids;

Pool *obsr_pool_create(obsr_keys *);
Id obsr_lookup_name(const Pool *, const char *, unsigned);
Id obsr_relation_id(int);
void obsr_set_disttype(Pool *, int);
void obsr_invalidate(Pool *);
Repo *obsr_repo(Pool *, Id);
Solvable *obsr_package(Pool *, Id);
const Reldep *obsr_relation(Pool *, Id);
int obsr_valid_dep(const Pool *, Id);
int obsr_considered(Pool *, Id);
int obsr_repo_has_key(Repo *, Id);

int obsr_load(Repo *, const unsigned char *, size_t);
int obsr_serialize(Repo *, unsigned char **, size_t *);
void obsr_buffer_free(unsigned char *);
Id obsr_import(Repo *, const char *, int);
const char *obsr_apk_v2_data_error(const char *, uint64_t *);
Id obsr_add_package(Repo *, Id, Id, Id, const obsr_ids *);
int obsr_set_checksum(Repo *, Id, Id, const char *, const char *);
void obsr_set_location(Repo *, Id, const char *, const char *);
void obsr_set_void(Repo *, Id, Id);
void obsr_lookup_idarray(Repo *, Id, Id, Queue *);
int obsr_key_is_source(Id);
obsr_ids obsr_package_deps(Solvable *, Id);
void obsr_create_whatprovides(Pool *, enum obsr_considered_mode);
obsr_ids obsr_providers(Pool *, Id);
void obsr_set_providers(Pool *, Id, Id *, int);

#endif
