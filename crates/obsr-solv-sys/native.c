#define _GNU_SOURCE
#include "native.h"
#include "chksum.h"
#include "evr.h"
#include "tarhead.h"
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>
#include <zlib.h>
#include <zstd.h>

/* Wrap inline functions/macros so Rust never needs to duplicate their layout or bit arithmetic. */
Repo *
obsr_repo(Pool *pool, Id id)
{
  return id > 0 ? pool_id2repo(pool, id) : 0;
}

Solvable *
obsr_package(Pool *pool, Id id)
{
  Solvable *s;
  if (id < SYSTEMSOLVABLE || id >= pool->nsolvables)
    return 0;
  s = pool_id2solvable(pool, id);
  return id == SYSTEMSOLVABLE || s->repo ? s : 0;
}

const Reldep *
obsr_relation(Pool *pool, Id id)
{
  return ISRELDEP(id) && GETRELID(id) > 0 && GETRELID(id) < (unsigned int)pool->nrels ?
    GETRELDEP(pool, id) : 0;
}

int
obsr_valid_dep(const Pool *pool, Id id)
{
  return ISRELDEP(id) ? GETRELID(id) > 0 && GETRELID(id) < (unsigned int)pool->nrels :
    id > 0 && id < pool->ss.nstrings;
}

Id
obsr_relation_id(int index)
{
  return MAKERELDEP(index);
}

/* The create=0 form of pool_strn2id can still reallocate the backing string
 * space when rebuilding its hash, which is not allowed for shared Rust views. */
Id
obsr_lookup_name(const Pool *pool, const char *name, unsigned len)
{
  const Stringpool *ss = &pool->ss;
  Id id;
  if (!len)
    return ID_EMPTY;
  if (ss->stringhashtbl)
    {
      Hashval mask = ss->stringhashmask;
      Hashval h = strnhash(name, len) & mask;
      Hashval step = HASHCHAIN_START;
      while ((id = ss->stringhashtbl[h]) != 0)
        {
          const char *candidate = ss->stringspace + ss->strings[id];
          if (!strncmp(candidate, name, len) && !candidate[len])
            return id;
          h = HASHCHAIN_NEXT(h, step, mask);
        }
    }
  else
    for (id = 1; id < ss->nstrings; id++)
      {
        const char *candidate = ss->stringspace + ss->strings[id];
        if (!strncmp(candidate, name, len) && !candidate[len])
          return id;
      }
  return 0;
}

int
obsr_considered(Pool *pool, Id id)
{
  return !pool->considered || MAPTST(pool->considered, id);
}

int
obsr_repo_has_key(Repo *repo, Id key)
{
  int i;
  Repodata *data;
  FOR_REPODATAS(repo, i, data)
    if (repodata_has_keyname(data, key))
      return 1;
  return 0;
}

void
obsr_set_disttype(Pool *pool, int dist)
{
  pool_setdisttype(pool, dist);
  pool_set_flag(pool, POOL_FLAG_HAVEDISTEPOCH, dist == DISTTYPE_RPM);
}

Pool *
obsr_pool_create(obsr_keys *keys)
{
  Pool *pool = pool_create();
  obsr_set_disttype(pool, DISTTYPE_RPM);
  pool_set_flag(pool, POOL_FLAG_NOWHATPROVIDESSHRINK, 1);
  keys->build_id = pool_str2id(pool, "buildservice:id", 1);
  keys->cookie = pool_str2id(pool, "buildservice:repocookie", 1);
  keys->external = pool_str2id(pool, "buildservice:external", 1);
  keys->dod_url = pool_str2id(pool, "buildservice:dodurl", 1);
  keys->direct_deps_end = pool_str2id(pool, "-directdepsend--", 1);
  keys->dod_cookie = pool_str2id(pool, "buildservice:dodcookie", 1);
  keys->dod_resources = pool_str2id(pool, "buildservice:dodresources", 1);
  keys->annotation = pool_str2id(pool, "buildservice:annotation", 1);
  keys->modules = pool_str2id(pool, "buildservice:modules", 1);
  keys->obs_producer = pool_str2id(pool, "buildservice:obsrproducer", 1);
  pool_freeidhashes(pool);
  return pool;
}

void
obsr_invalidate(Pool *pool)
{
  pool_freewhatprovides(pool);
  if (pool->considered)
    {
      map_free(pool->considered);
      pool->considered = solv_free(pool->considered);
    }
}

static int
obsr_write_filter(Repo *repo, Repokey *key, void *data)
{
  int storage;
  switch (key->name)
    {
    case SOLVABLE_URL:
    case SOLVABLE_HEADEREND:
    case SOLVABLE_PACKAGER:
    case SOLVABLE_GROUP:
    case SOLVABLE_LICENSE:
      return KEY_STORAGE_DROPPED;
    case SOLVABLE_PKGID:
    case SOLVABLE_HDRID:
    case SOLVABLE_CHECKSUM:
      return KEY_STORAGE_INCORE;
    }
  storage = repo_write_stdkeyfilter(repo, key, data);
  return storage == KEY_STORAGE_VERTICAL_OFFSET ? KEY_STORAGE_DROPPED : storage;
}

/* Private to libsolv's repo_solv.c; keep the same codes as libsolv's own checks. */
#define OBSR_SOLV_ERROR_EOF 3
#define OBSR_SOLV_ERROR_CORRUPT 6

static unsigned int
obsr_be32(const unsigned char *p)
{
  return (unsigned int)p[0] << 24 | (unsigned int)p[1] << 16 | (unsigned int)p[2] << 8 | p[3];
}

/* Reject shared string prefixes longer than the previous string. Each entry is a
 * prefix length byte and a NUL-terminated suffix. libsolv 0.7.42 copies the prefix
 * with memcpy without this check, so its source and destination overlap (found by
 * fuzzing repo_add_solv). Its writer never emits such a prefix. Missing entries are
 * left to libsolv, which pads the buffer and reports them. */
static int
obsr_check_solv_prefixes(Repo *repo, const unsigned char *p, size_t len, unsigned int numid)
{
  const unsigned char *end = p + len, *nul;
  size_t previous = 0;
  unsigned int i;
  for (i = 1; i < numid && p < end; i++)
    {
      size_t same = *p++;
      if (same > previous)
        return pool_error(repo->pool, OBSR_SOLV_ERROR_CORRUPT, "SOLV string prefix exceeds previous string");
      if (!(nul = memchr(p, 0, end - p)))
        break;
      previous = same + (nul - p);
      p = nul + 1;
    }
  return 0;
}

/* Reject .solv headers that libsolv 0.7.42 would act on before noticing they are
 * inconsistent with the stream (both found by fuzzing repo_add_solv):
 * - zero ids, keys or schemata: libsolv uses these counts as read_id() bounds, where
 *   0 means "unbounded", and sizes the matching arrays from them. This let ids index
 *   past the id map and schemata[0] be read from a 1-byte allocation (heap
 *   over-reads), and zero keys made repowriter_write overrun its keymap when the
 *   repository was written back (heap overflow). Every libsolv writer emits the
 *   empty string (so ids >= 2), the reserved key 0 and the empty schema 0.
 * - counts larger than the input: it allocates them up front (e.g. 2 GiB for an
 *   18-byte input) and aborts the process on allocation failure. Each counted
 *   string, relation, dir, solvable, key and schema takes at least one byte, and a
 *   prefix-compressed string expands by at most 255 bytes.
 * The header is big-endian u32: magic, version, ids, rels, dirs, solvables, keys,
 * schemata, flags, [userdata length + bytes], string space size,
 * [prefix-compressed size + bytes].
 * Non-SOLV input is left to libsolv's own magic check. */
static int
obsr_check_solv_header(Repo *repo, const unsigned char *buf, size_t len)
{
  size_t off = 36;
  int i;
  if (len < 4 || memcmp(buf, "SOLV", 4) != 0)
    return 0;
  if (len < off + 4)
    return pool_error(repo->pool, OBSR_SOLV_ERROR_EOF, "truncated SOLV header");
  for (i = 0; i < 6; i++)
    if (obsr_be32(buf + 8 + 4 * i) > len)
      return pool_error(repo->pool, OBSR_SOLV_ERROR_CORRUPT, "SOLV header count exceeds input size");
  if (obsr_be32(buf + 8) == 0)
    return pool_error(repo->pool, OBSR_SOLV_ERROR_CORRUPT, "bad number of ids");
  if (obsr_be32(buf + 24) == 0)
    return pool_error(repo->pool, OBSR_SOLV_ERROR_CORRUPT, "bad number of keys");
  if (obsr_be32(buf + 28) == 0)
    return pool_error(repo->pool, OBSR_SOLV_ERROR_CORRUPT, "bad number of schematas");
  if (obsr_be32(buf + 32) & SOLV_FLAG_USERDATA)
    {
      off += 4 + (size_t)obsr_be32(buf + 36);
      if (len < off + 4)
        return pool_error(repo->pool, OBSR_SOLV_ERROR_EOF, "truncated SOLV header");
    }
  if (obsr_be32(buf + off) / 256 > len)
    return pool_error(repo->pool, OBSR_SOLV_ERROR_CORRUPT, "SOLV string space exceeds input size");
  if (obsr_be32(buf + 32) & SOLV_FLAG_PREFIX_POOL)
    {
      size_t size;
      off += 4;
      if (len < off + 4)
        return pool_error(repo->pool, OBSR_SOLV_ERROR_EOF, "truncated SOLV header");
      size = obsr_be32(buf + off);
      off += 4;
      if (size > len - off)
        return pool_error(repo->pool, OBSR_SOLV_ERROR_EOF, "SOLV string data exceeds input size");
      return obsr_check_solv_prefixes(repo, buf + off, size, obsr_be32(buf + 8));
    }
  return 0;
}

int
obsr_load(Repo *repo, const unsigned char *buf, size_t len)
{
  int result;
  FILE *file;
  if ((result = obsr_check_solv_header(repo, buf, len)) != 0)
    return result;
  file = solv_fmemopen((const char *)buf, len, "r");
  if (!file)
    return pool_error(repo->pool, -1, "opening .solv buffer: %s", strerror(errno));
  result = repo_add_solv(repo, file, SOLV_ADD_NO_STUBS);
  if (fclose(file) != 0 && !result)
    return pool_error(repo->pool, -1, "closing .solv buffer: %s", strerror(errno));
  /* Stable repodata string views may outlive later lookups through a shared Rust borrow. */
  if (!result)
    repo_disable_paging(repo);
  return result;
}

int
obsr_serialize(Repo *repo, unsigned char **output, size_t *len)
{
  char *buf = 0;
  int result;
  FILE *file = open_memstream(&buf, len);
  Repowriter *writer;
  if (!file)
    return pool_error(repo->pool, -1, "opening .solv output: %s", strerror(errno));
  writer = repowriter_create(repo);
  repowriter_set_keyfilter(writer, obsr_write_filter, 0);
  result = repowriter_write(writer, file);
  repowriter_free(writer);
  if (fclose(file) != 0 && !result)
    result = pool_error(repo->pool, -1, "closing .solv output: %s", strerror(errno));
  if (result)
    {
      free(buf);
      return result;
    }
  *output = (unsigned char *)buf;
  return 0;
}

void
obsr_buffer_free(unsigned char *buf)
{
  free(buf);
}

/* libsolv 0.7.42's zstd reader (solv_xfopen.c zstdread) loops forever when a
 * .zst stream ends inside a frame (found by fuzzing: a 1-byte .pkg.tar.zst hangs
 * repo_add_arch_pkg). Walk the frame and block headers, without decompressing,
 * and reject the file unless it consists of complete frames. */
static int
obsr_check_zstd_file(Pool *pool, const char *path)
{
  struct stat st;
  const unsigned char *map;
  size_t off = 0, n;
  int fd, result = 0;
  if ((fd = open(path, O_RDONLY | O_CLOEXEC)) == -1)
    return 0;	/* let libsolv report the open error */
  if (fstat(fd, &st) || st.st_size <= 0)
    {
      close(fd);
      return 0;	/* an empty stream does not hang */
    }
  map = mmap(0, (size_t)st.st_size, PROT_READ, MAP_PRIVATE, fd, 0);
  close(fd);
  if (map == MAP_FAILED)
    return pool_error(pool, -1, "%s: mmap: %s", path, strerror(errno));
  while (off < (size_t)st.st_size)
    {
      n = ZSTD_findFrameCompressedSize(map + off, (size_t)st.st_size - off);
      if (ZSTD_isError(n) || n == 0)
        {
          result = pool_error(pool, -1, "%s: truncated or corrupt zstd stream", path);
          break;
        }
      off += n;
    }
  munmap((void *)map, (size_t)st.st_size);
  return result;
}

static int
obsr_has_suffix(const char *s, const char *suffix)
{
  size_t n = strlen(s), m = strlen(suffix);
  return n >= m && !strcmp(s + n - m, suffix);
}

/* APK v2 signature and control members are gzip-compressed TAR segments.
 * The payload is a different member and is not part of header ingestion. */
enum {
  APK_TAR_BLOCK = 512,
  APK_SHA256_BYTES = 32,
  /* Match libsolv's 16 MiB .PKGINFO ceiling, but bound each entire member. */
  APK_HEADER_MEMBER_LIMIT = 16 * 1024 * 1024
};

static int
obsr_tar_octal(const unsigned char *p, size_t len, uint64_t *value)
{
  const unsigned char *end = p + len;
  *value = 0;
  while (p < end && *p == ' ')
    p++;
  if (p == end || *p < '0' || *p > '7')
    return 0;
  while (p < end && *p >= '0' && *p <= '7')
    *value = (*value << 3) | (*p++ - '0');
  while (p < end && (*p == 0 || *p == ' '))
    p++;
  return p == end;
}

static int
obsr_apk_control_block(const unsigned char *block, uint64_t *remaining, int *ended)
{
  uint64_t checksum;
  unsigned sum = 0;
  size_t i;

  if (*remaining)
    {
      *remaining -= *remaining < APK_TAR_BLOCK ? *remaining : APK_TAR_BLOCK;
      return 1;
    }
  if (!block[0])
    {
      for (i = 0; i < APK_TAR_BLOCK; i++)
        if (block[i])
          return 0;
      *ended = 1;
      return 1;
    }
  if (*ended || !obsr_tar_octal(block + 124, 12, remaining) ||
      !obsr_tar_octal(block + 148, 8, &checksum))
    return 0;
  for (i = 0; i < APK_TAR_BLOCK; i++)
    sum += i >= 148 && i < 156 ? ' ' : block[i];
  return sum == checksum;
}

static ssize_t
obsr_apk_read(int fd, unsigned char *buf, size_t size)
{
  ssize_t n;
  do
    n = read(fd, buf, size);
  while (n < 0 && errno == EINTR);
  return n;
}

static int
obsr_hex_digit(unsigned char c)
{
  if (c >= '0' && c <= '9')
    return c - '0';
  if (c >= 'a' && c <= 'f')
    return c - 'a' + 10;
  if (c >= 'A' && c <= 'F')
    return c - 'A' + 10;
  return -1;
}

static int
obsr_apk_datahash(char *control, size_t size, unsigned char *expected)
{
  static const char key[] = "datahash";
  static const char field[] = "datahash = ";
  struct tarhead tar;
  char *line = 0;
  size_t capacity = 0, n, skip, i;
  int pkginfo = 0, found = 0, status;
  FILE *fp = size ? fmemopen(control, size, "rb") : 0;

  if (!fp)
    return 0;
  /* Resolve the same .PKGINFO entry as the package importer, including PAX. */
  tarhead_init(&tar, fp);
  while ((status = tarhead_next(&tar)) > 0)
    {
      if (tar.type != 1 || strcmp(tar.path, ".PKGINFO"))
        {
          tarhead_skip(&tar);
          continue;
        }
      if (pkginfo)
        goto invalid;
      pkginfo = 1;
      while ((n = tarhead_gets(&tar, &line, &capacity)) > 0)
        {
          if (memchr(line, 0, n))
            goto invalid;
          if (line[n - 1] == '\n')
            n--;
          skip = strspn(line, " \t");
          if (n - skip < sizeof(key) - 1 || memcmp(line + skip, key, sizeof(key) - 1))
            continue;
          if (n - skip > sizeof(key) - 1 && !strchr(" \t\r=", line[skip + sizeof(key) - 1]))
            continue;
          if (found || n != sizeof(field) - 1 + 2 * APK_SHA256_BYTES ||
              memcmp(line, field, sizeof(field) - 1))
            goto invalid;
          for (i = 0; i < APK_SHA256_BYTES; i++)
            {
              int hi = obsr_hex_digit(line[sizeof(field) - 1 + 2 * i]);
              int lo = obsr_hex_digit(line[sizeof(field) + 2 * i]);
              if (hi < 0 || lo < 0)
                goto invalid;
              expected[i] = (hi << 4) | lo;
            }
          found = 1;
        }
      if (tar.eof)
        goto invalid;
    }
  if (status < 0)
    found = 0;
  goto done;
invalid:
  found = 0;
done:
  solv_free(line);
  tarhead_free(&tar);
  fclose(fp);
  return found;
}

static const char *
obsr_apk_payload_error(int fd, z_stream *stream, unsigned char *input, size_t input_size,
                       const unsigned char *expected, uint64_t *budget)
{
  unsigned char output[32768];
  uint64_t remaining = *budget;
  Chksum *digest = solv_chksum_create(REPOKEY_TYPE_SHA256);
  const char *error = "missing, truncated, or corrupt APK v2 data member";
  int status, length;
  const unsigned char *actual;
  ssize_t n;

  if (!digest)
    return "cannot initialize APK v2 data checksum";
  if (inflateReset(stream) != Z_OK)
    goto done;
  do
    {
      const unsigned char *start;
      unsigned available;
      size_t decoded;

      if (!stream->avail_in)
        {
          n = obsr_apk_read(fd, input, input_size);
          if (n < 0)
            goto done;
          stream->next_in = input;
          stream->avail_in = n;
        }
      start = stream->next_in;
      available = stream->avail_in;
      stream->next_out = output;
      stream->avail_out = sizeof(output);
      status = inflate(stream, Z_NO_FLUSH);
      if (status != Z_OK && status != Z_STREAM_END)
        goto done;
      /* APK datahash covers the compressed gzip member, including its header and trailer. */
      if (available != stream->avail_in)
        solv_chksum_add(digest, start, available - stream->avail_in);
      decoded = sizeof(output) - stream->avail_out;
      if (decoded > remaining)
        {
          error = "expanded APK v2 data exceeds validation budget";
          goto done;
        }
      remaining -= decoded;
    }
  while (status != Z_STREAM_END);
  if (remaining == *budget)
    goto done;
  if (stream->avail_in || obsr_apk_read(fd, input, 1) != 0)
    {
      error = "trailing bytes after APK v2 data member";
      goto done;
    }
  actual = solv_chksum_get(digest, &length);
  if (!actual || length != APK_SHA256_BYTES || memcmp(actual, expected, APK_SHA256_BYTES))
    {
      error = "APK v2 datahash does not match the data member";
      goto done;
    }
  *budget = remaining;
  error = 0;
done:
  solv_chksum_free(digest, 0);
  return error;
}

static const char *
obsr_apk_v2_error(int fd, uint64_t *data_budget)
{
  unsigned char input[8192], block[APK_TAR_BLOCK];
  z_stream stream = {0};
  uint64_t remaining = 0;
  int member, status, ended = 0;
  ssize_t n;
  char *control = 0;
  size_t control_size = 0;
  FILE *capture = 0;
  const char *error = "malformed APK v2 header";

  if (inflateInit2(&stream, MAX_WBITS + 16) != Z_OK)
    return "cannot initialize APK v2 header decompression";
  if (data_budget && !(capture = open_memstream(&control, &control_size)))
    {
      error = "cannot buffer APK v2 control member";
      goto done;
    }
  for (member = 0; member < 2; member++)
    {
      stream.next_out = block;
      stream.avail_out = sizeof(block);
      do
        {
          if (!stream.avail_in)
            {
              n = obsr_apk_read(fd, input, sizeof(input));
              if (n <= 0)
                goto done;
              stream.next_in = input;
              stream.avail_in = n;
            }
          status = inflate(&stream, Z_NO_FLUSH);
          if (stream.total_in > APK_HEADER_MEMBER_LIMIT ||
              stream.total_out > APK_HEADER_MEMBER_LIMIT)
            {
              error = "APK v2 header member exceeds 16 MiB";
              goto done;
            }
          if (status != Z_OK && status != Z_STREAM_END)
            goto done;
          if (!stream.avail_out)
            {
              if (member == 1 && !obsr_apk_control_block(block, &remaining, &ended))
                goto done;
              if (member == 1 && capture && fwrite(block, 1, sizeof(block), capture) != sizeof(block))
                {
                  error = "cannot buffer APK v2 control member";
                  goto done;
                }
              stream.next_out = block;
              stream.avail_out = sizeof(block);
            }
        }
      while (status != Z_STREAM_END);
      if (stream.avail_out != sizeof(block) || remaining)
        goto done;
      if (member == 0 && inflateReset(&stream) != Z_OK)
        goto done;
    }
  if (capture)
    {
      unsigned char expected[APK_SHA256_BYTES];
      status = fclose(capture);
      capture = 0;
      if (status != 0)
        error = "cannot buffer APK v2 control member";
      else if (!obsr_apk_datahash(control, control_size, expected))
        error = "missing or invalid APK v2 .PKGINFO datahash";
      else
        error = obsr_apk_payload_error(fd, &stream, input, sizeof(input), expected, data_budget);
    }
  else
    error = 0;
done:
  if (capture)
    fclose(capture);
  free(control);
  inflateEnd(&stream);
  return error;
}

const char *
obsr_apk_v2_data_error(const char *path, uint64_t *data_budget)
{
  struct stat st;
  const char *error;
  int fd = open(path, O_RDONLY | O_CLOEXEC | O_NONBLOCK);

  if (fd < 0)
    return "cannot open APK v2 file";
  if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode))
    error = "APK v2 input is not a regular file";
  else
    error = obsr_apk_v2_error(fd, data_budget);
  close(fd);
  return error;
}

static Id
obsr_import_apk(Repo *repo, const char *path, int flags)
{
  unsigned char magic[3];
  char fdpath[64];
  const char *error;
  Id p = 0;
  int fd = open(path, O_RDONLY | O_CLOEXEC);

  if (fd < 0)
    return pool_error(repo->pool, 0, "%s: %s", path, strerror(errno));
  if (pread(fd, magic, sizeof(magic), 0) != (ssize_t)sizeof(magic))
    pool_error(repo->pool, 0, "%s: invalid APK header", path);
  else if (!memcmp(magic, "ADB", sizeof(magic)))
    pool_error(repo->pool, 0, "%s: APK v3 (ADB) is unsupported; expected APK v2", path);
  else if ((error = obsr_apk_v2_error(fd, 0)) != 0)
    pool_error(repo->pool, 0, "%s: %s", path, error);
  else
    {
      /* libsolv only accepts a path. Keep the checked file open across its reopen. */
      snprintf(fdpath, sizeof(fdpath), "/proc/self/fd/%d", fd);
      p = repo_add_apk_pkg(repo, fdpath, flags | APK_ADD_WITH_PKGID | APK_ADD_WITH_HDRID);
      if (!p)
        pool_error(repo->pool, 0, "%s: missing or invalid APK v2 .PKGINFO", path);
      else
        {
          Solvable *s = pool_id2solvable(repo->pool, p);
          if (s->name <= ID_EMPTY || s->evr <= ID_EMPTY || s->arch <= ID_EMPTY)
            {
              repo_free_solvable(repo, p, 1);
              p = pool_error(repo->pool, 0, "%s: missing APK v2 package identity", path);
            }
        }
    }
  close(fd);
  return p;
}

Id
obsr_import(Repo *repo, const char *path, int dist)
{
  const int flags = REPO_REUSE_REPODATA | REPO_NO_INTERNALIZE | REPO_NO_LOCATION;
  if (dist == DISTTYPE_ARCH && obsr_has_suffix(path, ".zst") &&
      obsr_check_zstd_file(repo->pool, path))
    return 0;
  switch (dist)
    {
    case DISTTYPE_RPM:
      return repo_add_rpm(repo, path, flags | RPM_ADD_WITH_PKGID |
                         RPM_ADD_NO_FILELIST | RPM_ADD_NO_RPMLIBREQS);
    case DISTTYPE_DEB:
      return repo_add_deb(repo, path, flags | DEBS_ADD_WITH_PKGID);
    case DISTTYPE_ARCH:
      return repo_add_arch_pkg(repo, path, flags | ARCH_ADD_WITH_PKGID);
    case DISTTYPE_APK:
      return obsr_import_apk(repo, path, flags);
    }
  return 0;
}

static Offset *
dep_offset(Solvable *s, Id kind)
{
  switch (kind)
    {
    case SOLVABLE_PROVIDES: return &s->provides;
    case SOLVABLE_REQUIRES: return &s->requires;
    case SOLVABLE_CONFLICTS: return &s->conflicts;
    case SOLVABLE_OBSOLETES: return &s->obsoletes;
    case SOLVABLE_RECOMMENDS: return &s->recommends;
    case SOLVABLE_SUGGESTS: return &s->suggests;
    case SOLVABLE_SUPPLEMENTS: return &s->supplements;
    case SOLVABLE_ENHANCES: return &s->enhances;
    }
  return 0;
}

obsr_ids
obsr_package_deps(Solvable *s, Id kind)
{
  const Offset *off = dep_offset(s, kind);
  obsr_ids result = {0, 0};
  const Id *end;
  if (!s->repo || !off || !*off || *off >= (Offset)s->repo->idarraysize)
    return result;
  result.data = s->repo->idarraydata + *off;
  end = s->repo->idarraydata + s->repo->idarraysize;
  while (result.data + result.count < end && result.data[result.count])
    result.count++;
  return result;
}

int
obsr_key_is_source(Id arch)
{
  return arch == ARCH_SRC || arch == ARCH_NOSRC;
}

Id
obsr_add_package(Repo *repo, Id name, Id evr, Id arch, const obsr_ids *deps)
{
  static const Id kinds[] = {
    SOLVABLE_PROVIDES, SOLVABLE_REQUIRES, SOLVABLE_CONFLICTS, SOLVABLE_OBSOLETES,
    SOLVABLE_RECOMMENDS, SOLVABLE_SUGGESTS, SOLVABLE_SUPPLEMENTS, SOLVABLE_ENHANCES
  };
  Pool *pool = repo->pool;
  Id id = repo_add_solvable(repo);
  Solvable *s = pool_id2solvable(pool, id);
  size_t i;
  int j;
  s->name = name;
  s->evr = evr;
  s->arch = arch;
  for (i = 0; i < sizeof(kinds) / sizeof(*kinds); i++)
    {
      Offset *off = dep_offset(s, kinds[i]);
      for (j = 0; j < deps[i].count; j++)
        *off = repo_addid_dep(repo, *off, deps[i].data[j], 0);
    }
  if (!s->evr && s->provides)
    {
      const Id *p;
      for (p = repo->idarraydata + s->provides; *p; p++)
        {
          const Reldep *r = obsr_relation(pool, *p);
          if (r && r->name == name && r->flags == REL_EQ &&
              !ISRELDEP(r->evr))
            s->evr = r->evr;
        }
    }
  if (s->evr && !obsr_key_is_source(arch))
    s->provides = repo_addid_dep(repo, s->provides,
                                pool_rel2id(pool, name, s->evr, REL_EQ, 1), 0);
  return id;
}

int
obsr_set_checksum(Repo *repo, Id id, Id key, const char *type, const char *hex)
{
  Id checksum_type = solv_chksum_str2type(type);
  int length = solv_chksum_len(checksum_type);
  if (!length || strlen(hex) != (size_t)length * 2 ||
      strspn(hex, "0123456789abcdefABCDEF") != (size_t)length * 2)
    return -1;
  repodata_set_checksum(repo_add_repodata(repo, REPO_REUSE_REPODATA), id, key,
                        checksum_type, hex);
  return 0;
}

void
obsr_set_location(Repo *repo, Id id, const char *dir, const char *file)
{
  if (dir)
    repo_set_str(repo, id, SOLVABLE_MEDIADIR, dir);
  else
    repo_unset(repo, id, SOLVABLE_MEDIADIR);
  if (file)
    repo_set_str(repo, id, SOLVABLE_MEDIAFILE, file);
  else
    repo_unset(repo, id, SOLVABLE_MEDIAFILE);
}

void
obsr_set_void(Repo *repo, Id id, Id key)
{
  repodata_set_void(repo_add_repodata(repo, REPO_REUSE_REPODATA), id, key);
}

void
obsr_lookup_idarray(Repo *repo, Id id, Id key, Queue *queue)
{
  queue_init(queue);
  repo_lookup_idarray(repo, id, key, queue);
}

static int
dist_from_location(Solvable *s)
{
  const char *path = solvable_get_location(s, 0);
  size_t n;
  if (!path)
    return -1;
  n = strlen(path);
  if (n >= 4)
    {
      if (!strcmp(path + n - 4, ".rpm")) return DISTTYPE_RPM;
      if (!strcmp(path + n - 4, ".deb")) return DISTTYPE_DEB;
      if (!strcmp(path + n - 4, ".apk")) return DISTTYPE_APK;
    }
  if (n >= 12 && (!strcmp(path + n - 11, ".pkg.tar.gz") ||
                  !strcmp(path + n - 11, ".pkg.tar.xz") ||
                  !strcmp(path + n - 12, ".pkg.tar.zst")))
    return DISTTYPE_ARCH;
  return -1;
}

static int
noarch(Id arch)
{
  return arch == ARCH_NOARCH || arch == ARCH_ALL || arch == ARCH_ANY;
}

/* BSSolv create_considered: repository order/priority, then versions, then architecture. */
void
obsr_create_whatprovides(Pool *pool, enum obsr_considered_mode mode)
{
  Repo *repo;
  Id p, r;
  Id *best;
  Solvable *s;
  int old_dist = -1;
  obsr_invalidate(pool);
  if (mode == OBSR_UNFILTERED)
    {
      pool_createwhatprovides(pool);
      return;
    }
  pool->considered = solv_calloc(1, sizeof(Map));
  map_init(pool->considered, pool->nsolvables);
  best = solv_calloc(pool->ss.nstrings, sizeof(Id));
  FOR_REPOS(r, repo)
    FOR_REPO_SOLVABLES(repo, p, s)
        {
          Id prev;
          Solvable *b;
          if (obsr_key_is_source(s->arch))
            continue;
          prev = best[s->name];
          b = prev ? pool_id2solvable(pool, prev) : 0;
          if (b && mode == OBSR_UNORDERED && repo->priority != b->repo->priority)
            {
              if (repo->priority < b->repo->priority)
                continue;
            }
          else if (b)
            {
              if (mode == OBSR_ORDERED && repo != b->repo)
                continue;
              if (s->evr != b->evr)
                {
                  int cmp;
                  if (old_dist < 0)
                    {
                      int dist = dist_from_location(s);
                      old_dist = pool->disttype;
                      if (dist >= 0 && dist != old_dist)
                        obsr_set_disttype(pool, dist);
                    }
                  cmp = pool_evrcmp(pool, b->evr, s->evr, EVRCMP_COMPARE);
                  if (!cmp)
                    cmp = strcmp(pool_id2str(pool, b->evr), pool_id2str(pool, s->evr));
                  if (cmp >= 0)
                    continue;
                }
              else if (s->arch != b->arch)
                {
                  if (noarch(b->arch) && !noarch(s->arch))
                    continue;
                  if ((noarch(b->arch) || !noarch(s->arch)) &&
                      strcmp(pool_id2str(pool, b->arch), pool_id2str(pool, s->arch)) >= 0)
                    continue;
                }
            }
          if (prev)
            MAPCLR(pool->considered, prev);
          best[s->name] = p;
          MAPSET(pool->considered, p);
        }
  solv_free(best);
  if (old_dist >= 0 && old_dist != pool->disttype)
    obsr_set_disttype(pool, old_dist);
  pool_createwhatprovides(pool);
}

obsr_ids
obsr_providers(Pool *pool, Id dep)
{
  obsr_ids result = {0, 0};
  Id offset = pool_whatprovides(pool, dep);
  if (offset < 0 || (Offset)offset >= pool->whatprovidesdataoff)
    return result;
  result.data = pool->whatprovidesdata + offset;
  while ((Offset)offset + result.count < pool->whatprovidesdataoff && result.data[result.count])
    result.count++;
  return result;
}

void
obsr_set_providers(Pool *pool, Id dep, Id *providers, int count)
{
  pool_set_whatprovides(pool, dep, pool_ids2whatprovides(pool, providers, count));
}
