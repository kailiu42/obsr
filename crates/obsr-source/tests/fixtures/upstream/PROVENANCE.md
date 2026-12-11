# Upstream OBS source checksum fixtures

`srcmd5.json` contains deduplicated observations from
`kailiu42/open-build-service@d0db5019b21101973cd2024a11ad0dc3c11525c8`.
Paths in each row are relative to `src/api/spec/cassettes/`.

To regenerate, select cassettes with `rg -l 'xsrcmd5=' src/api/spec/cassettes`.
Parse XML fragments from the recorded bodies:

1. Collect `linkinfo` triples (`srcmd5`, `lsrcmd5`, `xsrcmd5`) with all three
   checksums present. Sort and deduplicate the triples.
2. Collect `directory` checksums and their complete `entry` lists. Exclude
   empty lists, lists lacking file checksums, expanded checksums found in step
   1, and listings with service metadata. Sort entries by filename; sort and
   deduplicate the resulting `(srcmd5, entries)` pairs.
3. Retain the first cassette (lexicographic path order) for each unique case.
   Store `[manifests, expansions]` as JSON with one observation per line.

Expected checksums come from the upstream XML attributes. No OBSR hash
implementation is used when generating the recorded values.
