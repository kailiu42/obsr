use std::io::Write as _;

pub fn cpio(members: &[(&str, &[u8])]) -> Vec<u8> {
    let mut archive = Vec::new();
    for (name, contents) in members
        .iter()
        .copied()
        .chain(std::iter::once(("TRAILER!!!", &[][..])))
    {
        let size = contents.len();
        let namesize = name.len() + 1;
        write!(
            archive,
            "07070100000000000081a400000000000000000000000100000000{size:08x}00000000000000000000000000000000{namesize:08x}00000000{name}\0",
        )
        .expect("memory buffer");
        archive.resize(archive.len().next_multiple_of(4), 0);
        archive.extend_from_slice(contents);
        archive.resize(archive.len().next_multiple_of(4), 0);
    }
    archive
}
