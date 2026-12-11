use std::{
    ffi::{CStr, c_char},
    mem::{align_of, size_of},
    slice,
};

use crate::{DependencyId, Error, PackageId, ffi};

const _: () = {
    assert!(
        size_of::<DependencyId>() == size_of::<ffi::Id>(),
        "dependency IDs must have native ID size"
    );
    assert!(
        align_of::<DependencyId>() == align_of::<ffi::Id>(),
        "dependency IDs must have native ID alignment"
    );
    assert!(
        size_of::<PackageId>() == size_of::<ffi::Id>(),
        "package IDs must have native ID size"
    );
    assert!(
        align_of::<PackageId>() == align_of::<ffi::Id>(),
        "package IDs must have native ID alignment"
    );
};

/// Describes a slice of transparent native IDs without copying it.
pub(super) fn dependency_span(ids: &[DependencyId]) -> Result<ffi::obsr_ids, Error> {
    Ok(ffi::obsr_ids {
        data: ids.as_ptr().cast(),
        count: id_count(ids.len())?,
    })
}

/// Describes a mutable slice of transparent native IDs without copying it.
pub(super) fn package_span_mut(ids: &mut [PackageId]) -> Result<(*mut ffi::Id, i32), Error> {
    Ok((ids.as_mut_ptr().cast(), id_count(ids.len())?))
}

fn id_count(len: usize) -> Result<i32, Error> {
    i32::try_from(len).map_err(|_| Error::InvalidInput("too many IDs for libsolv"))
}

/// # Safety
/// If the count is positive, the data must be non-null, aligned, and point to
/// that many initialized IDs in one allocation (at most `isize::MAX` bytes).
/// That span must remain live and unmodified for `'a`.
pub(super) unsafe fn native_ids<'a>(ids: ffi::obsr_ids) -> &'a [ffi::Id] {
    if ids.count <= 0 {
        &[]
    } else {
        // SAFETY: The caller guarantees the nonempty span satisfies the slice requirements.
        unsafe { slice::from_raw_parts(ids.data, ids.count as usize) }
    }
}

/// # Safety
/// A non-null pointer must satisfy [`CStr::from_ptr`]'s requirements for `'a`.
pub(super) unsafe fn nullable_c_str<'a>(p: *const c_char) -> Option<&'a CStr> {
    if p.is_null() {
        None
    } else {
        // SAFETY: The string and its terminator are readable and unmodified for the borrow.
        Some(unsafe { CStr::from_ptr(p) })
    }
}

/// # Safety
/// A non-null pointer must satisfy [`CStr::from_ptr`]'s requirements for `'a`.
pub(super) unsafe fn nullable_bytes<'a>(p: *const c_char) -> Option<&'a [u8]> {
    // SAFETY: The caller guarantees that any non-null pointer names a C string valid for 'a.
    unsafe { nullable_c_str(p) }.map(CStr::to_bytes)
}

/// # Safety
/// The pointer must satisfy [`CStr::from_ptr`]'s requirements for the duration of the copy.
pub(super) unsafe fn copied_string(p: *const c_char) -> Result<String, Error> {
    // SAFETY: The caller guarantees a live, non-null C string for the duration of the copy.
    Ok(unsafe { CStr::from_ptr(p) }.to_str()?.to_owned())
}

#[cfg(test)]
mod tests {
    use std::ptr;

    use super::*;

    #[test]
    fn dependency_span_round_trips_rust_owned_ids() -> Result<(), Error> {
        let ids = [DependencyId(3), DependencyId(-17), DependencyId(i32::MAX)];
        let span = dependency_span(&ids)?;
        // SAFETY: The span points to the initialized array, which outlives the immutable view.
        let round_trip = unsafe { native_ids(span) };
        assert_eq!(round_trip, [3, -17, i32::MAX]);
        assert_eq!(round_trip.as_ptr(), &raw const ids[0].0);
        Ok(())
    }

    #[test]
    fn package_span_writes_through_to_rust_owned_ids() -> Result<(), Error> {
        let mut ids = [PackageId(2), PackageId(13)];
        let (data, count) = package_span_mut(&mut ids)?;
        // SAFETY: The span points to the initialized array, exclusively borrowed during the write.
        let round_trip = unsafe { slice::from_raw_parts_mut(data, count as usize) };
        assert_eq!(round_trip, [2, 13]);
        round_trip.copy_from_slice(&[4, 19]);
        assert_eq!(ids, [PackageId(4), PackageId(19)]);
        Ok(())
    }

    #[test]
    fn native_ids_does_not_dereference_nonpositive_spans() {
        for count in [0, -1] {
            let ids = ffi::obsr_ids {
                data: ptr::null(),
                count,
            };
            // SAFETY: Nonpositive counts do not require a valid pointer.
            let view = unsafe { native_ids(ids) };
            assert!(view.is_empty(), "count {count}");
        }
    }

    #[test]
    fn nullable_bytes_preserves_encoded_bytes() {
        // SAFETY: A null pointer is allowed.
        let missing = unsafe { nullable_bytes(ptr::null()) };
        assert_eq!(missing, None);
        // SAFETY: The literal is a static C string.
        let text = unsafe { nullable_bytes(c"café".as_ptr()) };
        assert_eq!(text, Some("café".as_bytes()));
        // SAFETY: C string literals are NUL-terminated even when not UTF-8.
        let text = unsafe { nullable_bytes(c"\xff".as_ptr()) };
        assert_eq!(text, Some(&b"\xff"[..]));
    }

    #[test]
    fn copied_string_rejects_invalid_utf8() -> Result<(), Error> {
        // SAFETY: The literal is a static C string.
        let text = unsafe { copied_string(c"café".as_ptr()) }?;
        assert_eq!(text, "café");
        // SAFETY: The literal is a static C string despite its non-UTF-8 byte.
        let invalid = unsafe { copied_string(c"\xff".as_ptr()) };
        assert!(matches!(invalid, Err(Error::Utf8(_))));
        Ok(())
    }
}
