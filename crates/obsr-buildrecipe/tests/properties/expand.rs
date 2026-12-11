//! Expansion request tokens.

use obsr_buildrecipe::expand::ExpandRequest;
use proptest::prelude::*;

use crate::strategies::expand::request;

proptest! {
    /// X1: canonical requests survive the upstream argument round trip.
    #[test]
    fn upstream_args_round_trip(request in request()) {
        let args = request.to_upstream_args();
        prop_assert_eq!(ExpandRequest::from_upstream_args(&args), request);
    }
}
