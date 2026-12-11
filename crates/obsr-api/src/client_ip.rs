use std::net::{IpAddr, SocketAddr};

use axum::{extract::ConnectInfo, http::Request};
use ipnet::IpNet;

pub(crate) fn resolve<B>(request: &Request<B>, trusted: &[IpNet]) -> Option<IpAddr> {
    let peer = request.extensions().get::<ConnectInfo<SocketAddr>>()?;
    let peer = peer.0.ip().to_canonical();
    let is_trusted = |address| trusted.iter().any(|network| network.contains(&address));
    if !is_trusted(peer) {
        return Some(peer);
    }
    let mut candidate = peer;
    for line in request.headers().get_all("x-forwarded-for").iter().rev() {
        let Ok(line) = line.to_str() else {
            return Some(peer);
        };
        for field in line.rsplit(',') {
            let Ok(address) = field.trim().parse::<IpAddr>() else {
                // Never skip an invalid hop into a less trusted part of the chain.
                return Some(peer);
            };
            candidate = address.to_canonical();
            if !is_trusted(candidate) {
                return Some(candidate);
            }
        }
    }
    Some(candidate)
}

#[cfg(test)]
mod tests {
    use super::resolve;
    use axum::{extract::ConnectInfo, http::Request};
    use std::net::SocketAddr;

    #[test]
    fn forwarded_chain_stops_at_first_untrusted_hop_from_the_right() {
        let mut request = Request::builder()
            .header("x-forwarded-for", "192.0.2.20, 192.0.2.30")
            .header("x-forwarded-for", "10.0.0.2")
            .body(())
            .expect("request");
        let peer = "[::ffff:10.0.0.1]:8080"
            .parse::<SocketAddr>()
            .expect("peer");
        request.extensions_mut().insert(ConnectInfo(peer));
        assert_eq!(
            resolve(&request, &["10.0.0.0/24".parse().expect("network")]),
            Some("192.0.2.30".parse().expect("client"))
        );
        assert_eq!(resolve(&request, &[]), Some(peer.ip().to_canonical()));
    }
}
