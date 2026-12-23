use std::{
    net::{IpAddr, SocketAddr, ToSocketAddrs},
    sync::Arc,
};

use ipnet::IpNet;
use tokio::{net::TcpStream, sync::Semaphore, time::timeout};

use crate::{ADDRESS_TIMEOUT, Authority, MAX_DNS_ANSWERS};

#[cfg(any(test, feature = "testing"))]
type FixtureResolver =
    dyn Fn(&str, u16) -> std::io::Result<Vec<SocketAddr>> + Send + Sync + 'static;

#[derive(Clone, Default)]
pub(crate) struct Resolver {
    #[cfg(any(test, feature = "testing"))]
    fixture: Option<Arc<Fixture>>,
}

#[cfg(any(test, feature = "testing"))]
struct Fixture {
    resolve: Box<FixtureResolver>,
    overrides: Vec<(SocketAddr, SocketAddr)>,
}

impl Resolver {
    #[cfg(any(test, feature = "testing"))]
    pub(crate) fn fixture(
        resolve: impl Fn(&str, u16) -> std::io::Result<Vec<SocketAddr>> + Send + Sync + 'static,
        overrides: Vec<(SocketAddr, SocketAddr)>,
    ) -> Self {
        Self {
            fixture: Some(Arc::new(Fixture {
                resolve: Box::new(resolve),
                overrides,
            })),
        }
    }

    pub(crate) async fn connect(
        &self,
        authority: Authority<'_>,
        policy: AddressPolicy<'_>,
        dns: &Arc<Semaphore>,
    ) -> Option<TcpStream> {
        let permit = Arc::clone(dns).try_acquire_owned().ok()?;
        // No DNS search suffixes. Keep the permit for the whole blocking lookup,
        // even if the async connection is cancelled.
        let mut host = format!("{}.", authority.host);
        host.make_ascii_lowercase();
        let port = authority.port;
        #[cfg(any(test, feature = "testing"))]
        let fixture = self.fixture.clone();
        let addresses = tokio::task::spawn_blocking(move || {
            let _permit = permit;
            #[cfg(any(test, feature = "testing"))]
            if let Some(fixture) = fixture {
                let addresses = (fixture.resolve)(host.trim_end_matches('.'), port).ok()?;
                if addresses.iter().any(|address| address.port() != port) {
                    return None;
                }
                return Some(addresses.into_iter());
            }
            (host.as_str(), port).to_socket_addrs().ok()
        })
        .await
        .ok()??;
        let addresses = destinations(addresses, policy)?;
        for address in addresses {
            #[cfg(any(test, feature = "testing"))]
            let address = self.dial_address(address);
            // No second DNS lookup. Connect only to a checked socket address.
            if let Ok(Ok(stream)) = timeout(ADDRESS_TIMEOUT, TcpStream::connect(address)).await {
                return Some(stream);
            }
        }
        None
    }

    #[cfg(any(test, feature = "testing"))]
    fn dial_address(&self, address: SocketAddr) -> SocketAddr {
        self.fixture
            .as_ref()
            .and_then(|fixture| {
                fixture
                    .overrides
                    .iter()
                    .find_map(|&(logical, actual)| (logical == address).then_some(actual))
            })
            .unwrap_or(address)
    }
}

#[derive(Clone, Copy)]
pub(crate) enum AddressPolicy<'a> {
    Legacy,
    Public,
    Private(&'a [IpNet]),
}

pub(crate) fn destinations(
    addresses: impl IntoIterator<Item = SocketAddr>,
    policy: AddressPolicy<'_>,
) -> Option<Vec<SocketAddr>> {
    let mut candidates = Vec::new();
    for (index, address) in addresses.into_iter().enumerate() {
        let ip = address.ip();
        if index == MAX_DNS_ANSWERS
            || match policy {
                AddressPolicy::Legacy => !public_ip(ip),
                AddressPolicy::Public => !session_public_ip(ip),
                AddressPolicy::Private(cidrs) => {
                    !private_eligible(ip) || !cidrs.iter().any(|net| net.contains(&ip))
                }
            }
        {
            return None;
        }
        // curl's -4 cannot direct the lookup inside the proxy. Legacy
        // download jobs use IPv4 but still check the entire DNS answer set.
        if (!matches!(policy, AddressPolicy::Legacy) || address.is_ipv4())
            && !candidates.contains(&address)
        {
            candidates.push(address);
        }
    }
    (!candidates.is_empty()).then_some(candidates)
}

fn private_eligible(ip: IpAddr) -> bool {
    session_public_ip(ip)
        || match ip {
            IpAddr::V4(ip) => {
                // Alibaba Cloud metadata is in shared address space.
                ip.is_private()
                    || matches!(ip.octets(), [100, 64..=127, ..])
                        && ip.octets() != [100, 100, 100, 200]
            }
            IpAddr::V6(ip) => {
                // AWS and Google Cloud IPv6 metadata are in unique-local space.
                ip.is_unique_local()
                    && !matches!(
                        ip.segments(),
                        [0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254]
                            | [0xfd20, 0x00ce, 0, 0, 0, 0, 0, 0x0254]
                    )
            }
        }
}

fn session_public_ip(ip: IpAddr) -> bool {
    // Azure's platform virtual IP is not a public upstream despite its range.
    public_ip(ip) && !matches!(ip, IpAddr::V4(ip) if ip.octets() == [168, 63, 129, 16])
}

fn public_ip(ip: IpAddr) -> bool {
    // IANA special-purpose registries; also exclude multicast/reserved space and
    // translation/transition prefixes rather than treating them as public unicast.
    match ip {
        IpAddr::V4(ip) => !matches!(
            ip.octets(),
            [0 | 10 | 127 | 224..=255, ..]
                | [100, 64..=127, ..]
                | [169, 254, ..]
                | [172, 16..=31, ..]
                | [192, 0, 0 | 2, _]
                | [192, 88, 99, _]
                | [192, 168, ..]
                | [198, 18 | 19, ..]
                | [198, 51, 100, _]
                | [203, 0, 113, _]
        ),
        IpAddr::V6(ip) => {
            let segments = ip.segments();
            matches!(segments[0], 0x2000..=0x3fff)
                && !matches!(
                    segments,
                    [0x2001, 0x0000..=0x01ff | 0x0db8, ..]
                        | [0x2002, ..]
                        | [0x3fff, 0x0000..=0x0fff, ..]
                )
        }
    }
}
