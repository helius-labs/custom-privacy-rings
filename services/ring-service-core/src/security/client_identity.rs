use std::{
    collections::HashSet,
    net::{IpAddr, Ipv6Addr, SocketAddr},
    str::FromStr,
};

use hyper::{HeaderMap, Request};
use sha2::{Digest, Sha256};
use thiserror::Error;

use zolana_ring_indexer::redact::API_KEY_PARAMETER;

const API_KEY_HEADER: &str = "x-api-key";
const FORWARDED_FOR_HEADER: &str = "x-forwarded-for";

/// Set by the accept loop on every request of the connection.
#[derive(Clone, Copy, Debug)]
pub struct PeerAddress(pub SocketAddr);

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ClientIdentity {
    /// One per IPv4 address or IPv6 /64.
    Address(IpAddr),
    ApiKey(ApiKeyDigest),
}

/// SHA-256 of an API key, the service never holds the key.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ApiKeyDigest([u8; 32]);

#[derive(Debug, Error)]
#[error("api key digest is not 64 lowercase hex characters")]
pub struct ApiKeyDigestError;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UnknownApiKey;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct TrustedProxy(TrustedProxyNet);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum TrustedProxyNet {
    V4 { network: u32, prefix: u8 },
    V6 { network: u128, prefix: u8 },
}

#[derive(Debug, Error)]
pub enum TrustedProxyError {
    #[error("trusted proxy address is invalid")]
    Address,
    #[error("trusted proxy prefix length is invalid")]
    Prefix,
    #[error("trusted proxy network contains host bits")]
    HostBits,
}

impl From<IpAddr> for TrustedProxy {
    fn from(ip: IpAddr) -> Self {
        match ip.to_canonical() {
            IpAddr::V4(v4) => Self(TrustedProxyNet::V4 {
                network: u32::from(v4),
                prefix: 32,
            }),
            IpAddr::V6(v6) => Self(TrustedProxyNet::V6 {
                network: u128::from(v6),
                prefix: 128,
            }),
        }
    }
}

impl FromStr for TrustedProxy {
    type Err = TrustedProxyError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let Some((address, prefix)) = text.split_once('/') else {
            let ip: IpAddr = text.parse().map_err(|_| TrustedProxyError::Address)?;
            return Ok(Self::from(ip));
        };
        let ip: IpAddr = address.parse().map_err(|_| TrustedProxyError::Address)?;
        let prefix: u8 = prefix.parse().map_err(|_| TrustedProxyError::Prefix)?;
        match ip {
            IpAddr::V4(v4) => Self::v4_cidr(u32::from(v4), prefix),
            IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
                Some(v4) => {
                    let v4_prefix = prefix.checked_sub(96).ok_or(TrustedProxyError::Prefix)?;
                    Self::v4_cidr(u32::from(v4), v4_prefix)
                }
                None => {
                    if prefix == 0 || prefix > 128 {
                        return Err(TrustedProxyError::Prefix);
                    }
                    let raw = u128::from(v6);
                    let mask = u128::MAX << (128 - prefix);
                    if raw & mask != raw {
                        return Err(TrustedProxyError::HostBits);
                    }
                    Ok(Self(TrustedProxyNet::V6 {
                        network: raw,
                        prefix,
                    }))
                }
            },
        }
    }
}

impl TrustedProxy {
    fn v4_cidr(raw: u32, prefix: u8) -> Result<Self, TrustedProxyError> {
        if prefix == 0 || prefix > 32 {
            return Err(TrustedProxyError::Prefix);
        }
        let mask = u32::MAX << (32 - prefix);
        if raw & mask != raw {
            return Err(TrustedProxyError::HostBits);
        }
        Ok(Self(TrustedProxyNet::V4 {
            network: raw,
            prefix,
        }))
    }

    pub fn contains(self, ip: IpAddr) -> bool {
        match (self.0, ip.to_canonical()) {
            (TrustedProxyNet::V4 { network, prefix }, IpAddr::V4(v4)) => {
                (u32::from(v4) & (u32::MAX << (32 - prefix))) == network
            }
            (TrustedProxyNet::V6 { network, prefix }, IpAddr::V6(v6)) => {
                (u128::from(v6) & (u128::MAX << (128 - prefix))) == network
            }
            _ => false,
        }
    }
}

#[must_use]
#[derive(Clone, Debug, Default)]
pub struct ClientIdentityPolicy {
    trusted_proxies: HashSet<TrustedProxy>,
    api_keys: HashSet<ApiKeyDigest>,
}

impl FromStr for ApiKeyDigest {
    type Err = ApiKeyDigestError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        if text.bytes().any(|byte| byte.is_ascii_uppercase()) {
            return Err(ApiKeyDigestError);
        }
        let mut digest = [0u8; 32];
        hex::decode_to_slice(text, &mut digest).map_err(|_| ApiKeyDigestError)?;
        Ok(Self(digest))
    }
}

impl ApiKeyDigest {
    fn from_key(key: &[u8]) -> Self {
        Self(Sha256::digest(key).into())
    }
}

impl ClientIdentity {
    /// The IPv6 /48 an address client shares with every /64 inside it.
    pub fn network(self) -> Option<Ipv6Addr> {
        match self {
            Self::Address(IpAddr::V6(address)) => {
                Some(Ipv6Addr::from(u128::from(address) & (u128::MAX << 80)))
            }
            Self::Address(IpAddr::V4(_)) | Self::ApiKey(_) => None,
        }
    }
}

impl ClientIdentityPolicy {
    /// Only these peers may name the client in `x-forwarded-for`.
    pub fn with_trusted_proxies(
        mut self,
        proxies: impl IntoIterator<Item = impl Into<TrustedProxy>>,
    ) -> Self {
        self.trusted_proxies = proxies.into_iter().map(Into::into).collect();
        self
    }

    /// Once set, a request naming any other key is refused.
    pub fn with_api_keys(mut self, digests: impl IntoIterator<Item = ApiKeyDigest>) -> Self {
        self.api_keys = digests.into_iter().collect();
        self
    }

    pub fn identify<B>(
        &self,
        peer: IpAddr,
        request: &Request<B>,
    ) -> Result<ClientIdentity, UnknownApiKey> {
        if let Some(key) = api_key(request).filter(|_| !self.api_keys.is_empty()) {
            let digest = ApiKeyDigest::from_key(key);
            if !self.api_keys.contains(&digest) {
                return Err(UnknownApiKey);
            }
            return Ok(ClientIdentity::ApiKey(digest));
        }
        let client = if self.trusts(peer) {
            self.forwarded_client(request.headers()).unwrap_or(peer)
        } else {
            peer
        };
        Ok(ClientIdentity::Address(client_address(client)))
    }

    fn trusts(&self, ip: IpAddr) -> bool {
        self.trusted_proxies.iter().any(|proxy| proxy.contains(ip))
    }

    /// The nearest hop no trusted proxy holds, every hop past it is the client's own claim.
    fn forwarded_client(&self, headers: &HeaderMap) -> Option<IpAddr> {
        for value in headers.get_all(FORWARDED_FOR_HEADER).iter().rev() {
            for hop in value.to_str().ok()?.rsplit(',') {
                let hop = hop_address(hop.trim())?;
                if !self.trusts(hop) {
                    return Some(hop);
                }
            }
        }
        None
    }
}

/// The header, else the `api-key` query value as sent.
fn api_key<B>(request: &Request<B>) -> Option<&[u8]> {
    request
        .headers()
        .get(API_KEY_HEADER)
        .map(|key| key.as_bytes())
        .or_else(|| {
            request
                .uri()
                .query()?
                .split('&')
                .find_map(|pair| pair.strip_prefix(API_KEY_PARAMETER))
                .map(str::as_bytes)
        })
}

fn hop_address(hop: &str) -> Option<IpAddr> {
    hop.parse()
        .ok()
        .or_else(|| hop.parse::<SocketAddr>().ok().map(|socket| socket.ip()))
        .or_else(|| hop.strip_prefix('[')?.strip_suffix(']')?.parse().ok())
}

/// One host holds a whole IPv6 /64.
fn client_address(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V6(v6) => IpAddr::V6(Ipv6Addr::from(u128::from(v6) & !u128::from(u64::MAX))),
        v4 => v4,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_forwarded_hop_with_a_port_or_brackets_names_its_address() {
        let v4 = IpAddr::from([198, 51, 100, 7]);
        let v6 = IpAddr::from(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1));
        for (hop, address) in [
            ("198.51.100.7", v4),
            ("198.51.100.7:4711", v4),
            ("2001:db8::1", v6),
            ("[2001:db8::1]", v6),
            ("[2001:db8::1]:4711", v6),
        ] {
            assert_eq!(hop_address(hop), Some(address), "{hop}");
        }
        assert_eq!(hop_address("unknown"), None);
    }

    #[test]
    fn trusted_proxy_cidr_matches_subnet_and_refuses_wildcard_or_host_bits() {
        assert!(matches!(
            "0.0.0.0/0".parse::<TrustedProxy>(),
            Err(TrustedProxyError::Prefix)
        ));
        assert!(matches!(
            "::/0".parse::<TrustedProxy>(),
            Err(TrustedProxyError::Prefix)
        ));
        assert!(matches!(
            "172.31.0.1/16".parse::<TrustedProxy>(),
            Err(TrustedProxyError::HostBits)
        ));
        let vpc: TrustedProxy = "172.31.0.0/16".parse().expect("vpc cidr");
        let policy = ClientIdentityPolicy::default().with_trusted_proxies([vpc]);
        let req = Request::builder()
            .header(FORWARDED_FOR_HEADER, "198.51.100.9, 203.0.113.5")
            .body(())
            .expect("request");
        assert_eq!(
            policy.identify(IpAddr::from([172, 31, 42, 9]), &req),
            Ok(ClientIdentity::Address(IpAddr::from([203, 0, 113, 5])))
        );
        assert_eq!(
            policy.identify(IpAddr::from([198, 51, 100, 1]), &req),
            Ok(ClientIdentity::Address(IpAddr::from([198, 51, 100, 1])))
        );
        assert!(matches!(
            "::ffff:0:0/96".parse::<TrustedProxy>(),
            Err(TrustedProxyError::Prefix)
        ));
        assert!(matches!(
            "::ffff:172.31.0.0/80".parse::<TrustedProxy>(),
            Err(TrustedProxyError::Prefix)
        ));
        assert!(matches!(
            "::ffff:172.31.0.1/112".parse::<TrustedProxy>(),
            Err(TrustedProxyError::HostBits)
        ));
        let mapped: TrustedProxy = "::ffff:172.31.0.0/112".parse().expect("mapped cidr");
        assert!(mapped.contains(IpAddr::from([172, 31, 9, 8])));
        assert!(mapped.contains("::ffff:172.31.9.8".parse().expect("v6 mapped")));
        assert!(!mapped.contains(IpAddr::from([10, 0, 0, 1])));
        let v6_net: TrustedProxy = "2001:db8::/32".parse().expect("v6 cidr");
        assert!(v6_net.contains("2001:db8:abcd::1".parse().expect("v6 peer")));
        assert!(!v6_net.contains("2001:db9::1".parse().expect("other v6")));
        let host_v4: TrustedProxy = "10.0.0.5/32".parse().expect("host v4");
        assert!(host_v4.contains(IpAddr::from([10, 0, 0, 5])));
        assert!(!host_v4.contains(IpAddr::from([10, 0, 0, 6])));
        let host_v6: TrustedProxy = "2001:db8::1/128".parse().expect("host v6");
        assert!(host_v6.contains("2001:db8::1".parse().expect("exact v6")));
        assert!(!host_v6.contains("2001:db8::2".parse().expect("other v6")));
    }
}
